//! Android can deliver TCP sockets bound to a physical interface to the VPN.
//! Give those sockets a return address on the overlay while in the tunnel.
use pnet_packet::MutablePacket;
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::{Ipv4Packet, MutableIpv4Packet, checksum as ipv4_checksum};
use pnet_packet::tcp::{MutableTcpPacket, TcpPacket, ipv4_checksum as tcp_checksum};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

const IDLE_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const MAX_FLOWS: usize = 16384;

#[cfg(target_os = "android")]
#[derive(Default)]
pub(super) struct InterfaceAddresses {
    addresses: std::collections::HashSet<Ipv4Addr>,
    last_refresh: Option<Instant>,
}

#[cfg(target_os = "android")]
impl InterfaceAddresses {
    pub(super) fn contains(&mut self, source: Ipv4Addr) -> bool {
        if self
            .last_refresh
            .is_none_or(|time| time.elapsed() >= Duration::from_secs(2))
        {
            self.addresses.clear();
            if let Ok(interfaces) = getifaddrs::getifaddrs() {
                self.addresses
                    .extend(interfaces.filter_map(|interface| match interface.address {
                        getifaddrs::Address::V4(addr) => Some(addr.address),
                        _ => None,
                    }));
            }
            self.last_refresh = Some(Instant::now());
        }
        self.addresses.contains(&source)
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Flow {
    local: SocketAddrV4,
    remote: SocketAddrV4,
}

struct Binding {
    original: Flow,
    last_seen: Instant,
}

pub(super) struct AndroidTcpNat {
    outbound: HashMap<Flow, Flow>,
    inbound: HashMap<Flow, Binding>,
    last_sweep: Instant,
}

impl Default for AndroidTcpNat {
    fn default() -> Self {
        Self {
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }
}

impl AndroidTcpNat {
    pub(super) fn outbound(
        &mut self,
        packet: &mut [u8],
        overlay_for_remote: impl FnOnce(Ipv4Addr) -> Option<Ipv4Addr>,
        is_local_address: impl FnOnce(Ipv4Addr) -> bool,
    ) -> bool {
        let Some(flow) = tcp_flow(packet) else {
            return true;
        };
        let Some(overlay) = overlay_for_remote(*flow.remote.ip()) else {
            return true;
        };
        let now = Instant::now();
        if now.duration_since(self.last_sweep) >= SWEEP_INTERVAL {
            self.inbound.retain(|_, binding| {
                if now.duration_since(binding.last_seen) < IDLE_TIMEOUT {
                    return true;
                }
                self.outbound.remove(&binding.original);
                false
            });
            self.last_sweep = now;
        }
        let translated = if let Some(translated) = self.outbound.get(&flow).copied() {
            self.inbound.get_mut(&translated).unwrap().last_seen = now;
            translated
        } else {
            if *flow.local.ip() != overlay && !is_local_address(*flow.local.ip()) {
                return true;
            }
            // Reserve native TCP tuples too, so a socket bound to the VPN IP
            // and one bound to Wi-Fi can contact the same peer concurrently.
            let mut candidate = Flow {
                local: SocketAddrV4::new(overlay, flow.local.port()),
                remote: flow.remote,
            };
            let occupied = self.inbound.contains_key(&candidate);
            if self.inbound.len() >= MAX_FLOWS {
                return candidate == flow && !occupied;
            }
            if occupied {
                let Some(port) = (49152..=65535).find(|port| {
                    candidate.local.set_port(*port);
                    !self.inbound.contains_key(&candidate)
                }) else {
                    return false;
                };
                candidate.local.set_port(port);
            }
            self.outbound.insert(flow, candidate);
            self.inbound.insert(
                candidate,
                Binding {
                    original: flow,
                    last_seen: now,
                },
            );
            candidate
        };
        if translated != flow {
            rewrite_tcp(packet, translated.local, true);
        }
        true
    }

    pub(super) fn inbound(&mut self, packet: &mut [u8]) {
        let Some(flow) = tcp_flow(packet) else {
            return;
        };
        let Some(binding) = self.inbound.get_mut(&Flow {
            local: flow.remote,
            remote: flow.local,
        }) else {
            return;
        };
        binding.last_seen = Instant::now();
        if binding.original.local != flow.remote {
            rewrite_tcp(packet, binding.original.local, false);
        }
    }
}

fn tcp_flow(bytes: &[u8]) -> Option<Flow> {
    let ip = Ipv4Packet::new(bytes)?;
    let header_len = usize::from(ip.get_header_length()) * 4;
    if ip.get_version() != 4
        || ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp
        || ip.get_flags() & 1 != 0
        || ip.get_fragment_offset() != 0
        || header_len < 20
    {
        return None;
    }
    let tcp = TcpPacket::new(bytes.get(header_len..usize::from(ip.get_total_length()))?)?;
    Some(Flow {
        local: SocketAddrV4::new(ip.get_source(), tcp.get_source()),
        remote: SocketAddrV4::new(ip.get_destination(), tcp.get_destination()),
    })
}

// Called only for packets whose IPv4 and TCP lengths were checked by tcp_flow.
fn rewrite_tcp(bytes: &mut [u8], address: SocketAddrV4, outbound: bool) {
    let mut ip = MutableIpv4Packet::new(bytes).unwrap();
    if outbound {
        ip.set_source(*address.ip());
    } else {
        ip.set_destination(*address.ip());
    }
    let source = ip.get_source();
    let destination = ip.get_destination();
    let payload_len = usize::from(ip.get_total_length()) - usize::from(ip.get_header_length()) * 4;
    let mut tcp = MutableTcpPacket::new(&mut ip.payload_mut()[..payload_len]).unwrap();
    if outbound {
        tcp.set_source(address.port());
    } else {
        tcp.set_destination(address.port());
    }
    tcp.set_checksum(tcp_checksum(&tcp.to_immutable(), &source, &destination));
    ip.set_checksum(ipv4_checksum(&ip.to_immutable()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnet_packet::Packet;

    fn packet(source: SocketAddrV4, dest: SocketAddrV4) -> [u8; 40] {
        let mut bytes = [0; 40];
        let mut ip = MutableIpv4Packet::new(&mut bytes).unwrap();
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(40);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip.set_source(*source.ip());
        ip.set_destination(*dest.ip());
        let mut tcp = MutableTcpPacket::new(ip.payload_mut()).unwrap();
        tcp.set_data_offset(5);
        tcp.set_source(source.port());
        tcp.set_destination(dest.port());
        bytes
    }

    #[test]
    fn restores_physical_destination_without_stealing_native_tcp_flow() {
        let physical = SocketAddrV4::new(Ipv4Addr::new(10, 51, 5, 101), 42000);
        let overlay = SocketAddrV4::new(Ipv4Addr::new(192, 168, 226, 168), 42000);
        let remote = SocketAddrV4::new(Ipv4Addr::new(39, 105, 207, 95), 6051);
        let mut nat = AndroidTcpNat::default();
        let mut native = packet(overlay, remote);
        assert!(nat.outbound(&mut native, |_| Some(*overlay.ip()), |_| true));
        assert_eq!(native, packet(overlay, remote));

        let mut forwarded = packet(physical, remote);
        assert!(nat.outbound(&mut forwarded, |_| Some(*overlay.ip()), |_| false));
        assert_eq!(forwarded, packet(physical, remote));

        let mut outgoing = packet(physical, remote);
        assert!(nat.outbound(&mut outgoing, |_| Some(*overlay.ip()), |_| true));
        let translated = tcp_flow(&outgoing).unwrap().local;
        assert_eq!(translated.ip(), overlay.ip());
        assert_ne!(translated.port(), overlay.port());
        let ip = Ipv4Packet::new(&outgoing).unwrap();
        let tcp = TcpPacket::new(ip.payload()).unwrap();
        assert_eq!(ip.get_checksum(), ipv4_checksum(&ip));
        assert_eq!(
            tcp.get_checksum(),
            tcp_checksum(&tcp, &ip.get_source(), &ip.get_destination())
        );

        let mut response = packet(remote, translated);
        nat.inbound(&mut response);
        assert_eq!(tcp_flow(&response).unwrap().remote, physical);
        let mut native_response = packet(remote, overlay);
        nat.inbound(&mut native_response);
        assert_eq!(native_response, packet(remote, overlay));

        let mut retry = packet(physical, remote);
        assert!(nat.outbound(&mut retry, |_| Some(*overlay.ip()), |_| true));
        assert_eq!(retry, outgoing);
    }
}
