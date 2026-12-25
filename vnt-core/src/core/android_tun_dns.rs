//! Non-root Android in-TUN Split DNS interception, in-tunnel overseas DNS forwarding,
//! and external IPv6 administrative rejection.
//!
//! When Android runs without root, `VpnService` routes a dedicated virtual DNS IP
//! (`198.18.0.2/32`) into the TUN descriptor. Queries sent by Android's resolver to
//! `198.18.0.2:53` are intercepted directly in the TUN outbound loop, answered by the
//! in-process `SplitDnsRuntime`, and written back to TUN. Overseas upstream queries
//! are injected directly into VNT's `EnhancedOutbound` (bypassing Android's
//! `addDisallowedApplication` VPN exclusion) and matched on tunnel inbound.

use crate::context::SharedNetworkAddr;
use crate::dns_router::DnsGatewayOverrides;
use crate::dns_router::server::SplitDnsQueryHandler;
use crate::enhanced_tunnel::outbound::EnhancedOutbound;
use crate::protocol::transmission::TransmissionBytes;
use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use pnet_packet::Packet;
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::{Ipv4Packet, MutableIpv4Packet, checksum as ipv4_checksum};
use pnet_packet::udp::{MutableUdpPacket, UdpPacket, ipv4_checksum as udp_checksum};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::sync::{Semaphore, oneshot};

/// Dedicated RFC 2544 virtual DNS IP routed into Android TUN in non-root Smart mode.
pub const ANDROID_TUN_DNS_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(2500);
const MAX_CONCURRENT_TUN_DNS_QUERIES: usize = 128;
const IPPROTO_UDP: u8 = 17;
const PACKET_HEADROOM: usize = 64;
const PACKET_TAILROOM: usize = 64;

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) struct AndroidTunDnsBridge {
    network: SharedNetworkAddr,
    outbound: OnceLock<EnhancedOutbound>,
    tun_sender: OnceLock<Sender<TransmissionBytes>>,
    dns_handler: ArcSwapOption<SplitDnsQueryHandler>,
    reject_external_ipv6: AtomicBool,
    pending_count: AtomicUsize,
    pending: Mutex<HashMap<(u16, Ipv4Addr), oneshot::Sender<Vec<u8>>>>,
    next_port: AtomicU16,
    query_semaphore: Arc<Semaphore>,
}

struct PendingGuard<'a> {
    bridge: &'a AndroidTunDnsBridge,
    key: (u16, Ipv4Addr),
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.bridge.pending.lock().remove(&self.key).is_some() {
            self.bridge.pending_count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
impl AndroidTunDnsBridge {
    pub(crate) fn new(network: SharedNetworkAddr) -> Arc<Self> {
        Arc::new(Self {
            network,
            outbound: OnceLock::new(),
            tun_sender: OnceLock::new(),
            dns_handler: ArcSwapOption::empty(),
            reject_external_ipv6: AtomicBool::new(false),
            pending_count: AtomicUsize::new(0),
            pending: Mutex::new(HashMap::new()),
            next_port: AtomicU16::new(50000),
            query_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_TUN_DNS_QUERIES)),
        })
    }

    pub(crate) fn attach_outbound(&self, outbound: EnhancedOutbound) {
        let _ = self.outbound.set(outbound);
    }

    pub(crate) fn attach_tun_sender(&self, sender: Sender<TransmissionBytes>) {
        let _ = self.tun_sender.set(sender);
    }

    pub(crate) fn set_dns_handler(&self, handler: Option<Arc<SplitDnsQueryHandler>>) {
        self.dns_handler.store(handler);
    }

    pub(crate) fn set_reject_external_ipv6(&self, reject: bool) {
        self.reject_external_ipv6.store(reject, Ordering::Release);
    }

    fn alloc_port(&self) -> u16 {
        loop {
            let current = self.next_port.fetch_add(1, Ordering::Relaxed);
            let port = 49152 + (current % (65000 - 49152));
            if port >= 49152 {
                return port;
            }
        }
    }

    /// Sends an overseas UDP DNS query directly through VNT's tunnel outbound path
    /// so it traverses the remote VNT exit gateway even when the Android app itself
    /// is excluded from Android's `VpnService`.
    pub(crate) async fn query_overseas_udp(
        &self,
        req: &[u8],
        server_ip: Ipv4Addr,
        overseas_gateway: Option<Ipv4Addr>,
        gateway_overrides: &DnsGatewayOverrides,
    ) -> Option<Vec<u8>> {
        let outbound = self.outbound.get()?.clone();
        let local_ip = self.network.get()?.ip;

        let (src_port, rx) = {
            let mut map = self.pending.lock();
            let mut chosen = None;
            for _ in 0..16 {
                let candidate = self.alloc_port();
                if !map.contains_key(&(candidate, server_ip)) {
                    chosen = Some(candidate);
                    break;
                }
            }
            let port = chosen?;
            let (tx, rx) = oneshot::channel();
            map.insert((port, server_ip), tx);
            self.pending_count.fetch_add(1, Ordering::AcqRel);
            (port, rx)
        };
        let _pending_guard = PendingGuard {
            bridge: self,
            key: (src_port, server_ip),
        };
        let _gw_guard = overseas_gateway
            .map(|gw| gateway_overrides.register(IPPROTO_UDP, src_port, gw));

        let packet = build_ipv4_udp_packet(local_ip, src_port, server_ip, 53, req)?;
        outbound.ipv4_outbound(packet).await;

        tokio::time::timeout(UPSTREAM_TIMEOUT, rx)
            .await
            .ok()?
            .ok()
    }

    /// Checks an inbound IPv4 packet arriving from the VNT tunnel before it is written
    /// to TUN. Returns `true` if the packet matched an in-flight overseas DNS query.
    pub(crate) fn try_handle_tunnel_inbound(&self, packet: &[u8]) -> bool {
        if self.pending_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        if packet.len() < 28 || packet[0] >> 4 != 4 {
            return false;
        }
        let Some(ipv4) = Ipv4Packet::new(packet) else {
            return false;
        };
        if ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Udp {
            return false;
        }
        let Some(net) = self.network.get() else {
            return false;
        };
        if ipv4.get_destination() != net.ip {
            return false;
        }
        let payload = ipv4.payload();
        let Some(udp) = UdpPacket::new(payload) else {
            return false;
        };
        if udp.get_source() != 53 {
            return false;
        }
        let key = (udp.get_destination(), ipv4.get_source());
        let sender = {
            let mut map = self.pending.lock();
            let removed = map.remove(&key);
            if removed.is_some() {
                self.pending_count.fetch_sub(1, Ordering::AcqRel);
            }
            removed
        };
        let Some(tx) = sender else {
            return false;
        };
        let _ = tx.send(udp.payload().to_vec());
        true
    }

    /// Inspects an outbound packet read from the Android TUN descriptor.
    /// Returns `true` if the packet was intercepted (either answered by in-process
    /// Split DNS or rejected as external IPv6 in non-root Full mode).
    pub(crate) fn try_handle_tun_outbound(&self, packet: &[u8]) -> bool {
        let Some(&first) = packet.first() else {
            return false;
        };
        let version = first >> 4;
        if version == 4 {
            return self.try_handle_tun_dns_ipv4(packet);
        }
        if version == 6 && self.reject_external_ipv6.load(Ordering::Acquire) {
            return self.try_reject_external_ipv6(packet);
        }
        false
    }

    fn try_handle_tun_dns_ipv4(&self, packet: &[u8]) -> bool {
        let handler = self.dns_handler.load();
        let Some(handler) = handler.as_ref() else {
            return false;
        };
        let Some(ipv4) = Ipv4Packet::new(packet) else {
            return false;
        };
        if ipv4.get_destination() != ANDROID_TUN_DNS_IP {
            return false;
        }
        if ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Udp {
            // Non-UDP packets (e.g. TCP fallback/ICMP) to the virtual DNS IP are
            // dropped locally instead of leaking into the overlay.
            return true;
        }
        let Some(udp) = UdpPacket::new(ipv4.payload()) else {
            return true;
        };
        if udp.get_destination() != 53 {
            return true;
        }
        let Some(tun_sender) = self.tun_sender.get().cloned() else {
            return true;
        };
        let Ok(permit) = self.query_semaphore.clone().try_acquire_owned() else {
            return true;
        };
        let client_ip = ipv4.get_source();
        let client_port = udp.get_source();
        let req = udp.payload().to_vec();
        let handler = Arc::clone(handler);
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(resp) = handler.handle_packet(IpAddr::V4(client_ip), &req).await
                && let Some(reply) =
                    build_ipv4_udp_packet(ANDROID_TUN_DNS_IP, 53, client_ip, client_port, &resp)
            {
                let _ = tun_sender.send(reply).await;
            }
        });
        true
    }

    fn try_reject_external_ipv6(&self, packet: &[u8]) -> bool {
        let Some(ip6) = crate::virtual_ipv6::packet(packet) else {
            return false;
        };
        let dest = ip6.get_destination();
        // Let VNT overlay IPv6, multicast, link-local and loopback pass to normal handling.
        if dest.is_multicast()
            || dest.is_loopback()
            || dest.is_unicast_link_local()
            || crate::virtual_ipv6::node_id(dest).is_some()
        {
            return false;
        }
        if let Some(tun_sender) = self.tun_sender.get().cloned()
            && let Some(reply) = build_icmpv6_admin_prohibited(packet)
        {
            let _ = tun_sender.try_send(reply);
        }
        true
    }
}

pub(crate) fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<TransmissionBytes> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    if total_len > u16::MAX as usize {
        return None;
    }

    let mut packet =
        TransmissionBytes::with_capacity(PACKET_HEADROOM, PACKET_HEADROOM + total_len + PACKET_TAILROOM);
    packet.extend_end(total_len);
    {
        let buf = packet.as_mut();
        let mut ipv4 = MutableIpv4Packet::new(buf)?;
        ipv4.set_version(4);
        ipv4.set_header_length(5);
        ipv4.set_dscp(0);
        ipv4.set_ecn(0);
        ipv4.set_total_length(total_len as u16);
        ipv4.set_identification(0);
        ipv4.set_flags(0);
        ipv4.set_fragment_offset(0);
        ipv4.set_ttl(64);
        ipv4.set_next_level_protocol(IpNextHeaderProtocols::Udp);
        ipv4.set_source(src_ip);
        ipv4.set_destination(dst_ip);
        ipv4.set_checksum(0);
        let csum = ipv4_checksum(&ipv4.to_immutable());
        ipv4.set_checksum(csum);

        let mut udp = MutableUdpPacket::new(&mut buf[20..total_len])?;
        udp.set_source(src_port);
        udp.set_destination(dst_port);
        udp.set_length(udp_len as u16);
        udp.set_payload(payload);
        udp.set_checksum(0);
        let ucsum = udp_checksum(&udp.to_immutable(), &src_ip, &dst_ip);
        udp.set_checksum(if ucsum == 0 { 0xffff } else { ucsum });
    }
    Some(packet)
}

/// Builds an RFC 4443 ICMPv6 Destination Unreachable (Type 1, Code 1: Communication
/// with destination administratively prohibited) reply for an external IPv6 packet so
/// Android apps fail over to IPv4 immediately without waiting for TCP SYN timeout.
pub(crate) fn build_icmpv6_admin_prohibited(orig: &[u8]) -> Option<TransmissionBytes> {
    if orig.len() < 40 || orig[0] >> 4 != 6 {
        return None;
    }
    // Never reply to ICMPv6 error messages (next header = 58, type < 128).
    if orig[6] == 58 && orig.len() >= 41 && orig[40] < 128 {
        return None;
    }
    let orig_src = Ipv6Addr::from(<[u8; 16]>::try_from(&orig[8..24]).ok()?);
    let orig_dst = Ipv6Addr::from(<[u8; 16]>::try_from(&orig[24..40]).ok()?);
    if orig_src.is_unspecified() || orig_src.is_multicast() {
        return None;
    }

    // RFC 4443 §2.4: keep total packet <= 1280 bytes (40 IPv6 + 8 ICMPv6 + quoted).
    let quoted_len = orig.len().min(1280 - 40 - 8);
    let icmp_len = 8 + quoted_len;
    let total_len = 40 + icmp_len;

    let mut packet =
        TransmissionBytes::with_capacity(PACKET_HEADROOM, PACKET_HEADROOM + total_len + PACKET_TAILROOM);
    packet.extend_end(total_len);
    let buf = packet.as_mut();

    // IPv6 header
    buf[0] = 0x60;
    buf[1..4].fill(0);
    buf[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    buf[6] = 58; // ICMPv6
    buf[7] = 64; // Hop Limit
    buf[8..24].copy_from_slice(&orig_dst.octets());
    buf[24..40].copy_from_slice(&orig_src.octets());

    // ICMPv6 header: Type 1 (Destination Unreachable), Code 1 (Admin Prohibited)
    buf[40] = 1;
    buf[41] = 1;
    buf[42..48].fill(0);
    buf[48..48 + quoted_len].copy_from_slice(&orig[..quoted_len]);

    let csum = icmpv6_checksum(&orig_dst, &orig_src, &buf[40..total_len]);
    buf[42..44].copy_from_slice(&csum.to_be_bytes());
    Some(packet)
}

fn icmpv6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, icmpv6: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let add_slice = |sum: &mut u32, bytes: &[u8]| {
        let mut chunks = bytes.chunks_exact(2);
        for chunk in &mut chunks {
            *sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let Some(&last) = chunks.remainder().first() {
            *sum += u32::from(u16::from_be_bytes([last, 0]));
        }
    };
    add_slice(&mut sum, &src.octets());
    add_slice(&mut sum, &dst.octets());
    add_slice(&mut sum, &(icmpv6.len() as u32).to_be_bytes());
    add_slice(&mut sum, &[0, 0, 0, 58]);
    add_slice(&mut sum, icmpv6);

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::NetworkAddr;

    #[test]
    fn builds_valid_ipv4_udp_packet_and_matches_inbound_reply() {
        let net = SharedNetworkAddr::default();
        net.set(NetworkAddr {
            ip: Ipv4Addr::new(10, 26, 0, 8),
            gateway: Some(Ipv4Addr::new(10, 26, 0, 1)),
            prefix_len: 24,
            broadcast: Ipv4Addr::new(10, 26, 0, 255),
        });
        let bridge = AndroidTunDnsBridge::new(net);

        let (tx, mut rx) = oneshot::channel();
        bridge
            .pending
            .lock()
            .insert((51234, Ipv4Addr::new(8, 8, 8, 8)), tx);
        bridge.pending_count.fetch_add(1, Ordering::AcqRel);

        let dns_reply = b"\x12\x34\x81\x80\x00\x01\x00\x01";
        let packet = build_ipv4_udp_packet(
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            Ipv4Addr::new(10, 26, 0, 8),
            51234,
            dns_reply,
        )
        .unwrap();

        let ipv4 = Ipv4Packet::new(packet.as_ref()).unwrap();
        assert_eq!(ipv4.get_checksum(), ipv4_checksum(&ipv4));
        let udp = UdpPacket::new(ipv4.payload()).unwrap();
        assert_eq!(udp.get_source(), 53);
        assert_eq!(udp.get_destination(), 51234);
        assert_eq!(udp.payload(), dns_reply);

        assert!(bridge.try_handle_tunnel_inbound(packet.as_ref()));
        assert_eq!(rx.try_recv().unwrap(), dns_reply);
        assert_eq!(bridge.pending_count.load(Ordering::Acquire), 0);
        // Second identical packet is not consumed once pending is removed.
        assert!(!bridge.try_handle_tunnel_inbound(packet.as_ref()));
    }

    #[test]
    fn builds_icmpv6_admin_prohibited_reply_with_valid_checksum() {
        let mut orig = vec![0u8; 60];
        orig[0] = 0x60;
        orig[4..6].copy_from_slice(&20u16.to_be_bytes());
        orig[6] = 6; // TCP
        orig[7] = 64;
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dst: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        orig[8..24].copy_from_slice(&src.octets());
        orig[24..40].copy_from_slice(&dst.octets());

        let reply = build_icmpv6_admin_prohibited(&orig).unwrap();
        let bytes = reply.as_ref();
        assert_eq!(bytes[0] >> 4, 6);
        assert_eq!(bytes[6], 58);
        assert_eq!(bytes[40], 1);
        assert_eq!(bytes[41], 1);
        assert_eq!(&bytes[8..24], &dst.octets());
        assert_eq!(&bytes[24..40], &src.octets());
        // Verifying checksum over reply including checksum field must yield 0.
        assert_eq!(icmpv6_checksum(&dst, &src, &bytes[40..]), 0);
    }
}
