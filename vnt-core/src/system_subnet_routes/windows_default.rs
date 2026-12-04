use ipnet::IpNet;
use route_manager::{Route, RouteManager};
use rustp2p_core::socket::LocalInterface;
use std::cmp::Reverse;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpInterfaceEntry, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub(crate) fn automatic_interface() -> io::Result<LocalInterface> {
    let index = select_interface(None, 0)?;
    let mut interface = LocalInterface::new(index);
    interface.tunnel_index = Some(Arc::new(AtomicU32::new(0)));
    interface.preferred_index = Some(Arc::new(AtomicU32::new(index)));
    Ok(interface)
}

pub(crate) fn interface_for_peer(
    interface: &LocalInterface,
    peer: SocketAddr,
) -> io::Result<LocalInterface> {
    let Some(tunnel_index) = &interface.tunnel_index else {
        return Ok(interface.clone());
    };
    // An IPv6 link-local address already carries its outgoing interface.
    if let SocketAddr::V6(address) = peer
        && address.scope_id() != 0
    {
        return Ok(LocalInterface::new(address.scope_id()));
    }
    let index = select_interface(Some(peer.ip()), tunnel_index.load(Ordering::Acquire))?;
    Ok(LocalInterface::new(index))
}

/// Keep the long-lived P2P UDP pool bound when the default uplink changes.
/// New sockets read the same preferred index when they are created.
pub(crate) async fn maintain_p2p_egress(
    puncher: rustp2p_core::punch::Puncher,
    interface: LocalInterface,
) {
    let (Some(tunnel), Some(preferred)) = (&interface.tunnel_index, &interface.preferred_index)
    else {
        return;
    };
    let mut rebound = Some(interface.index);
    let mut timer = tokio::time::interval(std::time::Duration::from_secs(5));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        let Ok(index) = select_interface(None, tunnel.load(Ordering::Acquire)) else {
            continue;
        };
        preferred.store(index, Ordering::Release);
        if Some(index) == rebound {
            continue;
        }
        let mut all_rebound = true;
        for socket in puncher.udp_sockets() {
            if let Err(error) = crate::utils::socket::rebind_udp_socket(&socket, &interface) {
                all_rebound = false;
                log::debug!("cannot rebind P2P UDP socket to interface {index}: {error}");
            }
        }
        rebound = all_rebound.then_some(index);
    }
}

fn select_interface(destination: Option<IpAddr>, excluded: u32) -> io::Result<u32> {
    let routes = RouteManager::new()?.list()?;
    let ipv4 = destination.is_none_or(|address| address.is_ipv4());
    best_interface(routes.iter(), destination, excluded, |index| {
        interface_row(index, ipv4)
            .ok()
            .filter(|row| row.Connected)
            .map(|row| row.Metric)
    })
    .ok_or_else(|| io::Error::new(io::ErrorKind::NetworkUnreachable, "no non-VNT route"))
}

fn best_interface<'a>(
    routes: impl Iterator<Item = &'a Route>,
    destination: Option<IpAddr>,
    excluded: u32,
    mut interface_metric: impl FnMut(u32) -> Option<u32>,
) -> Option<u32> {
    let ipv4 = destination.is_none_or(|address| address.is_ipv4());
    routes
        .filter(|route| route.destination().is_ipv4() == ipv4)
        .filter(|route| match destination {
            Some(address) => IpNet::new(route.destination(), route.prefix())
                .is_ok_and(|network| network.contains(&address)),
            None => route.prefix() == 0,
        })
        .filter_map(|route| {
            let index = route.if_index().filter(|index| *index != excluded)?;
            let metric =
                route.metric().unwrap_or_default() as u64 + interface_metric(index)? as u64;
            Some((Reverse(route.prefix()), metric, index))
        })
        .min()
        .map(|(_, _, index)| index)
}

pub(crate) fn name_servers(interface: &LocalInterface) -> io::Result<Vec<String>> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};
    let index = match &interface.tunnel_index {
        Some(tunnel) => select_interface(None, tunnel.load(Ordering::Relaxed))?,
        None => interface.index,
    };
    let mut length: u32 = 15_000;
    let mut buffer = vec![0u64; (length as usize).div_ceil(8)];
    let adapters = loop {
        let pointer = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // GetAdaptersAddresses writes the linked list into this aligned buffer
        // and reports the required byte length if the buffer is too small.
        let code = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST,
                std::ptr::null(),
                pointer,
                &mut length,
            )
        };
        if code != ERROR_BUFFER_OVERFLOW {
            result(code)?;
            break pointer;
        }
        buffer.resize((length as usize).div_ceil(8), 0);
    };
    let mut addresses = Vec::new();
    let mut adapter = adapters;
    // All nodes and their socket addresses remain owned by buffer.
    unsafe {
        while let Some(entry) = adapter.as_ref() {
            adapter = entry.Next;
            if entry.Anonymous1.Anonymous.IfIndex != index {
                continue;
            }
            let mut server = entry.FirstDnsServerAddress;
            while let Some(entry) = server.as_ref() {
                server = entry.Next;
                let address = entry.Address;
                if address.lpSockaddr.is_null() {
                    continue;
                }
                let length = address.iSockaddrLength as usize;
                match (*address.lpSockaddr).sa_family {
                    AF_INET if length >= std::mem::size_of::<SOCKADDR_IN>() => {
                        let addr = &*address.lpSockaddr.cast::<SOCKADDR_IN>();
                        let ip = Ipv4Addr::from(addr.sin_addr.S_un.S_addr.to_ne_bytes());
                        addresses.push(SocketAddr::from((ip, 53)).to_string());
                    }
                    AF_INET6 if length >= std::mem::size_of::<SOCKADDR_IN6>() => {
                        let addr = &*address.lpSockaddr.cast::<SOCKADDR_IN6>();
                        let ip = std::net::Ipv6Addr::from(addr.sin6_addr.u.Byte);
                        let scope = addr.Anonymous.sin6_scope_id;
                        addresses.push(std::net::SocketAddrV6::new(ip, 53, 0, scope).to_string());
                    }
                    _ => {}
                }
            }
        }
    }
    if addresses.is_empty() {
        return Err(io::Error::other(
            "no DNS servers on the VNT transport interface",
        ));
    }
    Ok(addresses)
}

fn interface_row(index: u32, ipv4: bool) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: if ipv4 { AF_INET } else { AF_INET6 },
        InterfaceIndex: index,
        ..Default::default()
    };
    result(unsafe { GetIpInterfaceEntry(&mut row) })?;
    Ok(row)
}

fn result(code: u32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

pub(super) struct DefaultRoute {
    manager: RouteManager,
    route: Route,
    gateway: Ipv4Addr,
    if_index: u32,
    prior_metric: Option<(bool, u32)>,
    installed: bool,
}

impl DefaultRoute {
    pub(super) fn install(gateway: Ipv4Addr, if_index: u32) -> io::Result<Self> {
        let mut manager = RouteManager::new()?;
        let competing_metric = manager
            .list()?
            .iter()
            .filter(|route| route.destination().is_ipv4() && route.prefix() == 0)
            .filter_map(|route| {
                let index = route.if_index().filter(|index| *index != if_index)?;
                let row = interface_row(index, true)
                    .ok()
                    .filter(|row| row.Connected)?;
                Some(u64::from(route.metric().unwrap_or_default()) + u64::from(row.Metric))
            })
            .min();
        let route = default_route(gateway, if_index);
        let mut state = Self {
            manager,
            route,
            gateway,
            if_index,
            prior_metric: None,
            installed: false,
        };
        let mut row = interface_row(if_index, true)?;
        if competing_metric.is_some_and(|cost| cost <= 1) {
            return Err(io::Error::other(
                "existing default route has minimum metric",
            ));
        }
        if row.UseAutomaticMetric || row.Metric != 1 {
            let prior = (row.UseAutomaticMetric, row.Metric);
            row.UseAutomaticMetric = false;
            row.Metric = 1;
            result(unsafe { SetIpInterfaceEntry(&mut row) })?;
            state.prior_metric = Some(prior);
        }
        state.manager.add(&state.route)?;
        state.installed = true;
        Ok(state)
    }

    pub(super) fn replace_gateway(&mut self, gateway: Ipv4Addr) -> io::Result<()> {
        let replacement = default_route(gateway, self.if_index);
        self.manager.add(&replacement)?;
        if let Err(error) = self.manager.delete(&self.route) {
            if let Err(rollback) = self.manager.delete(&replacement) {
                log::warn!("cannot roll back VNT default-route update: {rollback}");
            }
            return Err(error);
        }
        self.route = replacement;
        self.gateway = gateway;
        Ok(())
    }

    pub(super) fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }
}

fn default_route(gateway: Ipv4Addr, if_index: u32) -> Route {
    Route::new(Ipv4Addr::UNSPECIFIED.into(), 0)
        .with_gateway(gateway.into())
        .with_if_index(if_index)
        .with_metric(0)
}

impl Drop for DefaultRoute {
    fn drop(&mut self) {
        if self.installed
            && let Err(error) = self.manager.delete(&self.route)
        {
            log::warn!("cannot remove VNT default route: {error}");
        }
        if let Some((automatic, metric)) = self.prior_metric {
            let restore = interface_row(self.if_index, true).and_then(|mut row| {
                if row.UseAutomaticMetric || row.Metric != 1 {
                    return Ok(());
                }
                row.UseAutomaticMetric = automatic;
                row.Metric = metric;
                result(unsafe { SetIpInterfaceEntry(&mut row) })
            });
            if let Err(error) = restore {
                log::warn!("cannot restore VNT interface metric: {error}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_egress_excludes_vnt_and_uses_the_combined_metric() {
        let route = |address: &str, prefix, index, metric| {
            Route::new(address.parse().unwrap(), prefix)
                .with_if_index(index)
                .with_metric(metric)
        };
        let routes = [
            route("0.0.0.0", 0, 2, 0),
            route("0.0.0.0", 0, 3, 3),
            route("0.0.0.0", 0, 4, 0),
            route("203.0.113.0", 24, 4, 5),
        ];
        let metric = |index| Some(if index == 4 { 25 } else { 10 });
        assert_eq!(best_interface(routes.iter(), None, 2, metric), Some(3));
        assert_eq!(
            best_interface(
                routes.iter(),
                Some("203.0.113.9".parse().unwrap()),
                2,
                metric
            ),
            Some(4)
        );
    }
}
