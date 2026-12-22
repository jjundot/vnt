use ipnet::{IpNet, Ipv4Net};
use route_manager::{Route, RouteManager};
use rustp2p_core::socket::LocalInterface;
use std::cmp::Reverse;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpInterfaceEntry, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub(crate) fn automatic_interface() -> io::Result<LocalInterface> {
    let index = select_default_interface(true, 0)?;
    let ipv6_index = select_default_interface(false, 0).unwrap_or(0);
    let mut interface = LocalInterface::new(index);
    interface.tunnel_index = Some(Arc::new(AtomicU32::new(0)));
    interface.preferred_index = Some(Arc::new(AtomicU32::new(index)));
    interface.preferred_ipv6_index = Some(Arc::new(AtomicU32::new(ipv6_index)));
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

/// Keep the long-lived P2P UDP pool bound when the default IPv4 or IPv6 uplink changes.
/// IPv4 and IPv6 sockets track their own address-family default route independently so a
/// virtual IPv4 VPN/proxy adapter never hijacks IPv6 P2P sockets.
pub(crate) async fn maintain_p2p_egress(
    puncher: rustp2p_core::punch::Puncher,
    interface: LocalInterface,
    nat_info: crate::context::nat::MyNatInfo,
    punch_backoff: crate::context::nat::PunchBackoff,
) {
    let (Some(tunnel), Some(preferred_v4), Some(preferred_v6)) = (
        &interface.tunnel_index,
        &interface.preferred_index,
        &interface.preferred_ipv6_index,
    ) else {
        return;
    };
    let mut rebound_v4 = Some(preferred_v4.load(Ordering::Acquire));
    let mut rebound_v6 = Some(preferred_v6.load(Ordering::Acquire));
    let mut timer = tokio::time::interval(std::time::Duration::from_secs(5));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        let excluded = tunnel.load(Ordering::Acquire);
        let next_v4 = select_default_interface(true, excluded).ok();
        let next_v6 = select_default_interface(false, excluded).unwrap_or(0);
        if let Some(index) = next_v4 {
            preferred_v4.store(index, Ordering::Release);
        }
        preferred_v6.store(next_v6, Ordering::Release);

        let v4_changed = next_v4.is_some() && next_v4 != rebound_v4;
        let v6_changed = Some(next_v6) != rebound_v6;
        if !v4_changed && !v6_changed {
            continue;
        }
        let mut all_v4_rebound = true;
        let mut all_v6_rebound = true;
        for socket in puncher.udp_sockets() {
            let Ok(local_addr) = socket.local_addr() else {
                continue;
            };
            if local_addr.is_ipv4() && v4_changed {
                if let Err(error) = crate::utils::socket::rebind_udp_socket(&socket, &interface) {
                    all_v4_rebound = false;
                    log::debug!(
                        "cannot rebind IPv4 P2P UDP socket to interface {:?}: {error}",
                        next_v4
                    );
                }
            } else if local_addr.is_ipv6()
                && v6_changed
                && let Err(error) = crate::utils::socket::rebind_udp_socket(&socket, &interface)
            {
                all_v6_rebound = false;
                log::debug!("cannot rebind IPv6 P2P UDP socket to interface {next_v6}: {error}");
            }
        }
        if v4_changed {
            rebound_v4 = all_v4_rebound.then_some(next_v4).flatten();
        }
        if v6_changed {
            rebound_v6 = all_v6_rebound.then_some(next_v6);
        }
        if (v4_changed && all_v4_rebound) || (v6_changed && all_v6_rebound) {
            log::info!(
                "Windows P2P egress updated: ipv4_if={:?}, ipv6_if={}",
                rebound_v4,
                next_v6
            );
            punch_backoff.ipv6_candidate_ready(None);
            nat_info.underlay_changed();
        }
    }
}

fn select_default_interface(ipv4: bool, excluded: u32) -> io::Result<u32> {
    blocking_network_change(|| select_non_tunnel_interface(None, ipv4, excluded))
}

fn select_interface(destination: Option<IpAddr>, excluded: u32) -> io::Result<u32> {
    let mut manager = RouteManager::new()?;
    // GetBestRoute2 performs a single destination lookup. In smart mode a
    // table dump would resolve the adapter alias for thousands of Wintun
    // routes on every domestic DNS query, before the DNS timeout even starts.
    if let Some(address) = destination
        && let Ok(Some(route)) = manager.find_route(&address)
        && let Some(index) = route.if_index()
        && index != 0 && index != excluded
        && interface_row(index, address.is_ipv4()).is_ok_and(|row| row.Connected)
    {
        return Ok(index);
    }
    let ipv4 = destination.is_none_or(|address| address.is_ipv4());
    // A best route through our own tunnel would recurse. Preserve longest
    // prefix and combined metric selection across the remaining interfaces.
    blocking_network_change(|| select_non_tunnel_interface(destination, ipv4, excluded))
}

// Keep the operation synchronous with respect to its owner (in particular,
// cancellation must not leave a detached task modifying a replacement NIC).
pub(crate) fn blocking_network_change<T>(work: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::try_current().is_ok_and(|handle| {
        handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    }) {
        tokio::task::block_in_place(work)
    } else {
        work()
    }
}

// The five-second uplink check and reconnects via an excluded best route
// need a fallback. Filter Wintun rows before converting any addresses and
// never resolve adapter names for every prefix in the GeoIP complement.
fn select_non_tunnel_interface(
    destination: Option<IpAddr>,
    ipv4: bool,
    excluded: u32,
) -> io::Result<u32> {
    let routes = transport_routes(destination, ipv4, excluded)?;
    best_interface(routes.iter(), destination, ipv4, excluded, |index| {
        interface_row(index, ipv4)
            .ok()
            .filter(|row| row.Connected)
            .map(|row| row.Metric)
    })
    .ok_or_else(|| io::Error::new(io::ErrorKind::NetworkUnreachable, "no non-VNT route"))
}

fn transport_routes(
    destination: Option<IpAddr>,
    ipv4: bool,
    excluded: u32,
) -> io::Result<Vec<Route>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    struct Table(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            // SAFETY: only constructed for a successful GetIpForwardTable2.
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }

    let family = if ipv4 { AF_INET } else { AF_INET6 };
    let mut raw = std::ptr::null_mut();
    // SAFETY: the API initializes raw with a caller-owned table on success.
    result(unsafe { GetIpForwardTable2(family, &mut raw) })?;
    let table = Table(raw);
    // SAFETY: Table is a trailing array with NumEntries initialized rows.
    // The owning allocation remains live until after iteration.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut routes = Vec::new();
    for row in rows {
        let prefix = &row.DestinationPrefix;
        if row.InterfaceIndex == excluded || (destination.is_none() && prefix.PrefixLength != 0) {
            continue;
        }
        // SAFETY: inspect the discriminant before reading the address union.
        let address = unsafe {
            match prefix.Prefix.si_family {
                AF_INET => IpAddr::from(prefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                AF_INET6 => IpAddr::from(prefix.Prefix.Ipv6.sin6_addr.u.Byte),
                _ => continue,
            }
        };
        routes.push(Route::new(address, prefix.PrefixLength)
            .with_if_index(row.InterfaceIndex)
            .with_metric(row.Metric));
    }
    Ok(routes)
}

fn best_interface<'a>(
    routes: impl Iterator<Item = &'a Route>,
    destination: Option<IpAddr>,
    ipv4: bool,
    excluded: u32,
    mut interface_metric: impl FnMut(u32) -> Option<u32>,
) -> Option<u32> {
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
    default_route: Option<Route>,
    installed_complement: HashSet<Ipv4Net>,
    gateway: Ipv4Addr,
    if_index: u32,
    prior_metric: Option<(bool, u32)>,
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
        if competing_metric.is_some_and(|cost| cost <= 1) {
            return Err(io::Error::other(
                "existing default route has minimum metric",
            ));
        }
        let mut state = Self::new_with_metric(manager, gateway, if_index)?;
        let route = default_route(gateway, if_index);
        state.manager.add(&route)?;
        state.default_route = Some(route);
        Ok(state)
    }

    /// Strategy W1: installs complement (non-direct) CIDRs anchored directly on
    /// the Wintun interface without touching the OS physical default route.
    /// Direct traffic (`geoip:cn`, LAN, etc.) naturally follows the physical
    /// default gateway across network/DHCP changes, and Wintun teardown cleans
    /// all routes automatically with zero residual risk.
    pub(super) fn install_split(
        gateway: Ipv4Addr,
        if_index: u32,
        complement_cidrs: &[Ipv4Net],
    ) -> io::Result<Self> {
        let manager = RouteManager::new()?;
        let mut state = Self::new_with_metric(manager, gateway, if_index)?;
        state.reconcile_split(complement_cidrs)?;
        Ok(state)
    }

    fn new_with_metric(
        manager: RouteManager,
        gateway: Ipv4Addr,
        if_index: u32,
    ) -> io::Result<Self> {
        let mut state = Self {
            manager,
            default_route: None,
            installed_complement: HashSet::new(),
            gateway,
            if_index,
            prior_metric: None,
        };
        let mut row = interface_row(if_index, true)?;
        if row.UseAutomaticMetric || row.Metric != 1 {
            let prior = (row.UseAutomaticMetric, row.Metric);
            row.UseAutomaticMetric = false;
            row.Metric = 1;
            result(unsafe { SetIpInterfaceEntry(&mut row) })?;
            state.prior_metric = Some(prior);
        }
        Ok(state)
    }

    pub(super) fn installed_route_count(&self) -> usize {
        usize::from(self.default_route.is_some()) + self.installed_complement.len()
    }

    pub(super) fn is_split(&self) -> bool {
        self.default_route.is_none()
    }

    pub(super) fn reconcile_split(&mut self, complement_cidrs: &[Ipv4Net]) -> io::Result<()> {
        if let Some(old_default) = &self.default_route {
            // Do not forget a full-tunnel route if Windows refused removal.
            if let Err(error) = self.manager.delete(old_default)
                && !route_already_removed(&error)
            {
                return Err(error);
            }
            self.default_route = None;
        }
        let desired: HashSet<Ipv4Net> = complement_cidrs.iter().map(|net| net.trunc()).collect();
        if desired == self.installed_complement {
            return Ok(());
        }
        let started = std::time::Instant::now();
        let stale: Vec<Ipv4Net> = self
            .installed_complement
            .difference(&desired)
            .copied()
            .collect();
        for net in stale {
            let route = complement_route(net, self.gateway, self.if_index);
            match self.manager.delete(&route) {
                Ok(()) => {
                    self.installed_complement.remove(&net);
                }
                Err(error) if route_already_removed(&error) => {
                    self.installed_complement.remove(&net);
                }
                Err(error) => {
                    log::warn!("cannot remove Wintun route [{route}], will retry: {error}");
                }
            }
        }
        for net in desired.difference(&self.installed_complement).copied().collect::<Vec<_>>() {
            let route = complement_route(net, self.gateway, self.if_index);
            match self.manager.add(&route) {
                Ok(()) => {
                    self.installed_complement.insert(net);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    self.installed_complement.insert(net);
                }
                Err(error) => {
                    log::debug!("add Wintun complement route [{route}] error: {error}");
                }
            }
        }
        log::info!(
            "Windows 智能分流路由更新：网卡 {}，出口 {}，目标 {} 条，已记录 {} 条，耗时 {} ms",
            self.if_index, self.gateway, desired.len(), self.installed_complement.len(),
            started.elapsed().as_millis()
        );
        Ok(())
    }

    pub(super) fn switch_to_full(&mut self) -> io::Result<()> {
        if self.default_route.is_none() {
            let route = default_route(self.gateway, self.if_index);
            self.manager.add(&route)?;
            self.default_route = Some(route);
        }
        let stale: Vec<Ipv4Net> = self.installed_complement.drain().collect();
        for net in stale {
            let route = complement_route(net, self.gateway, self.if_index);
            let _ = self.manager.delete(&route);
        }
        Ok(())
    }

    pub(super) fn replace_gateway(&mut self, gateway: Ipv4Addr) -> io::Result<()> {
        if let Some(old_default) = self.default_route.clone() {
            let replacement = default_route(gateway, self.if_index);
            self.manager.add(&replacement)?;
            if let Err(error) = self.manager.delete(&old_default) {
                if let Err(rollback) = self.manager.delete(&replacement) {
                    log::warn!("cannot roll back VNT default-route update: {rollback}");
                }
                return Err(error);
            }
            self.default_route = Some(replacement);
        }
        if !self.installed_complement.is_empty() {
            let old_gateway = self.gateway;
            let nets: Vec<Ipv4Net> = self.installed_complement.iter().copied().collect();
            for net in nets {
                let old = complement_route(net, old_gateway, self.if_index);
                let new = complement_route(net, gateway, self.if_index);
                let _ = self.manager.add(&new);
                let _ = self.manager.delete(&old);
            }
        }
        self.gateway = gateway;
        Ok(())
    }

    pub(super) fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }
}

fn route_already_removed(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_NOT_FOUND as i32)
}

fn default_route(gateway: Ipv4Addr, if_index: u32) -> Route {
    Route::new(Ipv4Addr::UNSPECIFIED.into(), 0)
        .with_gateway(gateway.into())
        .with_if_index(if_index)
        .with_metric(0)
}

fn complement_route(net: Ipv4Net, gateway: Ipv4Addr, if_index: u32) -> Route {
    Route::new(net.network().into(), net.prefix_len())
        .with_gateway(gateway.into())
        .with_if_index(if_index)
        .with_metric(0)
}

impl Drop for DefaultRoute {
    fn drop(&mut self) {
        if let Some(route) = self.default_route.take()
            && let Err(error) = self.manager.delete(&route)
        {
            log::warn!("cannot remove VNT default route: {error}");
        }
        for net in self.installed_complement.drain() {
            let route = complement_route(net, self.gateway, self.if_index);
            let _ = self.manager.delete(&route);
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
    fn excluded_tunnel_never_becomes_the_transport_uplink() {
        let tunnel = Route::new("1.1.1.0".parse().unwrap(), 24).with_if_index(7);
        let physical = Route::new("0.0.0.0".parse().unwrap(), 0).with_if_index(2);
        let peer = Some("1.1.1.1".parse().unwrap());
        let routes = [tunnel, physical];
        assert_eq!(best_interface(routes.iter(), peer, true, 7, |_| Some(1)), Some(2));
        assert_eq!(best_interface(routes[..1].iter(), peer, true, 7, |_| Some(1)), None);
    }

    #[test]
    fn windows_route_table_can_be_read_without_modifying_routes() {
        let defaults = transport_routes(None, true, 0).unwrap();
        assert!(defaults.iter().all(|r| r.prefix() == 0 && r.destination().is_ipv4()));
        let localhost = "127.0.0.1".parse::<IpAddr>().unwrap();
        let routes = transport_routes(Some(localhost), true, 0).unwrap();
        let index = best_interface(routes.iter(), Some(localhost), true, 0, |_| Some(1))
            .expect("IPv4 loopback route");
        let filtered = transport_routes(Some(localhost), true, index).unwrap();
        assert!(filtered.iter().all(|r| r.if_index() != Some(index)));
    }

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
            route("::", 0, 6, 0),
        ];
        let metric = |index| Some(if index == 4 { 25 } else { 10 });
        assert_eq!(best_interface(routes.iter(), None, true, 2, metric), Some(3));
        assert_eq!(best_interface(routes.iter(), None, false, 2, metric), Some(6));
        assert_eq!(
            best_interface(
                routes.iter(),
                Some("203.0.113.9".parse().unwrap()),
                true,
                2,
                metric
            ),
            Some(4)
        );
    }
}
