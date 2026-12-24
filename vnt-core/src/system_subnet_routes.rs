#![cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]

use crate::nat::{NetInput, cidr_set};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::Ipv4Addr;
#[cfg(any(target_os = "linux", windows))]
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[cfg(target_os = "linux")]
mod linux_default;
#[cfg(windows)]
pub(crate) mod windows_default;
#[cfg(target_os = "linux")]
pub(crate) use linux_default::TRANSPORT_MARK;
#[cfg(not(target_os = "linux"))]
use route_manager::{Route, RouteManager};

#[cfg(target_os = "linux")]
mod linux_netlink;
#[cfg(target_os = "linux")]
use linux_netlink::{Route, SystemRouteBackend};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SystemRoutePlan {
    pub lan_policies: Vec<crate::context::config::LanPolicy>,
    pub preset_gateway: Option<Ipv4Addr>,
    pub shared_smart: bool,
    pub policy_subnets: Vec<Ipv4Net>,
    pub smart_cidrs: Vec<Ipv4Net>,
    pub full_direct_cidrs: Vec<Ipv4Net>,
    pub enabled: bool,
    pub tunnel_routes: Vec<NetInput>,
    pub direct_cidrs: Vec<Ipv4Net>,
    pub tunnel_dns: Vec<Ipv4Addr>,
    pub virtual_ip: Option<Ipv4Addr>,
    pub virtual_network: Option<Ipv4Net>,
    pub protected_server_ips: Vec<Ipv4Addr>,
    /// Linux LAN client policy: whitelist of incoming interfaces (`iif`, e.g. macvlan).
    pub lan_proxy_ifaces: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SystemRouteSummary {
    pub enabled: bool,
    /// `"disabled"`, `"none"`, `"subnet"`, `"full-tunnel"`, or `"split-direct"`.
    pub mode: String,
    pub tunnel_route_count: usize,
    pub direct_cidr_count: usize,
    pub installed_system_route_count: usize,
    pub tunnel_dns_routed: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub routes_removed: usize,
    pub dns_restored: bool,
}

/// Cleans up stale VNT system routes (e.g. Linux policy rules & routing table `40226`)
/// and any VNT-managed `/etc/resolv.conf` backup left behind by an unclean exit.
pub fn cleanup_stale_system_routes() -> anyhow::Result<CleanupReport> {
    #[cfg(target_os = "linux")]
    let routes_removed = linux_default::cleanup_stale_policy_routes()?;
    #[cfg(not(target_os = "linux"))]
    let routes_removed = 0usize;
    let dns_restored = crate::tun::dns::cleanup_stale_dns()?;
    Ok(CleanupReport {
        routes_removed,
        dns_restored,
    })
}

/// Own only routes actually added by VNT; connected/system routes are left untouched.
pub(crate) struct VirtualIpv6Routes<B: RouteBackend = SystemRouteBackend> {
    backend: B,
    installed: Vec<Route>,
    if_index: u32,
}

impl VirtualIpv6Routes<SystemRouteBackend> {
    pub(crate) fn new(if_index: u32) -> std::io::Result<Self> {
        Ok(Self {
            backend: SystemRouteBackend::new()?,
            installed: vec![],
            if_index,
        })
    }
}

impl<B: RouteBackend> VirtualIpv6Routes<B> {
    pub(crate) fn apply(&mut self) -> std::io::Result<()> {
        for (address, prefix) in [
            (crate::virtual_ipv6::PREFIX, 96),
            ("ff00::".parse().unwrap(), 8),
        ] {
            let route = Route::new(address.into(), prefix).with_if_index(self.if_index);
            if self.backend.contains(&route)? {
                continue;
            }
            match self.backend.add(&route) {
                Ok(()) => self.installed.push(route),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl<B: RouteBackend> Drop for VirtualIpv6Routes<B> {
    fn drop(&mut self) {
        for route in &self.installed {
            let _ = self.backend.delete(route);
        }
    }
}

pub(crate) fn prepare(
    if_index: u32,
    #[cfg(any(target_os = "linux", windows))] transport_route_active: Option<Arc<AtomicBool>>,
) -> std::io::Result<SystemRouteReconciler> {
    Ok(SystemRouteReconciler {
        inner: RouteReconciler::new(if_index)?,
        #[cfg(any(target_os = "linux", windows))]
        transport_route_active,
        #[cfg(target_os = "linux")]
        default_route: None,
        #[cfg(windows)]
        default_route: None,
        last_summary: SystemRouteSummary {
            enabled: true,
            mode: "none".to_string(),
            ..Default::default()
        },
    })
}

pub(crate) struct SystemRouteReconciler {
    inner: RouteReconciler<SystemRouteBackend>,
    #[cfg(any(target_os = "linux", windows))]
    transport_route_active: Option<Arc<AtomicBool>>,
    #[cfg(target_os = "linux")]
    default_route: Option<linux_default::DefaultRoute>,
    #[cfg(windows)]
    default_route: Option<windows_default::DefaultRoute>,
    last_summary: SystemRouteSummary,
}

impl SystemRouteReconciler {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn apply(&mut self, desired: Vec<NetInput>) {
        let _ = self.apply_plan(SystemRoutePlan {
            enabled: true,
            tunnel_routes: desired,
            ..Default::default()
        });
    }

    pub(crate) fn apply_plan(&mut self, plan: SystemRoutePlan) -> SystemRouteSummary {
        if !plan.enabled {
            #[cfg(any(target_os = "linux", windows))]
            {
                self.default_route = None;
                if let Some(active) = &self.transport_route_active {
                    active.store(false, Ordering::Release);
                }
            }
            self.inner.reconcile(Vec::new());
            let summary = SystemRouteSummary {
                enabled: false,
                mode: "disabled".to_string(),
                tunnel_route_count: 0,
                direct_cidr_count: 0,
                installed_system_route_count: 0,
                tunnel_dns_routed: Vec::new(),
            };
            self.last_summary = summary.clone();
            return summary;
        }

        let mut non_default = plan.tunnel_routes.clone();
        let default_gateway = non_default
            .iter()
            .find(|input| input.net.prefix_len() == 0)
            .map(|input| input.target_ip);
        non_default.retain(|input| input.net.prefix_len() != 0);

        let tunnel_dns_gateway = default_gateway.or(plan.preset_gateway);
        let forced_dns_cidrs = select_default_exit_dns_cidrs(
            &plan.tunnel_dns,
            plan.virtual_network,
            &non_default,
            tunnel_dns_gateway,
        );

        // Record which configured DNS servers have a tunnel path (virtual overlay,
        // user-specified explicit tunnel route, or default/preset tunnel exit).
        let mut dns_routed_via_tunnel = Vec::new();
        for &dns_ip in &plan.tunnel_dns {
            if plan
                .virtual_network
                .is_some_and(|virtual_net| virtual_net.contains(&dns_ip))
                || non_default.iter().any(|route| route.net.contains(&dns_ip))
                || tunnel_dns_gateway.is_some()
            {
                dns_routed_via_tunnel.push(dns_ip);
            } else {
                log::warn!(
                    "已配置公网 DNS {dns_ip}，但当前未配置 0.0.0.0/0 出口路由或覆盖该 DNS 的入栈路由，DNS 流量将按系统路由表转发"
                );
            }
        }

        #[cfg(target_os = "linux")]
        let direct_count =
            self.apply_linux_default(default_gateway, &forced_dns_cidrs, &non_default, &plan);

        #[cfg(windows)]
        let direct_count = self.apply_windows_default(
            default_gateway,
            &plan.direct_cidrs,
            &forced_dns_cidrs,
            &non_default,
            plan.virtual_network,
            &plan.protected_server_ips,
        );

        #[cfg(not(any(target_os = "linux", windows)))]
        let direct_count = {
            let _ = &forced_dns_cidrs;
            0usize
        };

        self.inner.reconcile(non_default.clone());

        #[cfg(any(target_os = "linux", windows))]
        let default_installed_count = self
            .default_route
            .as_ref()
            .map(|route| route.installed_route_count())
            .unwrap_or(0);
        #[cfg(not(any(target_os = "linux", windows)))]
        let default_installed_count = 0usize;

        #[cfg(target_os = "linux")]
        let default_gateway = default_gateway.filter(|_| self.default_route.is_some());
        #[cfg(target_os = "linux")]
        if self.default_route.is_none() || tunnel_dns_gateway.is_none() {
            dns_routed_via_tunnel.retain(|ip| !forced_dns_cidrs.iter().any(|net| net.contains(ip)));
        }

        let mode = if default_gateway.is_some() {
            if direct_count > 0 {
                "split-direct"
            } else {
                "full-tunnel"
            }
        } else if default_installed_count > 0 && !plan.lan_policies.is_empty() {
            "source-policy"
        } else if !non_default.is_empty() {
            "subnet"
        } else {
            "none"
        };

        let summary = SystemRouteSummary {
            enabled: true,
            mode: mode.to_string(),
            tunnel_route_count: plan.tunnel_routes.len(),
            direct_cidr_count: direct_count,
            installed_system_route_count: default_installed_count + self.inner.installed.len(),
            tunnel_dns_routed: dns_routed_via_tunnel,
        };
        self.last_summary = summary.clone();
        summary
    }

    #[cfg(target_os = "linux")]
    fn apply_linux_default(
        &mut self,
        gateway: Option<Ipv4Addr>,
        forced_dns_cidrs: &[Ipv4Net],
        explicit_tunnel_routes: &[NetInput],
        plan: &SystemRoutePlan,
    ) -> usize {
        let direct_cidrs = plan.direct_cidrs.as_slice();
        let source_only = gateway.is_none();
        let Some(gateway) = gateway.or(plan.preset_gateway) else {
            self.default_route = None;
            if let Some(active) = &self.transport_route_active {
                active.store(false, Ordering::Release);
            }
            return 0;
        };

        // Explicit routes already win via MAIN suppress_prefixlength 0.
        // Shared split mode handles DNS exceptions in a separate lookup.
        let effective_direct: std::borrow::Cow<'_, [Ipv4Net]> = if plan.shared_smart {
            direct_cidrs.into()
        } else {
            compute_effective_direct_cidrs(
                direct_cidrs,
                forced_dns_cidrs,
                explicit_tunnel_routes,
                plan.virtual_network,
            )
            .into()
        };
        let client_policy = linux_default::ClientPolicySpec {
            source_only,
            shared_smart: plan.shared_smart,
            policies: plan.lan_policies.clone(),
            smart: plan.smart_cidrs.clone(),
            full_direct: compute_effective_direct_cidrs(
                &plan.full_direct_cidrs,
                forced_dns_cidrs,
                explicit_tunnel_routes,
                plan.virtual_network,
            ),
            lan: plan.policy_subnets.clone(),
            lan_proxy_ifaces: plan.lan_proxy_ifaces.clone(),
            local_forced_tunnel_dns: forced_dns_cidrs.to_vec(),
            tunnel_local_ip: plan.virtual_ip,
        };

        if let Some(route) = &mut self.default_route {
            if let Err(error) =
                route.update(gateway, &effective_direct, forced_dns_cidrs, &client_policy)
            {
                log::error!("cannot update VNT default route: {error}");
            }
            return route.direct_count();
        }

        let Some(active) = &self.transport_route_active else {
            log::error!(
                "cannot install VNT default route: transport exit protection is unavailable"
            );
            return 0;
        };
        // Resolve bootstrap traffic through its protected sockets even if it
        // starts concurrently with installation of the OS default route.
        active.store(true, Ordering::Release);
        match linux_default::DefaultRoute::install(
            gateway,
            self.inner.if_index,
            &effective_direct,
            forced_dns_cidrs,
            &client_policy,
        ) {
            Ok(route) => {
                self.default_route = Some(route);
                effective_direct.len()
            }
            Err(error) => {
                active.store(false, Ordering::Release);
                log::error!("cannot install VNT default route: {error}");
                0
            }
        }
    }

    #[cfg(windows)]
    fn apply_windows_default(
        &mut self,
        gateway: Option<Ipv4Addr>,
        direct_cidrs: &[Ipv4Net],
        forced_dns_cidrs: &[Ipv4Net],
        explicit_tunnel_routes: &[NetInput],
        virtual_network: Option<Ipv4Net>,
        protected_server_ips: &[Ipv4Addr],
    ) -> usize {
        let Some(gateway) = gateway else {
            self.default_route = None;
            if let Some(active) = &self.transport_route_active {
                active.store(false, Ordering::Release);
            }
            return 0;
        };

        let use_split_w1 = !direct_cidrs.is_empty();
        let complement = if use_split_w1 {
            let mut exclude: Vec<Ipv4Net> = direct_cidrs.to_vec();
            exclude.extend(cidr_set::reserved_non_routable_cidrs());
            if let Some(vnet) = virtual_network {
                exclude.push(vnet);
            }
            // Carve out explicit non-default tunnel routes so `self.inner` installs
            // them with their exact user-configured exit peer (including explicit DNS exits).
            for route in explicit_tunnel_routes {
                exclude.push(route.net);
            }
            for &ip in protected_server_ips {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    exclude.push(Ipv4Net::new_assert(ip, 32));
                }
            }
            cidr_set::compute_complement_cidrs(exclude, forced_dns_cidrs.iter().copied())
        } else {
            Vec::new()
        };

        if let Some(route) = &mut self.default_route {
            if route.gateway() != gateway
                && let Err(error) = route.replace_gateway(gateway)
            {
                log::error!("cannot update VNT default route: {error}");
            }
            if use_split_w1 {
                if let Err(error) = route.reconcile_split(&complement) {
                    log::error!("cannot reconcile Wintun W1 split routes: {error}");
                }
            } else if route.is_split()
                && let Err(error) = route.switch_to_full()
            {
                log::error!("cannot switch Wintun route back to full tunnel: {error}");
            }
            return if use_split_w1 { direct_cidrs.len() } else { 0 };
        }

        let Some(active) = &self.transport_route_active else {
            log::error!(
                "cannot install VNT default route: transport exit protection is unavailable"
            );
            return 0;
        };
        active.store(true, Ordering::Release);
        let install_result = if use_split_w1 {
            windows_default::DefaultRoute::install_split(gateway, self.inner.if_index, &complement)
        } else {
            windows_default::DefaultRoute::install(gateway, self.inner.if_index)
        };
        match install_result {
            Ok(route) => {
                self.default_route = Some(route);
                if use_split_w1 { direct_cidrs.len() } else { 0 }
            }
            Err(error) => {
                active.store(false, Ordering::Release);
                log::error!("cannot install VNT default route: {error}");
                0
            }
        }
    }
}

/// Selects DNS `/32` routes that should be steered to the default tunnel exit.
/// Respects user configuration strictly:
/// - Empty `tunnel_dns` (DNS takeover disabled): returns empty.
/// - DNS inside VNT virtual network: already reachable over TUN, no extra route.
/// - DNS already covered by an explicit `input` route: respect the user's explicit
///   VNT exit node rather than overriding it with the default exit.
fn select_default_exit_dns_cidrs(
    tunnel_dns: &[Ipv4Addr],
    virtual_network: Option<Ipv4Net>,
    explicit_tunnel_routes: &[NetInput],
    default_gateway: Option<Ipv4Addr>,
) -> Vec<Ipv4Net> {
    if tunnel_dns.is_empty() || default_gateway.is_none() {
        return Vec::new();
    }
    tunnel_dns
        .iter()
        .copied()
        .filter(|ip| {
            !ip.is_loopback()
                && !virtual_network.is_some_and(|vnet| vnet.contains(ip))
                && !explicit_tunnel_routes
                    .iter()
                    .any(|route| route.net.contains(ip))
        })
        .map(|ip| Ipv4Net::new_assert(ip, 32))
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn compute_effective_direct_cidrs(
    direct_cidrs: &[Ipv4Net],
    forced_dns_cidrs: &[Ipv4Net],
    explicit_tunnel_routes: &[NetInput],
    virtual_network: Option<Ipv4Net>,
) -> Vec<Ipv4Net> {
    if direct_cidrs.is_empty() {
        return Vec::new();
    }
    let base = cidr_set::cidrs_to_intervals(direct_cidrs.iter().copied());
    let mut exclude = Vec::with_capacity(
        forced_dns_cidrs.len()
            + explicit_tunnel_routes.len()
            + usize::from(virtual_network.is_some()),
    );
    exclude.extend_from_slice(forced_dns_cidrs);
    for route in explicit_tunnel_routes {
        exclude.push(route.net);
    }
    if let Some(vnet) = virtual_network {
        exclude.push(vnet);
    }
    let exclude_intervals = cidr_set::cidrs_to_intervals(exclude);
    let kept = cidr_set::subtract_intervals(&base, &exclude_intervals);
    cidr_set::intervals_to_cidrs(&kept)
}

#[cfg(any(target_os = "linux", windows))]
impl Drop for SystemRouteReconciler {
    fn drop(&mut self) {
        self.default_route = None;
        if let Some(active) = &self.transport_route_active {
            active.store(false, Ordering::Release);
        }
    }
}

pub(crate) trait RouteBackend {
    fn add(&mut self, route: &Route) -> std::io::Result<()>;
    fn delete(&mut self, route: &Route) -> std::io::Result<()>;
    fn contains(&mut self, route: &Route) -> std::io::Result<bool>;
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct SystemRouteBackend(RouteManager);

#[cfg(not(target_os = "linux"))]
impl SystemRouteBackend {
    fn new() -> std::io::Result<Self> {
        Ok(Self(RouteManager::new()?))
    }
}

#[cfg(not(target_os = "linux"))]
impl RouteBackend for SystemRouteBackend {
    fn contains(&mut self, route: &Route) -> std::io::Result<bool> {
        Ok(self.0.list()?.iter().any(|existing| {
            existing.destination() == route.destination()
                && existing.prefix() == route.prefix()
                && existing.if_index() == route.if_index()
        }))
    }
    fn add(&mut self, route: &Route) -> std::io::Result<()> {
        self.0.add(route)
    }

    fn delete(&mut self, route: &Route) -> std::io::Result<()> {
        self.0.delete(route)
    }
}

struct RouteReconciler<B: RouteBackend> {
    backend: B,
    if_index: u32,
    installed: HashSet<NetInput>,
}

impl RouteReconciler<SystemRouteBackend> {
    fn new(if_index: u32) -> std::io::Result<Self> {
        Ok(Self {
            backend: SystemRouteBackend::new()?,
            if_index,
            installed: HashSet::new(),
        })
    }
}

impl<B: RouteBackend> RouteReconciler<B> {
    fn route(&self, input: &NetInput) -> Route {
        Route::new(input.net.network().into(), input.net.prefix_len())
            .with_gateway(input.target_ip.into())
            .with_if_index(self.if_index)
    }

    /// 单条路由失败（如同前缀路由已产生的 EEXIST）只告警跳过：路由冲突
    /// 不应让组网启动失败。失败条目不记入 installed，后续 reconcile 会重试；
    /// 删除失败的条目保留在 installed 中，供重试与 Drop 清理。
    fn reconcile(&mut self, desired: Vec<NetInput>) {
        let desired_set: HashSet<NetInput> = desired.iter().cloned().collect();
        let stale: Vec<NetInput> = self
            .installed
            .iter()
            .filter(|route| !desired_set.contains(*route))
            .cloned()
            .collect();
        for input in stale {
            let route = self.route(&input);
            match self.backend.delete(&route) {
                Ok(()) => {
                    self.installed.remove(&input);
                    log::info!("delete route [{route}] successful");
                }
                Err(error) => log::warn!("delete route [{route}] error: {error:?}"),
            }
        }

        for input in desired {
            if self.installed.contains(&input) {
                continue;
            }
            let route = self.route(&input);
            match self.backend.add(&route) {
                Ok(()) => {
                    self.installed.insert(input);
                    log::info!("add route [{route}] successful");
                }
                Err(error) => log::warn!("add route [{route}] error: {error:?}"),
            }
        }
    }
}

impl<B: RouteBackend> Drop for RouteReconciler<B> {
    fn drop(&mut self) {
        let installed = std::mem::take(&mut self.installed);
        for input in installed {
            let route = self.route(&input);
            if let Err(error) = self.backend.delete(&route) {
                log::warn!("cleanup route [{route}] error: {error:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv4Net;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    struct Ipv6Backend {
        routes: Arc<Mutex<Vec<Route>>>,
        fail_next_add: bool,
    }
    impl RouteBackend for Ipv6Backend {
        fn contains(&mut self, route: &Route) -> std::io::Result<bool> {
            Ok(self.routes.lock().unwrap().contains(route))
        }
        fn add(&mut self, route: &Route) -> std::io::Result<()> {
            if std::mem::take(&mut self.fail_next_add) {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            self.routes.lock().unwrap().push(route.clone());
            Ok(())
        }
        fn delete(&mut self, route: &Route) -> std::io::Result<()> {
            self.routes.lock().unwrap().retain(|v| v != route);
            Ok(())
        }
    }

    #[test]
    fn ipv6_routes_are_idempotent_retry_errors_and_preserve_system_routes() {
        let connected = Route::new(crate::virtual_ipv6::PREFIX.into(), 96).with_if_index(7);
        let routes = Arc::new(Mutex::new(vec![connected.clone()]));
        {
            let mut reconciler = VirtualIpv6Routes {
                backend: Ipv6Backend {
                    routes: routes.clone(),
                    fail_next_add: true,
                },
                installed: vec![],
                if_index: 7,
            };
            assert!(reconciler.apply().is_err());
            assert!(reconciler.installed.is_empty());
            reconciler.apply().unwrap();
            reconciler.apply().unwrap();
            assert_eq!(reconciler.installed.len(), 1);
            assert_eq!(routes.lock().unwrap().len(), 2);
        }
        assert_eq!(*routes.lock().unwrap(), vec![connected]);
    }

    #[derive(Default)]
    struct MockBackend {
        events: Arc<Mutex<Vec<String>>>,
        fail_next_add: bool,
    }

    impl RouteBackend for MockBackend {
        fn contains(&mut self, _route: &Route) -> std::io::Result<bool> {
            Ok(false)
        }

        fn add(&mut self, route: &Route) -> std::io::Result<()> {
            self.events.lock().unwrap().push(format!("add {route}"));
            if std::mem::take(&mut self.fail_next_add) {
                Err(std::io::Error::other("simulated add failure"))
            } else {
                Ok(())
            }
        }

        fn delete(&mut self, route: &Route) -> std::io::Result<()> {
            self.events.lock().unwrap().push(format!("delete {route}"));
            Ok(())
        }
    }

    fn input(net: &str, target: [u8; 4]) -> NetInput {
        NetInput {
            net: net.parse::<Ipv4Net>().unwrap(),
            target_ip: Ipv4Addr::from(target),
        }
    }

    #[test]
    fn failed_add_is_retried_and_snapshot_replacement_deletes_stale_route() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let backend = MockBackend {
            events: events.clone(),
            fail_next_add: true,
        };
        let mut reconciler = RouteReconciler {
            backend,
            if_index: 7,
            installed: HashSet::new(),
        };
        let old = input("192.168.0.0/24", [10, 26, 0, 2]);
        let new = input("172.16.0.0/16", [10, 26, 0, 3]);

        reconciler.reconcile(vec![old.clone()]);
        assert!(reconciler.installed.is_empty());
        reconciler.reconcile(vec![old.clone()]);
        assert_eq!(reconciler.installed, HashSet::from([old]));
        reconciler.reconcile(vec![new.clone()]);
        assert_eq!(reconciler.installed, HashSet::from([new]));

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 4);
        assert!(events[0].starts_with("add "));
        assert!(events[1].starts_with("add "));
        assert!(events[2].starts_with("delete "));
        assert!(events[3].starts_with("add "));
    }

    #[test]
    fn failed_add_does_not_block_remaining_routes() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let backend = MockBackend {
            events: events.clone(),
            fail_next_add: true,
        };
        let mut reconciler = RouteReconciler {
            backend,
            if_index: 7,
            installed: HashSet::new(),
        };
        let first = input("192.168.0.0/24", [10, 26, 0, 2]);
        let second = input("172.16.0.0/16", [10, 26, 0, 3]);

        reconciler.reconcile(vec![first.clone(), second.clone()]);
        assert_eq!(reconciler.installed, HashSet::from([second.clone()]));

        reconciler.reconcile(vec![first.clone(), second.clone()]);
        assert_eq!(reconciler.installed, HashSet::from([second, first]));

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn drop_cleans_installed_routes() {
        let events = Arc::new(Mutex::new(Vec::new()));
        {
            let mut reconciler = RouteReconciler {
                backend: MockBackend {
                    events: events.clone(),
                    fail_next_add: false,
                },
                if_index: 9,
                installed: HashSet::new(),
            };
            reconciler.reconcile(vec![input("192.168.1.0/24", [10, 26, 0, 2])]);
        }
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events[0].starts_with("add "));
        assert!(events[1].starts_with("delete "));
    }

    #[test]
    fn effective_direct_cidrs_carve_out_tunnel_dns_and_explicit_tunnel_subnets() {
        let direct = vec!["223.5.0.0/16".parse::<Ipv4Net>().unwrap()];
        let dns = vec!["223.5.5.5/32".parse::<Ipv4Net>().unwrap()];
        let explicit = vec![input("223.5.10.0/24", [10, 26, 0, 2])];
        let vnet = Some("10.26.0.0/24".parse().unwrap());
        let effective = compute_effective_direct_cidrs(&direct, &dns, &explicit, vnet);
        let contains = |ip: &str| {
            let ip: Ipv4Addr = ip.parse().unwrap();
            effective.iter().any(|net| net.contains(&ip))
        };
        assert!(!contains("223.5.5.5"));
        assert!(!contains("223.5.10.42"));
        assert!(contains("223.5.5.6"));
        assert!(contains("223.5.11.1"));
    }

    #[test]
    fn explicit_dns_exit_route_is_respected_and_not_overridden_by_default_exit() {
        let vnet = Some("10.26.0.0/24".parse().unwrap());
        let explicit = vec![input("8.8.8.8/32", [10, 26, 0, 5])];
        let dns = vec![
            Ipv4Addr::new(10, 26, 0, 3), // overlay IP -> already on TUN
            Ipv4Addr::new(8, 8, 8, 8),   // explicit exit 10.26.0.5 -> must not be forced to default
            Ipv4Addr::new(1, 1, 1, 1),   // no explicit route -> force to default exit
            Ipv4Addr::new(223, 5, 5, 5), // inside geoip:cn, no explicit route -> force to default exit
        ];
        let forced =
            select_default_exit_dns_cidrs(&dns, vnet, &explicit, Some(Ipv4Addr::new(10, 26, 0, 2)));
        assert_eq!(
            forced,
            vec![
                "1.1.1.1/32".parse::<Ipv4Net>().unwrap(),
                "223.5.5.5/32".parse::<Ipv4Net>().unwrap(),
            ]
        );
        // When DNS takeover is disabled (empty), nothing is forced.
        assert!(
            select_default_exit_dns_cidrs(&[], vnet, &explicit, Some(Ipv4Addr::new(10, 26, 0, 2)))
                .is_empty()
        );
    }
}
