use crate::geoip::{GeoIpManager, GeoIpStatus};
use crate::nat::{DirectRouteRule, NetInput, cidr_set};
use crate::tun::DeviceIOManager;
use crate::tunnel_core::server::transport::config::ProtocolAddress;
use crate::utils::task_control::TaskGroup;
use ipnet::Ipv4Net;
use parking_lot::Mutex as SyncMutex;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
use crate::system_subnet_routes::{CleanupReport, SystemRoutePlan, SystemRouteSummary};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteControlStatus {
    pub enabled: bool,
    pub mode: String,
    pub geoip_enabled: bool,
    pub tunnel_route_count: usize,
    pub direct_rule_count: usize,
    pub direct_cidr_count: usize,
    pub installed_system_route_count: usize,
    pub dns_servers: Vec<Ipv4Addr>,
    pub tunnel_dns_routed: Vec<Ipv4Addr>,
    pub geoip: GeoIpStatus,
}

#[derive(Clone, Debug, Default)]
struct RouteSnapshot {
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    has_device: bool,
    enabled: bool,
    tunnel_routes: Vec<NetInput>,
    direct_rules: Vec<DirectRouteRule>,
    dns_servers: Vec<Ipv4Addr>,
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    virtual_network: Option<Ipv4Net>,
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    protected_server_ips: Vec<Ipv4Addr>,
    geoip_initialized: bool,
    geoip_updater_cancel: Option<CancellationToken>,
}

#[derive(Clone)]
pub(crate) struct RouteController {
    inner: Arc<RouteControllerInner>,
}

struct RouteControllerInner {
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    device_io: DeviceIOManager,
    geoip: GeoIpManager,
    task_group: TaskGroup,
    state: AsyncMutex<RouteSnapshot>,
    cached_status: SyncMutex<RouteControlStatus>,
}

impl RouteController {
    pub(crate) fn new(
        device_io: DeviceIOManager,
        geoip: GeoIpManager,
        task_group: TaskGroup,
        has_device: bool,
    ) -> Self {
        let initial_geoip = geoip.status();
        let initial = RouteControlStatus {
            enabled: true,
            mode: "none".to_string(),
            geoip: initial_geoip,
            ..Default::default()
        };
        Self {
            inner: Arc::new(RouteControllerInner {
                device_io,
                geoip,
                task_group,
                state: AsyncMutex::new(RouteSnapshot {
                    has_device,
                    enabled: true,
                    ..Default::default()
                }),
                cached_status: SyncMutex::new(initial),
            }),
        }
    }

    /// Starts the watcher task that automatically reconciles OS routes when
    /// the background GeoIP updater refreshes the `geoip:cn` database.
    pub(crate) fn spawn_geoip_watcher(&self) {
        let controller = self.clone();
        let mut rx = self.inner.geoip.subscribe();
        self.inner.task_group.spawn(async move {
            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let _ = rx.borrow_and_update();
                controller.reapply_if_geoip_active().await;
            }
        });
    }

    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    pub(crate) fn geoip(&self) -> &GeoIpManager {
        &self.inner.geoip
    }

    pub(crate) fn status(&self) -> RouteControlStatus {
        let mut status = self.inner.cached_status.lock().clone();
        status.geoip = self.inner.geoip.status();
        status
    }

    /// Synchronizes the GeoIP lifecycle strictly with whether `geoip:cn` is
    /// actively configured:
    /// - When `geoip:cn` is NOT configured: never initialize, fetch, or keep a
    ///   background hot-update loop running (cancels any previously started loop).
    /// - When `geoip:cn` IS configured: initialize once and run the background updater.
    pub(crate) async fn sync_geoip_lifecycle(&self, direct_rules: &[DirectRouteRule]) {
        let want_geoip = direct_rules.iter().any(DirectRouteRule::is_geoip_cn);
        let (need_init, new_cancel) = {
            let mut state = self.inner.state.lock().await;
            if !want_geoip {
                if let Some(cancel) = state.geoip_updater_cancel.take() {
                    cancel.cancel();
                }
                return;
            }
            let init = !state.geoip_initialized;
            state.geoip_initialized = true;
            let cancel = if state.geoip_updater_cancel.is_none() {
                let token = CancellationToken::new();
                state.geoip_updater_cancel = Some(token.clone());
                Some(token)
            } else {
                None
            };
            (init, cancel)
        };
        if need_init {
            self.inner.geoip.initialize().await;
        }
        if let Some(cancel) = new_cancel {
            self.inner
                .geoip
                .spawn_updater_with_cancel(&self.inner.task_group, cancel);
        }
    }

    /// Commits a full route/direct/DNS snapshot and reconciles OS routes and DNS.
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    pub(crate) async fn apply_snapshot(
        &self,
        tunnel_routes: Vec<NetInput>,
        direct_rules: Vec<DirectRouteRule>,
        dns_servers: Vec<Ipv4Addr>,
        virtual_network: Option<Ipv4Net>,
        server_addrs: &[ProtocolAddress],
    ) {
        self.sync_geoip_lifecycle(&direct_rules).await;
        let protected_server_ips = extract_literal_ipv4s(server_addrs);
        let mut state = self.inner.state.lock().await;
        state.tunnel_routes = tunnel_routes;
        state.direct_rules = direct_rules;
        state.dns_servers = dns_servers;
        state.virtual_network = virtual_network;
        state.protected_server_ips = protected_server_ips;
        self.apply_locked(&state).await;
    }

    /// Instant runtime on/off switch for external/split routes and tunnel DNS.
    pub(crate) async fn set_enabled(&self, enabled: bool) -> RouteControlStatus {
        let direct_rules = {
            let mut state = self.inner.state.lock().await;
            state.enabled = enabled;
            if !enabled
                && let Some(cancel) = state.geoip_updater_cancel.take()
            {
                cancel.cancel();
            }
            state.direct_rules.clone()
        };
        if enabled {
            self.sync_geoip_lifecycle(&direct_rules).await;
        }
        let state = self.inner.state.lock().await;
        self.apply_locked(&state).await;
        drop(state);
        self.status()
    }

    /// Disables active system routes/DNS and cleans up any stale VNT system rules.
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub(crate) async fn clean(&self) -> anyhow::Result<CleanupReport> {
        let mut state = self.inner.state.lock().await;
        state.enabled = false;
        if let Some(cancel) = state.geoip_updater_cancel.take() {
            cancel.cancel();
        }
        self.apply_locked(&state).await;
        let report = crate::system_subnet_routes::cleanup_stale_system_routes()?;
        Ok(report)
    }

    /// Triggers an immediate dynamic refresh of the `geoip:cn` database and
    /// hot-reconciles active system routes if `geoip:cn` is in use.
    pub(crate) async fn update_geoip_now(&self) -> anyhow::Result<GeoIpStatus> {
        let geoip_configured = {
            let state = self.inner.state.lock().await;
            state.direct_rules.iter().any(DirectRouteRule::is_geoip_cn)
        };
        if !geoip_configured {
            anyhow::bail!("当前未配置 geoip:cn 策略，未启用 GeoIP 热更新");
        }
        let status = self.inner.geoip.update_now().await?;
        self.reapply_if_geoip_active().await;
        Ok(status)
    }

    async fn reapply_if_geoip_active(&self) {
        let state = self.inner.state.lock().await;
        if state.enabled && state.direct_rules.iter().any(DirectRouteRule::is_geoip_cn) {
            self.apply_locked(&state).await;
        } else {
            let mut cached = self.inner.cached_status.lock();
            cached.geoip = self.inner.geoip.status();
        }
    }

    async fn apply_locked(&self, state: &RouteSnapshot) {
        let direct_cidrs = self.expand_direct_rules(&state.direct_rules);

        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let summary = if state.has_device {
            let plan = SystemRoutePlan {
                enabled: state.enabled,
                tunnel_routes: state.tunnel_routes.clone(),
                direct_cidrs: direct_cidrs.clone(),
                tunnel_dns: state.dns_servers.clone(),
                virtual_network: state.virtual_network,
                protected_server_ips: state.protected_server_ips.clone(),
            };
            let summary = self.inner.device_io.apply_system_route_plan(plan).await;
            let effective_dns: &[Ipv4Addr] = if state.enabled {
                &state.dns_servers
            } else {
                &[]
            };
            if let Err(error) = self.inner.device_io.set_dns(effective_dns).await {
                log::warn!("应用隧道 DNS 失败，保留待重试状态: {error:#}");
            }
            summary
        } else {
            SystemRouteSummary {
                enabled: state.enabled,
                mode: if state.enabled { "none" } else { "disabled" }.to_string(),
                tunnel_route_count: state.tunnel_routes.len(),
                direct_cidr_count: direct_cidrs.len(),
                installed_system_route_count: 0,
                tunnel_dns_routed: Vec::new(),
            }
        };

        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        let summary = (
            state.enabled,
            if state.enabled { "mobile" } else { "disabled" }.to_string(),
            state.tunnel_routes.len(),
            direct_cidrs.len(),
            0usize,
            Vec::<Ipv4Addr>::new(),
        );

        let mut cached = self.inner.cached_status.lock();
        let geoip_enabled = state.direct_rules.iter().any(DirectRouteRule::is_geoip_cn);
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        {
            cached.enabled = summary.enabled;
            cached.mode = summary.mode;
            cached.geoip_enabled = geoip_enabled;
            cached.tunnel_route_count = summary.tunnel_route_count;
            cached.direct_rule_count = state.direct_rules.len();
            cached.direct_cidr_count = summary.direct_cidr_count;
            cached.installed_system_route_count = summary.installed_system_route_count;
            cached.dns_servers = if state.enabled {
                state.dns_servers.clone()
            } else {
                Vec::new()
            };
            cached.tunnel_dns_routed = summary.tunnel_dns_routed;
            cached.geoip = self.inner.geoip.status();
        }
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        {
            cached.enabled = summary.0;
            cached.mode = summary.1;
            cached.geoip_enabled = geoip_enabled;
            cached.tunnel_route_count = summary.2;
            cached.direct_rule_count = state.direct_rules.len();
            cached.direct_cidr_count = summary.3;
            cached.installed_system_route_count = summary.4;
            cached.dns_servers = if state.enabled {
                state.dns_servers.clone()
            } else {
                Vec::new()
            };
            cached.tunnel_dns_routed = summary.5;
            cached.geoip = self.inner.geoip.status();
        }
    }

    fn expand_direct_rules(&self, rules: &[DirectRouteRule]) -> Vec<Ipv4Net> {
        if rules.is_empty() {
            return Vec::new();
        }
        let mut expanded = Vec::new();
        let mut geoip_added = false;
        for rule in rules {
            match rule {
                DirectRouteRule::GeoIpCn => {
                    if !geoip_added {
                        geoip_added = true;
                        let cidrs = self.inner.geoip.cidrs();
                        expanded.extend(cidrs.iter().copied());
                    }
                }
                DirectRouteRule::Cidr(net) => expanded.push(*net),
            }
        }
        cidr_set::canonicalize_cidrs(expanded)
    }
}

#[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
fn extract_literal_ipv4s(servers: &[ProtocolAddress]) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    for server in servers {
        if let Ok((host, _)) = crate::utils::addr::split_host_port(&server.address)
            && let Ok(ip) = host.parse::<Ipv4Addr>()
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
    }
    ips
}
