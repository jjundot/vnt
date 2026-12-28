use crate::dns_router::{
    DnsGatewayOverrides, DnsQueryLogEntry, DnsRouterMode, GeoSiteManager, GeoSiteStatus,
    RoutePolicyMode, SplitDnsStats, effective_domestic_dns, effective_overseas_dns,
};
#[cfg(not(any(target_os = "ios", target_os = "tvos")))]
use crate::dns_router::server::{RuntimeDnsConfig, SplitDnsRuntime};
use crate::geoip::{GeoIpManager, GeoIpStatus};
use crate::nat::{DirectRouteRule, NetInput, cidr_set};
use crate::tun::DeviceIOManager;
use crate::tunnel_core::server::transport::config::ProtocolAddress;
use crate::utils::task_control::TaskGroup;
use ipnet::Ipv4Net;
use parking_lot::Mutex as SyncMutex;
use rustp2p_core::socket::LocalInterface;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
use crate::system_subnet_routes::{CleanupReport, SystemRoutePlan, SystemRouteSummary};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteControlStatus {
    pub enabled: bool,
    pub mode: String,
    /// Active one-click policy mode: `"direct"`, `"smart"`, `"full"`, or `"lan"`.
    pub policy_mode: String,
    pub geoip_enabled: bool,
    pub tunnel_route_count: usize,
    pub direct_rule_count: usize,
    pub direct_cidr_count: usize,
    pub installed_system_route_count: usize,
    pub dns_servers: Vec<Ipv4Addr>,
    pub tunnel_dns_routed: Vec<Ipv4Addr>,
    pub lan_proxy_ifaces: Vec<String>,
    pub geoip: GeoIpStatus,
    pub split_dns: SplitDnsStats,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RouteApplyConfig {
    pub tunnel_routes: Vec<NetInput>,
    pub direct_rules: Vec<DirectRouteRule>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub route_policy: Option<RoutePolicyMode>,
    pub domestic_dns: Vec<Ipv4Addr>,
    pub overseas_dns: Vec<Ipv4Addr>,
    pub dns_listen: Option<SocketAddr>,
    pub lan_policies: Vec<String>,
    pub lan_proxy_ifaces: Vec<String>,
    pub direct_domains: Vec<String>,
    pub overseas_domains: Vec<String>,
    pub virtual_ip: Option<Ipv4Addr>,
    pub virtual_network: Option<Ipv4Net>,
    pub server_addrs: Vec<ProtocolAddress>,
}

#[derive(Clone, Debug, Default)]
struct RouteSnapshot {
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    has_device: bool,
    enabled: bool,
    policy_mode: Option<RoutePolicyMode>,
    tunnel_routes: Vec<NetInput>,
    direct_rules: Vec<DirectRouteRule>,
    dns_servers: Vec<Ipv4Addr>,
    domestic_dns: Vec<Ipv4Addr>,
    overseas_dns: Vec<Ipv4Addr>,
    dns_listen: Option<SocketAddr>,
    lan_policies: Vec<crate::context::config::LanPolicy>,
    preset_gateway: Option<Ipv4Addr>,
    lan_proxy_ifaces: Vec<String>,
    direct_domains: Vec<String>,
    overseas_domains: Vec<String>,
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    virtual_ip: Option<Ipv4Addr>,
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    virtual_network: Option<Ipv4Net>,
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    protected_server_ips: Vec<Ipv4Addr>,
    geoip_initialized: bool,
    geoip_updater_cancel: Option<CancellationToken>,
    geosite_initialized: bool,
    geosite_updater_cancel: Option<CancellationToken>,
}

#[derive(Clone)]
pub(crate) struct RouteController {
    inner: Arc<RouteControllerInner>,
}

struct RouteControllerInner {
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    device_io: DeviceIOManager,
    geoip: GeoIpManager,
    geosite: GeoSiteManager,
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    physical_interface: Option<LocalInterface>,
    task_group: TaskGroup,
    state: AsyncMutex<RouteSnapshot>,
    current_policy_mode: SyncMutex<Option<RoutePolicyMode>>,
    #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
    dns_runtime: SyncMutex<Option<SplitDnsRuntime>>,
    gateway_overrides: DnsGatewayOverrides,
    cached_status: SyncMutex<RouteControlStatus>,
}

impl RouteController {
    pub(crate) fn new(
        device_io: DeviceIOManager,
        geoip: GeoIpManager,
        physical_interface: Option<LocalInterface>,
        task_group: TaskGroup,
        has_device: bool,
        gateway_overrides: DnsGatewayOverrides,
    ) -> Self {
        let geosite = GeoSiteManager::new(physical_interface.clone());
        let initial_geoip = geoip.status();
        let initial = RouteControlStatus {
            enabled: true,
            mode: "none".to_string(),
            policy_mode: "lan".to_string(),
            geoip: initial_geoip,
            ..Default::default()
        };
        Self {
            inner: Arc::new(RouteControllerInner {
                device_io,
                geoip,
                geosite,
                physical_interface,
                task_group,
                state: AsyncMutex::new(RouteSnapshot {
                    has_device,
                    enabled: true,
                    ..Default::default()
                }),
                current_policy_mode: SyncMutex::new(None),
                #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
                dns_runtime: SyncMutex::new(None),
                gateway_overrides,
                cached_status: SyncMutex::new(initial),
            }),
        }
    }

    /// Starts watcher tasks that reconcile routes when GeoIP refreshes and clear
    /// DNS cache when dynamic GeoSite refreshes.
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

        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        {
            let controller = self.clone();
            let mut gs_rx = self.inner.geosite.subscribe();
            self.inner.task_group.spawn(async move {
                loop {
                    if gs_rx.changed().await.is_err() {
                        break;
                    }
                    let _ = gs_rx.borrow_and_update();
                    if let Some(runtime) = controller.inner.dns_runtime.lock().as_ref() {
                        runtime.clear_cache();
                    }
                }
            });
        }
    }

    /// Returns recent DNS query diagnostic records (newest first, up to 100 entries).
    pub(crate) fn dns_query_logs(&self) -> Vec<DnsQueryLogEntry> {
        #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
        {
            self.inner
                .dns_runtime
                .lock()
                .as_ref()
                .map(|runtime| runtime.recent_logs())
                .unwrap_or_default()
        }
        #[cfg(any(target_os = "ios", target_os = "tvos"))]
        {
            Vec::new()
        }
    }

    /// Triggers an immediate dynamic refresh of the full `geosite` rule lists.
    pub(crate) async fn update_geosite_now(&self) -> anyhow::Result<GeoSiteStatus> {
        let status = self.inner.geosite.update_now().await?;
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        if let Some(runtime) = self.inner.dns_runtime.lock().as_ref() {
            runtime.clear_cache();
        }
        Ok(status)
    }

    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    pub(crate) fn geoip(&self) -> &GeoIpManager {
        &self.inner.geoip
    }

    pub(crate) fn current_policy_mode(&self) -> Option<RoutePolicyMode> {
        *self.inner.current_policy_mode.lock()
    }

    pub(crate) fn status(&self) -> RouteControlStatus {
        let mut status = self.inner.cached_status.lock().clone();
        status.geoip = self.inner.geoip.status();
        #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
        {
            status.split_dns = self
                .inner
                .dns_runtime
                .lock()
                .as_ref()
                .map(|runtime| runtime.stats())
                .unwrap_or_default();
        }
        status
    }

    /// Stops any running built-in split DNS listener (called during shutdown).
    pub(crate) fn stop_split_dns(&self) {
        #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
        if let Some(runtime) = self.inner.dns_runtime.lock().take() {
            runtime.stop();
        }
    }

    #[cfg(target_os = "android")]
    pub(crate) async fn start_android_dns(
        &self,
        config: &crate::context::config::Config,
        ip: Ipv4Addr,
        mode: DnsRouterMode,
        domestic_dns: Vec<Ipv4Addr>,
        overseas_dns: Vec<Ipv4Addr>,
        policies: Vec<crate::context::config::LanPolicy>,
    ) -> anyhow::Result<u16> {
        self.inner.geosite.initialize_sync();
        self.inner.geosite.set_custom_domains(&config.direct_domains, &config.overseas_domains);
        let cfg = RuntimeDnsConfig {
            mode,
            domestic_dns,
            overseas_dns,
            physical_interface: self.inner.physical_interface.clone(),
            tunnel_local_ip: Some(ip),
            lan_policies: policies.into(),
            default_overseas_gateway: None,
            gateway_overrides: self.inner.gateway_overrides.clone(),
            tun_dns_bridge: None,
        };
        {
            let guard = self.inner.dns_runtime.lock();
            if let Some(runtime) = guard.as_ref()
                && runtime.listen_addr().ip() == IpAddr::V4(ip)
            {
                runtime.reconfigure(cfg);
                runtime.clear_cache();
                return Ok(runtime.listen_addr().port());
            }
        }
        self.stop_split_dns();
        let runtime = SplitDnsRuntime::start(
            Some(SocketAddr::from((ip, 0))),
            Some(ip),
            cfg,
            self.inner.geoip.clone(),
            self.inner.geosite.clone(),
        ).await?;
        let port = runtime.listen_addr().port();
        *self.inner.dns_runtime.lock() = Some(runtime);
        Ok(port)
    }

    #[cfg(target_os = "android")]
    pub(crate) fn physical_interface(&self) -> Option<LocalInterface> {
        self.inner.physical_interface.clone()
    }

    #[cfg(target_os = "android")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_android_tun_dns(
        &self,
        config: &crate::context::config::Config,
        ip: Ipv4Addr,
        mode: DnsRouterMode,
        domestic_dns: Vec<Ipv4Addr>,
        overseas_dns: Vec<Ipv4Addr>,
        policies: Vec<crate::context::config::LanPolicy>,
        bridge: Arc<crate::core::android_tun_dns::AndroidTunDnsBridge>,
    ) {
        self.inner.geosite.initialize_sync();
        self.inner
            .geosite
            .set_custom_domains(&config.direct_domains, &config.overseas_domains);
        let virtual_dns = crate::core::android_tun_dns::ANDROID_TUN_DNS_IP;
        let cfg = RuntimeDnsConfig {
            mode,
            domestic_dns,
            overseas_dns,
            physical_interface: self.inner.physical_interface.clone(),
            tunnel_local_ip: Some(ip),
            lan_policies: policies.into(),
            default_overseas_gateway: None,
            gateway_overrides: self.inner.gateway_overrides.clone(),
            tun_dns_bridge: Some(bridge.clone()),
        };
        {
            let guard = self.inner.dns_runtime.lock();
            if let Some(runtime) = guard.as_ref()
                && runtime.listen_addr().ip() == IpAddr::V4(virtual_dns)
            {
                runtime.reconfigure(cfg);
                runtime.clear_cache();
                bridge.set_dns_handler(Some(runtime.query_handler()));
                return;
            }
        }
        self.stop_split_dns();
        let runtime = SplitDnsRuntime::start_in_process(
            virtual_dns,
            cfg,
            self.inner.geoip.clone(),
            self.inner.geosite.clone(),
        );
        bridge.set_dns_handler(Some(runtime.query_handler()));
        *self.inner.dns_runtime.lock() = Some(runtime);
    }

    fn effective_wants_geoip(
        policy_mode: Option<RoutePolicyMode>,
        direct_rules: &[DirectRouteRule],
    ) -> bool {
        match policy_mode {
            Some(RoutePolicyMode::Smart) => true,
            Some(RoutePolicyMode::Direct | RoutePolicyMode::Full | RoutePolicyMode::Lan) => false,
            None => direct_rules.iter().any(DirectRouteRule::is_geoip_cn),
        }
    }

    /// Synchronizes the GeoIP lifecycle strictly with whether `geoip:cn` is
    /// actively required by the current policy mode or `direct_rules`.
    pub(crate) async fn sync_geoip_lifecycle(
        &self,
        policy_mode: Option<RoutePolicyMode>,
        direct_rules: &[DirectRouteRule],
        preset: bool,
    ) {
        let want_geoip = preset || Self::effective_wants_geoip(policy_mode, direct_rules);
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

    fn wants_geosite(
        mode: Option<RoutePolicyMode>,
        policies: &[crate::context::config::LanPolicy],
    ) -> bool {
        mode == Some(RoutePolicyMode::Smart)
            || policies
                .iter()
                .any(|p| p.mode == crate::context::config::LanMode::Smart)
    }

    async fn sync_geosite_lifecycle(&self, want_geosite: bool) {
        let (need_init, new_cancel) = {
            let mut state = self.inner.state.lock().await;
            if !want_geosite {
                if let Some(cancel) = state.geosite_updater_cancel.take() {
                    cancel.cancel();
                }
                return;
            }
            let init = !state.geosite_initialized;
            state.geosite_initialized = true;
            let cancel = if state.geosite_updater_cancel.is_none() {
                let token = CancellationToken::new();
                state.geosite_updater_cancel = Some(token.clone());
                Some(token)
            } else {
                None
            };
            (init, cancel)
        };
        if need_init {
            self.inner.geosite.initialize_sync();
        }
        if let Some(cancel) = new_cancel {
            self.inner
                .geosite
                .spawn_updater_with_cancel(&self.inner.task_group, cancel);
        }
    }

    /// Commits a full route/direct/DNS snapshot and reconciles OS routes and DNS.
    #[cfg_attr(any(target_os = "android", target_os = "ios", target_os = "tvos"), allow(dead_code))]
    pub(crate) async fn apply_snapshot(&self, cfg: RouteApplyConfig) {
        self.inner
            .geosite
            .set_custom_domains(&cfg.direct_domains, &cfg.overseas_domains);
        let mut policies =
            crate::context::config::parse_lan_policies(&cfg.lan_policies, None).unwrap_or_default();
        if !cfg!(target_os = "linux") {
            policies.clear();
        }
        policies.retain(|p| {
            let valid = p.gateway.is_none_or(|g| {
                cfg.virtual_network
                    .is_some_and(|n| n.contains(&g) && g != n.network() && g != n.broadcast())
                    && Some(g) != cfg.virtual_ip
            });
            if !valid {
                log::warn!("源网段 {} 的远端网关不在当前 VNT 网络中，跳过该规则", p.src);
            }
            valid
        });
        let preset_gateway = if cfg!(target_os = "linux") {
            cfg.tunnel_routes
                .iter()
                .find(|r| r.net.prefix_len() == 0)
                .map(|r| r.target_ip)
                .or_else(|| policies.iter().find_map(|p| p.gateway))
        } else {
            None
        };
        self.sync_geoip_lifecycle(
            cfg.route_policy,
            &cfg.direct_rules,
            preset_gateway.is_some(),
        )
        .await;
        self.sync_geosite_lifecycle(Self::wants_geosite(cfg.route_policy, &policies))
            .await;
        let protected_server_ips = extract_literal_ipv4s(&cfg.server_addrs);
        let mut state = self.inner.state.lock().await;
        let domains_changed = state.direct_domains != cfg.direct_domains
            || state.overseas_domains != cfg.overseas_domains;
        state.tunnel_routes = cfg.tunnel_routes;
        state.direct_rules = cfg.direct_rules;
        state.dns_servers = cfg.dns_servers;
        state.policy_mode = cfg.route_policy;
        *self.inner.current_policy_mode.lock() = cfg.route_policy;
        state.domestic_dns = cfg.domestic_dns;
        state.overseas_dns = cfg.overseas_dns;
        state.dns_listen = cfg.dns_listen;
        state.preset_gateway = preset_gateway;
        state.lan_policies = policies;
        state.lan_proxy_ifaces = cfg.lan_proxy_ifaces;
        state.direct_domains = cfg.direct_domains;
        state.overseas_domains = cfg.overseas_domains;
        state.virtual_ip = cfg.virtual_ip;
        state.virtual_network = cfg.virtual_network;
        state.protected_server_ips = protected_server_ips;
        self.apply_locked(&state).await;
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        if domains_changed
            && let Some(runtime) = self.inner.dns_runtime.lock().as_ref()
        {
            runtime.clear_cache();
        }
    }

    /// Instant runtime one-click switch between `direct`, `smart`, `full`, and `lan` modes
    /// without disconnecting the VNT session.
    pub(crate) async fn set_policy_mode(&self, mode: RoutePolicyMode) -> RouteControlStatus {
        let (direct_rules, preset, geosite) = {
            let mut state = self.inner.state.lock().await;
            state.enabled = true;
            state.policy_mode = Some(mode);
            *self.inner.current_policy_mode.lock() = Some(mode);
            if state.preset_gateway.is_none()
                && !Self::effective_wants_geoip(Some(mode), &state.direct_rules)
                && let Some(cancel) = state.geoip_updater_cancel.take()
            {
                cancel.cancel();
            }
            (
                state.direct_rules.clone(),
                state.preset_gateway.is_some(),
                Self::wants_geosite(Some(mode), &state.lan_policies),
            )
        };
        self.sync_geoip_lifecycle(Some(mode), &direct_rules, preset)
            .await;
        self.sync_geosite_lifecycle(geosite).await;
        let state = self.inner.state.lock().await;
        self.apply_locked(&state).await;
        drop(state);
        self.status()
    }

    /// Instant runtime on/off switch for external/split routes and tunnel DNS.
    pub(crate) async fn set_enabled(&self, enabled: bool) -> RouteControlStatus {
        let (policy_mode, direct_rules, preset, geosite) = {
            let mut state = self.inner.state.lock().await;
            state.enabled = enabled;
            if !enabled {
                if let Some(cancel) = state.geoip_updater_cancel.take() {
                    cancel.cancel();
                }
                if let Some(cancel) = state.geosite_updater_cancel.take() {
                    cancel.cancel();
                }
            }
            (
                state.policy_mode,
                state.direct_rules.clone(),
                state.preset_gateway.is_some(),
                Self::wants_geosite(state.policy_mode, &state.lan_policies),
            )
        };
        if enabled {
            self.sync_geoip_lifecycle(policy_mode, &direct_rules, preset)
                .await;
            self.sync_geosite_lifecycle(geosite).await;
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
        if let Some(cancel) = state.geosite_updater_cancel.take() {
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
            state.preset_gateway.is_some()
                || Self::effective_wants_geoip(state.policy_mode, &state.direct_rules)
        };
        if !geoip_configured {
            anyhow::bail!("当前未启用 geoip:cn 分流策略，未启用 GeoIP 热更新");
        }
        let status = self.inner.geoip.update_now().await?;
        self.reapply_if_geoip_active().await;
        Ok(status)
    }

    async fn reapply_if_geoip_active(&self) {
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        if let Some(runtime) = self.inner.dns_runtime.lock().as_ref() {
            runtime.clear_cache();
        }
        let state = self.inner.state.lock().await;
        if state.enabled
            && (state.preset_gateway.is_some()
                || Self::effective_wants_geoip(state.policy_mode, &state.direct_rules))
        {
            self.apply_locked(&state).await;
        } else {
            let mut cached = self.inner.cached_status.lock();
            cached.geoip = self.inner.geoip.status();
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    async fn reconcile_split_dns(
        &self,
        desired_mode: Option<DnsRouterMode>,
        state: &RouteSnapshot,
        domestic_dns: Vec<Ipv4Addr>,
        overseas_dns: Vec<Ipv4Addr>,
    ) -> Option<SocketAddr> {
        let Some(mode) = desired_mode else {
            self.stop_split_dns();
            return None;
        };
        let next_cfg = RuntimeDnsConfig {
            mode,
            domestic_dns,
            overseas_dns,
            physical_interface: self.inner.physical_interface.clone(),
            tunnel_local_ip: state.virtual_ip,
            lan_policies: state.lan_policies.clone().into(),
            default_overseas_gateway: state.preset_gateway,
            gateway_overrides: self.inner.gateway_overrides.clone(),
            #[cfg(any(target_os = "android", test))]
            tun_dns_bridge: None,
        };

        // Reuse existing listener if already bound on a compatible address.
        {
            let guard = self.inner.dns_runtime.lock();
            if let Some(existing) = guard.as_ref() {
                let addr_matches = match state.dns_listen {
                    Some(explicit) => existing.listen_addr() == explicit,
                    None => {
                        let addr = existing.listen_addr();
                        addr.port() == 53 && (addr.ip().is_loopback()
                            || state.virtual_ip.map(IpAddr::V4) == Some(addr.ip()))
                    }
                };
                if addr_matches {
                    existing.reconfigure(next_cfg);
                    return Some(existing.listen_addr());
                }
            }
        }

        // Stop stale listener before rebinding.
        self.stop_split_dns();
        match SplitDnsRuntime::start(
            state.dns_listen,
            state.virtual_ip,
            next_cfg,
            self.inner.geoip.clone(),
            self.inner.geosite.clone(),
        )
        .await
        {
            Ok(runtime) => {
                let addr = runtime.listen_addr();
                log::info!("已启动内置分流 DNS 监听: {addr} (模式: {})", mode.as_str());
                *self.inner.dns_runtime.lock() = Some(runtime);
                Some(addr)
            }
            Err(error) => {
                log::warn!(
                    "启动内置分流 DNS 失败（若 53 端口被占，可配置 dns_listen = \"127.0.0.1:5353\" 对接 dnsmasq）: {error}"
                );
                None
            }
        }
    }

    async fn apply_locked(&self, state: &RouteSnapshot) {
        let effective_direct_rules = self.effective_direct_rules(state);
        let direct_cidrs = self.expand_direct_rules(&effective_direct_rules);
        let geoip_enabled = state.preset_gateway.is_some()
            || Self::effective_wants_geoip(state.policy_mode, &state.direct_rules);

        let effective_tunnel_routes = effective_tunnel_routes(state.policy_mode, &state.tunnel_routes);

        let domestic_dns = effective_domestic_dns(&state.domestic_dns);
        let overseas_dns = effective_overseas_dns(&state.overseas_dns, &state.dns_servers);

        let has_overseas_lan_policy = state.lan_policies.iter().any(|p| {
            matches!(
                p.mode,
                crate::context::config::LanMode::Smart | crate::context::config::LanMode::Full
            )
        });
        let (plan_tunnel_dns, desired_dns_router_mode) = resolve_dns_plan(
            state.enabled,
            state.policy_mode,
            has_overseas_lan_policy,
            &overseas_dns,
            &state.dns_servers,
        );

        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let (summary, effective_os_dns) = if state.has_device {
            let shared_smart = state.preset_gateway.is_some()
                && effective_direct_rules
                    .iter()
                    .any(DirectRouteRule::is_geoip_cn);
            let smart_cidrs = if shared_smart || state.preset_gateway.is_none() {
                Vec::new()
            } else {
                let mut rules = state.direct_rules.clone();
                if !rules.iter().any(DirectRouteRule::is_geoip_cn) {
                    rules.push(DirectRouteRule::GeoIpCn);
                }
                self.expand_direct_rules(&rules)
            };
            let full_direct_cidrs = if state
                .lan_policies
                .iter()
                .any(|policy| policy.mode == crate::context::config::LanMode::Full)
            {
                self.expand_direct_rules(&Self::explicit_direct_rules(&state.direct_rules))
            } else {
                Vec::new()
            };
            let plan = SystemRoutePlan {
                enabled: state.enabled,
                // Per-source LAN policy also needs the explicit tunnel subnets.
                policy_subnets: state.tunnel_routes.iter()
                    .filter(|route| route.net.prefix_len() != 0)
                    .map(|route| route.net).collect(),
                tunnel_routes: effective_tunnel_routes.clone(),
                direct_cidrs: direct_cidrs.clone(),
                tunnel_dns: plan_tunnel_dns.clone(),
                virtual_ip: state.virtual_ip,
                virtual_network: state.virtual_network,
                protected_server_ips: state.protected_server_ips.clone(),
                lan_policies: state.lan_policies.clone(),
                preset_gateway: state.preset_gateway,
                shared_smart,
                smart_cidrs,
                full_direct_cidrs,
                lan_proxy_ifaces: state.lan_proxy_ifaces.clone(),
            };
            let summary = self.inner.device_io.apply_system_route_plan(plan).await;

            let listen_addr = self
                .reconcile_split_dns(
                    desired_dns_router_mode,
                    state,
                    domestic_dns.clone(),
                    overseas_dns.clone(),
                )
                .await;

            let effective_dns = resolve_effective_os_dns(
                state.enabled,
                state.policy_mode,
                listen_addr,
                state.virtual_ip,
                &plan_tunnel_dns,
            );

            if let Err(error) = self.inner.device_io.set_dns(&effective_dns).await {
                log::warn!("应用隧道 DNS 失败，保留待重试状态: {error:#}");
            }
            (summary, effective_dns)
        } else {
            self.stop_split_dns();
            (
                SystemRouteSummary {
                    enabled: state.enabled,
                    mode: if state.enabled { "none" } else { "disabled" }.to_string(),
                    tunnel_route_count: effective_tunnel_routes.len(),
                    direct_cidr_count: direct_cidrs.len(),
                    installed_system_route_count: 0,
                    tunnel_dns_routed: Vec::new(),
                },
                Vec::new(),
            )
        };

        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        let (summary, effective_os_dns) = (
            (
                state.enabled,
                if state.enabled { "mobile" } else { "disabled" }.to_string(),
                effective_tunnel_routes.len(),
                direct_cidrs.len(),
                0usize,
                Vec::<Ipv4Addr>::new(),
            ),
            if state.enabled {
                plan_tunnel_dns
            } else {
                Vec::new()
            },
        );

        let policy_mode_label = match state.policy_mode {
            Some(mode) => mode.as_str().to_string(),
            None => {
                let has_default = effective_tunnel_routes
                    .iter()
                    .any(|r| r.net.prefix_len() == 0);
                if !state.enabled || !has_default {
                    "lan".to_string()
                } else if !effective_direct_rules.is_empty() {
                    "smart".to_string()
                } else {
                    "full".to_string()
                }
            }
        };

        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let split_dns_stats = self
            .inner
            .dns_runtime
            .lock()
            .as_ref()
            .map(|runtime| runtime.stats())
            .unwrap_or_default();
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        let split_dns_stats = SplitDnsStats::default();

        let mut cached = self.inner.cached_status.lock();
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        {
            cached.enabled = summary.enabled;
            cached.mode = summary.mode;
            cached.policy_mode = policy_mode_label;
            cached.geoip_enabled = geoip_enabled;
            cached.tunnel_route_count = summary.tunnel_route_count;
            cached.direct_rule_count = effective_direct_rules.len();
            cached.direct_cidr_count = summary.direct_cidr_count;
            cached.installed_system_route_count = summary.installed_system_route_count;
            cached.dns_servers = effective_os_dns;
            cached.tunnel_dns_routed = summary.tunnel_dns_routed;
            cached.lan_proxy_ifaces = state.lan_proxy_ifaces.clone();
            cached.geoip = self.inner.geoip.status();
            cached.split_dns = split_dns_stats;
        }
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        {
            cached.enabled = summary.0;
            cached.mode = summary.1;
            cached.policy_mode = policy_mode_label;
            cached.geoip_enabled = geoip_enabled;
            cached.tunnel_route_count = summary.2;
            cached.direct_rule_count = effective_direct_rules.len();
            cached.direct_cidr_count = summary.3;
            cached.installed_system_route_count = summary.4;
            cached.dns_servers = effective_os_dns;
            cached.tunnel_dns_routed = summary.5;
            cached.lan_proxy_ifaces = state.lan_proxy_ifaces.clone();
            cached.geoip = self.inner.geoip.status();
            cached.split_dns = split_dns_stats;
        }
    }

    fn effective_direct_rules(&self, state: &RouteSnapshot) -> Vec<DirectRouteRule> {
        match state.policy_mode {
            Some(RoutePolicyMode::Smart) => {
                let mut rules = state.direct_rules.clone();
                if !rules.iter().any(DirectRouteRule::is_geoip_cn) {
                    rules.insert(0, DirectRouteRule::GeoIpCn);
                }
                rules
            }
            Some(RoutePolicyMode::Full) => Self::explicit_direct_rules(&state.direct_rules),
            Some(RoutePolicyMode::Direct | RoutePolicyMode::Lan) => Vec::new(),
            None => state.direct_rules.clone(),
        }
    }

    fn explicit_direct_rules(rules: &[DirectRouteRule]) -> Vec<DirectRouteRule> {
        rules
            .iter()
            .filter(|rule| !rule.is_geoip_cn())
            .cloned()
            .collect()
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

fn resolve_dns_plan(
    enabled: bool,
    policy_mode: Option<RoutePolicyMode>,
    has_overseas_lan_policy: bool,
    overseas_dns: &[Ipv4Addr],
    legacy_dns: &[Ipv4Addr],
) -> (Vec<Ipv4Addr>, Option<DnsRouterMode>) {
    // Keep the built-in DNS listener running across all policy modes so upstream
    // forwarders or direct port-53 clients never lose resolution on mode switches.
    if !enabled {
        return (Vec::new(), Some(DnsRouterMode::Direct));
    }
    match policy_mode {
        Some(RoutePolicyMode::Smart) => (overseas_dns.to_vec(), Some(DnsRouterMode::SmartSplit)),
        Some(RoutePolicyMode::Full) => (overseas_dns.to_vec(), Some(DnsRouterMode::FullTunnel)),
        Some(RoutePolicyMode::Direct | RoutePolicyMode::Lan) => {
            let tunnel_dns = if has_overseas_lan_policy {
                overseas_dns.to_vec()
            } else {
                Vec::new()
            };
            (tunnel_dns, Some(DnsRouterMode::Direct))
        }
        None => (legacy_dns.to_vec(), Some(DnsRouterMode::Direct)),
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
fn resolve_effective_os_dns(
    enabled: bool,
    policy_mode: Option<RoutePolicyMode>,
    listen_addr: Option<SocketAddr>,
    virtual_ip: Option<Ipv4Addr>,
    plan_tunnel_dns: &[Ipv4Addr],
) -> Vec<Ipv4Addr> {
    if !enabled || matches!(policy_mode, Some(RoutePolicyMode::Direct | RoutePolicyMode::Lan)) {
        return Vec::new();
    }
    if policy_mode.is_none() {
        return plan_tunnel_dns.to_vec();
    }
    if let Some(addr) = listen_addr {
        if addr.port() == 53 {
            match addr.ip() {
                IpAddr::V4(v4) if !v4.is_unspecified() => vec![v4],
                IpAddr::V4(_) => virtual_ip
                    .map(|ip| vec![ip])
                    .unwrap_or_else(|| vec![Ipv4Addr::LOCALHOST]),
                IpAddr::V6(_) => Vec::new(),
            }
        } else {
            // Non-53 port (e.g. 127.0.0.1:5353 for OpenWrt dnsmasq): leave OS DNS untouched.
            Vec::new()
        }
    } else {
        plan_tunnel_dns.to_vec()
    }
}

fn effective_tunnel_routes(mode: Option<RoutePolicyMode>, routes: &[NetInput]) -> Vec<NetInput> {
    // Direct and LAN modes keep explicit subnet routes, including management
    // access via remote sites. They leave the system default route in place.
    let use_default = !matches!(mode, Some(RoutePolicyMode::Direct | RoutePolicyMode::Lan));
    routes
        .iter()
        .filter(|route| use_default || route.net.prefix_len() != 0)
        .cloned()
        .collect()
}

#[cfg(test)]
mod route_mode_tests {
    use super::*;

    #[test]
    fn direct_mode_preserves_explicit_subnet_routes_and_local_default() {
        let gateway = "192.168.226.69".parse().unwrap();
        let subnet = NetInput {
            net: "192.168.68.0/24".parse().unwrap(),
            target_ip: gateway,
        };
        let default = NetInput {
            net: "0.0.0.0/0".parse().unwrap(),
            target_ip: gateway,
        };
        let routes = vec![subnet.clone(), default];
        for mode in [RoutePolicyMode::Direct, RoutePolicyMode::Lan] {
            assert_eq!(effective_tunnel_routes(Some(mode), &routes), vec![subnet.clone()]);
        }
        for mode in [RoutePolicyMode::Smart, RoutePolicyMode::Full] {
            assert_eq!(effective_tunnel_routes(Some(mode), &routes), routes);
        }
    }

    #[test]
    fn dns_listener_stays_enabled_in_all_modes() {
        let overseas = vec![Ipv4Addr::new(1, 1, 1, 1)];
        let legacy = vec![Ipv4Addr::new(10, 26, 0, 3)];
        let listen: SocketAddr = "127.0.0.54:53".parse().unwrap();
        let vip = Some(Ipv4Addr::new(192, 168, 226, 60));

        assert_eq!(
            resolve_dns_plan(true, Some(RoutePolicyMode::Smart), false, &overseas, &legacy),
            (overseas.clone(), Some(DnsRouterMode::SmartSplit))
        );
        assert_eq!(
            resolve_dns_plan(true, Some(RoutePolicyMode::Full), false, &overseas, &legacy),
            (overseas.clone(), Some(DnsRouterMode::FullTunnel))
        );
        assert_eq!(
            resolve_dns_plan(true, Some(RoutePolicyMode::Direct), false, &overseas, &legacy),
            (Vec::new(), Some(DnsRouterMode::Direct))
        );
        assert_eq!(
            resolve_dns_plan(true, Some(RoutePolicyMode::Direct), true, &overseas, &legacy),
            (overseas.clone(), Some(DnsRouterMode::Direct))
        );
        assert_eq!(
            resolve_dns_plan(true, Some(RoutePolicyMode::Lan), false, &overseas, &legacy),
            (Vec::new(), Some(DnsRouterMode::Direct))
        );
        assert_eq!(
            resolve_dns_plan(true, None, false, &overseas, &legacy),
            (legacy.clone(), Some(DnsRouterMode::Direct))
        );
        assert_eq!(
            resolve_dns_plan(false, Some(RoutePolicyMode::Smart), true, &overseas, &legacy),
            (Vec::new(), Some(DnsRouterMode::Direct))
        );

        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        {
            assert_eq!(
                resolve_effective_os_dns(true, Some(RoutePolicyMode::Smart), Some(listen), vip, &overseas),
                vec![Ipv4Addr::new(127, 0, 0, 54)]
            );
            assert_eq!(
                resolve_effective_os_dns(true, Some(RoutePolicyMode::Direct), Some(listen), vip, &[]),
                Vec::<Ipv4Addr>::new()
            );
            assert_eq!(
                resolve_effective_os_dns(true, Some(RoutePolicyMode::Lan), Some(listen), vip, &[]),
                Vec::<Ipv4Addr>::new()
            );
            assert_eq!(
                resolve_effective_os_dns(true, None, Some(listen), vip, &legacy),
                legacy
            );
            assert_eq!(
                resolve_effective_os_dns(false, Some(RoutePolicyMode::Smart), Some(listen), vip, &[]),
                Vec::<Ipv4Addr>::new()
            );
        }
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
