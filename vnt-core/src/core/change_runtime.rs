//! [`NetworkManager`] 的运行期变更应用：虚拟 IP/网段/入站路由的应用、
//! 虚拟网卡任务重启与服务端地址增删、策略类配置热更新，以及
//! "能否增量应用"的判断方法。
//!
//! 每类配置一个独立的 apply 方法，方法内部各自完成"比较 → 提交对应
//! 字段 → 执行变更动作"：配置先行（动作失败时配置已是新值，不回滚，
//! 错误上抛由调用方记录），可单独调用；组合多项变更时按以下顺序
//! （理由见各方法文档）：
//!
//! 1. [`NetworkManager::needs_instance_rebuild`] 为 true：停止实例并重建，
//!    不要调用任何 apply 方法（等价于所有服务端连接全部重启）。
//! 2. [`NetworkManager::apply_policy_change`]：先提交策略字段，让后续新建
//!    的服务端连接携带最新的注册宣告字段。
//! 3. [`NetworkManager::apply_server_change`]：依赖第 2 步已提交的配置。
//! 4. [`NetworkManager::needs_network_change`] 为 true 时调用
//!    `apply_network_change`：与第 2、3 步无依赖；桌面平台的 MTU 也在
//!    这一步热更新（tun-rs 支持动态修改，无需重建设备）。
//! 5. [`NetworkManager::needs_device_restart`] 为 true 时最后调用
//!    `restart_device`：其内部会按快照重新应用地址与路由，覆盖第 4 步
//!    的结果。
//!
//! 平台划分：`apply_network_change` / `restart_device` 仅桌面平台
//! （非 Android/iOS/tvOS）提供；移动平台改用
//! [`NetworkManager::apply_mobile_change_fd`]——它同时承担变更应用与
//! fd 型虚拟网卡重建（携带宿主新建的 TUN fd）。

use super::{DEFAULT_MTU, NetworkManager, ServerLinks};
use crate::context::config::Config;
#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
use crate::context::config::DeviceMode;
use crate::context::{NetworkAddr, NetworkRoute};
use crate::dns_router::RoutePolicyMode;
use crate::event_script::EventScriptType;
use crate::network_info::RuntimeChange;
use crate::runtime_config::RuntimePolicy;
#[cfg(not(target_os = "android"))]
use crate::tun::DeviceConfig;
use crate::tunnel_core::server::connection_manager::{
    InboundHandlerConfig, NewServerLink, create_server_manager,
};
use crate::tunnel_core::server::transport::config::ProtocolAddress;
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

/// 配置重载影响级别（按对现有连接的最小影响自动分级）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadImpact {
    #[default]
    None,
    /// 原地热加载：不断开服务端连接、不中断 P2P、不重建虚拟网卡
    Hot,
    /// 仅重启虚拟网卡任务：服务端与 P2P 进程保持不断
    DeviceRestart,
    /// 需要进程内重建组网实例（会重新建立 VNT 连接，但不退出进程）
    Reconnect,
}

/// 一次本地配置重载的预判结果。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadPlan {
    pub impact: ReloadImpact,
    /// 当 `impact == ReloadImpact::Reconnect` 时，列出触发重建连接的具体配置字段名
    pub reconnect_fields: Vec<String>,
    /// 本次涉及的变更类别（`routes` / `dns` / `policy` / `server` / `device` / `instance`）
    pub changed_categories: Vec<String>,
}

/// 比较当前运行配置与目标配置，给出最小代价的重载计划。
pub fn inspect_reload_configs(
    current: &Config,
    target: &Config,
    has_device: bool,
    runtime_policy_mode: Option<RoutePolicyMode>,
) -> ReloadPlan {
    let reconnect_fields = instance_rebuild_fields(current, target);
    if !reconnect_fields.is_empty() {
        return ReloadPlan {
            impact: ReloadImpact::Reconnect,
            reconnect_fields,
            changed_categories: vec!["instance".to_string()],
        };
    }

    let mut changed_categories = Vec::new();
    let route_mode_diverged = has_device && runtime_policy_mode != target.route_policy;
    if current.input != target.input
        || current.direct_route != target.direct_route
        || current.route_policy != target.route_policy
        || route_mode_diverged
        || current.lan_policies != target.lan_policies
        || current.lan_proxy_ifaces != target.lan_proxy_ifaces
        || current.geoip_url != target.geoip_url
        || current.geoip_update_interval_hours != target.geoip_update_interval_hours
    {
        changed_categories.push("routes".to_string());
    }
    if current.dns != target.dns
        || current.domestic_dns != target.domestic_dns
        || current.overseas_dns != target.overseas_dns
        || current.dns_listen != target.dns_listen
        || current.direct_domains != target.direct_domains
        || current.overseas_domains != target.overseas_domains
    {
        changed_categories.push("dns".to_string());
    }
    if non_lan_policy_fields_differ(current, target) {
        changed_categories.push("policy".to_string());
    }
    if server_fields_differ(current, target) {
        changed_categories.push("server".to_string());
    }
    if current.ip != target.ip
        || current.mtu != target.mtu
        || current.tun_name != target.tun_name
    {
        changed_categories.push("device".to_string());
    }

    let device_restart = needs_device_restart_configs(current, target, has_device);
    let impact = if device_restart {
        ReloadImpact::DeviceRestart
    } else if !changed_categories.is_empty() {
        ReloadImpact::Hot
    } else {
        ReloadImpact::None
    };

    ReloadPlan {
        impact,
        reconnect_fields: Vec::new(),
        changed_categories,
    }
}

impl NetworkManager {
    /// 预判将目标配置应用到当前实例所需的重载级别与涉及字段。
    pub fn inspect_reload(&self, target: &Config) -> ReloadPlan {
        inspect_reload_configs(
            &self.config,
            target,
            self.device_mode().has_device(),
            self.current_policy_mode(),
        )
    }

    /// 预演应用 `target` 配置后收敛出的完整有效入站路由表（不修改当前运行态）。
    pub fn preview_routes(&self, target: &Config) -> Vec<crate::nat::NetInput> {
        self.app_state
            .subnet_route
            .preview_routes(&target.input, target.auto_sync_subnet)
    }

    /// 判断一次运行期快照是否包含需要改动网络的字段：虚拟 IP/网段
    /// （`config.ip`）相对当前注册地址变化，配置的入站路由表（`input`）
    /// 变化，或入站路由快照相对已应用路由变化。仅身份等非路由字段变化
    /// 时返回 false，调用方可以整体跳过应用。
    pub fn needs_network_change(&self, change: &RuntimeChange) -> bool {
        let (_, address) = self.runtime_address(change.config.ip);
        let route_mode_diverged = self.device_mode().has_device()
            && self.route_controller.current_policy_mode() != change.config.route_policy;
        let structural_change = address.is_some()
            || self.routes_dirty_from_policy
            || change.config.input != self.config.input
            || change.config.direct_route != self.config.direct_route
            || change.config.route_policy != self.config.route_policy
            || route_mode_diverged
            || change.config.domestic_dns != self.config.domestic_dns
            || change.config.overseas_dns != self.config.overseas_dns
            || change.config.dns_listen != self.config.dns_listen
            || change.config.lan_policies != self.config.lan_policies
            || change.config.lan_proxy_ifaces != self.config.lan_proxy_ifaces
            || change.config.direct_domains != self.config.direct_domains
            || change.config.overseas_domains != self.config.overseas_domains
            || change.config.geoip_url != self.config.geoip_url
            || change.config.geoip_update_interval_hours != self.config.geoip_update_interval_hours
            || normalized_routes(self.app_state.subnet_route.applied_routes())
                != normalized_routes(change.routes.clone());
        // 桌面平台 MTU 可热更新（tun-rs set_mtu），纳入网络变更判断；
        // 移动平台 MTU 由宿主的 VPN 接口决定，归 needs_device_restart 覆盖
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let mtu_change = change.config.mtu.is_some() && change.config.mtu != self.config.mtu;
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        let mtu_change = false;
        // 桌面平台隧道 DNS 可热更新（接口 DNS）；移动平台 DNS 由宿主 VPN
        // 接口决定，归 needs_device_restart/needs_vpn_rebuild 覆盖
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let dns_change = change.config.dns != self.config.dns
            || (self.device_mode().has_device() && self.device_io_manager.dns_update_pending());
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        let dns_change = false;
        // Windows/Linux/FreeBSD 支持网卡名热变更（tun-rs set_name）；
        // 恢复默认名（None）无法热应用，归 needs_device_restart 走重建
        #[cfg(any(windows, target_os = "linux", target_os = "freebsd"))]
        let name_change =
            change.config.tun_name.is_some() && change.config.tun_name != self.config.tun_name;
        #[cfg(not(any(windows, target_os = "linux", target_os = "freebsd")))]
        let name_change = false;
        structural_change || mtu_change || dns_change || name_change
    }

    /// 判断快照是否包含只能通过重建实例生效的字段：password/cert_mode、
    /// 托管身份（network_code/device_id/device_name/managed）、绑定出口
    /// 网卡（outbound_interface）、本地隧道监听（tunnel_addr/tunnel_port）、
    /// device_mode、port_mapping、subnet_mapping、output、event_script。
    ///
    /// 这些字段烘焙在长期存活对象中（加密与 QUIC 证书、连接参数、监听
    /// socket、设备分支、映射表），没有运行期应用路径。为 true 时调用方
    /// 应停止当前实例并重建（等价于所有服务端连接全部重启），不要调用
    /// 任何 apply 方法。
    pub fn needs_instance_rebuild(&self, change: &RuntimeChange) -> bool {
        instance_rebuild_fields_differ(&self.config, &change.config)
    }

    /// 判断快照中的服务端地址列表相对当前连接是否变化。
    ///
    /// 应用顺序：无前置依赖；建议在 [`NetworkManager::apply_policy_change`]
    /// 之后调用，使新增连接携带最新的注册宣告字段（allow_ikev2 等）。
    pub fn needs_server_change(&self, change: &RuntimeChange) -> bool {
        server_fields_differ(&self.config, &change.config)
    }

    /// 判断快照的策略类字段是否变化（可通过 apply_policy_change 热应用）：
    /// turn/punch_model/peer_address/compress/rtx/fec/no_punch/no_nat/
    /// no_broadcast/auto_sync_subnet/allow_port_mapping/allow_ikev2/
    /// allow_wireguard/udp_stun/tcp_stun。
    pub fn needs_policy_change(&self, change: &RuntimeChange) -> bool {
        policy_fields_differ(&self.config, &change.config)
    }

    /// 判断快照是否要求重建虚拟网卡任务：Windows/Linux/FreeBSD 的 MTU 与
    /// 网卡名均可热更新（仅恢复默认名需要重建）；macOS 网卡名变化需要重建；
    /// 移动平台的 MTU 与网卡名都要求重建。
    ///
    /// 应用顺序：应在所有其他 apply 方法之后最后调用
    /// [`NetworkManager::restart_device`]——其内部会按快照重新应用虚拟
    /// 地址与路由，覆盖 apply_network_change 的结果。
    pub fn needs_device_restart(&self, change: &RuntimeChange) -> bool {
        needs_device_restart_configs(&self.config, &change.config, self.device_mode().has_device())
    }

    /// 热应用策略类配置：turn/punch_model/peer_address/compress/rtx/fec/
    /// no_punch/no_nat/no_broadcast/auto_sync_subnet/allow_port_mapping/
    /// allow_ikev2/allow_wireguard/udp_stun/tcp_stun。
    ///
    /// 通过 [`RuntimePolicyStore::store`] 整体换策略快照，各组件逐包读取
    /// 立即生效；peer/stun/no_punch 变化会唤醒对端探测、NAT 检测与打洞
    /// 循环。提交后把变更字段写入实例配置。返回是否发生了应用。
    ///
    /// 边界：subnet_mapping/output 的句柄不可通过本方法变更（它们的差异
    /// 属于 [`NetworkManager::needs_instance_rebuild`]）；allow_ikev2/
    /// allow_wireguard 的中继行为立即生效，但已建连服务器的注册宣告侧
    /// 要等下次重连或重建实例才更新。
    ///
    /// 应用顺序：必须在 [`NetworkManager::apply_server_change`] **之前**
    /// 调用——后者新建的服务端连接从已提交的实例配置读取注册宣告字段。
    pub fn apply_policy_change(&mut self, change: &RuntimeChange) -> bool {
        if !policy_fields_differ(&self.config, &change.config) {
            return false;
        }
        // subnet_mapping/output 的句柄从当前策略沿用：它们的差异属于
        // needs_instance_rebuild，不会走到这里
        let (subnet_mapping, relay_subnets) = {
            let current = self.runtime_policy.load();
            (
                current.subnet_mapping.clone(),
                current.relay_subnets.clone(),
            )
        };
        let policy = RuntimePolicy::from_config_with_handles(
            &change.config,
            #[cfg(feature = "fec")]
            change.config.fec.then_some(self.fec_encoder.clone()),
            subnet_mapping,
            relay_subnets.clone(),
            relay_subnets,
        );
        let auto_sync_turned_off = self.config.auto_sync_subnet && !change.config.auto_sync_subnet;
        self.runtime_policy.store(policy);
        self.config.turn = change.config.turn.clone();
        self.config.punch_model = change.config.punch_model.clone();
        self.config.p2p_transports = change.config.p2p_transports.clone();
        self.config.p2p_connection_modes = change.config.p2p_connection_modes.clone();
        self.config.peer_address = change.config.peer_address.clone();
        self.config.compress = change.config.compress;
        self.config.rtx = change.config.rtx;
        self.config.fec = change.config.fec;
        self.config.no_punch = change.config.no_punch;
        self.config.allow_client_relay = change.config.allow_client_relay;
        self.config.client_relay_allow = change.config.client_relay_allow.clone();
        self.config.no_nat = change.config.no_nat;
        self.config.no_broadcast = change.config.no_broadcast;
        self.config.auto_sync_subnet = change.config.auto_sync_subnet;
        self.config.allow_port_mapping = change.config.allow_port_mapping;
        self.config.allow_reverse_proxy = change.config.allow_reverse_proxy;
        self.config.allow_ikev2 = change.config.allow_ikev2;
        self.config.allow_wireguard = change.config.allow_wireguard;
        self.config.udp_stun = change.config.udp_stun.clone();
        self.config.tcp_stun = change.config.tcp_stun.clone();
        if auto_sync_turned_off {
            self.app_state
                .subnet_route
                .set_automatic_routes(Vec::new());
            self.app_state.subnet_route.set_gossip_routes(Vec::new());
            self.routes_dirty_from_policy = true;
        }
        true
    }

    /// 应用一次完整运行期快照中的网络状态：虚拟 IP/网段（设备虚拟地址）、
    /// 完整入站路由（系统路由 + 转发路由表），并把配置中影响路由的字段
    /// （`ip`、`input`）提交到实例。非安卓平台使用。
    ///
    /// 相同地址的 set_network 是 no-op，系统路由按完整快照对账。执行顺序：
    /// 先提交配置（路由快照、`ip`/`input`、MTU/网卡名与共享网络地址，配置
    /// 即新值），再执行变更动作（虚拟网卡、系统路由与服务端通告）；动作
    /// 失败不回滚，错误上抛由调用方记录。快照未携带虚拟 IP（`config.ip`
    /// 为空）时保持当前地址，只应用路由。
    ///
    /// 应用顺序：与 apply_policy_change / apply_server_change 无依赖；
    /// 若 [`NetworkManager::needs_device_restart`] 也为真，本方法的结果会
    /// 被 `restart_device` 覆盖，可直接只调用后者。
    /// 虚拟网卡被（重新）应用后触发事件脚本：热更新、重启网卡任务或换卡
    /// 重建之后调用，把当前生效的网卡状态通告宿主。无设备模式没有网卡可
    /// 应用，直接跳过。
    pub(crate) async fn notify_device_applied(&self) {
        if !self.device_mode().has_device() {
            return;
        }
        let Some(network) = self.app_state.network.get() else {
            return;
        };
        let mut params = vec![
            ("ip", network.ip.to_string()),
            ("prefix-length", network.prefix_len.to_string()),
            (
                "gateway",
                network
                    .gateway
                    .map(|gateway| gateway.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ),
            ("broadcast", network.broadcast.to_string()),
            ("mtu", self.config.mtu.unwrap_or(DEFAULT_MTU).to_string()),
        ];
        if let Some(tun_name) = &self.config.tun_name {
            params.push(("tun-name", tun_name.clone()));
        }
        self.event_script
            .notify(EventScriptType::DeviceApplied, &params)
            .await;
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub async fn apply_network_change(&mut self, change: &RuntimeChange) -> anyhow::Result<()> {
        let previous = self.app_state.network.get();
        let (desired, _) = self.runtime_address(change.config.ip);
        // 先提交配置：MTU/网卡名、路由快照与 `ip`/`input`，随后同步共享
        // 网络地址（配置即新值）
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        if change.config.mtu != self.config.mtu {
            self.config.mtu = change.config.mtu;
        }
        #[cfg(any(windows, target_os = "linux", target_os = "freebsd"))]
        if change.config.tun_name != self.config.tun_name {
            self.config.tun_name = change.config.tun_name.clone();
        }
        let effective_routes = self.commit_runtime_snapshot(change);
        if let Some(address) = desired {
            // 网关是注册时确定的虚拟网络属性，不随快照重算，沿用当前注册值
            let gateway = previous.and_then(|network| network.gateway);
            self.app_state
                .network
                .set(NetworkAddr { gateway, ..address });
        }
        self.route_controller.geoip().update_config(
            change.config.geoip_url.clone(),
            change.config.geoip_update_interval_hours,
        );
        // 变更动作：应用到虚拟网卡与系统路由（失败上抛，不回滚配置）
        if self.device_mode().has_device() {
            if let Some(address) = desired {
                self.device_io_manager
                    .set_network(address.ip, address.prefix_len)
                    .await?;
            }
            let virtual_ip = self.app_state.network.get().map(|n| n.ip);
            let virtual_network = self.app_state.network.network();
            self.route_controller
                .apply_snapshot(crate::core::route_controller::RouteApplyConfig {
                    tunnel_routes: effective_routes,
                    direct_rules: change.config.direct_route.clone(),
                    dns_servers: change.config.dns.clone(),
                    route_policy: change.config.route_policy,
                    domestic_dns: change.config.domestic_dns.clone(),
                    overseas_dns: change.config.overseas_dns.clone(),
                    dns_listen: change.config.dns_listen,
                    lan_policies: change.config.lan_policies.clone(),
                    lan_proxy_ifaces: change.config.lan_proxy_ifaces.clone(),
                    direct_domains: change.config.direct_domains.clone(),
                    overseas_domains: change.config.overseas_domains.clone(),
                    virtual_ip,
                    virtual_network,
                    server_addrs: self.config.server_addr.clone(),
                })
                .await;
            // MTU 热更新：桌面平台 tun-rs 支持动态修改，无需重建设备
            let mtu = change.config.mtu.or(self.config.mtu).unwrap_or(DEFAULT_MTU);
            self.device_io_manager.set_mtu(mtu).await?;
            // 网卡名热更新：Windows/Linux/FreeBSD 由 tun-rs 支持，无需重建
            #[cfg(any(windows, target_os = "linux", target_os = "freebsd"))]
            if let Some(tun_name) = &change.config.tun_name {
                self.device_io_manager.set_tun_name(tun_name).await?;
            }
        }
        if let Some(address) = desired {
            // 同步注册 IP，并快速注册到所有已连接服务端（连接不断、无
            // 周期性重注册，服务端映射靠这条通告收敛）
            self.ip_update.announce_ip(address.ip).await;
        }
        Ok(())
    }

    /// 桌面平台专用：重启虚拟网卡任务。先停止当前任务，再按快照参数重建
    /// 虚拟网卡并启动新任务，最后把快照的虚拟 IP/网段与完整入站路由应用
    /// 到新设备。快照未携带虚拟 IP 时沿用当前注册地址。mtu/tun_name 在
    /// 重启动作前先提交到实例配置（配置即新值）。
    ///
    /// 应用顺序：**最后调用**——当 [`NetworkManager::needs_device_restart`]
    /// 为真时使用；其内部会按快照重新应用虚拟地址与路由，覆盖
    /// apply_network_change 已应用的结果。
    ///
    /// Android/iOS/tvOS 不提供本方法：移动平台使用
    /// [`NetworkManager::apply_mobile_change_fd`] 应用变更（必要时重建
    /// fd 型虚拟网卡）。
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub async fn restart_device(&mut self, change: &RuntimeChange) -> anyhow::Result<()> {
        let config = self.restart_device_config(change)?;
        self.restart_device_with(change, config).await
    }

    /// 桌面 unix 专用变体：携带宿主新建的 TUN fd 时直接以该 fd 构建新
    /// 虚拟网卡，不经过系统设备创建流程。
    #[cfg(all(
        unix,
        not(any(target_os = "android", target_os = "ios", target_os = "tvos"))
    ))]
    pub async fn restart_device_fd(
        &mut self,
        change: &RuntimeChange,
        tun_fd: Option<std::os::fd::OwnedFd>,
    ) -> anyhow::Result<()> {
        let mut config = self.restart_device_config(change)?;
        if let Some(tun_fd) = tun_fd {
            config = config.set_tun_fd(tun_fd);
        }
        self.restart_device_with(change, config).await
    }

    /// 依据快照与实例配置构建重启用的设备配置（模式、MTU、TAP MAC、名称）。
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    fn restart_device_config(&self, change: &RuntimeChange) -> anyhow::Result<DeviceConfig> {
        let (desired, _) = self.runtime_address(change.config.ip);
        let address = desired.or(self.app_state.network.get());
        let mut config = DeviceConfig::default()
            .set_device_mode(self.config.device_mode)
            .set_mtu(change.config.mtu.or(self.config.mtu).unwrap_or(DEFAULT_MTU));
        if self.config.device_mode == DeviceMode::Tap {
            let ip = address
                .map(|network| network.ip)
                .context("网络尚未注册，无法确定 TAP 网卡 MAC")?;
            config = config.set_mac_addr(crate::ethernet::mac_from_ip(ip).octets());
        }
        if let Some(tun_name) = change.config.tun_name.clone() {
            config = config.set_tun_name(tun_name);
        }
        // 重建网卡同样按当前生效配置应用隧道 DNS（启用路由策略模式时交由 RouteController 统一托管）。
        if change.config.route_policy.is_none() {
            config = config.set_dns(change.config.dns.clone());
        }
        Ok(config)
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    async fn restart_device_with(
        &mut self,
        change: &RuntimeChange,
        config: DeviceConfig,
    ) -> anyhow::Result<()> {
        if !self.device_mode().has_device() {
            bail!("当前为无虚拟网卡模式，没有可重启的虚拟网卡任务");
        }
        if self.tun_receiver.is_some() || self.enhanced_outbound.is_some() {
            bail!("虚拟网卡尚未启动");
        }
        let (desired, _) = self.runtime_address(change.config.ip);
        let address = desired.or(self.app_state.network.get());
        // 先把设备字段提交到实例配置（配置即新值），再关闭当前虚拟网卡
        // 任务并启动新任务，随后把地址与路由应用到新设备；动作失败不回滚
        self.config.mtu = change.config.mtu;
        self.config.tun_name = change.config.tun_name.clone();
        self.device_io_manager.restart_task(config).await?;
        if let Some(address) = &address {
            self.device_io_manager
                .set_network(address.ip, address.prefix_len)
                .await?;
        }
        #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
        self.apply_network_change(change).await?;
        Ok(())
    }

    /// 全平台通用：应用服务端地址变更。
    ///
    /// 先把快照中的服务端地址列表提交到实例配置（配置即新值），再执行
    /// 连接增删动作：快照与当前连接对比分为删除、新增、未变三类——已
    /// 删除地址的连接任务先停止并从出站/RPC 登记中摘除；新增地址创建
    /// 新的连接任务（进入常规注册重连流程）；未变地址保持原 server_id
    /// 与连接完全不动。最后统一刷新服务端信息集合与出站表。动作失败
    /// 不回滚，错误上抛由调用方记录。
    ///
    /// 应用顺序：建议在 [`NetworkManager::apply_policy_change`] **之后**
    /// 调用（新建连接读取已提交实例配置中的注册宣告字段）；与网络变更
    /// （apply_network_change）和设备重启相互独立。
    pub async fn apply_server_change(&mut self, change: &RuntimeChange) -> anyhow::Result<()> {
        let new_addresses = change.config.server_addr.clone();
        if new_addresses == self.config.server_addr {
            return Ok(());
        }
        if self.server_task_group.is_stopped() {
            bail!("服务端连接任务已停止，无法应用地址变更");
        }
        self.config.server_addr = new_addresses.clone();
        // 阶段一（持锁、无 await）：差分出删除与新增，摘除删除项的登记，
        // 并为新增地址预先构建连接构件
        let (removals, created) = {
            let mut links = self.server_links.lock();
            let removals = links.registry.plan_removals(&new_addresses);
            let added: Vec<ProtocolAddress> = new_addresses
                .iter()
                .filter(|address| !links.registry.is_known(address))
                .cloned()
                .collect();
            let created: Vec<(u32, ProtocolAddress, NewServerLink)> = added
                .into_iter()
                .map(|address| {
                    let server_id = links.registry.next_id();
                    // 单地址配置，让 to_connect_config 以该地址构建连接参数
                    let mut connect_config = (*self.config).clone();
                    connect_config.server_addr = vec![address.clone()];
                    let link = create_server_manager(
                        server_id,
                        &connect_config,
                        links.default_interface.clone(),
                        links.identity.clone(),
                        links.client_instance_id.clone(),
                        links.network.clone(),
                        self.runtime_policy.clone(),
                    );
                    (server_id, address, link)
                })
                .collect();
            (removals, created)
        };
        // 阶段二（无锁）：停止已删除地址的连接任务
        for (server_id, address, task) in removals {
            if let Some(task) = task {
                task.stop().await;
            }
            log::info!("已停止服务端连接任务: {server_id} {address}");
        }
        // 阶段三（持锁、无 await）：启动新增连接任务并登记，统一发布
        let mut links = self.server_links.lock();
        for (server_id, address, link) in created {
            let NewServerLink {
                manager,
                sender,
                notifier,
                subscription_verified,
            } = link;
            let task = manager.data_handle_task(
                &self.server_task_group,
                self.server_handler_config(&links),
                false,
            );
            links.registry.add(
                server_id,
                address.clone(),
                sender,
                notifier,
                subscription_verified,
                task,
            );
            log::info!("已为新增服务端创建连接任务: {server_id} {address}");
        }
        self.app_state
            .server_info_collection
            .update_server(links.registry.id_address_pairs());
        self.server_rpc
            .update_server_links(links.registry.publish());
        Ok(())
    }

    /// 组装服务端数据任务的处理配置，内容与初始注册时一致。
    fn server_handler_config(&self, links: &ServerLinks) -> Box<InboundHandlerConfig> {
        Box::new(InboundHandlerConfig {
            network_route: NetworkRoute::new(
                self.app_state.network.clone(),
                self.app_state.subnet_route.clone(),
            ),
            server_info: self.app_state.server_info_collection.clone(),
            nat_info: self.app_state.nat_info.clone(),
            peer_map: self.app_state.peer_map.clone(),
            punch_backoff: self.app_state.punch_backoff.clone(),
            puncher: links.puncher.clone(),
            packet_crypto: links.packet_crypto.clone(),
            enhanced_inbound: links.enhanced_inbound.clone(),
            #[cfg(feature = "fec")]
            fec_decoder: links.fec_decoder.clone(),
            policy: links.policy.clone(),
            basic_outbound: links.basic_outbound.clone(),
            app_state: self.app_state.clone(),
        })
    }

    /// Android/iOS/tvOS 专用：应用一次完整运行期快照，额外携带宿主新建
    /// 的 TUN fd。移动平台没有 restart_device，本方法同时承担变更应用与
    /// fd 型虚拟网卡重建。
    ///
    /// 设备模式：携带 fd 时以快照参数整体重建 fd 型虚拟网卡（地址/MTU 以
    /// 快照为准，快照未携带则沿用当前值）：Android 走
    /// replace_android_virtual_device（同步注册地址，IP 变化时发送
    /// fast_reg）；iOS/tvOS 经 restart_task 重建后设置地址。未携带 fd 时
    /// 网卡相关变更无法应用（返回错误，调用方据此让宿主重建接口后重试），
    /// 仅提交与网卡无关的快照；无设备模式只做地址登记。执行顺序：先提交
    /// 路由快照、`ip`/`input`、共享地址与设备字段（`mtu`、`tun_name`，
    /// 配置即新值），再执行 fd 重建动作；动作失败不回滚，错误上抛由
    /// 调用方记录。
    ///
    /// 应用顺序：与 apply_policy_change / apply_server_change 无依赖；
    /// 是否需要新 fd 由 [`NetworkManager::needs_vpn_rebuild`] 判断。
    #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
    pub async fn apply_mobile_change_fd(
        &mut self,
        change: &RuntimeChange,
        tun_fd: Option<std::os::fd::OwnedFd>,
    ) -> anyhow::Result<()> {
        let (desired, address) = self.runtime_address(change.config.ip);
        if !self.device_mode().has_device() {
            // 无虚拟网卡：先提交配置（地址登记与快照），再执行通告动作
            // （策略/服务器变更已由调用方应用）
            if let Some(address) = address {
                self.app_state.network.set(address);
            }
            self.commit_runtime_snapshot(change);
            if let Some(address) = address {
                // 地址变化同样要通告：服务端映射不依赖本机网卡存在
                self.ip_update.announce_ip(address.ip).await;
            }
            return Ok(());
        }
        let Some(tun_fd) = tun_fd else {
            // 设备模式：VpnService 接口的地址/MTU/路由在 establish 时确定，
            // 网卡相关变更必须由宿主整体重建；没有新 fd 时仅允许与网卡无关的
            // 变更（已由调用方先行应用），这里只提交快照
            if self.needs_vpn_rebuild(change) {
                bail!("虚拟 IP/网段/MTU/路由/网卡名变更需要传入新的 TUN fd 以重建 VPN 接口");
            }
            self.commit_runtime_snapshot(change);
            return Ok(());
        };
        // 设备模式 + 新 fd：先提交配置（共享地址、路由快照与设备字段，
        // 配置即新值），再执行 fd 重建动作；动作失败不回滚
        let mut network = desired
            .or(self.app_state.network.get())
            .context("网络尚未注册，无法重建虚拟网卡")?;
        // 网关是注册时确定的虚拟网络属性，不随快照重算，沿用当前注册值
        network.gateway = self.app_state.network.get().and_then(|value| value.gateway);
        let mtu = change.config.mtu.or(self.config.mtu).unwrap_or(DEFAULT_MTU);
        let (ip, prefix_len) = (network.ip, network.prefix_len);
        let ip_changed = self
            .app_state
            .network
            .get()
            .map(|current| current.ip != network.ip)
            .unwrap_or(true);
        // 写入共享网络地址（重注册据此声称同一 IP）
        self.app_state.network.set(network);
        self.commit_runtime_snapshot(change);
        self.config.mtu = change.config.mtu;
        self.config.tun_name = change.config.tun_name.clone();
        #[cfg(target_os = "android")]
        {
            self.device_io_manager
                .replace_task_fd(tun_fd, ip, prefix_len, mtu)
                .await?;
        }
        #[cfg(any(target_os = "ios", target_os = "tvos"))]
        {
            let mut config = DeviceConfig::default()
                .set_device_mode(self.config.device_mode)
                .set_mtu(mtu)
                .set_tun_fd(tun_fd);
            if let Some(tun_name) = change.config.tun_name.clone() {
                config = config.set_tun_name(tun_name);
            }
            self.device_io_manager.restart_task(config).await?;
            self.device_io_manager.set_network(ip, prefix_len).await?;
        }
        // IP 实际变化时向所有已连接服务端发送快速注册
        if ip_changed {
            self.ip_update.announce_ip(ip).await;
        }
        Ok(())
    }

    /// 移动平台：快照是否包含需要宿主重建 VPN 接口的变更。VpnService 的
    /// 地址/MTU/路由在 establish 时确定，虚拟 IP/网段、MTU、路由、网卡名
    /// 任何一项变化都需要新接口（即调用方需要传入新的 TUN fd）。
    ///
    /// 无设备模式（device_mode=no）没有 VPN 接口可重建，网卡类变更随
    /// 快照直接提交，恒为 false。
    #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
    pub fn needs_vpn_rebuild(&self, change: &RuntimeChange) -> bool {
        if !self.device_mode().has_device() {
            return false;
        }
        let (_, address) = self.runtime_address(change.config.ip);
        address.is_some()
            || change.config.mtu.unwrap_or(DEFAULT_MTU) != self.config.mtu.unwrap_or(DEFAULT_MTU)
            || change.config.tun_name != self.config.tun_name
            || change.config.dns != self.config.dns
            || normalized_routes(self.app_state.subnet_route.applied_routes())
                != normalized_routes(change.routes.clone())
    }

    /// 依据快照中的虚拟 IP 推导目标网络地址，并返回“仅在实际变化时保留”
    /// 的地址值。变化判断只看 ip 与前缀长度；虚拟网关是注册时确定的虚拟
    /// 网络属性，不参与网卡变更判断，也不随快照重算（沿用注册值）。
    fn runtime_address(
        &self,
        ip: Option<crate::context::config::VirtualIp>,
    ) -> (Option<NetworkAddr>, Option<NetworkAddr>) {
        let previous = self.app_state.network.get();
        let desired = ip.map(|ip| {
            let net = ip.network();
            NetworkAddr {
                ip: ip.ip(),
                gateway: None,
                prefix_len: ip.prefix_len(),
                broadcast: net.broadcast(),
            }
        });
        let changed = match (&desired, previous) {
            (Some(desired), Some(previous)) => {
                desired.ip != previous.ip || desired.prefix_len != previous.prefix_len
            }
            (Some(_), None) => true,
            (None, _) => false,
        };
        let address = desired.filter(|_| changed);
        (desired, address)
    }

    /// 提交路由与 DNS 快照，供桌面和移动平台共用，并返回同步收敛后的完整路由集合。
    fn commit_runtime_snapshot(&mut self, change: &RuntimeChange) -> Vec<crate::nat::NetInput> {
        let input_changed = change.config.input != self.config.input;
        if change.config.ip != self.config.ip || input_changed {
            self.config.ip = change.config.ip;
            self.config.input = change.config.input.clone();
            self.app_state
                .subnet_route
                .set_route_table(change.config.input.clone());
        }
        let routes_dirty = std::mem::take(&mut self.routes_dirty_from_policy);
        let effective_routes = if input_changed || routes_dirty {
            self.app_state.subnet_route.all_route()
        } else {
            change.routes.clone()
        };
        self.app_state
            .subnet_route
            .apply_routes(effective_routes.clone());
        self.config.dns = change.config.dns.clone();
        self.config.route_policy = change.config.route_policy;
        self.config.domestic_dns = change.config.domestic_dns.clone();
        self.config.overseas_dns = change.config.overseas_dns.clone();
        self.config.dns_listen = change.config.dns_listen;
        self.config.lan_policies = change.config.lan_policies.clone();
        self.config.lan_proxy_ifaces = change.config.lan_proxy_ifaces.clone();
        self.config.direct_domains = change.config.direct_domains.clone();
        self.config.overseas_domains = change.config.overseas_domains.clone();
        self.config.direct_route = change.config.direct_route.clone();
        self.config.geoip_url = change.config.geoip_url.clone();
        self.config.geoip_update_interval_hours = change.config.geoip_update_interval_hours;
        effective_routes
    }

    pub(crate) fn publish_runtime_config(&self) {
        self.app_state.set_config(self.config.clone());
    }
}

/// 便于集合比较的路由规范化（排序去重；仅用于比较，不代表应用顺序）。
fn normalized_routes(mut routes: Vec<crate::nat::NetInput>) -> Vec<crate::nat::NetInput> {
    routes.sort_by_key(|route| {
        (
            u32::from(route.net.network()),
            route.net.prefix_len(),
            u32::from(route.target_ip),
        )
    });
    routes.dedup();
    routes
}

/// 服务端地址差分：可通过 apply_server_change 热应用（增删连接）。
fn server_fields_differ(current: &Config, target: &Config) -> bool {
    current.server_addr != target.server_addr
}

/// 策略类字段差分（不含 lan_policies）。
fn non_lan_policy_fields_differ(current: &Config, target: &Config) -> bool {
    current.turn != target.turn
        || current.punch_model != target.punch_model
        || current.p2p_transports != target.p2p_transports
        || current.p2p_connection_modes != target.p2p_connection_modes
        || current.peer_address != target.peer_address
        || current.compress != target.compress
        || current.rtx != target.rtx
        || current.fec != target.fec
        || current.no_punch != target.no_punch
        || current.allow_client_relay != target.allow_client_relay
        || current.client_relay_allow != target.client_relay_allow
        || current.no_nat != target.no_nat
        || current.no_broadcast != target.no_broadcast
        || current.auto_sync_subnet != target.auto_sync_subnet
        || current.allow_port_mapping != target.allow_port_mapping
        || current.allow_reverse_proxy != target.allow_reverse_proxy
        || current.udp_stun != target.udp_stun
        || current.tcp_stun != target.tcp_stun
}

/// 策略类字段差分：可通过 apply_policy_change 热应用的字段集合。
fn policy_fields_differ(current: &Config, target: &Config) -> bool {
    current.lan_policies != target.lan_policies || non_lan_policy_fields_differ(current, target)
}

/// 列出必须重建 NetworkManager（重连）才能完整生效的变更字段名。
fn instance_rebuild_fields(current: &Config, target: &Config) -> Vec<String> {
    let mut fields = Vec::new();
    if current.password != target.password {
        fields.push("password".to_string());
    }
    if current.cert_mode != target.cert_mode {
        fields.push("cert_mode".to_string());
    }
    if current.effective_ws_host() != target.effective_ws_host() {
        fields.push("ws_host".to_string());
    }
    if current.network_code != target.network_code {
        fields.push("network_code".to_string());
    }
    if current.device_id != target.device_id {
        fields.push("device_id".to_string());
    }
    if current.device_name != target.device_name {
        fields.push("device_name".to_string());
    }
    if current.managed != target.managed {
        fields.push("subscription".to_string());
    }
    if current.outbound_interface != target.outbound_interface {
        fields.push("outbound_interface".to_string());
    }
    if current.tunnel_addr != target.tunnel_addr {
        fields.push("tunnel_addr".to_string());
    }
    if current.tunnel_port != target.tunnel_port {
        fields.push("tunnel_port".to_string());
    }
    if current.device_mode != target.device_mode {
        fields.push("device_mode".to_string());
    }
    if current.port_mapping != target.port_mapping {
        fields.push("port_mapping".to_string());
    }
    if current.subnet_mapping != target.subnet_mapping {
        fields.push("subnet_mapping".to_string());
    }
    if current.output != target.output {
        fields.push("output".to_string());
    }
    if current.event_script != target.event_script {
        fields.push("event_script".to_string());
    }
    if current.allow_ikev2 != target.allow_ikev2 {
        fields.push("allow_ikev2".to_string());
    }
    if current.allow_wireguard != target.allow_wireguard {
        fields.push("allow_wireguard".to_string());
    }
    fields
}

/// 重建实例字段差分：没有运行期完整热应用路径、必须重建 NetworkManager 的字段集合。
fn instance_rebuild_fields_differ(current: &Config, target: &Config) -> bool {
    !instance_rebuild_fields(current, target).is_empty()
}

/// 判断是否需要重启虚拟网卡任务（按平台热更新能力区分）。
fn needs_device_restart_configs(current: &Config, target: &Config, has_device: bool) -> bool {
    if !has_device {
        return false;
    }
    #[cfg(any(windows, target_os = "linux", target_os = "freebsd"))]
    {
        target.tun_name.is_none() && current.tun_name.is_some()
    }
    #[cfg(all(
        not(any(windows, target_os = "linux", target_os = "freebsd")),
        not(any(target_os = "android", target_os = "ios", target_os = "tvos"))
    ))]
    {
        current.tun_name != target.tun_name
    }
    #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
    {
        device_restart_fields_differ(current, target)
            || current.ip != target.ip
            || current.input != target.input
    }
}

/// 设备重建字段差分：重启虚拟网卡任务（或宿主重建 fd 接口）才能生效的
/// 字段集合。桌面平台的 MTU 已支持热更新，不参与本差分；该函数目前仅
/// 移动平台调用。
#[cfg_attr(
    not(any(target_os = "android", target_os = "ios", target_os = "tvos")),
    allow(dead_code)
)]
fn device_restart_fields_differ(current: &Config, target: &Config) -> bool {
    current.mtu != target.mtu
        || current.tun_name != target.tun_name
        || current.dns != target.dns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn committed_dns_snapshot_does_not_require_another_device_rebuild() {
        let owner = crate::utils::task_control::TaskGroupManager::new();
        let (group, _guard) = owner.create_task().unwrap();
        let (routes, _receiver) = tokio::sync::watch::channel(Vec::new());
        let mut manager = NetworkManager::create_network(
            Box::new(Config {
                network_code: "dns-snapshot-test".to_string(),
                device_id: "dns-snapshot-device".to_string(),
                device_mode: crate::context::config::DeviceMode::Tun,
                ip: Some("10.26.0.2/24".parse().unwrap()),
                ..Config::default()
            }),
            group,
            std::sync::Arc::new(crate::log_manager::InstanceLog::new("dns-snapshot-test")),
            routes,
        )
        .await
        .unwrap();
        let mut change = RuntimeChange {
            config: (*manager.config).clone(),
            routes: Vec::new(),
        };
        change.config.dns = vec!["10.26.0.3".parse().unwrap()];
        assert!(device_restart_fields_differ(
            &manager.config,
            &change.config
        ));
        manager.commit_runtime_snapshot(&change);
        assert!(!device_restart_fields_differ(
            &manager.config,
            &change.config
        ));
        assert_eq!(manager.config.dns, change.config.dns);
        manager.stop().await;
    }

    #[tokio::test]
    async fn smart_source_hot_updates_replace_the_selected_gateway() {
        let owner = crate::utils::task_control::TaskGroupManager::new();
        let (group, _guard) = owner.create_task().unwrap();
        let (routes, _receiver) = tokio::sync::watch::channel(Vec::new());
        let mut manager = NetworkManager::create_network(
            Box::new(Config {
                network_code: "source-gateway-switch".into(),
                device_id: "source-gateway-switch".into(),
                device_mode: crate::context::config::DeviceMode::No,
                ip: Some("192.168.226.126/24".parse().unwrap()),
                ..Config::default()
            }),
            group,
            std::sync::Arc::new(crate::log_manager::InstanceLog::new("source-gateway-switch")),
            routes,
        )
        .await
        .unwrap();
        let source = "192.168.126.221".parse().unwrap();
        let policy = manager.runtime_policy.clone();
        for last_octet in [21, 22, 23, 21, 23, 22] {
            let gateway = std::net::Ipv4Addr::new(192, 168, 226, last_octet);
            let mut config = (*manager.config).clone();
            config.lan_policies = vec![format!("{source} smart {gateway}")];
            let change = RuntimeChange { config, routes: Vec::new() };
            assert!(manager.needs_policy_change(&change));
            assert!(manager.apply_policy_change(&change));
            manager.apply_network_change(&change).await.unwrap();
            assert_eq!(policy.load().lan_policies.lookup(source).unwrap().gateway, Some(gateway));
            assert!(!manager.needs_policy_change(&change));
        }
        manager.stop().await;
    }

    #[test]
    fn policy_field_changes_are_detected() {
        let current = Config::default();
        assert!(!policy_fields_differ(&current, &current));
        let mut target = current.clone();
        target
            .lan_policies
            .push("192.168.1.0/24 smart 10.26.0.2".into());
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.no_punch = true;
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.allow_client_relay = Some(false);
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.client_relay_allow = vec!["10.26.1.0/24,10.26.2.0/24,both".parse().unwrap()];
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.compress = true;
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.udp_stun = vec!["stun:127.0.0.1:3478".to_string()];
        assert!(policy_fields_differ(&current, &target));

        let mut target = current.clone();
        target.turn = vec!["10.26.0.0/24,10.26.0.1".parse().unwrap()];
        assert!(policy_fields_differ(&current, &target));
    }

    #[test]
    fn rebuild_field_changes_are_detected() {
        let current = Config::default();
        assert!(!instance_rebuild_fields_differ(&current, &current));

        let mut target = current.clone();
        target.password = Some("changed".to_string());
        assert!(instance_rebuild_fields_differ(&current, &target));

        let mut target = current.clone();
        target.outbound_interface = Some("eth1".to_string());
        assert!(instance_rebuild_fields_differ(&current, &target));

        let mut target = current.clone();
        target.tunnel_addr = vec!["127.0.0.1:9999".parse().unwrap()];
        assert!(instance_rebuild_fields_differ(&current, &target));

        let mut target = current.clone();
        target.managed = Some(crate::context::config::ManagedRegistration::new(
            vec![1; 32],
            "network".to_string(),
            "device".to_string(),
            vec![2; 32],
            0,
        ));
        assert!(instance_rebuild_fields_differ(&current, &target));
    }

    #[test]
    fn device_restart_field_changes_are_detected() {
        let current = Config::default();
        assert!(!device_restart_fields_differ(&current, &current));

        let mut target = current.clone();
        target.mtu = Some(1400);
        assert!(device_restart_fields_differ(&current, &target));

        let mut target = current.clone();
        target.tun_name = Some("vnt1".to_string());
        assert!(device_restart_fields_differ(&current, &target));

        // policy 维度的变化不触发设备重启
        let mut target = current.clone();
        target.no_punch = true;
        assert!(!device_restart_fields_differ(&current, &target));
    }

    #[test]
    fn reload_plan_classifies_hot_vs_reconnect_fields() {
        let base = Config {
            network_code: "net".into(),
            device_id: "dev".into(),
            ip: Some("10.26.0.2/24".parse().unwrap()),
            ..Config::default()
        };

        // 路由与定向策略变更走无感热更新
        let mut route_target = base.clone();
        route_target
            .input
            .push("192.168.10.0/24,10.26.0.3".parse().unwrap());
        route_target
            .lan_policies
            .push("192.168.1.0/24 smart 10.26.0.3".into());
        let plan = inspect_reload_configs(&base, &route_target, true, None);
        assert_eq!(plan.impact, ReloadImpact::Hot);
        assert!(plan.reconnect_fields.is_empty());
        assert!(plan.changed_categories.contains(&"routes".to_string()));

        // 运行期手动切换过策略模式，即使配置文本相同也会识别出路由差异
        let plan = inspect_reload_configs(
            &base,
            &base,
            true,
            Some(crate::dns_router::RoutePolicyMode::Lan),
        );
        assert_eq!(plan.impact, ReloadImpact::Hot);
        assert!(plan.changed_categories.contains(&"routes".to_string()));

        // allow_ikev2 / allow_wireguard / password 变更归入重建连接并列出字段名
        let mut reconnect_target = base.clone();
        reconnect_target.allow_ikev2 = true;
        reconnect_target.password = Some("secret".into());
        let plan = inspect_reload_configs(&base, &reconnect_target, true, None);
        assert_eq!(plan.impact, ReloadImpact::Reconnect);
        assert!(plan.reconnect_fields.contains(&"allow_ikev2".to_string()));
        assert!(plan.reconnect_fields.contains(&"password".to_string()));
    }

    #[tokio::test]
    async fn input_route_hot_reload_commits_synchronously_in_one_pass() {
        let owner = crate::utils::task_control::TaskGroupManager::new();
        let (group, _guard) = owner.create_task().unwrap();
        let (routes, _receiver) = tokio::sync::watch::channel(Vec::new());
        let mut manager = NetworkManager::create_network(
            Box::new(Config {
                network_code: "sync-input-reload".into(),
                device_id: "sync-input-reload".into(),
                device_mode: crate::context::config::DeviceMode::No,
                ip: Some("10.26.0.2/24".parse().unwrap()),
                tunnel_addr: vec!["127.0.0.1:0".parse().unwrap()],
                no_punch: true,
                ..Config::default()
            }),
            group,
            std::sync::Arc::new(crate::log_manager::InstanceLog::new("sync-input-reload")),
            routes,
        )
        .await
        .unwrap();

        let new_route: crate::nat::NetInput = "192.168.50.0/24,10.26.0.10".parse().unwrap();
        let mut next = (*manager.config).clone();
        next.input.push(new_route.clone());
        // 模拟调用方传入变更前的旧 routes 快照
        let change = RuntimeChange {
            config: next,
            routes: Vec::new(),
        };
        manager.apply_network_change(&change).await.unwrap();
        // 必须一步同步生效，不等第二次异步事件
        assert_eq!(manager.app_state.subnet_route.applied_routes(), vec![new_route]);
        assert_eq!(
            manager
                .app_state
                .subnet_route
                .route(&"192.168.50.1".parse().unwrap()),
            Some("10.26.0.10".parse().unwrap())
        );
        manager.stop().await;
    }

    #[tokio::test]
    async fn disabling_auto_sync_subnet_clears_learned_routes() {
        let owner = crate::utils::task_control::TaskGroupManager::new();
        let (group, _guard) = owner.create_task().unwrap();
        let (routes, _receiver) = tokio::sync::watch::channel(Vec::new());
        let mut manager = NetworkManager::create_network(
            Box::new(Config {
                network_code: "auto-sync-off-reload".into(),
                device_id: "auto-sync-off-reload".into(),
                device_mode: crate::context::config::DeviceMode::No,
                ip: Some("10.26.0.2/24".parse().unwrap()),
                tunnel_addr: vec!["127.0.0.1:0".parse().unwrap()],
                no_punch: true,
                auto_sync_subnet: true,
                ..Config::default()
            }),
            group,
            std::sync::Arc::new(crate::log_manager::InstanceLog::new("auto-sync-off-reload")),
            routes,
        )
        .await
        .unwrap();

        let learned: crate::nat::NetInput = "172.16.8.0/24,10.26.0.9".parse().unwrap();
        manager
            .app_state
            .subnet_route
            .set_automatic_routes(vec![learned.clone()]);
        manager
            .app_state
            .subnet_route
            .apply_routes(vec![learned.clone()]);
        assert_eq!(
            manager.app_state.subnet_route.applied_routes(),
            vec![learned.clone()]
        );

        let mut next = (*manager.config).clone();
        next.auto_sync_subnet = false;
        let change = RuntimeChange {
            config: next,
            routes: vec![learned],
        };
        assert!(manager.apply_policy_change(&change));
        assert!(manager.needs_network_change(&change));
        manager.apply_network_change(&change).await.unwrap();
        assert!(manager.app_state.subnet_route.applied_routes().is_empty());
        assert!(manager.app_state.subnet_route.automatic_routes().is_empty());
        manager.stop().await;
    }
}
