use crate::context::config::Config;
use crate::context::{
    AppState, NetworkAddr, PacketLossInfo, ServerNodeInfo, TrafficInfo, TunnelListenAddr,
};
use crate::core::route_controller::RouteControlStatus;
use crate::geoip::GeoIpStatus;
use crate::nat::NetInput;
use crate::protocol::control_message::{
    ClientSimpleInfo, SubscriptionConfigAck, SubscriptionConfigEnvelope,
};
use crate::tunnel_core::outbound::BasicOutbound;
use crate::tunnel_core::p2p::route_table::Route;
use crate::tunnel_core::server::rpc::ServerRPC;
use anyhow::Context;
use ipnet::{IpNet, Ipv4Net};
use rustp2p_core::nat::NatInfo;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Weak;

fn display_order(mut routes: Vec<Route>, selected: Option<Route>) -> Vec<(Route, bool)> {
    // Match the full key, including the local socket. RTT and loss change on every probe.
    let active = selected.map(|r| r.route_key());
    routes.sort_by_cached_key(|r| {
        (
            Some(r.route_key()) != active,
            std::cmp::Reverse(r.score()),
            r.route_key().to_string(),
        )
    });
    routes
        .into_iter()
        .map(|r| (r, Some(r.route_key()) == active))
        .collect()
}

#[derive(Clone, Debug)]
pub struct ApiNodeInfo {
    pub ip: Ipv4Addr,
    pub name: String,
    pub version: String,
    pub advertised_subnets: Vec<Ipv4Net>,
}

#[derive(Clone)]
pub struct VntApi {
    app_state: AppState,
    server_rpc: ServerRPC,
    outbound: Weak<BasicOutbound>,
}

impl VntApi {
    pub(crate) fn new(
        app_state: AppState,
        server_rpc: ServerRPC,
        outbound: Weak<BasicOutbound>,
    ) -> Self {
        Self {
            app_state,
            server_rpc,
            outbound,
        }
    }

    pub fn server_rpc(&self) -> &ServerRPC {
        &self.server_rpc
    }
    /// Refresh Android transport candidates without replacing the VPN session.
    #[cfg(target_os = "android")]
    pub fn notify_underlay_changed(&self, invalidate_paths: bool, wifi_ipv4: Vec<ipnet::Ipv4Net>) {
        let state = &self.app_state;
        if invalidate_paths {
            state.nat_info.clear();
            let direct_keys: std::collections::HashSet<_> = state
                .route_table
                .route_table()
                .into_iter()
                .flat_map(|(_, routes)| routes)
                .filter(|route| route.is_direct())
                .map(|route| route.route_key())
                .collect();
            for key in direct_keys {
                crate::tunnel_core::p2p::inbound::cleanup_tunnel_routes(
                    &state.route_table,
                    &state.node_info_map,
                    &state.packet_loss_stats,
                    &key,
                );
            }
        }
        let ipv4_udp_port = state
            .p2p_listen_addrs()
            .into_iter()
            .find(|listener| listener.protocol == "UDP" && listener.addr.is_ipv4())
            .map(|listener| listener.addr.port());
        let overlay = state.network.network();
        state.nat_info.record_punch_event(format_args!(
            "underlay invalidate={invalidate_paths} wifi={wifi_ipv4:?} overlay={overlay:?} IPv4 UDP port={ipv4_udp_port:?}"
        ));
        state.nat_info.set_wifi_ipv4(
            wifi_ipv4
                .into_iter()
                .filter(|candidate| !overlay.is_some_and(|net| net.contains(&candidate.addr())))
                .collect(),
            ipv4_udp_port,
        );
        state.punch_backoff.ipv6_candidate_ready(None);
        state.nat_info.underlay_changed();
        let candidates = state
            .get_nat_info()
            .map(|info| info.local_ipv4_addrs())
            .unwrap_or_default();
        state.nat_info.record_punch_event(format_args!("local LAN candidates={candidates:?}"));
    }

    /// 获取启动配置
    pub fn get_config(&self) -> Option<Box<Config>> {
        self.app_state.get_config()
    }
    /// 获取所有客户端ip
    pub fn client_ips(&self) -> Vec<ClientSimpleInfo> {
        self.app_state.client_ips()
    }
    /// 判断目标IP是否直连
    pub fn is_direct(&self, ip: &Ipv4Addr) -> bool {
        self.app_state.route_table.p2p_num(ip) > 0
    }
    /// Current local unicast selection. A server path has no selected P2P row.
    pub fn selected_route(&self, ip: &Ipv4Addr) -> Option<Route> {
        self.outbound
            .upgrade()?
            .selected_route(self.app_state.network.get()?, *ip)
    }

    pub fn displayed_routes(&self) -> Vec<(Ipv4Addr, Vec<(Route, bool)>)> {
        self.route_table()
            .into_iter()
            .map(|(ip, routes)| (ip, display_order(routes, self.selected_route(&ip))))
            .collect()
    }

    /// 查找路由
    pub fn find_route(&self, ip: &Ipv4Addr) -> Option<Route> {
        self.app_state.route_table.get_route_by_id(ip).ok()
    }
    /// Virtual IP of the immediate peer forwarding this non-direct route.
    pub fn relay_next_hop(&self, route: &Route) -> Option<Ipv4Addr> {
        if route.metric() == 1 {
            return None;
        }
        self.app_state.route_table.route_owner(&route.route_key())
    }
    pub fn get_rtt(&self, ip: &Ipv4Addr) -> Option<u32> {
        if let Some(route) = self.find_route(ip) {
            Some(route.rtt())
        } else {
            self.server_node_rtt(ip).map(|v| v * 2)
        }
    }
    /// 获取所有路由
    pub fn route_table(&self) -> Vec<(Ipv4Addr, Vec<Route>)> {
        self.app_state.route_table.route_table()
    }
    /// Returns identities learned from direct handshakes and Gossip
    /// announcements. Entries disappear with their last route.
    pub fn gossip_node_list(&self) -> Vec<ApiNodeInfo> {
        self.app_state
            .node_info_map
            .list()
            .into_iter()
            .map(|node| ApiNodeInfo {
                ip: node.ip,
                name: node.name,
                version: node.version,
                advertised_subnets: node.advertised_subnets,
            })
            .collect()
    }
    /// 获取服务器自动同步得到的子网路由
    pub fn automatic_subnet_routes(&self) -> Vec<NetInput> {
        self.app_state.subnet_route.automatic_routes()
    }
    /// 获取当前系统分流路由、隧道 DNS 与 GeoIP 数据库状态
    pub fn route_control_status(&self) -> RouteControlStatus {
        self.app_state
            .route_controller
            .lock()
            .as_ref()
            .map(|controller| controller.status())
            .unwrap_or_default()
    }
    /// 获取当前运行期生效的一键路由策略模式（可能被运行期快捷切换覆盖）
    pub fn runtime_policy_mode(&self) -> Option<crate::dns_router::RoutePolicyMode> {
        self.app_state
            .route_controller
            .lock()
            .as_ref()
            .and_then(|controller| controller.current_policy_mode())
    }
    /// 运行期一键开启或关闭系统外部路由与隧道 DNS（不断开组网）
    pub async fn set_routes_enabled(&self, enabled: bool) -> anyhow::Result<RouteControlStatus> {
        let controller = self
            .app_state
            .route_controller
            .lock()
            .clone()
            .context("route controller is unavailable")?;
        Ok(controller.set_enabled(enabled).await)
    }
    /// 运行期一键切换路由策略模式：`direct`（默认直连）、`smart`（智能分流）、`full`（全隧道）、`lan`（仅内网组网）
    pub async fn set_route_policy_mode(
        &self,
        mode: crate::dns_router::RoutePolicyMode,
    ) -> anyhow::Result<RouteControlStatus> {
        let controller = self
            .app_state
            .route_controller
            .lock()
            .clone()
            .context("route controller is unavailable")?;
        Ok(controller.set_policy_mode(mode).await)
    }
    /// 关闭并清理当前及残留的 VNT 系统路由与隧道 DNS
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub async fn clean_system_routes(&self) -> anyhow::Result<crate::CleanupReport> {
        let controller = self
            .app_state
            .route_controller
            .lock()
            .clone()
            .context("route controller is unavailable")?;
        controller.clean().await
    }
    /// 手动触发一次 `geoip:cn` 动态数据库拉取并热更新分流路由
    pub async fn update_geoip_now(&self) -> anyhow::Result<GeoIpStatus> {
        let controller = self
            .app_state
            .route_controller
            .lock()
            .clone()
            .context("route controller is unavailable")?;
        controller.update_geoip_now().await
    }
    /// 手动触发一次动态 `geosite`（direct-list + gfw）规则拉取并刷新分流 DNS 缓存
    pub async fn update_geosite_now(&self) -> anyhow::Result<crate::dns_router::GeoSiteStatus> {
        let controller = self
            .app_state
            .route_controller
            .lock()
            .clone()
            .context("route controller is unavailable")?;
        controller.update_geosite_now().await
    }
    /// 获取内置分流 DNS 最近查询日志（最新在前，最多 100 条）
    pub fn dns_query_logs(&self) -> Vec<crate::dns_router::DnsQueryLogEntry> {
        self.app_state
            .route_controller
            .lock()
            .as_ref()
            .map(|controller| controller.dns_query_logs())
            .unwrap_or_default()
    }
    /// 获取服务器节点
    pub fn server_node_list(&self) -> Vec<ServerNodeInfo> {
        self.app_state.server_info_collection.server_node_list()
    }
    pub fn server_node_rtt(&self, ip: &Ipv4Addr) -> Option<u32> {
        self.app_state.server_info_collection.get_server_rtt(ip)
    }
    /// 获取网络配置
    pub fn network(&self) -> Option<NetworkAddr> {
        self.app_state.get_network()
    }
    /// 获取当前的nat信息
    pub fn nat_info(&self) -> Option<NatInfo> {
        self.app_state.get_nat_info()
    }
    /// Match the physical addresses used for NAT probing to interface netmasks.
    pub fn local_access_subnet(&self, nat: &NatInfo) -> Option<IpNet> {
        let virtual_ip = self.network().map(|network| network.ip);
        let candidates: Vec<_> = std::iter::once(nat.local_ipv4)
            .chain(nat.local_ipv4s.iter().copied())
            .filter(|ip| !ip.is_unspecified() && Some(*ip) != virtual_ip)
            .map(IpAddr::V4)
            .chain(nat.ipv6.map(IpAddr::V6))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        getifaddrs::getifaddrs()
            .ok()?
            .filter_map(|interface| {
                let ip = interface.address.ip_addr()?;
                let priority = candidates.iter().position(|candidate| *candidate == ip)?;
                let network = IpNet::with_netmask(ip, interface.address.netmask()?).ok()?;
                Some((priority, network))
            })
            .min_by_key(|(priority, _)| *priority)
            .map(|(_, network)| network)
    }
    pub fn punch_events(&self) -> Vec<String> {
        self.app_state.nat_info.punch_events()
    }
    /// Returns the P2P TCP/UDP sockets that are actually bound by this instance.
    pub fn p2p_listen_addrs(&self) -> Vec<TunnelListenAddr> {
        self.app_state.p2p_listen_addrs()
    }
    /// Drain configuration updates pushed by the management server. The outer
    /// application owns validation, atomic persistence, rollback and restart.
    pub fn take_subscription_config_updates(&self) -> Vec<SubscriptionConfigEnvelope> {
        self.app_state.take_subscription_config_updates()
    }

    /// Wait for the next managed configuration update without polling.
    pub async fn next_subscription_config_updates(
        &self,
    ) -> Option<Vec<SubscriptionConfigEnvelope>> {
        self.app_state.next_subscription_config_updates().await
    }

    /// Advances the locally reported managed revision without sending an ACK.
    /// Hosts use this after a fetched configuration has successfully completed
    /// initial startup: the next registration must describe the running state,
    /// while startup itself is not a configuration-application acknowledgement.
    pub fn mark_subscription_applied_locally(&self, revision: u64) -> anyhow::Result<()> {
        let config = self
            .app_state
            .get_config()
            .context("Network instance is not running")?;
        let managed = config
            .managed
            .as_ref()
            .context("Network instance is not subscription-managed")?;
        managed.mark_applied(revision);
        Ok(())
    }

    pub async fn acknowledge_subscription_config(
        &self,
        ack: SubscriptionConfigAck,
    ) -> anyhow::Result<usize> {
        let revision = ack.revision;
        let applied = ack.status
            == crate::protocol::control_message::SubscriptionConfigApplyStatus::SubscriptionConfigApplied;
        if applied
            && let Some(config) = self.app_state.get_config()
            && let Some(managed) = &config.managed
        {
            // The registration revision represents local committed state, not
            // ACK delivery. Advance it before best-effort network reporting so
            // reconnect catch-up never advertises an older revision.
            managed.mark_applied(revision);
        }
        let sent = self.server_rpc.acknowledge_subscription_config(ack).await?;
        Ok(sent)
    }
    pub fn has_verified_config_server(&self) -> bool {
        self.server_rpc.has_verified_config_server()
    }
    pub fn udp_stun_status(&self) -> crate::context::nat::UdpStunStatus {
        self.app_state.nat_info.udp_stun_status()
    }

    pub fn wifi_ipv4(&self) -> Vec<ipnet::Ipv4Net> {
        self.app_state.nat_info.wifi_ipv4()
    }

    pub fn lan_probe_result(
        &self,
        peer: Ipv4Addr,
    ) -> Option<(&'static str, Option<std::net::SocketAddr>)> {
        self.app_state.nat_info.lan_diagnostic(peer)
    }

    pub fn peer_nat_info(&self, ip: &Ipv4Addr) -> Option<NatInfo> {
        self.app_state.get_peer_info(ip).and_then(|v| v.nat_info)
    }
    /// 获取指定 IP 的聚合丢包信息（所有路由合并）
    pub fn packet_loss_info(&self, ip: &Ipv4Addr) -> Option<PacketLossInfo> {
        self.app_state
            .packet_loss_stats
            .get_aggregated_loss_info(ip)
    }
    /// 获取指定 IP 的所有路由的丢包信息
    pub fn packet_loss_info_by_routes(&self, ip: &Ipv4Addr) -> Vec<PacketLossInfo> {
        self.app_state.packet_loss_stats.get_loss_info_by_ip(ip)
    }
    pub fn all_packet_loss_info(&self) -> Vec<PacketLossInfo> {
        self.app_state.packet_loss_stats.get_all_loss_info()
    }
    pub fn reset_packet_loss(&self, ip: &Ipv4Addr) {
        // 重置该 IP 的所有路由统计
        for info in self.app_state.packet_loss_stats.get_loss_info_by_ip(ip) {
            if let Some(route_key) = info.route_key {
                self.app_state.packet_loss_stats.reset(ip, &route_key);
            }
        }
    }
    pub fn reset_all_packet_loss(&self) {
        self.app_state.packet_loss_stats.reset_all()
    }
    pub fn traffic_info(&self, ip: &Ipv4Addr) -> Option<TrafficInfo> {
        self.app_state.traffic_stats.get_traffic_info(ip)
    }
    pub fn all_traffic_info(&self) -> Vec<TrafficInfo> {
        self.app_state.traffic_stats.get_all_traffic_info()
    }
    pub fn reset_traffic(&self, ip: &Ipv4Addr) {
        self.app_state.traffic_stats.reset(ip)
    }
    pub fn reset_all_traffic(&self) {
        self.app_state.traffic_stats.reset_all()
    }
}

#[cfg(test)]
mod route_display_tests {
    use super::*;
    use rustp2p_core::route_table::{Protocol, RouteKey};

    #[test]
    fn backups_follow_score_even_when_a_relay_outranks_a_direct_route() {
        let route = |port, metric, rtt| {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            Route::from(RouteKey::new(Protocol::TCP, addr, addr), metric, rtt)
        };
        let active = route(1, 1, 100);
        let direct = route(2, 1, 50);
        let relay = route(3, 2, 5);
        assert!(relay.score() > direct.score() && direct.score() > active.score());
        let rows = display_order(vec![direct, active, relay], Some(active));
        assert_eq!(rows[0].0.route_key(), active.route_key());
        assert_eq!(rows[1].0.route_key(), relay.route_key());
        assert_eq!(rows[2].0.route_key(), direct.route_key());
        let rows = display_order(vec![direct, relay], None);
        assert_eq!(rows[0].0.route_key(), relay.route_key());
    }

    #[test]
    fn active_route_precedes_faster_alternate_and_changes_only_with_selection() {
        let addr = "[::1]:44751".parse().unwrap();
        let tcp = Route::from(RouteKey::new(Protocol::TCP, addr, addr), 1, 40);
        let udp = Route::from(RouteKey::new(Protocol::UDP, addr, addr), 1, 8);
        for active in [tcp, udp] {
            for routes in [vec![udp, tcp], vec![tcp, udp]] {
                let rows = display_order(routes, Some(active));
                assert_eq!(rows[0].0.route_key(), active.route_key());
                assert!(rows[0].1 && !rows[1].1);
            }
        }
        assert!(
            display_order(vec![udp, tcp], None)
                .iter()
                .all(|(_, active)| !active)
        );
        assert!(!display_order(vec![udp], Some(tcp))[0].1);
    }
}
