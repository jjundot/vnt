use crate::context::config::PeerAddress;
use crate::context::nat::MyNatInfo;
use crate::context::{AppState, PacketLossStats, SharedNetworkAddr, TunnelListenAddr};
use crate::crypto::PacketCrypto;
use crate::protocol::client_message::{
    MAX_ANNOUNCED_DIRECT_PEERS, NodeAnnouncement, NodeIdentityTemplate, PeerHandshake,
    SharedNodeIdentity,
};
use crate::protocol::ip_packet_protocol::{HEAD_LENGTH, MsgType, NetPacket};
use crate::protocol::transmission::TransmissionBytes;
use crate::runtime_config::RuntimePolicyStore;
use crate::tunnel_core::outbound::BasicOutbound;
use crate::tunnel_core::p2p::inbound::P2pInboundHandler;
use crate::tunnel_core::p2p::node_info::NodeInfoMap;
use crate::tunnel_core::p2p::outbound::P2pOutbound;
use crate::tunnel_core::p2p::route_table::{Route, RouteTable};
use crate::tunnel_core::p2p::transport::nat_test::{
    my_nat_info, query_tcp_public_addr_loop, query_udp_public_addr_loop,
};
use crate::tunnel_core::p2p::transport::punch::{PunchTaskContext, punch_task};
use crate::tunnel_core::server::outbound::ServerOutbound;
use crate::utils::task_control::TaskGroup;
use rand::seq::SliceRandom;
use rustp2p_core::endpoint::{Config as TunnelConfig, LengthPrefixedInitCodec, TunnelIncoming};
use rustp2p_core::punch::Puncher;
use rustp2p_core::socket::LocalInterface;
use std::collections::HashMap;
#[cfg(test)]
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DYNAMIC_PEER_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

pub(crate) struct P2pInitConfig {
    pub tunnel_addr: Vec<SocketAddr>,
    pub tunnel_port: Option<u16>,
    pub automatic_punch: bool,
    pub policy: RuntimePolicyStore,
    pub default_interface: Option<LocalInterface>,
    pub identity: SharedNodeIdentity,
}

pub async fn init_tunnel(
    task_group: TaskGroup,
    app_state: AppState,
    tunnel_to_server: ServerOutbound,
    packet_crypto: PacketCrypto,
    config: P2pInitConfig,
) -> anyhow::Result<(Puncher, P2pOutbound, P2pTask)> {
    let tunnel_port = config
        .tunnel_addr
        .first()
        .map(SocketAddr::port)
        .or(config.tunnel_port)
        .unwrap_or(0);
    let mut tunnel_config = TunnelConfig::new()
        .udp_port(tunnel_port)
        .tcp_port(tunnel_port)
        .tcp_codec(Box::new(LengthPrefixedInitCodec))
        .max_assistant_sockets(4)
        .max_udp_datagram_size(4096);
    for addr in &config.tunnel_addr {
        tunnel_config = match addr {
            SocketAddr::V4(addr) => tunnel_config.bind_ipv4(*addr.ip()),
            SocketAddr::V6(addr) => tunnel_config.bind_ipv6(*addr.ip()),
        };
    }
    if let Some(interface) = config.default_interface.clone() {
        tunnel_config = tunnel_config.default_interface(interface);
    }
    let tunnel_incoming = TunnelIncoming::bind(tunnel_config).await?;
    let local_tcp_addr = tunnel_incoming.local_tcp_addr();
    let local_tcp_ipv6_addr = tunnel_incoming.local_tcp_ipv6_addr();
    let mut listen_addrs = Vec::new();
    if let Some(addr) = local_tcp_addr {
        listen_addrs.push(TunnelListenAddr {
            protocol: "TCP",
            addr,
        });
    }
    if let Some(addr) = local_tcp_ipv6_addr {
        listen_addrs.push(TunnelListenAddr {
            protocol: "TCP",
            addr,
        });
    }
    if let Ok(addr) = tunnel_incoming.local_addr() {
        listen_addrs.push(TunnelListenAddr {
            protocol: "UDP",
            addr,
        });
    }
    if let Some(addr) = tunnel_incoming.local_udp_ipv6_addr() {
        listen_addrs.push(TunnelListenAddr {
            protocol: "UDP",
            addr,
        });
    }
    let puncher = tunnel_incoming.puncher();
    #[cfg(target_os = "android")]
    if config.automatic_punch
        && listen_addrs.iter().any(|listener| listener.addr.is_ipv6())
        && config
            .tunnel_addr
            .iter()
            .all(|addr| !addr.is_ipv6() || addr.ip().is_unspecified())
    {
        task_group.spawn(
            crate::tunnel_core::p2p::transport::nat_test::refresh_ipv6_candidate(
                app_state.clone(),
                puncher.clone(),
                config.default_interface.clone(),
                config.policy.clone(),
            ),
        );
    }
    app_state.set_p2p_listen_addrs(listen_addrs);
    #[cfg(windows)]
    if let Some(interface) = config.default_interface.clone()
        && interface.preferred_index.is_some()
    {
        task_group.spawn(
            crate::system_subnet_routes::windows_default::maintain_p2p_egress(
                puncher.clone(),
                interface,
                app_state.nat_info.clone(),
                app_state.punch_backoff.clone(),
            ),
        );
    }
    let local_tcp_port = local_tcp_addr.map(|addr| addr.port()).unwrap_or_default();
    let route_table = app_state.route_table.clone();
    let socket_manager = P2pOutbound::new(puncher.clone(), route_table.clone(), packet_crypto);
    if config.automatic_punch {
        let nat_app_state = app_state.clone();
        let nat_puncher = puncher.clone();
        let nat_policy = config.policy.clone();
        let nat_interface = config.default_interface.clone();
        task_group.spawn(async move {
            my_nat_info(nat_app_state, nat_puncher, nat_interface, nat_policy).await;
        });
        task_group.spawn(query_udp_public_addr_loop(
            app_state.clone(),
            puncher.clone(),
            config.default_interface.clone(),
            config.policy.clone(),
        ));
        task_group.spawn(query_tcp_public_addr_loop(
            app_state.clone(),
            local_tcp_port,
            config.default_interface.clone(),
            config.policy.clone(),
        ));
    }

    task_group.spawn(route_timeout_task(
        route_table.clone(),
        app_state.punch_backoff.clone(),
        app_state.node_info_map.clone(),
        app_state.packet_loss_stats.clone(),
        app_state.subnet_route.clone(),
        config.policy.clone(),
    ));
    if config.automatic_punch {
        let app_state_for_punch = app_state.clone();
        let punch_ctx = PunchTaskContext {
            network: app_state.network.clone(),
            server_info: app_state.server_info_collection.clone(),
            punch_backoff: app_state.punch_backoff.clone(),
            punch_info_getter: Arc::new(move |target| app_state_for_punch.get_punch_info(target)),
            policy: config.policy.clone(),
            node_info_map: app_state.node_info_map.clone(),
        };
        task_group.spawn(punch_task(tunnel_to_server, route_table.clone(), punch_ctx));
    }
    task_group.spawn(ping_all(
        config.policy.clone(),
        app_state.network.clone(),
        app_state.packet_loss_stats.clone(),
        route_table.clone(),
        socket_manager.clone(),
    ));
    // One manager reads the current immutable policy each round, so replacing
    // peer_address does not leave one long-lived task per stale entry.
    task_group.spawn(direct_peer_probe_task(
        app_state.network.clone(),
        route_table.clone(),
        socket_manager.clone(),
        config.policy.clone(),
        config.default_interface.clone(),
        config.identity.clone(),
    ));
    let p2p_task = P2pTask {
        task_group,
        nat_info: app_state.nat_info.clone(),
        tunnel_incoming,
        outbound: socket_manager.clone(),
    };
    Ok((puncher, socket_manager, p2p_task))
}

pub(crate) async fn node_announcement_task(
    network: SharedNetworkAddr,
    outbound: BasicOutbound,
    route_table: RouteTable,
    identity: SharedNodeIdentity,
    policy: RuntimePolicyStore,
) {
    let mut relay_changes = policy.subscribe_relay();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(node_announcement_interval(outbound.is_any_server_connected())) => {}
            _ = identity.changed() => {}
            changed = relay_changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let Some(ip) = network.ip() else {
            continue;
        };
        let identity = identity.get();
        let current_policy = policy.load();
        let direct_peers = route_table.direct_peer_ips();
        if current_policy.allow_client_relay && !current_policy.client_relay_allow.is_empty() {
            let mut sent = 0usize;
            for peer_ip in &direct_peers {
                let allowed_peers = direct_peers
                    .iter()
                    .copied()
                    .filter(|candidate| {
                        *candidate != *peer_ip
                            && current_policy.allows_client_relay_packet(*peer_ip, *candidate)
                    })
                    .collect();
                let payload = NodeAnnouncement {
                    identity: identity.with_ip(ip),
                    direct_peer_ips: sample_direct_peer_ips(allowed_peers),
                }
                .encode();
                match build_encrypted_node_announcement(ip, &payload, &outbound) {
                    Ok(packet) => {
                        outbound.graph_first_seen(MsgType::NodeAnnouncement, ip, packet.seq());
                        if outbound.send_direct_p2p_to(*peer_ip, &packet) {
                            sent += 1;
                        }
                    }
                    Err(error) => log::debug!("failed to build node announcement: {error}"),
                }
            }
            log::trace!("filtered node announcement sent to {sent} direct peers");
            continue;
        }
        let payload = NodeAnnouncement {
            identity: identity.with_ip(ip),
            direct_peer_ips: if current_policy.allow_client_relay {
                sample_direct_peer_ips(direct_peers)
            } else {
                Vec::new()
            },
        }
        .encode();
        match build_encrypted_node_announcement(ip, &payload, &outbound) {
            Ok(packet) => {
                outbound.graph_first_seen(MsgType::NodeAnnouncement, ip, packet.seq());
                // Topology discovery is P2P-only. VNTS does not understand or
                // relay NodeAnnouncement packets.
                let sent = outbound.flood_direct_p2p(&packet, None);
                log::trace!("node announcement sent to {sent} direct peers");
            }
            Err(error) => log::debug!("failed to build node announcement: {error}"),
        }
    }
}

fn build_encrypted_node_announcement(
    ip: Ipv4Addr,
    payload: &[u8],
    outbound: &BasicOutbound,
) -> anyhow::Result<NetPacket<bytes::Bytes>> {
    let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
        HEAD_LENGTH + payload.len(),
        outbound.encrypt_reserve(),
    ))?;
    packet.set_msg_type(MsgType::NodeAnnouncement);
    packet.set_ttl(15);
    packet.set_src_id(ip.into());
    packet.set_dest_id(Ipv4Addr::BROADCAST.into());
    packet.set_payload(payload)?;
    outbound.encrypt_in_place(&mut packet)?;
    Ok(packet.into_bytes())
}

fn node_announcement_interval(has_connected_server: bool) -> Duration {
    let seconds = if has_connected_server {
        110 + (rand::random::<u64>() % 21)
    } else {
        25 + (rand::random::<u64>() % 11)
    };
    Duration::from_secs(seconds)
}

fn sample_direct_peer_ips(mut peers: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
    peers.shuffle(&mut rand::rng());
    peers.truncate(MAX_ANNOUNCED_DIRECT_PEERS);
    peers
}

async fn direct_peer_probe_task(
    network: SharedNetworkAddr,
    route_table: RouteTable,
    socket_manager: P2pOutbound,
    policy: RuntimePolicyStore,
    default_interface: Option<LocalInterface>,
    identity: SharedNodeIdentity,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut policy_changes = policy.subscribe_peer();
    let mut dynamic_cache: HashMap<PeerAddress, (Instant, Vec<PeerAddress>)> = HashMap::new();
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            changed = policy_changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let Some(src_ip) = network.ip() else {
            continue;
        };
        let current_identity = identity.get();
        let current_policy = policy.load();
        let configured_peers = current_policy.peer_address.clone();
        dynamic_cache.retain(|source, _| configured_peers.contains(source));
        let mut peers = Vec::new();
        for peer in configured_peers.iter() {
            if peer.is_dynamic() {
                let refresh = dynamic_cache
                    .get(peer)
                    .is_none_or(|(deadline, _)| Instant::now() >= *deadline);
                if refresh {
                    match peer.resolve_dynamic(&default_interface).await {
                        Ok(resolved) => {
                            dynamic_cache.insert(
                                peer.clone(),
                                (Instant::now() + DYNAMIC_PEER_REFRESH_INTERVAL, resolved),
                            );
                        }
                        Err(error) => {
                            log::warn!("failed to refresh dynamic peer {peer}: {error}");
                            dynamic_cache
                                .entry(peer.clone())
                                .or_insert_with(|| (Instant::now(), Vec::new()))
                                .0 = Instant::now() + DYNAMIC_PEER_REFRESH_INTERVAL;
                        }
                    }
                }
                if let Some((_, resolved)) = dynamic_cache.get(peer) {
                    peers.extend(resolved.iter().cloned());
                }
            } else {
                peers.push(peer.clone());
            }
        }

        let mut attempts = Vec::new();
        for peer in peers {
            // 静态域名在每轮探测时重新解析，以便跟随 DNS A/AAAA 记录变化。
            let resolved = match peer.endpoints(&default_interface).await {
                Ok(list) => list,
                Err(error) => {
                    log::warn!("failed to resolve peer {peer}: {error}");
                    continue;
                }
            };
            for (protocol, address) in resolved {
                if !current_policy.allows_transport(
                    crate::context::config::P2pTransport::from_endpoint(protocol.is_tcp(), address),
                ) || route_table.has_direct_endpoint(protocol, address)
                {
                    continue;
                }
                let socket_manager = socket_manager.clone();
                let identity = current_identity.clone();
                attempts.push(async move {
                    let packet = match build_direct_peer_probe(
                        src_ip,
                        socket_manager.encrypt_reserve(),
                        &identity,
                    ) {
                        Ok(packet) => packet,
                        Err(error) => {
                            log::warn!(
                                "failed to build direct peer probe for {protocol}://{address}: {error}"
                            );
                            return;
                        }
                    };
                    if let Err(error) = socket_manager.send_to_addr(packet, protocol, address).await {
                        log::debug!("direct peer probe failed for {protocol}://{address}: {error:?}");
                    }
                });
            }
        }
        // 同一域名或动态列表的多个候选地址并行探测，避免单个不可达地址阻塞其余地址。
        futures::future::join_all(attempts).await;
    }
}

fn build_direct_peer_probe(
    src_ip: Ipv4Addr,
    encrypt_reserve: usize,
    identity: &NodeIdentityTemplate,
) -> anyhow::Result<NetPacket<TransmissionBytes>> {
    let payload = PeerHandshake {
        identity: identity.with_ip(src_ip),
        request_id: rand::random(),
    }
    .encode();
    let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
        HEAD_LENGTH + payload.len(),
        encrypt_reserve,
    ))?;
    packet.set_msg_type(MsgType::DirectConnectReq);
    packet.set_ttl(1);
    packet.set_src_id(src_ip.into());
    packet.set_dest_id(Ipv4Addr::UNSPECIFIED.into());
    packet.set_payload(&payload)?;
    Ok(packet)
}
pub struct P2pTask {
    task_group: TaskGroup,
    nat_info: MyNatInfo,
    tunnel_incoming: TunnelIncoming,
    outbound: P2pOutbound,
}
impl P2pTask {
    pub fn start(self, p2p_inbound_handler: P2pInboundHandler) {
        self.task_group.spawn(tunnel_dispatch_task(
            self.nat_info,
            self.task_group.clone(),
            self.tunnel_incoming,
            self.outbound,
            p2p_inbound_handler,
        ));
    }
}

const MAX_PINGED_ROUTES_PER_NODE: usize = 4;

// Keep the actual data path, including a relay, then cover distinct live
// transports. Only spend spare slots on duplicates and failed paths.
fn ping_targets(
    list: &mut [Route],
    selected: Option<rustp2p_core::route_table::RouteKey>,
) -> &[Route] {
    list.sort_by_key(|r| (Some(r.route_key()) != selected, r.unresponsive()));
    let mut seen = [false; 4];
    let mut count = 0;
    for i in 0..list.len() {
        let key = list[i].route_key();
        let kind = 2 * key.peer_addr().is_ipv6() as usize + key.protocol().is_tcp() as usize;
        if Some(key) == selected || (list[i].is_direct() && !list[i].unresponsive() && !seen[kind])
        {
            if list[i].is_direct() {
                seen[kind] = true;
            }
            list[count..=i].rotate_right(1);
            count += 1;
            if count == MAX_PINGED_ROUTES_PER_NODE {
                break;
            }
        }
    }
    &list[..list.len().min(MAX_PINGED_ROUTES_PER_NODE)]
}

pub async fn ping_all(
    policy: RuntimePolicyStore,
    network: SharedNetworkAddr,
    packet_loss_stats: PacketLossStats,
    route_table: RouteTable,
    socket_manager: P2pOutbound,
) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let Some(src) = network.ip() else {
            continue;
        };
        let vec = route_table.route_table();

        for (id, mut list) in vec {
            list.retain(|r| r.is_direct() || !route_table.is_route_suppressed(id, &r.route_key()));
            if list.is_empty() {
                continue;
            }
            let selected = {
                let current = policy.load();
                route_table
                    .select_route(id, None, |r| current.allows_route(r))
                    .map(|r| r.route_key())
            };
            for route in ping_targets(&mut list, selected) {
                let sent_at = super::super::route_table::probe_time_ms();
                let ping = match build_route_ping(
                    sent_at,
                    src,
                    id,
                    route.metric(),
                    socket_manager.encrypt_reserve(),
                ) {
                    Ok(ping) => ping,
                    Err(error) => {
                        log::warn!("failed to build route probe: {error}");
                        continue;
                    }
                };
                let route_key = route.route_key();
                if !route_table.heartbeat_started(id, route_key, sent_at) {
                    continue;
                }
                match socket_manager.try_send_to(ping, &route_key) {
                    Ok(()) => packet_loss_stats.record_sent(id, route_key),
                    Err(e)
                        if e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock) =>
                    {
                        route_table.heartbeat_congested(id, route_key, sent_at);
                    }
                    Err(_) => route_table.heartbeat_failed(id, route_key, sent_at),
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn build_route_ping(
    sent_at: i64,
    src: Ipv4Addr,
    target: Ipv4Addr,
    metric: u8,
    encrypt_reserve: usize,
) -> anyhow::Result<NetPacket<TransmissionBytes>> {
    let mut ping = NetPacket::new(TransmissionBytes::zeroed_size(
        HEAD_LENGTH + 8,
        encrypt_reserve,
    ))?;
    ping.set_msg_type(MsgType::Ping);
    ping.set_ttl(metric);
    ping.set_src_id(src.into());
    ping.set_dest_id(target.into());
    ping.set_payload(&sent_at.to_be_bytes())?;
    Ok(ping)
}
pub async fn route_timeout_task(
    route_table: RouteTable,
    backoff: crate::context::nat::PunchBackoff,
    node_info_map: NodeInfoMap,
    packet_loss_stats: PacketLossStats,
    subnet_route: crate::nat::SubnetExternalRoute,
    policy: RuntimePolicyStore,
) {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let expired_time = std::time::Instant::now() - Duration::from_secs(20);
        let removed_keys = route_table.remove_oldest_route(expired_time, &backoff);
        if !removed_keys.is_empty() {
            packet_loss_stats.remove_batch(&removed_keys);
            for (ip, _) in &removed_keys {
                if !route_table.exists(ip) {
                    node_info_map.remove(ip);
                }
            }
            if policy.load().auto_sync_subnet {
                let routes = node_info_map
                    .list()
                    .into_iter()
                    .flat_map(|node| {
                        node.advertised_subnets
                            .into_iter()
                            .map(move |net| crate::nat::NetInput {
                                net,
                                target_ip: node.ip,
                            })
                    })
                    .collect();
                subnet_route.set_gossip_routes(routes);
            }
        }
    }
}

/// 隧道读空闲超时:超过该时长未收到对端数据则回收隧道
const TUNNEL_READ_TIMEOUT: Duration = Duration::from_secs(20);

/// 隧道收发调度与数据分发
pub async fn tunnel_dispatch_task(
    nat_info: MyNatInfo,
    task_group: TaskGroup,
    mut tunnel_incoming: TunnelIncoming,
    outbound: P2pOutbound,
    p2p_inbound_handler: P2pInboundHandler,
) {
    while let Some(tunnel) = tunnel_incoming.next().await {
        let route_key = tunnel.route_key();
        let protocol = tunnel.protocol();
        let remote_addr = tunnel.remote_addr();
        let (mut reader, writer) = tunnel.split();
        outbound.register_tunnel(route_key, writer.clone());
        log::info!("tunnel {protocol:?}-{remote_addr:?}");
        let p2p_inbound_handler = p2p_inbound_handler.clone();
        let nat_info = nat_info.clone();
        let outbound = outbound.clone();
        task_group.spawn(async move {
            loop {
                // 超过空闲超时仍未收到数据时回收隧道，避免任务与连接长期驻留
                let buf = match tokio::time::timeout(TUNNEL_READ_TIMEOUT, reader.recv()).await {
                    Ok(Some(buf)) => buf,
                    Ok(None) => break,
                    Err(_) => {
                        log::debug!("tunnel {protocol:?}-{remote_addr:?} read idle timeout");
                        break;
                    }
                };
                if protocol.is_udp()
                    && rustp2p_core::stun::is_stun_response(&buf)
                    && let Some(pub_addr) = rustp2p_core::stun::recv_stun_response(&buf)
                {
                    nat_info.update_public_addr(pub_addr);
                    continue;
                }
                p2p_inbound_handler
                    .next_handle(buf.into(), route_key, &writer)
                    .await;
            }
            outbound.remove_tunnel(&route_key);
            p2p_inbound_handler.tunnel_disconnect(route_key);
            log::info!("drop tunnel {protocol:?}-{remote_addr:?}");
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustp2p_core::route_table::{Protocol, RouteKey};

    #[test]
    fn direct_peer_probe_uses_unspecified_destination() {
        let source = Ipv4Addr::new(10, 26, 0, 2);
        let identity = NodeIdentityTemplate::default();
        let packet = build_direct_peer_probe(source, 0, &identity).unwrap();
        assert_eq!(packet.msg_type().unwrap(), MsgType::DirectConnectReq);
        assert_eq!(Ipv4Addr::from(packet.src_id()), source);
        assert_eq!(Ipv4Addr::from(packet.dest_id()), Ipv4Addr::UNSPECIFIED);
        assert_eq!(packet.max_ttl(), 1);
        assert_eq!(packet.ttl(), 1);
        let handshake = PeerHandshake::from_slice(packet.payload()).unwrap();
        assert_eq!(handshake.identity.ip, source);
        assert_ne!(handshake.request_id, 0);
    }

    #[test]
    fn dynamic_peer_refresh_interval_is_one_minute() {
        assert_eq!(DYNAMIC_PEER_REFRESH_INTERVAL, Duration::from_secs(60));
    }

    #[test]
    fn announcement_samples_at_most_three_unique_direct_peers() {
        let peers = (2..=8)
            .map(|last| Ipv4Addr::new(10, 26, 0, last))
            .collect::<Vec<_>>();
        let sampled = sample_direct_peer_ips(peers.clone());

        assert_eq!(sampled.len(), 3);
        assert!(sampled.iter().all(|peer| peers.contains(peer)));
        assert_eq!(sampled.iter().copied().collect::<HashSet<_>>().len(), 3);
        assert_eq!(
            sample_direct_peer_ips(peers[..2].to_vec())
                .into_iter()
                .collect::<HashSet<_>>(),
            peers[..2].iter().copied().collect()
        );
    }

    #[test]
    fn announcement_interval_slows_down_when_a_server_is_connected() {
        for _ in 0..100 {
            assert!((110..=130).contains(&node_announcement_interval(true).as_secs()));
            assert!((25..=35).contains(&node_announcement_interval(false).as_secs()));
        }
    }

    #[test]
    fn relay_route_ping_uses_route_metric_as_ttl() {
        let source = Ipv4Addr::new(10, 26, 0, 2);
        let target = Ipv4Addr::new(10, 26, 0, 9);
        let packet = build_route_ping(123, source, target, 2, 0).unwrap();
        assert_eq!(packet.msg_type().unwrap(), MsgType::Ping);
        assert_eq!(packet.max_ttl(), 2);
        assert_eq!(packet.ttl(), 2);
    }

    #[test]
    fn heartbeat_keeps_active_relay_and_skips_stale_duplicate() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::LOCALHOST;
        let v4 = "127.0.0.1:3000".parse().unwrap();
        let v6 = "[::1]:3000".parse().unwrap();
        let old = RouteKey::new(Protocol::TCP, v4, v4);
        table.add_owner_route(peer, old);
        for t in 1..=3 {
            table.heartbeat_started(peer, old, t);
            table.heartbeat_failed(peer, old, t);
        }
        let stale = table.route_table()[0].1[0];
        assert!(stale.unresponsive());
        let new = RouteKey::new(Protocol::TCP, v4, "127.0.0.1:3001".parse().unwrap());
        let relay = RouteKey::new(Protocol::UDP, v4, "127.0.0.1:3002".parse().unwrap());
        let mut list = [
            stale,
            Route::from(RouteKey::new(Protocol::UDP, v4, v4), 1, 10),
            Route::from(RouteKey::new(Protocol::UDP, v6, v6), 1, 10),
            Route::from_default_rt(new, 1),
            Route::from(relay, 2, 100),
        ];
        let targets = ping_targets(&mut list, Some(relay));
        assert_eq!(targets[0].route_key(), relay);
        assert!(targets.iter().any(|r| r.route_key() == new));
        assert!(!targets.iter().any(|r| r.route_key() == old));
    }

    #[test]
    fn heartbeat_covers_all_four_direct_transports() {
        let v4 = "127.0.0.1:3000".parse().unwrap();
        let v6 = "[::1]:3000".parse().unwrap();
        let mut list = [
            (Protocol::UDP, v4),
            (Protocol::UDP, v4),
            (Protocol::TCP, v4),
            (Protocol::UDP, v6),
            (Protocol::TCP, v6),
        ]
        .map(|(protocol, addr)| Route::from(RouteKey::new(protocol, addr, addr), 1, 10));
        let targets = ping_targets(&mut list, None);
        assert_eq!(targets.len(), 4);
        assert_eq!(targets[3].route_key(), RouteKey::new(Protocol::TCP, v6, v6));
    }

    #[test]
    fn pings_only_the_best_routes_per_node() {
        let local = SocketAddr::from(([10, 26, 0, 2], 40000));
        let peer = SocketAddr::from(([10, 26, 0, 9], 40000));
        // RouteTable 维护列表为评分降序，这里显式排好序后验证只取前 4 条
        let mut list = [10u32, 20, 30, 40, 50]
            .map(|rtt| {
                Route::from_with_loss(
                    RouteKey::new(
                        Protocol::UDP,
                        local,
                        SocketAddr::new(peer.ip(), 40000 + rtt as u16),
                    ),
                    1,
                    rtt,
                    0,
                )
            })
            .to_vec();
        list.sort_by_key(|route| std::cmp::Reverse(route.score()));

        let targets = ping_targets(&mut list, None);
        assert_eq!(targets.len(), MAX_PINGED_ROUTES_PER_NODE);
        assert_eq!(
            targets.iter().map(|route| route.rtt()).collect::<Vec<_>>(),
            vec![10, 20, 30, 40]
        );
        assert_eq!(ping_targets(&mut list[..2], None).len(), 2);
        assert!(ping_targets(&mut [], None).is_empty());
    }
}
