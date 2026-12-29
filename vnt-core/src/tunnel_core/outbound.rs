use crate::context::config::{P2pConnectionMode, TurnRule, is_turn_ip, turn_rule_for};
use crate::context::{NetworkAddr, ServerInfoCollection, SharedNetworkAddr, TrafficStats};
use crate::crypto::PacketCrypto;
use crate::nat::SubnetExternalRoute;
use crate::nat::subnet_packet::SubnetPacketMapper;
use crate::protocol::control_message::ClientType;
use crate::protocol::control_message::SelectiveBroadcast;
use crate::protocol::ip_packet_protocol::{HEAD_LENGTH, MsgType, NetPacket};
use crate::protocol::transmission::TransmissionBytes;
use crate::runtime_config::RuntimePolicyStore;
use crate::tunnel_core::p2p::outbound::P2pOutbound;
use crate::tunnel_core::p2p::route_table::Route;
use crate::tunnel_core::server::outbound::ServerOutbound;
use anyhow::bail;
use bytes::Bytes;
use parking_lot::Mutex;
use pnet_packet::ipv4::Ipv4Packet;
use prost::Message;
use rustp2p_core::route_table::RouteKey;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const GRAPH_DEDUP_TTL: Duration = Duration::from_secs(60);
const GRAPH_DEDUP_CAPACITY: usize = 8192;
type GraphMessageKey = (u8, Ipv4Addr, u32);
type GraphSeen = Arc<Mutex<HashMap<GraphMessageKey, Instant>>>;
type BroadcastMessageKey = (Ipv4Addr, u32);

const BROADCAST_DEDUP_TTL: Duration = Duration::from_secs(60);
const BROADCAST_DEDUP_CAPACITY: usize = 8192;
const BROADCAST_TARGET_CAPACITY: usize = 8192;
const MAX_SELECTIVE_BROADCAST_IPS: usize = 255;

#[derive(Default)]
struct BroadcastSeenEntry {
    updated: Option<Instant>,
    delivered: bool,
    targets: HashSet<Ipv4Addr>,
}

type BroadcastSeen = Arc<Mutex<HashMap<BroadcastMessageKey, BroadcastSeenEntry>>>;

#[derive(Copy, Clone, Debug)]
struct BroadcastPath {
    owner: Ipv4Addr,
    route: Route,
}

#[derive(Debug)]
struct BroadcastP2pTask {
    owner: Ipv4Addr,
    route: Route,
    targets: Vec<Ipv4Addr>,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum TurnCandidate {
    Server,
    Peer(Ipv4Addr),
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct PreferredTurnPlan {
    candidates: Vec<TurnCandidate>,
    strict: bool,
}

impl PreferredTurnPlan {
    fn is_server_only(&self) -> bool {
        !self.candidates.is_empty()
            && self
                .candidates
                .iter()
                .all(|candidate| *candidate == TurnCandidate::Server)
    }
}

fn preferred_turn_plan(
    net: NetworkAddr,
    rules: &[TurnRule],
    dest: &Ipv4Addr,
) -> Option<PreferredTurnPlan> {
    if is_turn_ip(rules, dest) {
        return None;
    }
    let rule = turn_rule_for(rules, dest)?;
    let mut candidates = Vec::with_capacity(rule.turn_ips().len());
    for &turn_ip in rule.turn_ips() {
        let candidate = if net.gateway == Some(turn_ip) {
            TurnCandidate::Server
        } else {
            TurnCandidate::Peer(turn_ip)
        };
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    Some(PreferredTurnPlan {
        candidates,
        strict: rule.is_strict(),
    })
}

fn relay_msg_type_for(
    client_type: Option<ClientType>,
    allow_ikev2: bool,
    allow_wireguard: bool,
) -> Option<MsgType> {
    match client_type {
        Some(ClientType::Ikev2) if allow_ikev2 => Some(MsgType::Ikev2Relay),
        Some(ClientType::Wireguard) if allow_wireguard => Some(MsgType::WireGuardRelay),
        _ => None,
    }
}

#[derive(Clone)]
pub(crate) struct BasicOutbound {
    server_outbound: ServerOutbound,
    p2p_outbound: Option<P2pOutbound>,
    packet_crypto: PacketCrypto,
    policy: RuntimePolicyStore,
    graph_seen: GraphSeen,
    broadcast_seen: BroadcastSeen,
}

#[derive(Debug, Copy, Clone)]
enum SendPath {
    Peer(Route),
    Server,
    Fallback(Route),
}

impl BasicOutbound {
    pub fn new(
        server_outbound: ServerOutbound,
        p2p_outbound: Option<P2pOutbound>,
        packet_crypto: PacketCrypto,
        policy: RuntimePolicyStore,
    ) -> Self {
        Self {
            server_outbound,
            p2p_outbound,
            packet_crypto,
            policy,
            graph_seen: Arc::new(Mutex::new(HashMap::new())),
            broadcast_seen: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 获取加密保留空间大小
    pub fn encrypt_reserve(&self) -> usize {
        self.packet_crypto.encrypt_reserve()
    }

    #[cfg(feature = "fec")]
    pub fn fec_auth_reserve(&self) -> usize {
        self.packet_crypto.fec_auth_reserve()
    }

    /// 加密数据包
    pub fn encrypt_in_place(
        &self,
        packet: &mut NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        Ok(self.packet_crypto.encrypt_in_place(packet)?)
    }

    /// 发送原始数据包到指定目标（通过P2P或服务器）
    pub async fn send_raw(
        &self,
        net: NetworkAddr,
        dest: Ipv4Addr,
        packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        if !self.try_send_raw(net, dest, packet, None).await? {
            bail!("no route to {dest}")
        }
        Ok(())
    }

    // Both the UI and the send path must apply the same transport, TURN and
    // failover rules, including the active route's hysteresis.
    fn select_path(
        &self,
        net: NetworkAddr,
        dest: Ipv4Addr,
        exclude: Option<&RouteKey>,
        is_data: bool,
    ) -> Option<SendPath> {
        let policy = self.policy.load();
        select_path_with(
            &policy,
            net,
            dest,
            exclude,
            is_data,
            self.p2p_outbound.as_ref().map(P2pOutbound::routes),
            || {
                if is_data {
                    self.server_outbound.exists_data_route(&dest)
                } else {
                    self.server_outbound.exists_route(&dest)
                }
            },
        )
    }

    pub(crate) fn selected_route(&self, net: NetworkAddr, dest: Ipv4Addr) -> Option<Route> {
        match self.select_path(net, dest, None, true)? {
            SendPath::Server => None,
            SendPath::Peer(route) | SendPath::Fallback(route) => {
                // Relay selection can return a direct route to the next hop.
                // Only expose an actual entry for the requested destination.
                self.p2p_outbound
                    .as_ref()?
                    .routes()
                    .route_by_key(dest, route.route_key())
            }
        }
    }

    /// Sends one packet using a normal P2P route, a server which currently
    /// advertises the destination, or one deterministic direct peer as an
    /// opportunity-forwarding fallback. `exclude` is the physical ingress
    /// route of a relayed packet; all RouteKeys owned by that peer are skipped.
    pub async fn try_send_raw(
        &self,
        net: NetworkAddr,
        dest: Ipv4Addr,
        packet: NetPacket<TransmissionBytes>,
        exclude: Option<&RouteKey>,
    ) -> anyhow::Result<bool> {
        let is_data = packet.msg_type().is_ok_and(MsgType::is_overlay_data);
        let Some(path) = self.select_path(net, dest, exclude, is_data) else {
            return Ok(false);
        };
        let packet = packet.into_bytes();
        match path {
            SendPath::Server => self.server_outbound.send_raw(dest, packet).await?,
            SendPath::Peer(route) | SendPath::Fallback(route) => {
                let p2p = self.p2p_outbound.as_ref().expect("selected P2P path");
                match p2p.try_send_raw_to(packet, &route.route_key()) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if matches!(path, SendPath::Peer(_))
                            && route.is_direct()
                            && route.route_key().protocol().is_tcp()
                        {
                            p2p.routes().queue_full(route.route_key());
                        }
                        log::debug!("P2P tunnel queue full, dropping packet for {dest}");
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(true)
    }

    /// 发送到默认服务器
    pub async fn send_default_raw(
        &self,
        packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        let bytes = packet.into_buffer().into_bytes().freeze();
        self.server_outbound
            .send_default_raw(NetPacket::new(bytes)?)
            .await
    }

    pub async fn send_server_raw(
        &self,
        dest: Ipv4Addr,
        packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        self.server_outbound
            .send_raw(dest, packet.into_bytes())
            .await
    }

    /// 检查是否存在到目标的路由
    pub fn exists_route(&self, net: NetworkAddr, dest: &Ipv4Addr) -> bool {
        self.select_path(net, *dest, None, true).is_some()
    }

    /// Peers learn a return route through us from each forwarded announcement.
    /// Local announcements go directly to flood_direct_p2p regardless of policy.
    /// When `client_relay_allow` is configured, only forward announcements to
    /// direct peers that are actually allowed to relay packets to `source`, so
    /// disallowed peers never learn unusable relay routes through us.
    pub fn relay_announcement(&self, packet: &NetPacket<Bytes>, ingress: Option<&RouteKey>) {
        let policy = self.policy.load();
        if !should_relay_announcement(policy.allow_client_relay, packet.ttl()) {
            return;
        }
        let source = Ipv4Addr::from(packet.src_id());
        if let Some(p2p) = self.p2p_outbound.as_ref() {
            p2p.flood_direct_filtered(packet, ingress, |peer_ip| {
                policy.allows_client_relay_packet(peer_ip, source)
            });
        }
    }

    /// Floods an already encrypted graph-control packet over all direct
    /// tunnels. The ingress tunnel is excluded to prevent immediate
    /// reflection; sequence based deduplication handles graph cycles.
    pub fn flood_direct_p2p(&self, packet: &NetPacket<Bytes>, exclude: Option<&RouteKey>) -> usize {
        self.p2p_outbound
            .as_ref()
            .map(|p2p| p2p.flood_direct(packet, exclude))
            .unwrap_or(0)
    }

    pub fn send_direct_p2p_to(&self, peer: Ipv4Addr, packet: &NetPacket<Bytes>) -> bool {
        self.p2p_outbound
            .as_ref()
            .is_some_and(|p2p| p2p.send_direct_to_peer(peer, packet))
    }

    pub fn is_any_server_connected(&self) -> bool {
        self.server_outbound.is_any_server_connected()
    }

    pub fn graph_first_seen(&self, msg_type: MsgType, source: Ipv4Addr, seq: u32) -> bool {
        let now = Instant::now();
        let mut seen = self.graph_seen.lock();
        seen.retain(|_, time| now.duration_since(*time) < GRAPH_DEDUP_TTL);
        let key = (msg_type as u8, source, seq);
        if seen.contains_key(&key) {
            return false;
        }
        if seen.len() >= GRAPH_DEDUP_CAPACITY
            && let Some(oldest) = seen
                .iter()
                .min_by_key(|(_, time)| **time)
                .map(|(key, _)| *key)
        {
            seen.remove(&oldest);
        }
        seen.insert(key, now);
        true
    }

    /// Marks local delivery independently from target processing. A terminal
    /// Broadcast may arrive through a direct tunnel and a server at the same
    /// time, while disjoint TargetBroadcast shards must still be accepted.
    pub fn broadcast_first_delivery(&self, source: Ipv4Addr, seq: u32) -> bool {
        let now = Instant::now();
        let mut seen = self.broadcast_seen.lock();
        prune_broadcast_seen(&mut seen, now);
        let entry = broadcast_seen_entry(&mut seen, (source, seq), now);
        if entry.delivered {
            return false;
        }
        entry.delivered = true;
        entry.updated = Some(now);
        true
    }

    /// Returns only targets not processed by an earlier shard of this inner
    /// broadcast. Targets are reserved before forwarding, which closes loops
    /// even when overlapping tasks arrive concurrently.
    pub fn take_broadcast_targets(
        &self,
        source: Ipv4Addr,
        seq: u32,
        targets: Vec<Ipv4Addr>,
    ) -> Vec<Ipv4Addr> {
        let now = Instant::now();
        let mut seen = self.broadcast_seen.lock();
        prune_broadcast_seen(&mut seen, now);
        let entry = broadcast_seen_entry(&mut seen, (source, seq), now);
        entry.updated = Some(now);
        let mut fresh = Vec::new();
        for target in targets {
            if entry.targets.len() >= BROADCAST_TARGET_CAPACITY {
                break;
            }
            if entry.targets.insert(target) {
                fresh.push(target);
            }
        }
        fresh
    }

    /// Distributes one encrypted inner Broadcast. `scope` is exact when this
    /// node is relaying a TargetBroadcast; otherwise the current route and
    /// server snapshots define the known target universe.
    pub async fn distribute_broadcast(
        &self,
        net: NetworkAddr,
        packet: NetPacket<Bytes>,
        scope: Option<Vec<Ipv4Addr>>,
        ingress_peer: Option<Ipv4Addr>,
    ) -> anyhow::Result<()> {
        let source = Ipv4Addr::from(packet.src_id());
        if !valid_broadcast_ip(&net, source) {
            return Ok(());
        }

        let server_coverage = self.server_outbound.broadcast_coverage();
        let server_union = server_coverage
            .values()
            .flat_map(|(ips, _)| ips.iter().copied())
            .collect::<HashSet<_>>();
        let route_snapshot = self
            .p2p_outbound
            .as_ref()
            .map(P2pOutbound::broadcast_routes)
            .unwrap_or_default();
        let policy = self.policy.load();
        let mut paths = HashMap::<Ipv4Addr, Vec<BroadcastPath>>::new();
        for (target, routes) in route_snapshot {
            let candidates = routes
                .into_iter()
                .filter(|(owner, route)| {
                    *owner != source
                        && Some(*owner) != ingress_peer
                        && *owner != net.ip
                        && policy.allows_route(route)
                })
                .map(|(owner, route)| BroadcastPath { owner, route })
                .collect::<Vec<_>>();
            if !candidates.is_empty() {
                paths.insert(target, candidates);
            }
        }

        let exact_scope = scope.is_some();
        let mut targets = scope.unwrap_or_else(|| {
            paths
                .keys()
                .copied()
                .chain(server_union.iter().copied())
                .collect()
        });
        targets.retain(|target| *target != source && valid_broadcast_target(&net, *target));
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() {
            return Ok(());
        }

        let mut direct = HashMap::new();
        if let Some(p2p) = &self.p2p_outbound {
            for target in &targets {
                if Some(*target) == ingress_peer || *target == source {
                    continue;
                }
                let route = if policy.p2p_transports.is_none() {
                    p2p.best_direct_route(*target)
                        .filter(|route| policy.allows_route(route))
                } else {
                    p2p.routes().select_route(*target, None, |route| {
                        route.is_direct() && policy.allows_route(route)
                    })
                };
                if let Some(route) = route {
                    direct.insert(*target, route);
                }
            }
        }

        let target_set = targets.iter().copied().collect::<HashSet<_>>();
        let full_server_coverage =
            !exact_scope && !target_set.is_empty() && target_set.is_subset(&server_union);
        if full_server_coverage {
            return self
                .distribute_with_full_server_coverage(net, packet, targets, direct, ingress_peer)
                .await;
        }

        self.distribute_partial(
            net,
            packet,
            targets,
            direct,
            paths,
            server_union,
            HashSet::new(),
        )
        .await
    }

    async fn distribute_with_full_server_coverage(
        &self,
        _net: NetworkAddr,
        packet: NetPacket<Bytes>,
        targets: Vec<Ipv4Addr>,
        direct: HashMap<Ipv4Addr, Route>,
        ingress_peer: Option<Ipv4Addr>,
    ) -> anyhow::Result<()> {
        let mut sent_direct = Vec::new();
        if let Some(p2p) = &self.p2p_outbound {
            let mut direct = direct.into_iter().collect::<Vec<_>>();
            direct.sort_by(|left, right| {
                left.1
                    .loss_rate()
                    .cmp(&right.1.loss_rate())
                    .then_with(|| left.1.rtt().cmp(&right.1.rtt()))
                    .then_with(|| left.0.cmp(&right.0))
            });
            for (target, route) in direct.into_iter().take(MAX_SELECTIVE_BROADCAST_IPS) {
                if p2p
                    .try_send_raw_to(packet.clone(), &route.route_key())
                    .is_ok()
                {
                    sent_direct.push(target);
                }
            }
        }
        if sent_direct.len() == targets.len() {
            return Ok(());
        }
        let failed = self
            .server_outbound
            .send_raw_broadcast(Some(sent_direct.clone()), packet.clone())
            .await;
        if !failed.is_empty() {
            let paths = self.broadcast_paths(ingress_peer, Ipv4Addr::from(packet.src_id()));
            self.send_p2p_tasks(_net.ip, packet, failed, &paths, &HashSet::new())
                .await;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn distribute_partial(
        &self,
        net: NetworkAddr,
        packet: NetPacket<Bytes>,
        targets: Vec<Ipv4Addr>,
        direct: HashMap<Ipv4Addr, Route>,
        paths: HashMap<Ipv4Addr, Vec<BroadcastPath>>,
        server_union: HashSet<Ipv4Addr>,
        banned_owners: HashSet<Ipv4Addr>,
    ) -> anyhow::Result<()> {
        let direct_targets = direct.keys().copied().collect::<HashSet<_>>();
        let mut server_targets = Vec::new();
        let mut p2p_targets = Vec::new();
        for target in targets {
            if direct_targets.contains(&target) {
                continue;
            }
            if server_union.contains(&target) {
                server_targets.push(target);
            } else {
                p2p_targets.push(target);
            }
        }
        server_targets.sort_by_key(|target| broadcast_target_rank(*target, &paths));

        let mut tasks = plan_p2p_tasks(&p2p_targets, &paths, &banned_owners);
        for task in &mut tasks {
            if direct_targets.contains(&task.owner) && !task.targets.contains(&task.owner) {
                // The relay itself is a one-hop target and therefore outranks
                // every relayed destination when the task is at capacity.
                task.targets.insert(0, task.owner);
                task.targets.truncate(MAX_SELECTIVE_BROADCAST_IPS);
            }
        }
        let relay_owners = tasks.iter().map(|task| task.owner).collect::<HashSet<_>>();
        let mut sent = 0usize;
        let mut retry_targets = Vec::new();
        let mut retry_banned_owners = banned_owners.clone();
        let mut retry_server_allowed = HashSet::new();

        if let Some(p2p) = &self.p2p_outbound {
            for (target, route) in &direct {
                if relay_owners.contains(target) {
                    continue;
                }
                match p2p.try_send_raw_to(packet.clone(), &route.route_key()) {
                    Ok(()) => sent += 1,
                    Err(_) => {
                        retry_targets.push(*target);
                        retry_banned_owners.insert(*target);
                        if server_union.contains(target) {
                            retry_server_allowed.insert(*target);
                        }
                    }
                }
            }
        }

        if !server_targets.is_empty() {
            let failed = self
                .server_outbound
                .send_targeted_broadcast(&server_targets, packet.clone())
                .await;
            if failed.len() < server_targets.len() {
                sent += 1;
            }
            retry_targets.extend(failed);
        }

        if let Some(p2p) = &self.p2p_outbound {
            for task in tasks {
                match self.send_p2p_task(p2p, net.ip, packet.clone(), &task).await {
                    Ok(()) => sent += 1,
                    Err(_) => {
                        let failed_targets = task.targets;
                        let mut banned = banned_owners.clone();
                        banned.insert(task.owner);
                        let retry_sent = self
                            .send_p2p_tasks(
                                net.ip,
                                packet.clone(),
                                failed_targets.clone(),
                                &paths,
                                &banned,
                            )
                            .await;
                        sent += usize::from(!retry_sent.is_empty());
                        let server_fallback = failed_targets
                            .into_iter()
                            .filter(|target| {
                                !retry_sent.contains(target) && server_union.contains(target)
                            })
                            .collect::<Vec<_>>();
                        if !server_fallback.is_empty() {
                            let failed = self
                                .server_outbound
                                .send_targeted_broadcast(&server_fallback, packet.clone())
                                .await;
                            if failed.len() < server_fallback.len() {
                                sent += 1;
                            }
                        }
                    }
                }
            }
        }

        // One synchronous retry for direct/server failures: use an alternate
        // P2P owner first, then an exact server task for what P2P cannot cover.
        if !retry_targets.is_empty() {
            let p2p_sent = self
                .send_p2p_tasks(
                    net.ip,
                    packet.clone(),
                    retry_targets,
                    &paths,
                    &retry_banned_owners,
                )
                .await;
            if !p2p_sent.is_empty() {
                sent += 1;
            }
            let server_retry = retry_server_allowed
                .difference(&p2p_sent)
                .copied()
                .collect::<Vec<_>>();
            if !server_retry.is_empty() {
                let failed = self
                    .server_outbound
                    .send_targeted_broadcast(&server_retry, packet)
                    .await;
                if failed.len() < server_retry.len() {
                    sent += 1;
                }
            }
        }

        // Having no currently usable target is a normal broadcast outcome.
        let _ = sent;
        Ok(())
    }

    fn broadcast_paths(
        &self,
        ingress_peer: Option<Ipv4Addr>,
        source: Ipv4Addr,
    ) -> HashMap<Ipv4Addr, Vec<BroadcastPath>> {
        self.p2p_outbound
            .as_ref()
            .map(P2pOutbound::broadcast_routes)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(target, routes)| {
                let routes = routes
                    .into_iter()
                    .filter(|(owner, _)| *owner != source && Some(*owner) != ingress_peer)
                    .map(|(owner, route)| BroadcastPath { owner, route })
                    .collect::<Vec<_>>();
                (!routes.is_empty()).then_some((target, routes))
            })
            .collect()
    }

    async fn send_p2p_tasks(
        &self,
        local_ip: Ipv4Addr,
        packet: NetPacket<Bytes>,
        targets: Vec<Ipv4Addr>,
        paths: &HashMap<Ipv4Addr, Vec<BroadcastPath>>,
        banned_owners: &HashSet<Ipv4Addr>,
    ) -> HashSet<Ipv4Addr> {
        let Some(p2p) = &self.p2p_outbound else {
            return HashSet::new();
        };
        let mut sent = HashSet::new();
        for task in plan_p2p_tasks(&targets, paths, banned_owners) {
            if self
                .send_p2p_task(p2p, local_ip, packet.clone(), &task)
                .await
                .is_ok()
            {
                sent.extend(task.targets);
            }
        }
        sent
    }

    async fn send_p2p_task(
        &self,
        p2p: &P2pOutbound,
        local_ip: Ipv4Addr,
        inner: NetPacket<Bytes>,
        task: &BroadcastP2pTask,
    ) -> anyhow::Result<()> {
        let payload = SelectiveBroadcast::new(&task.targets, inner.source_buf().clone());
        let mut outer = NetPacket::new(TransmissionBytes::zeroed_size(
            HEAD_LENGTH + payload.encoded_len(),
            p2p.encrypt_reserve(),
        ))?;
        outer.set_msg_type(MsgType::TargetBroadcast);
        outer.set_ttl(1);
        outer.set_src_id(local_ip.into());
        outer.set_dest_id(task.owner.into());
        let mut destination = outer.payload_mut();
        payload.encode(&mut destination)?;
        p2p.try_send_to(outer, &task.route.route_key())
    }

    /// 发送加密后的数据包
    pub async fn send_encrypted_packet(
        &self,
        net: NetworkAddr,
        dest: Ipv4Addr,
        mut packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        self.packet_crypto.encrypt_in_place(&mut packet)?;
        self.send_raw(net, dest, packet).await
    }

    /// 认证并发送 FEC 外层包。FEC 内层已经是普通 AEAD 密文或 QUIC 密文，
    /// 外层只追加认证标签，不再重复加密。
    #[cfg(feature = "fec")]
    pub async fn send_fec_packet(
        &self,
        net: NetworkAddr,
        dest: Ipv4Addr,
        mut packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        self.packet_crypto.authenticate_fec_in_place(&mut packet)?;
        self.send_raw(net, dest, packet).await
    }
}

fn prune_broadcast_seen(seen: &mut HashMap<BroadcastMessageKey, BroadcastSeenEntry>, now: Instant) {
    seen.retain(|_, entry| {
        entry
            .updated
            .is_some_and(|updated| now.duration_since(updated) < BROADCAST_DEDUP_TTL)
    });
    while seen.len() >= BROADCAST_DEDUP_CAPACITY {
        let Some(oldest) = seen
            .iter()
            .min_by_key(|(_, entry)| entry.updated)
            .map(|(key, _)| *key)
        else {
            break;
        };
        seen.remove(&oldest);
    }
}

fn broadcast_seen_entry(
    seen: &mut HashMap<BroadcastMessageKey, BroadcastSeenEntry>,
    key: BroadcastMessageKey,
    now: Instant,
) -> &mut BroadcastSeenEntry {
    seen.entry(key).or_insert_with(|| BroadcastSeenEntry {
        updated: Some(now),
        ..BroadcastSeenEntry::default()
    })
}

fn valid_broadcast_ip(net: &NetworkAddr, ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && ip != net.network().network()
        && ip != net.broadcast
        && net.network().contains(&ip)
}

fn valid_broadcast_target(net: &NetworkAddr, ip: Ipv4Addr) -> bool {
    ip != net.ip && valid_broadcast_ip(net, ip)
}

fn path_quality_cmp(left: &BroadcastPath, right: &BroadcastPath) -> std::cmp::Ordering {
    left.route
        .score()
        .cmp(&right.route.score())
        .then_with(|| right.route.loss_rate().cmp(&left.route.loss_rate()))
        .then_with(|| right.route.rtt().cmp(&left.route.rtt()))
}

fn broadcast_target_rank(
    target: Ipv4Addr,
    paths: &HashMap<Ipv4Addr, Vec<BroadcastPath>>,
) -> (u8, u16, u32, Ipv4Addr) {
    paths
        .get(&target)
        .and_then(|candidates| {
            candidates
                .iter()
                .map(|path| {
                    (
                        path.route.metric(),
                        path.route.loss_rate(),
                        path.route.rtt(),
                        target,
                    )
                })
                .min()
        })
        .unwrap_or((u8::MAX, u16::MAX, u32::MAX, target))
}

fn plan_p2p_tasks(
    targets: &[Ipv4Addr],
    paths: &HashMap<Ipv4Addr, Vec<BroadcastPath>>,
    banned_owners: &HashSet<Ipv4Addr>,
) -> Vec<BroadcastP2pTask> {
    let mut candidates = HashMap::<Ipv4Addr, Vec<BroadcastPath>>::new();
    for target in targets {
        let Some(target_paths) = paths.get(target) else {
            continue;
        };
        let Some(min_metric) = target_paths
            .iter()
            .filter(|path| !banned_owners.contains(&path.owner))
            .map(|path| path.route.metric())
            .min()
        else {
            continue;
        };
        let mut best_by_owner = HashMap::<Ipv4Addr, BroadcastPath>::new();
        for path in target_paths.iter().copied().filter(|path| {
            path.route.metric() == min_metric && !banned_owners.contains(&path.owner)
        }) {
            best_by_owner
                .entry(path.owner)
                .and_modify(|current| {
                    if path_quality_cmp(&path, current).is_gt() {
                        *current = path;
                    }
                })
                .or_insert(path);
        }
        if !best_by_owner.is_empty() {
            candidates.insert(*target, best_by_owner.into_values().collect());
        }
    }

    let mut remaining = candidates.keys().copied().collect::<HashSet<_>>();
    let mut tasks = Vec::new();
    while !remaining.is_empty() {
        let mut owner_stats = HashMap::<Ipv4Addr, (usize, u64, u64)>::new();
        for target in &remaining {
            for path in &candidates[target] {
                let stat = owner_stats.entry(path.owner).or_default();
                stat.0 += 1;
                stat.1 += u64::from(path.route.score());
                stat.2 += u64::from(path.route.metric());
            }
        }
        let Some((owner, _)) = owner_stats.into_iter().max_by(|left, right| {
            left.1
                .0
                .cmp(&right.1.0)
                .then_with(|| left.1.1.cmp(&right.1.1))
                .then_with(|| right.1.2.cmp(&left.1.2))
                .then_with(|| right.0.cmp(&left.0))
        }) else {
            break;
        };

        let mut covered = remaining
            .iter()
            .filter_map(|target| {
                candidates[target]
                    .iter()
                    .find(|path| path.owner == owner)
                    .copied()
                    .map(|path| (*target, path))
            })
            .collect::<Vec<_>>();
        covered.sort_by(|left, right| {
            left.1
                .route
                .metric()
                .cmp(&right.1.route.metric())
                .then_with(|| left.1.route.loss_rate().cmp(&right.1.route.loss_rate()))
                .then_with(|| left.1.route.rtt().cmp(&right.1.route.rtt()))
                .then_with(|| left.0.cmp(&right.0))
        });
        // A single owner gets at most one task. Targets beyond the protocol
        // limit are intentionally dropped, not split or returned to flooding.
        let route = covered
            .iter()
            .map(|(_, path)| *path)
            .max_by(path_quality_cmp)
            .expect("selected broadcast owner must cover at least one target")
            .route;
        for (target, _) in &covered {
            remaining.remove(target);
        }
        let target_list = covered
            .into_iter()
            .take(MAX_SELECTIVE_BROADCAST_IPS)
            .map(|(target, _)| target)
            .collect::<Vec<_>>();
        tasks.push(BroadcastP2pTask {
            owner,
            route,
            targets: target_list,
        });
    }
    tasks
}

fn should_relay_announcement(allow_client_relay: bool, ttl: u8) -> bool {
    allow_client_relay && ttl > 0
}

fn select_path_with(
    policy: &crate::runtime_config::RuntimePolicy,
    net: NetworkAddr,
    dest: Ipv4Addr,
    exclude: Option<&RouteKey>,
    is_data: bool,
    routes: Option<&crate::tunnel_core::p2p::route_table::RouteTable>,
    server_route: impl Fn() -> bool,
) -> Option<SendPath> {
    let allows_relay = !is_data || policy.allows_mode(P2pConnectionMode::ClientRelay);
    let preferred = preferred_turn_plan(net, &policy.turn, &dest);
    if let Some(plan) = preferred {
        for candidate in &plan.candidates {
            match *candidate {
                TurnCandidate::Peer(turn_ip) => {
                    if allows_relay
                        && let Some(route) = routes.and_then(|table| {
                            table.select_relay(dest, Some(turn_ip), exclude, |route| {
                                !is_data || policy.allows_hop(route.route_key())
                            })
                        })
                    {
                        return Some(SendPath::Peer(route));
                    }
                }
                TurnCandidate::Server => {
                    if server_route() {
                        return Some(SendPath::Server);
                    }
                }
            }
        }
        if plan.strict {
            return None;
        }
        if server_route() {
            return Some(SendPath::Server);
        }
        if !allows_relay || plan.is_server_only() {
            return None;
        }
        if let Some(route) = routes.and_then(|table| {
            table.select_route(dest, exclude, |route| {
                !route.is_direct() && (!is_data || policy.allows_route(route))
            })
        }) {
            return Some(SendPath::Fallback(route));
        }
        return routes?
            .select_relay(dest, None, exclude, |route| {
                !is_data || policy.allows_hop(route.route_key())
            })
            .map(SendPath::Fallback);
    }

    if let Some(route) = routes.and_then(|table| {
        table.select_route(dest, exclude, |route| {
            !is_data || policy.allows_route(route)
        })
    }) {
        return Some(SendPath::Peer(route));
    }
    if server_route() {
        return Some(SendPath::Server);
    }
    if !allows_relay {
        return None;
    }
    routes?
        .select_relay(dest, None, exclude, |route| {
            !is_data || policy.allows_hop(route.route_key())
        })
        .map(SendPath::Fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announcement_forwarding_requires_relay_permission_and_remaining_ttl() {
        assert!(!should_relay_announcement(false, 4));
        assert!(!should_relay_announcement(true, 0));
        assert!(should_relay_announcement(true, 1));
    }

    fn route(metric: u8, rtt: u32, loss: u16) -> Route {
        Route::from_with_loss(RouteKey::default(), metric, rtt, loss)
    }

    #[test]
    fn configured_gateway_turn_forces_server_and_peer_turn_stays_p2p() {
        let rules = vec!["10.26.1.0/24,10.26.0.1".parse().unwrap()];
        let target = Ipv4Addr::new(10, 26, 1, 9);
        let network = NetworkAddr {
            gateway: Some(Ipv4Addr::new(10, 26, 0, 1)),
            broadcast: Ipv4Addr::new(10, 26, 255, 255),
            ip: Ipv4Addr::new(10, 26, 0, 8),
            prefix_len: 16,
        };
        assert_eq!(
            preferred_turn_plan(network, &rules, &target),
            Some(PreferredTurnPlan {
                candidates: vec![TurnCandidate::Server],
                strict: false,
            })
        );
        let peer_network = NetworkAddr {
            gateway: Some(Ipv4Addr::new(10, 26, 0, 254)),
            ..network
        };
        assert_eq!(
            preferred_turn_plan(peer_network, &rules, &target),
            Some(PreferredTurnPlan {
                candidates: vec![TurnCandidate::Peer(Ipv4Addr::new(10, 26, 0, 1))],
                strict: false,
            })
        );
        assert_eq!(
            preferred_turn_plan(network, &rules, &network.gateway.unwrap()),
            None
        );
    }

    #[test]
    fn preferred_turn_plan_supports_priority_list_strict_and_longest_prefix() {
        let rules: Vec<TurnRule> = vec![
            "10.26.0.0/16,10.26.0.2,10.26.0.3,10.26.0.1".parse().unwrap(),
            "10.26.1.0/24,10.26.0.4,10.26.0.2,strict".parse().unwrap(),
        ];
        let network = NetworkAddr {
            gateway: Some(Ipv4Addr::new(10, 26, 0, 1)),
            broadcast: Ipv4Addr::new(10, 26, 255, 255),
            ip: Ipv4Addr::new(10, 26, 0, 8),
            prefix_len: 16,
        };
        assert_eq!(
            preferred_turn_plan(network, &rules, &Ipv4Addr::new(10, 26, 2, 9)),
            Some(PreferredTurnPlan {
                candidates: vec![
                    TurnCandidate::Peer(Ipv4Addr::new(10, 26, 0, 2)),
                    TurnCandidate::Peer(Ipv4Addr::new(10, 26, 0, 3)),
                    TurnCandidate::Server,
                ],
                strict: false,
            })
        );
        assert_eq!(
            preferred_turn_plan(network, &rules, &Ipv4Addr::new(10, 26, 1, 9)),
            Some(PreferredTurnPlan {
                candidates: vec![
                    TurnCandidate::Peer(Ipv4Addr::new(10, 26, 0, 4)),
                    TurnCandidate::Peer(Ipv4Addr::new(10, 26, 0, 2)),
                ],
                strict: true,
            })
        );
        // Any listed relay IP itself is never forced through a relay rule.
        assert_eq!(
            preferred_turn_plan(network, &rules, &Ipv4Addr::new(10, 26, 0, 3)),
            None
        );
        assert_eq!(
            preferred_turn_plan(network, &rules, &Ipv4Addr::new(10, 26, 0, 4)),
            None
        );
    }

    #[test]
    fn select_path_honors_multi_relay_priority_and_strict_no_fallback() {
        use crate::context::config::Config;
        use crate::nat::{AllowSubnetExternalRoute, SubnetMappingTable};
        use crate::runtime_config::RuntimePolicy;
        use crate::tunnel_core::p2p::route_table::RouteTable;
        use rustp2p_core::route_table::Protocol;

        let relay1 = Ipv4Addr::new(10, 26, 0, 2);
        let relay2 = Ipv4Addr::new(10, 26, 0, 3);
        let other_peer = Ipv4Addr::new(10, 26, 0, 4);
        let strict_dest = Ipv4Addr::new(10, 26, 1, 9);
        let relaxed_dest = Ipv4Addr::new(10, 26, 2, 9);
        let net = NetworkAddr {
            gateway: Some(Ipv4Addr::new(10, 26, 0, 1)),
            broadcast: Ipv4Addr::new(10, 26, 255, 255),
            ip: Ipv4Addr::new(10, 26, 0, 8),
            prefix_len: 16,
        };
        let key1 = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1001".parse().unwrap(),
            "127.0.0.1:2001".parse().unwrap(),
        );
        let key2 = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1002".parse().unwrap(),
            "127.0.0.1:2002".parse().unwrap(),
        );
        let key_other = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1003".parse().unwrap(),
            "127.0.0.1:2003".parse().unwrap(),
        );
        let table = RouteTable::new();
        table.add_owner_route(relay1, key1);
        table.add_owner_route(relay2, key2);
        table.add_owner_route(other_peer, key_other);

        let config = Config {
            turn: vec![
                "10.26.0.0/16,10.26.0.2,10.26.0.3".parse().unwrap(),
                "10.26.1.0/24,10.26.0.2,10.26.0.3,strict".parse().unwrap(),
            ],
            ..Config::default()
        };
        let policy = RuntimePolicy::from_config_with_handles(
            &config,
            #[cfg(feature = "fec")]
            None,
            SubnetMappingTable::default(),
            AllowSubnetExternalRoute::new(Vec::new()),
            AllowSubnetExternalRoute::new(Vec::new()),
        );

        // Priority 1: relay1 is chosen first.
        match select_path_with(&policy, net, strict_dest, None, true, Some(&table), || true) {
            Some(SendPath::Peer(r)) => assert_eq!(r.route_key(), key1),
            other => panic!("expected relay1, got {other:?}"),
        }

        // Suppress relay1 -> failover to priority 2 (relay2).
        table.suppress_path(strict_dest, relay1);
        match select_path_with(&policy, net, strict_dest, None, true, Some(&table), || true) {
            Some(SendPath::Peer(r)) => assert_eq!(r.route_key(), key2),
            other => panic!("expected relay2, got {other:?}"),
        }

        // Suppress both relay1 and relay2:
        // - strict_dest (/24 strict) MUST NOT fall back to server or other_peer.
        table.suppress_path(strict_dest, relay2);
        assert!(
            select_path_with(&policy, net, strict_dest, None, true, Some(&table), || true)
                .is_none()
        );
        assert!(
            select_path_with(&policy, net, strict_dest, None, true, Some(&table), || false)
                .is_none()
        );

        // - relaxed_dest (/16 non-strict) falls back to server first, then other_peer.
        table.suppress_path(relaxed_dest, relay1);
        table.suppress_path(relaxed_dest, relay2);
        assert!(matches!(
            select_path_with(&policy, net, relaxed_dest, None, true, Some(&table), || true),
            Some(SendPath::Server)
        ));
        match select_path_with(&policy, net, relaxed_dest, None, true, Some(&table), || false) {
            Some(SendPath::Fallback(r)) => assert_eq!(r.route_key(), key_other),
            other => panic!("expected fallback to other_peer, got {other:?}"),
        }
    }

    #[test]
    fn relay_message_type_respects_independent_capabilities() {
        assert_eq!(
            relay_msg_type_for(Some(ClientType::Ikev2), true, false),
            Some(MsgType::Ikev2Relay)
        );
        assert_eq!(
            relay_msg_type_for(Some(ClientType::Wireguard), false, true),
            Some(MsgType::WireGuardRelay)
        );
        assert_eq!(
            relay_msg_type_for(Some(ClientType::Ikev2), false, true),
            None
        );
        assert_eq!(
            relay_msg_type_for(Some(ClientType::Wireguard), true, false),
            None
        );
        assert_eq!(relay_msg_type_for(Some(ClientType::Vnt), true, true), None);
    }

    #[test]
    fn p2p_broadcast_planner_uses_only_shortest_paths_and_greedy_owner() {
        let a = Ipv4Addr::new(10, 0, 0, 2);
        let b = Ipv4Addr::new(10, 0, 0, 3);
        let x = Ipv4Addr::new(10, 0, 0, 10);
        let y = Ipv4Addr::new(10, 0, 0, 11);
        let z = Ipv4Addr::new(10, 0, 0, 12);
        let paths = HashMap::from([
            (
                x,
                vec![
                    BroadcastPath {
                        owner: a,
                        route: route(2, 20, 0),
                    },
                    BroadcastPath {
                        owner: b,
                        route: route(3, 1, 0),
                    },
                ],
            ),
            (
                y,
                vec![BroadcastPath {
                    owner: a,
                    route: route(2, 30, 0),
                }],
            ),
            (
                z,
                vec![BroadcastPath {
                    owner: b,
                    route: route(2, 10, 0),
                }],
            ),
        ]);
        let tasks = plan_p2p_tasks(&[x, y, z], &paths, &HashSet::new());
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].owner, a);
        assert_eq!(tasks[0].targets, vec![x, y]);
        assert_eq!(tasks[1].owner, b);
        assert_eq!(tasks[1].targets, vec![z]);
    }

    #[test]
    fn p2p_broadcast_task_is_not_split_beyond_255_targets() {
        let owner = Ipv4Addr::new(10, 0, 0, 2);
        let targets = (1..=300)
            .map(|value| Ipv4Addr::from(0x0a00_1000u32 + value))
            .collect::<Vec<_>>();
        let paths = targets
            .iter()
            .copied()
            .map(|target| {
                (
                    target,
                    vec![BroadcastPath {
                        owner,
                        route: route(2, 20, 0),
                    }],
                )
            })
            .collect::<HashMap<_, _>>();
        let tasks = plan_p2p_tasks(&targets, &paths, &HashSet::new());
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].targets.len(), 255);
    }

    #[test]
    fn target_aware_state_accepts_disjoint_shards_and_one_delivery() {
        let now = Instant::now();
        let source = Ipv4Addr::new(10, 0, 0, 1);
        let mut seen = HashMap::new();
        let entry = broadcast_seen_entry(&mut seen, (source, 7), now);
        assert!(entry.targets.insert(Ipv4Addr::new(10, 0, 0, 2)));
        assert!(!entry.targets.insert(Ipv4Addr::new(10, 0, 0, 2)));
        assert!(entry.targets.insert(Ipv4Addr::new(10, 0, 0, 3)));
        assert!(!entry.delivered);
        entry.delivered = true;
        assert!(entry.delivered);
    }
}

#[derive(Clone)]
pub(crate) struct HybridOutbound {
    network: SharedNetworkAddr,
    server_info: ServerInfoCollection,
    traffic_stats: TrafficStats,
    basic_outbound: BasicOutbound,
    external_route: SubnetExternalRoute,
    subnet_packet_mapper: SubnetPacketMapper,
    policy: RuntimePolicyStore,
    dns_gateway_overrides: crate::dns_router::DnsGatewayOverrides,
}
impl HybridOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: SharedNetworkAddr,
        server_info: ServerInfoCollection,
        traffic_stats: TrafficStats,
        basic_outbound: BasicOutbound,
        external_route: SubnetExternalRoute,
        subnet_packet_mapper: SubnetPacketMapper,
        policy: RuntimePolicyStore,
    ) -> Self {
        Self {
            network,
            server_info,
            traffic_stats,
            basic_outbound,
            external_route,
            subnet_packet_mapper,
            policy,
            dns_gateway_overrides: crate::dns_router::DnsGatewayOverrides::default(),
        }
    }
    pub(crate) fn with_dns_gateway_overrides(
        mut self,
        overrides: crate::dns_router::DnsGatewayOverrides,
    ) -> Self {
        self.dns_gateway_overrides = overrides;
        self
    }
    pub fn is_relay_client(&self, ip: &Ipv4Addr) -> bool {
        self.relay_msg_type(ip).is_some()
    }
    fn relay_msg_type(&self, ip: &Ipv4Addr) -> Option<MsgType> {
        let policy = self.policy.load();
        relay_msg_type_for(
            self.server_info.client_type(ip),
            policy.allow_ikev2,
            policy.allow_wireguard,
        )
    }
    pub async fn server_relay_outbound(
        &self,
        net: NetworkAddr,
        data: TransmissionBytes,
        dest: Ipv4Addr,
    ) -> anyhow::Result<()> {
        self.server_relay_outbound_to(net, data, dest, None).await
    }

    async fn server_relay_outbound_to(
        &self,
        net: NetworkAddr,
        mut data: TransmissionBytes,
        dest: Ipv4Addr,
        tagged_gateway: Option<Ipv4Addr>,
    ) -> anyhow::Result<()> {
        let Some(msg_type) = self.relay_msg_type(&dest) else {
            return Ok(());
        };
        let Some(ipv4) = Ipv4Packet::new(data.as_ref()) else {
            return Ok(());
        };
        let header_length = ipv4.get_header_length() as usize * 4;
        let total_length = ipv4.get_total_length() as usize;
        if header_length < Ipv4Packet::minimum_packet_size()
            || total_length < header_length
            || total_length > data.len()
            || (ipv4.get_source() != net.ip
                && !self.policy.load().relay_subnets.allow(&ipv4.get_source()))
            || (ipv4.get_destination() != dest
                && tagged_gateway != Some(dest)
                && self.source_route(net, ipv4.get_source(), ipv4.get_destination()) != Some(dest))
        {
            return Ok(());
        }
        if total_length < data.len() {
            let trailing = data.len() - total_length;
            data.shrink_end(trailing);
        }
        let len = data.len() as u64;
        data.retreat_head(HEAD_LENGTH)?;
        let mut packet = NetPacket::new(data)?;
        packet.set_msg_type(msg_type);
        packet.set_src_id(net.ip.into());
        packet.set_dest_id(dest.into());
        packet.set_ttl(15);
        self.basic_outbound.send_server_raw(dest, packet).await?;
        self.traffic_stats.record_tx(dest, len);
        Ok(())
    }
    #[cfg(target_os = "android")]
    pub(crate) fn android_tagged_gateway(
        &self,
        net: NetworkAddr,
        packet: &Ipv4Packet<'_>,
    ) -> Option<Ipv4Addr> {
        let destination = packet.get_destination();
        if packet.get_source() != net.ip
            || net.network().contains(&destination)
            || self.external_route.specific_route(&destination).is_some()
        {
            return None;
        }
        self.policy.android_gateway(packet.get_dscp()).filter(|gateway| {
            net.network().contains(gateway) && *gateway != net.ip
                && *gateway != net.broadcast && *gateway != net.network().network()
        })
    }
    #[cfg(feature = "quic")]
    pub async fn outbound_raw(
        &self,
        dest: Ipv4Addr,
        mut packet: NetPacket<TransmissionBytes>,
    ) -> anyhow::Result<()> {
        let Some(net) = self.network.get() else {
            bail!("Not src ip")
        };
        if packet.src_id() == 0 {
            packet.set_src_id(net.ip.into());
        }

        let len = packet.buffer().len() as u64;

        #[cfg(feature = "fec")]
        if let Some(fec_encoder) = &self.policy.load().fec_encoder {
            let packet = fec_encoder.encode(packet)?;
            self.basic_outbound
                .send_fec_packet(net, dest, packet)
                .await?;
            self.traffic_stats.record_tx(dest, len);
            return Ok(());
        }
        self.basic_outbound.send_raw(net, dest, packet).await?;
        self.traffic_stats.record_tx(dest, len);
        Ok(())
    }
    pub async fn ipv4_outbound_common(&self, data: TransmissionBytes) -> anyhow::Result<()> {
        let Some(net) = self.network.get() else {
            bail!("Not src ip")
        };
        self.ipv4_outbound(net, data).await
    }
    #[cfg(feature = "quic")]
    pub(crate) fn has_source_gateway(&self, net: NetworkAddr, ipv4: &Ipv4Packet<'_>) -> bool {
        let src = ipv4.get_source();
        let dst = ipv4.get_destination();
        if self.external_route.specific_route(&dst).is_some() {
            return false;
        }
        if self.dns_gateway_override(net, ipv4).is_some() {
            return true;
        }
        let policy = self.policy.load();
        (cfg!(target_os = "linux") || cfg!(target_os = "android") && policy.no_nat)
            && policy.lan_policies.lookup(src)
                .is_some_and(|p| p.mode != crate::context::config::LanMode::Direct)
    }
    fn dns_gateway_override(&self, net: NetworkAddr, ipv4: &Ipv4Packet<'_>) -> Option<Ipv4Addr> {
        if ipv4.get_source() != net.ip || net.network().contains(&ipv4.get_destination()) {
            return None;
        }
        let (proto, sport) = extract_transport_sport(ipv4)?;
        self.dns_gateway_overrides.lookup(proto, sport).filter(|g| {
            net.network().contains(g)
                && *g != net.ip
                && *g != net.broadcast
                && *g != net.network().network()
        })
    }
    fn source_route(&self, net: NetworkAddr, src: Ipv4Addr, dst: Ipv4Addr) -> Option<Ipv4Addr> {
        let policy = self.policy.load();
        resolve_source_route(
            net,
            src,
            dst,
            &self.external_route,
            &policy.lan_policies,
            cfg!(target_os = "linux") || (cfg!(target_os = "android") && policy.no_nat),
        )
    }
    pub async fn ipv4_outbound(
        &self,
        net: NetworkAddr,
        data: TransmissionBytes,
    ) -> anyhow::Result<()> {
        let Some(ipv4) = Ipv4Packet::new(data.as_ref()) else {
            return Ok(());
        };
        let source = ipv4.get_source();
        let mut dest = ipv4.get_destination();
        let len = data.len() as u64;
        let dest_is_overlay = net.network().contains(&dest);
        let dns_override = if !dest_is_overlay && self.external_route.specific_route(&dest).is_none() {
            self.dns_gateway_override(net, &ipv4)
        } else {
            None
        };
        #[cfg(target_os = "android")]
        let tagged_gateway = self.android_tagged_gateway(net, &ipv4);
        #[cfg(not(target_os = "android"))]
        let tagged_gateway = None;
        #[cfg(target_os = "android")]
        let data = if tagged_gateway.is_some() {
            let mut data = data;
            let mut packet = pnet_packet::ipv4::MutableIpv4Packet::new(data.as_mut())
                .expect("already parsed IPv4 packet");
            packet.set_dscp(0);
            packet.set_checksum(pnet_packet::ipv4::checksum(&packet.to_immutable()));
            data
        } else {
            data
        };
        if !dest_is_overlay {
            if let Some(v) = tagged_gateway
                .or(dns_override)
                .or_else(|| self.source_route(net, source, dest))
            {
                dest = v;
            } else {
                return Ok(());
            }
        }
        // On an output node, replies leave the physical network with their real
        // source. Restore the mapped source immediately before tunnelling them
        // back to the overlay peer. Access-side packets remain untouched.
        let packets = if dest_is_overlay {
            let policy = self.policy.load();
            if let Some(mapped) = policy.subnet_mapping.reverse(source) {
                self.subnet_packet_mapper
                    .map_source(dest, data, 0, source, mapped)?
            } else {
                vec![data]
            }
        } else {
            vec![data]
        };
        if self.is_relay_client(&dest) {
            for data in packets {
                self.server_relay_outbound_to(net, data, dest, tagged_gateway).await?;
            }
            return Ok(());
        }
        for data in packets {
            self.ipv4_outbound_to(net, data, dest).await?;
        }
        self.traffic_stats.record_tx(dest, len);
        Ok(())
    }

    /// Raw IPv6 uses the same overlay envelope, crypto and route selection as IPv4.
    pub async fn ipv6_outbound(
        &self,
        net: NetworkAddr,
        data: TransmissionBytes,
        dest: Ipv4Addr,
    ) -> anyhow::Result<()> {
        let len = data.len() as u64;
        self.ipv4_outbound_to(net, data, dest).await?;
        self.traffic_stats.record_tx(dest, len);
        Ok(())
    }

    async fn ipv4_outbound_to(
        &self,
        net: NetworkAddr,
        mut data: TransmissionBytes,
        dest: Ipv4Addr,
    ) -> anyhow::Result<()> {
        data.retreat_head(HEAD_LENGTH)?;
        let mut packet = NetPacket::new(data)?;
        packet.set_msg_type(MsgType::Turn);
        packet.set_src_id(net.ip.into());
        packet.set_ttl(15);
        packet.set_dest_id(dest.into());

        let policy = self.policy.load();
        packet = policy
            .packet_compression
            .compress(packet, self.basic_outbound.encrypt_reserve())?;

        #[cfg(feature = "fec")]
        if let Some(fec_encoder) = &policy.fec_encoder {
            self.basic_outbound.encrypt_in_place(&mut packet)?;
            let packet = fec_encoder.encode(packet)?;
            return self.basic_outbound.send_fec_packet(net, dest, packet).await;
        }
        self.basic_outbound
            .send_encrypted_packet(net, dest, packet)
            .await
    }

    pub async fn ethernet_ipv4_outbound(
        &self,
        net: NetworkAddr,
        data: TransmissionBytes,
        source: Ipv4Addr,
        mut dest: Ipv4Addr,
    ) -> anyhow::Result<()> {
        if self.is_relay_client(&dest) {
            let Some(ip) = crate::ethernet::strip_ipv4(data) else {
                return Ok(());
            };
            return self.server_relay_outbound(net, ip, dest).await;
        }
        if net.gateway == Some(dest) {
            let Some(ip) = crate::ethernet::strip_ipv4(data) else {
                return Ok(());
            };
            return self.ipv4_gateway_outbound(net, ip).await;
        }
        if dest.is_multicast() || dest == net.broadcast || dest.is_broadcast() {
            if self.policy.load().no_broadcast {
                return Ok(());
            }
            return self.ethernet_broadcast_outbound(net, data).await;
        }
        let dest_is_overlay = net.network().contains(&dest);
        if !dest_is_overlay {
            if let Some(route) = self.source_route(net, source, dest) {
                dest = route;
            } else {
                return Ok(());
            }
        }
        if self.is_relay_client(&dest) {
            let Some(ip) = crate::ethernet::strip_ipv4(data) else {
                return Ok(());
            };
            return self.server_relay_outbound(net, ip, dest).await;
        }
        let packets = if dest_is_overlay {
            let Some(frame) = crate::ethernet::parse_frame(data.as_ref()) else {
                return Ok(());
            };
            let Some(ipv4) = Ipv4Packet::new(&data[frame.payload_offset..]) else {
                return Ok(());
            };
            let source = ipv4.get_source();
            let policy = self.policy.load();
            if let Some(mapped) = policy.subnet_mapping.reverse(source) {
                self.subnet_packet_mapper.map_source(
                    dest,
                    data,
                    frame.payload_offset,
                    source,
                    mapped,
                )?
            } else {
                vec![data]
            }
        } else {
            vec![data]
        };
        for packet in packets {
            self.ethernet_unicast_outbound(net, dest, packet).await?;
        }
        Ok(())
    }

    pub async fn ethernet_unicast_outbound(
        &self,
        net: NetworkAddr,
        dest: Ipv4Addr,
        mut data: TransmissionBytes,
    ) -> anyhow::Result<()> {
        let len = data.len() as u64;
        data.retreat_head(HEAD_LENGTH)?;
        let mut packet = NetPacket::new(data)?;
        packet.set_msg_type(MsgType::Turn);
        packet.set_src_id(net.ip.into());
        packet.set_dest_id(dest.into());
        packet.set_ttl(15);
        packet.set_ethernet_flag(true);
        let policy = self.policy.load();
        let packet = policy
            .packet_compression
            .compress(packet, self.basic_outbound.encrypt_reserve())?;
        #[cfg(feature = "fec")]
        if let Some(fec_encoder) = &policy.fec_encoder {
            let mut packet = packet;
            self.basic_outbound.encrypt_in_place(&mut packet)?;
            let packet = fec_encoder.encode(packet)?;
            self.basic_outbound
                .send_fec_packet(net, dest, packet)
                .await?;
            self.traffic_stats.record_tx(dest, len);
            return Ok(());
        }
        self.basic_outbound
            .send_encrypted_packet(net, dest, packet)
            .await?;
        self.traffic_stats.record_tx(dest, len);
        Ok(())
    }
    pub async fn ipv4_gateway_outbound(
        &self,
        net: NetworkAddr,
        mut data: TransmissionBytes,
    ) -> anyhow::Result<()> {
        data.retreat_head(HEAD_LENGTH)?;
        let mut packet = NetPacket::new(data)?;
        packet.set_msg_type(MsgType::Turn);
        packet.set_src_id(net.ip.into());
        let Some(gateway) = net.gateway else {
            return Ok(());
        };
        packet.set_dest_id(gateway.into());
        packet.set_ttl(15);
        packet.set_gateway_flag(true);
        self.basic_outbound.send_default_raw(packet).await?;
        Ok(())
    }
    pub async fn ipv4_broadcast_outbound(
        &self,
        net: NetworkAddr,
        mut data: TransmissionBytes,
    ) -> anyhow::Result<()> {
        data.retreat_head(HEAD_LENGTH)?;
        let mut packet = NetPacket::new(data)?;
        packet.set_msg_type(MsgType::Broadcast);
        packet.set_src_id(net.ip.into());
        packet.set_dest_id(Ipv4Addr::BROADCAST.into());
        packet.set_ttl(15);
        let policy = self.policy.load();
        let mut packet = policy
            .packet_compression
            .compress(packet, self.basic_outbound.encrypt_reserve())?;
        self.basic_outbound.encrypt_in_place(&mut packet)?;
        let packet_bytes = packet.into_bytes();
        self.basic_outbound
            .distribute_broadcast(net, packet_bytes, None, None)
            .await
    }

    pub async fn ethernet_broadcast_outbound(
        &self,
        net: NetworkAddr,
        mut data: TransmissionBytes,
    ) -> anyhow::Result<()> {
        data.retreat_head(HEAD_LENGTH)?;
        let mut packet = NetPacket::new(data)?;
        packet.set_msg_type(MsgType::Broadcast);
        packet.set_src_id(net.ip.into());
        packet.set_dest_id(Ipv4Addr::BROADCAST.into());
        packet.set_ttl(15);
        packet.set_ethernet_flag(true);
        let policy = self.policy.load();
        let mut packet = policy
            .packet_compression
            .compress(packet, self.basic_outbound.encrypt_reserve())?;
        self.basic_outbound.encrypt_in_place(&mut packet)?;
        let packet_bytes = packet.into_bytes();
        self.basic_outbound
            .distribute_broadcast(net, packet_bytes, None, None)
            .await
    }
    pub fn has_route(&self, net: NetworkAddr, dest: &Ipv4Addr) -> bool {
        self.basic_outbound.exists_route(net, dest)
    }

    #[cfg(target_os = "android")]
    pub(crate) fn has_external_route(&self, destination: &Ipv4Addr) -> bool {
        self.external_route.route(destination).is_some()
    }

    pub fn no_broadcast(&self) -> bool {
        self.policy.load().no_broadcast
    }

    pub fn no_nat(&self) -> bool {
        self.policy.load().no_nat
    }
}

fn extract_transport_sport(ipv4: &Ipv4Packet<'_>) -> Option<(u8, u16)> {
    use pnet_packet::Packet;
    let proto = ipv4.get_next_level_protocol().0;
    if proto != 6 && proto != 17 {
        return None;
    }
    let payload = ipv4.payload();
    if payload.len() < 2 {
        return None;
    }
    Some((proto, u16::from_be_bytes([payload[0], payload[1]])))
}

fn resolve_source_route(
    net: NetworkAddr,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    external_route: &SubnetExternalRoute,
    lan_policies: &crate::context::lan_trie::LanTrie,
    use_lan_policies: bool,
) -> Option<Ipv4Addr> {
    // Explicit non-default subnet routes (e.g. 192.168.69.0/24 -> 192.168.226.69)
    // always take precedence over per-source egress gateway policies.
    if let Some(target) = external_route.specific_route(&dst) {
        return Some(target);
    }
    if use_lan_policies
        && !net.network().contains(&dst)
        && let Some(p) = lan_policies.lookup(src)
        && p.mode != crate::context::config::LanMode::Direct
    {
        return p.gateway.filter(|g| {
            net.network().contains(g)
                && *g != net.ip
                && *g != net.broadcast
                && *g != net.network().network()
        });
    }
    external_route.route(&dst)
}

#[cfg(test)]
mod source_route_tests {
    use super::*;
    use crate::context::config::parse_lan_policies;
    use crate::context::lan_trie::LanTrie;
    use crate::nat::NetInput;

    #[test]
    fn explicit_subnet_route_wins_over_lan_policy_gateway() {
        let net = NetworkAddr {
            ip: Ipv4Addr::new(192, 168, 226, 60),
            prefix_len: 24,
            broadcast: Ipv4Addr::new(192, 168, 226, 255),
            gateway: Some(Ipv4Addr::new(192, 168, 226, 1)),
        };
        let external_route = SubnetExternalRoute::default();
        external_route.apply_routes(vec![
            NetInput {
                net: "192.168.69.0/24".parse().unwrap(),
                target_ip: Ipv4Addr::new(192, 168, 226, 69),
            },
            NetInput {
                net: "0.0.0.0/0".parse().unwrap(),
                target_ip: Ipv4Addr::new(192, 168, 226, 99),
            },
        ]);
        let lan_policies = LanTrie::from(
            parse_lan_policies(&["192.168.60.123 smart 192.168.226.23".into()], None).unwrap(),
        );

        let src = Ipv4Addr::new(192, 168, 60, 123);
        // Custom subnet route 192.168.69.0/24 must go to 192.168.226.69, not smart gateway 192.168.226.23.
        assert_eq!(
            resolve_source_route(
                net,
                src,
                Ipv4Addr::new(192, 168, 69, 9),
                &external_route,
                &lan_policies,
                true,
            ),
            Some(Ipv4Addr::new(192, 168, 226, 69))
        );
        // Public overseas traffic (matching only 0.0.0.0/0) still uses the client's smart gateway.
        assert_eq!(
            resolve_source_route(
                net,
                src,
                Ipv4Addr::new(8, 8, 8, 8),
                &external_route,
                &lan_policies,
                true,
            ),
            Some(Ipv4Addr::new(192, 168, 226, 23))
        );
        // Other clients without a lan_policy fall back to the default 0.0.0.0/0 route.
        assert_eq!(
            resolve_source_route(
                net,
                Ipv4Addr::new(192, 168, 60, 200),
                Ipv4Addr::new(8, 8, 8, 8),
                &external_route,
                &lan_policies,
                true,
            ),
            Some(Ipv4Addr::new(192, 168, 226, 99))
        );
    }
}
