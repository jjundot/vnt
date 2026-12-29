use crate::context::config::{PunchRule, punch_model_for, restrict_punch_model};
use crate::context::nat::{MyNatInfo, PunchBackoff, PunchPermit};
use crate::context::{ServerInfoCollection, SharedNetworkAddr};
use crate::crypto::PacketCrypto;
use crate::protocol::client_message::{
    NETWORK_CODE_HASH_LEN, NodeIdentityTemplate, PunchInfo, network_code_hash,
};
use crate::protocol::ip_packet_protocol::{HEAD_LENGTH, MsgType, NetPacket};
use crate::protocol::transmission::TransmissionBytes;
use crate::runtime_config::RuntimePolicyStore;
use crate::tunnel_core::outbound::BasicOutbound;
use crate::tunnel_core::p2p::node_info::NodeInfoMap;
use crate::tunnel_core::p2p::route_table::RouteTable;
use crate::tunnel_core::server::outbound::ServerOutbound;
use anyhow::bail;
use log::error;
use parking_lot::Mutex;
use rand::{RngExt, seq::SliceRandom};
use rustp2p_core::nat::NatInfo;
use rustp2p_core::punch::{PunchModel, PunchPolicy, PunchPolicySet, Puncher};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const PREDICTED_PORTS: usize = 20;
const RANDOM_PORTS: usize = 30;
const MAX_LAN_ADDRESSES: usize = 8;

// One pacer across all peers, networks and sockets in the app. Hold the
// guard until the actual send. Idle time cannot accumulate burst credits.
struct Ipv4Pacer(tokio::sync::Mutex<Option<tokio::time::Instant>>);
static IPV4_PACER: Ipv4Pacer = Ipv4Pacer(tokio::sync::Mutex::const_new(None));

impl Ipv4Pacer {
    async fn run(&self, send: impl FnOnce()) {
        let mut last = self.0.lock().await;
        if let Some(previous) = *last {
            tokio::time::sleep_until(previous + Duration::from_millis(20)).await;
        }
        send();
        *last = Some(tokio::time::Instant::now());
    }
}

const PUNCH_POLICIES: [PunchPolicy; 4] = [
    PunchPolicy::IPv4Tcp,
    PunchPolicy::IPv4Udp,
    PunchPolicy::IPv6Tcp,
    PunchPolicy::IPv6Udp,
];

pub struct PunchTaskContext {
    pub network: SharedNetworkAddr,
    pub server_info: ServerInfoCollection,
    pub punch_backoff: PunchBackoff,
    pub punch_info_getter: PunchInfoGetter,
    pub policy: RuntimePolicyStore,
    pub node_info_map: NodeInfoMap,
}

pub type PunchInfoGetter = std::sync::Arc<dyn Fn(Ipv4Addr) -> Option<PunchInfo> + Send + Sync>;

fn is_other_peer(src_ip: Ipv4Addr, dest_ip: Ipv4Addr) -> bool {
    dest_ip != src_ip
}

pub async fn punch_task(
    tunnel_to_server: ServerOutbound,
    route_table: RouteTable,
    ctx: PunchTaskContext,
) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let Some(src_ip) = ctx.network.ip() else {
            continue;
        };
        if !ctx.server_info.is_any_server_connected(None) {
            continue;
        }
        let policy = ctx.policy.load();
        if policy.punch_disabled_globally() {
            continue;
        }
        let mut list = ctx.server_info.client_online_ips();
        list.retain(|dest_ip| {
            is_other_peer(src_ip, *dest_ip)
                && policy.allows_punch_with(*dest_ip)
                && !ctx.server_info.is_peer_punch_disabled(dest_ip)
                && ctx.punch_backoff.should_punch(*dest_ip)
        });
        drop(policy);
        list.shuffle(&mut rand::rng());
        list.sort_by_cached_key(|peer| route_table.p2p_num(peer) > 0);
        let mut budget = ctx.punch_backoff.available_slots();
        for dest_ip in list {
            if budget == 0 {
                break;
            }
            let Some(punch_info) = reserve_round(&ctx, &route_table, dest_ip) else {
                continue;
            };
            budget -= 1;
            log::info!("punching {dest_ip}");

            let data = punch_info.encode();
            let mut net_packet = NetPacket::new(TransmissionBytes::zeroed_size(
                HEAD_LENGTH + data.len(),
                tunnel_to_server.encrypt_reserve(),
            ))?;
            net_packet.set_msg_type(MsgType::PunchStart1);
            net_packet.set_ttl(2);
            net_packet.set_src_id(src_ip.into());
            net_packet.set_dest_id(dest_ip.into());
            net_packet.set_payload(data.as_ref())?;
            if let Err(e) = tunnel_to_server.send(dest_ip, net_packet).await {
                error!("punch send error {:?}", e);
            }
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
struct LanAddresses {
    underlay_revision: u64,
    transports: (bool, bool),
    local: Vec<Ipv4Addr>,
    remote: Vec<Ipv4Addr>,
}

fn lan_addresses(info: &NatInfo, overlay: Option<ipnet::Ipv4Net>) -> Vec<Ipv4Addr> {
    let mut addresses: Vec<_> = std::iter::once(info.local_ipv4)
        .chain(info.local_ipv4s.iter().copied())
        .filter(|ip| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !overlay.is_some_and(|net| net.contains(ip))
        })
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

async fn run_lan_probe(
    failures: &Mutex<HashMap<Ipv4Addr, LanAddresses>>,
    peer: Ipv4Addr,
    addresses: LanAddresses,
    stopped: impl Fn() -> bool,
    probe: impl std::future::Future<Output = bool>,
) {
    // The per-peer PunchPermit already serializes rounds. Record only a
    // completed round that actually attempted traffic and did not find a route.
    if stopped() || failures.lock().get(&peer) == Some(&addresses) {
        return;
    }
    if probe.await {
        let mut failures = failures.lock();
        if !stopped() {
            failures.insert(peer, addresses);
        }
    }
}

#[derive(Clone)]
pub struct NatPuncher {
    network: SharedNetworkAddr,
    routes: RouteTable,
    local_nat: MyNatInfo,
    punch_backoff: PunchBackoff,
    puncher: Option<Puncher>,
    packet_crypto: PacketCrypto,
    lan_attempts: Arc<Mutex<HashMap<Ipv4Addr, LanAddresses>>>,
    policy: RuntimePolicyStore,
    network_code_hash: [u8; NETWORK_CODE_HASH_LEN],
}

impl NatPuncher {
    pub fn new(
        network: SharedNetworkAddr,
        routes: RouteTable,
        local_nat: MyNatInfo,
        punch_backoff: PunchBackoff,
        puncher: Option<Puncher>,
        packet_crypto: PacketCrypto,
        policy: RuntimePolicyStore,
        identity: NodeIdentityTemplate,
    ) -> Self {
        Self {
            network,
            routes,
            local_nat,
            punch_backoff,
            puncher,
            packet_crypto,
            lan_attempts: Arc::default(),
            policy,
            network_code_hash: network_code_hash(&identity.network_code),
        }
    }
    pub fn punch(
        &self,
        dest_ip: Ipv4Addr,
        punch_info: PunchInfo,
    ) -> anyhow::Result<Option<PunchPolicySet>> {
        let Some(puncher) = self.puncher.clone() else {
            return Ok(None);
        };
        if self.policy.load().no_punch {
            return Ok(None);
        }
        let Some((permit, punch_model, effective_policies)) =
            self.start_round(dest_ip, &punch_info)
        else {
            return Ok(None);
        };
        self.spawn_punch(
            puncher,
            dest_ip,
            punch_info,
            punch_model,
            Some(Duration::from_millis(50)),
            permit,
        )?;
        Ok(Some(effective_policies))
    }
    pub fn punch_uncheck(&self, dest_ip: Ipv4Addr, punch_info: PunchInfo) -> anyhow::Result<()> {
        self.punch_uncheck_delay(dest_ip, punch_info, None)
    }
    fn punch_uncheck_delay(
        &self,
        dest_ip: Ipv4Addr,
        punch_info: PunchInfo,
        time: Option<Duration>,
    ) -> anyhow::Result<()> {
        let Some(puncher) = self.puncher.clone() else {
            return Ok(());
        };
        if self.policy.load().no_punch {
            return Ok(());
        }
        let Some((permit, punch_model, _)) = self.start_round(dest_ip, &punch_info) else {
            return Ok(());
        };
        self.spawn_punch(puncher, dest_ip, punch_info, punch_model, time, permit)
    }
    fn start_round(
        &self,
        dest_ip: Ipv4Addr,
        punch_info: &PunchInfo,
    ) -> Option<(PunchPermit, PunchModel, PunchPolicySet)> {
        self.network.ip()?;
        let policy = self.policy.load();
        let mut missing = automatic_policies(
            &self.routes,
            &dest_ip,
            &punch_info.punch_model,
            policy.p2p_transports.as_deref(),
        );
        if punch_info.nat_info.ipv6.is_none()
            || self.local_nat.get().and_then(|info| info.ipv6).is_none()
        {
            missing = intersect_punch_policies(&missing, &PunchPolicySet::ipv4());
        }
        let (_, allowed) = effective_punch_model(&policy.punch_model, dest_ip, missing)?;
        let (direct, tcp) = connectivity(&self.routes, dest_ip, &self.policy);
        let (permit, selected) = self
            .punch_backoff
            .start_round(dest_ip, &allowed, direct, tcp)?;
        let mut model = PunchModel::empty();
        model.and(selected.clone());
        Some((permit, model, selected))
    }
    pub(crate) fn lan_route_established(&self, peer: Ipv4Addr, endpoint: SocketAddr, lan: bool) {
        if !lan {
            self.local_nat.record_punch_event(format_args!(
                "peer={peer} direct confirmed endpoint={endpoint}"
            ));
        }
        if lan {
            self.local_nat
                .record_lan_diagnostic(peer, "confirmed", Some(endpoint));
        }
        let mut failures = self.lan_attempts.lock();
        if let std::net::IpAddr::V4(ip) = endpoint.ip()
            && failures
                .get(&peer)
                .is_some_and(|attempt| attempt.remote.contains(&ip))
        {
            failures.remove(&peer);
        }
    }

    fn stopped(&self, src: Ipv4Addr) -> bool {
        self.policy.load().no_punch || self.network.ip() != Some(src)
    }

    fn spawn_punch(
        &self,
        puncher: Puncher,
        dest_ip: Ipv4Addr,
        punch_info: PunchInfo,
        punch_model: PunchModel,
        time: Option<Duration>,
        permit: PunchPermit,
    ) -> anyhow::Result<()> {
        let Some(src_ip) = self.network.ip() else {
            bail!("not ip");
        };
        let this = self.clone();
        let packet_crypto = self.packet_crypto.clone();
        let network_code_hash = self.network_code_hash;
        let mut underlay = self.local_nat.subscribe_underlay();
        let first_contact = !connectivity(&self.routes, dest_ip, &self.policy).0;
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(time) = time {
                tokio::time::sleep(time).await;
            }
            let work = punch_now(
                &this,
                puncher,
                src_ip,
                dest_ip,
                punch_info,
                punch_model,
                first_contact,
                packet_crypto,
                network_code_hash,
            );
            tokio::select! {
                biased;
                _ = underlay.changed() => {},
                result = work => {
                    if let Err(e) = result {
                        log::warn!("punch send error {e:?}");
                    }
                }
                _ = round_limit(
                    first_contact,
                    || this.stopped(src_ip),
                    || connectivity(&this.routes, dest_ip, &this.policy).0,
                ) => {}
            }
        });
        Ok(())
    }
}

fn round_budget(first_contact: bool) -> Duration {
    Duration::from_secs(if first_contact { 8 } else { 3 })
}

// Keep the initial race short after success. Supplemental rounds must still
// run when a direct path already exists, but cannot occupy a slot indefinitely.
async fn round_limit(first_contact: bool, stopped: impl Fn() -> bool, direct: impl Fn() -> bool) {
    let start = tokio::time::Instant::now();
    let budget = round_budget(first_contact);
    let mut connected_since = None;
    while !stopped() && start.elapsed() < budget {
        if first_contact && direct() {
            let since = connected_since.get_or_insert_with(tokio::time::Instant::now);
            if since.elapsed() >= Duration::from_millis(200) {
                return;
            }
        } else {
            connected_since = None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn reserve_round(ctx: &PunchTaskContext, routes: &RouteTable, peer: Ipv4Addr) -> Option<PunchInfo> {
    let policy = ctx.policy.load();
    if !policy.allows_punch_with(peer) || ctx.server_info.is_peer_punch_disabled(&peer) {
        return None;
    }
    let mut info = (ctx.punch_info_getter)(peer)?;
    let mut missing = automatic_policies(
        routes,
        &peer,
        &info.punch_model,
        policy.p2p_transports.as_deref(),
    );
    if info.nat_info.ipv6.is_none() {
        missing = intersect_punch_policies(&missing, &PunchPolicySet::ipv4());
    }
    if !has_any_punch_policy(&missing) {
        return None;
    }
    let (direct, tcp) = connectivity(routes, peer, &ctx.policy);
    info.punch_model = ctx
        .punch_backoff
        .reserve_missing(peer, &missing, direct, tcp)?;
    Some(info)
}

fn connectivity(routes: &RouteTable, peer: Ipv4Addr, store: &RuntimePolicyStore) -> (bool, bool) {
    let policy = store.load();
    let direct = |tcp_only: bool| {
        routes
            .select_route(peer, None, |route| {
                route.is_direct()
                    && policy.allows_hop(route.route_key())
                    && (!tcp_only || route.route_key().protocol().is_tcp())
            })
            .is_some()
    };
    let tcp = direct(true);
    (tcp || direct(false), tcp)
}

fn automatic_policies(
    routes: &RouteTable,
    ip: &Ipv4Addr,
    configured: &PunchPolicySet,
    transports: Option<&[crate::context::config::P2pTransport]>,
) -> PunchPolicySet {
    routes.missing_punch_policies(ip, &restrict_punch_model(configured.clone(), transports))
}

fn endpoints(addrs: impl IntoIterator<Item = SocketAddr>, limit: usize) -> Vec<SocketAddr> {
    let mut result = Vec::new();
    for addr in addrs {
        if addr.port() != 0 && !result.contains(&addr) {
            result.push(addr);
            if result.len() == limit {
                break;
            }
        }
    }
    result
}

// One bounded set per negotiated symmetric peer, never per socket or IP.
// Restrict guesses to unprivileged ports on the peer's public IPv4.
fn symmetric_targets(peer: &NatInfo, known: &[SocketAddr]) -> Vec<SocketAddr> {
    if peer.nat_type != rustp2p_core::nat::NatType::Symmetric {
        return Vec::new();
    }
    let Some(&ip) = peer
        .public_ips
        .iter()
        .find(|ip| !ip.is_multicast() && rustp2p_core::util::addr::is_ipv4_global(ip))
    else {
        return Vec::new();
    };
    let mut result = Vec::new();
    if let Some(base) = known.iter().find(|a| a.ip() == ip && a.port() >= 1024) {
        for distance in 1..=40 {
            for port in [
                base.port().checked_add(distance),
                base.port().checked_sub(distance),
            ]
            .into_iter()
            .flatten()
            {
                let addr = SocketAddr::from((ip, port));
                if port >= 1024 && !known.contains(&addr) {
                    result.push(addr);
                    if result.len() == PREDICTED_PORTS {
                        break;
                    }
                }
            }
            if result.len() == PREDICTED_PORTS {
                break;
            }
        }
    }
    let limit = result.len() + RANDOM_PORTS;
    let mut rng = rand::rng();
    for _ in 0..RANDOM_PORTS * 2 {
        let addr = SocketAddr::from((ip, rng.random_range(1024..=u16::MAX)));
        if !known.contains(&addr) && !result.contains(&addr) {
            result.push(addr);
            if result.len() == limit {
                break;
            }
        }
    }
    result
}

#[derive(Default)]
struct Probes {
    udp6: Vec<SocketAddr>,
    tcp6: Option<SocketAddr>,
    udp4: Vec<SocketAddr>,
    tcp4: Vec<SocketAddr>,
}

impl Probes {
    fn new(peer: &NatInfo, local_v6: bool, model: &PunchModel) -> Self {
        let mut plan = Self::default();
        if local_v6
            && peer
                .ipv6
                .as_ref()
                .is_some_and(rustp2p_core::util::addr::is_ipv6_global)
        {
            if model.is_match(PunchPolicy::IPv6Udp) {
                plan.udp6 = endpoints(peer.ipv6_udp_addr(), 2);
            }
            if model.is_match(PunchPolicy::IPv6Tcp) {
                plan.tcp6 = peer.ipv6_tcp_addr().filter(|a| a.port() != 0);
            }
        }
        if model.is_match(PunchPolicy::IPv4Udp) {
            plan.udp4 = endpoints(peer.public_ipv4_addr(), 16);
        }
        if model.is_match(PunchPolicy::IPv4Tcp) {
            plan.tcp4 = endpoints(peer.public_ipv4_tcp(), 2);
        }
        plan
    }
}

async fn probe_ipv6<F: std::future::Future<Output = ()>>(
    first_contact: bool,
    udp: bool,
    tcp: Option<SocketAddr>,
    mut send_udp: impl FnMut(),
    mut connect_tcp: impl FnMut(SocketAddr, Duration) -> F,
    stopped: impl Fn(PunchPolicy) -> bool,
) {
    if !udp && tcp.is_none() {
        return;
    }
    let start = tokio::time::Instant::now();
    let budget = round_budget(first_contact);
    let retry = budget / 2;
    // Leave scheduling headroom for the second connect in either round.
    let timeout = if first_contact {
        Duration::from_secs(3)
    } else {
        retry.saturating_sub(Duration::from_millis(150))
    };
    let deadline = start + budget;
    let datagrams = async {
        if !udp {
            return;
        }
        for round in 0..20 {
            if round > 0 {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            if stopped(PunchPolicy::IPv6Udp) {
                return;
            }
            send_udp();
        }
    };
    let connections = async {
        let Some(addr) = tcp else { return };
        for offset in [Duration::ZERO, retry] {
            tokio::time::sleep_until(start + offset).await;
            if stopped(PunchPolicy::IPv6Tcp) {
                return;
            }
            connect_tcp(addr, timeout).await;
        }
    };
    // Both branches are scoped to this round, including a slow TCP connect.
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => {},
        _ = async { tokio::join!(datagrams, connections); } => {},
    }
}

async fn punch_now(
    ctx: &NatPuncher,
    puncher: Puncher,
    src_ip: Ipv4Addr,
    dest_ip: Ipv4Addr,
    nat_info: PunchInfo,
    punch_model: PunchModel,
    first_contact: bool,
    packet_crypto: PacketCrypto,
    network_code_hash: [u8; NETWORK_CODE_HASH_LEN],
) -> anyhow::Result<()> {
    let packet = build_punch_request(src_ip, dest_ip, &packet_crypto, network_code_hash)?;
    let buf = packet.into_buffer().into_bytes().freeze();
    let local_v6 = ctx.local_nat.get().and_then(|info| info.ipv6).is_some();
    let plan = Probes::new(&nat_info.nat_info, local_v6, &punch_model);
    let stopped = || ctx.stopped(src_ip);
    if stopped() {
        return Ok(());
    }
    ctx.local_nat.record_punch_event(format_args!(
        "peer={dest_ip} punch round IPv6 UDP targets={} IPv6 TCP target={:?} IPv4 UDP targets={} IPv4 TCP targets={}",
        plan.udp6.len(), plan.tcp6, plan.udp4.len(), plan.tcp4.len()
    ));
    let done = |policy| {
        stopped()
            || !ctx
                .routes
                .missing_punch_policies(&dest_ip, &PunchPolicySet::all())
                .is_match(policy)
    };
    let ipv6 = probe_ipv6(
        first_contact,
        !plan.udp6.is_empty(),
        plan.tcp6,
        || {
            for &addr in &plan.udp6 {
                let result = puncher.send_to(&buf, addr);
                ctx.local_nat.record_punch_event(format_args!(
                    "peer={dest_ip} IPv6 UDP endpoint={addr} result={:?}",
                    result.as_ref().map_err(std::io::Error::kind)
                ));
            }
        },
        |addr, timeout| {
            ctx.local_nat.record_punch_event(format_args!(
                "peer={dest_ip} IPv6 TCP attempt endpoint={addr}"
            ));
            puncher.connect_tcp_punch(Some(buf.clone()), addr, None, timeout)
        },
        done,
    );
    let lan = async {
        let peer = &nat_info.nat_info;
        let overlay = ctx.network.network();
        let addresses = LanAddresses {
            transports: (
                punch_model.is_match(PunchPolicy::IPv4Tcp),
                punch_model.is_match(PunchPolicy::IPv4Udp),
            ),
            underlay_revision: *ctx.local_nat.subscribe_underlay().borrow(),
            local: ctx
                .local_nat
                .get()
                .map_or_else(Vec::new, |info| lan_addresses(&info, overlay)),
            remote: lan_addresses(peer, overlay),
        };
        let udp_port = punch_model
            .is_match(PunchPolicy::IPv4Udp)
            .then(|| peer.local_udp_ports.iter().copied().find(|&port| port != 0))
            .flatten();
        let udp_socket = udp_port.and_then(|_| {
            puncher
                .udp_sockets()
                .into_iter()
                .find(|socket| socket.local_addr().is_ok_and(|addr| addr.is_ipv4()))
        });
        let tcp_port = (punch_model.is_match(PunchPolicy::IPv4Tcp) && peer.local_tcp_port != 0)
            .then_some(peer.local_tcp_port);
        if !addresses.remote.is_empty() && (udp_socket.is_some() || tcp_port.is_some()) {
            let targets: Vec<_> = std::iter::once(peer.local_ipv4)
                .filter(|ip| addresses.remote.contains(ip))
                .chain(
                    addresses
                        .remote
                        .iter()
                        .copied()
                        .filter(|ip| *ip != peer.local_ipv4),
                )
                .take(MAX_LAN_ADDRESSES)
                .collect();
            let any_confirmed = || {
                stopped()
                    || (tcp_port.is_some() && done(PunchPolicy::IPv4Tcp))
                    || (udp_port.is_some() && done(PunchPolicy::IPv4Udp))
            };
            let all_done = || {
                stopped()
                    || ((tcp_port.is_none() || done(PunchPolicy::IPv4Tcp))
                        && (udp_port.is_none() || done(PunchPolicy::IPv4Udp)))
            };
            run_lan_probe(&ctx.lan_attempts, dest_ip, addresses, all_done, async {
                ctx.local_nat
                    .record_lan_diagnostic(dest_ip, "probing", None);
                let udp = async {
                    let Some((socket, port)) = udp_socket.zip(udp_port) else {
                        return (false, false);
                    };
                    let mut sent = false;
                    let mut permission_denied = false;
                    for round in 0..2 {
                        if round > 0 {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                        for &ip in &targets {
                            IPV4_PACER
                                .run(|| {
                                    if !done(PunchPolicy::IPv4Udp) {
                                        let endpoint = SocketAddr::from((ip, port));
                                        match socket.try_send_to(&buf, endpoint) {
                                            Ok(_) => {
                                                sent = true;
                                                ctx.local_nat.record_lan_diagnostic(
                                                    dest_ip, "udp_sent", Some(endpoint),
                                                );
                                            }
                                            Err(error) => {
                                                permission_denied |= error.kind() == std::io::ErrorKind::PermissionDenied;
                                                ctx.local_nat.record_punch_event(format_args!(
                                                    "peer={dest_ip} LAN UDP endpoint={endpoint} send_failed={:?} errno={:?}",
                                                    error.kind(), error.raw_os_error()
                                                ));
                                            }
                                        }
                                    }
                                })
                                .await;
                        }
                    }
                    (sent, permission_denied)
                };
                let tcp = async {
                    let Some(port) = tcp_port else {
                        return false;
                    };
                    let mut attempted = false;
                    for &ip in &targets {
                        IPV4_PACER.run(|| {}).await;
                        if done(PunchPolicy::IPv4Tcp) {
                            break;
                        }
                        attempted = true;
                        let endpoint = SocketAddr::from((ip, port));
                        ctx.local_nat
                            .record_lan_diagnostic(dest_ip, "tcp_attempted", Some(endpoint));
                        puncher
                            .connect_tcp_punch(
                                Some(buf.clone()),
                                SocketAddr::from((ip, port)),
                                None,
                                Duration::from_millis(300),
                            )
                            .await;
                    }
                    attempted
                };
                let ((sent, permission_denied), attempted) = tokio::join!(udp, tcp);
                // Leave time for the final handshake before marking the round failed.
                tokio::time::sleep(Duration::from_secs(1)).await;
                if !any_confirmed() {
                    let endpoint = ctx
                        .local_nat
                        .lan_diagnostic(dest_ip)
                        .and_then(|(_, endpoint)| endpoint);
                    ctx.local_nat.record_lan_diagnostic(
                        dest_ip,
                        if !sent && permission_denied {
                            "udp_permission_denied"
                        } else if sent || attempted {
                            "unconfirmed"
                        } else {
                            "no_probe_sent"
                        },
                        endpoint,
                    );
                }
                (sent || attempted) && !any_confirmed()
            })
            .await;
        } else if ctx.local_nat.lan_diagnostic(dest_ip).is_none() {
            let reason = if addresses.remote.is_empty() {
                "no_peer_lan_address"
            } else if !punch_model.is_match(PunchPolicy::IPv4Udp)
                && !punch_model.is_match(PunchPolicy::IPv4Tcp)
            {
                "ipv4_blocked_by_policy"
            } else {
                "no_compatible_lan_transport"
            };
            ctx.local_nat.record_lan_diagnostic(dest_ip, reason, None);
        }
    };
    let public = async {
        // LAN and IPv6 get a head start before any public mapping or guess.
        tokio::time::sleep(Duration::from_millis(300)).await;
        if first_contact && connectivity(&ctx.routes, dest_ip, &ctx.policy).0 {
            return;
        }
        let need_udp = punch_model.is_match(PunchPolicy::IPv4Udp) && !done(PunchPolicy::IPv4Udp);
        let need_tcp = punch_model.is_match(PunchPolicy::IPv4Tcp) && !done(PunchPolicy::IPv4Tcp);
        if !need_udp && !need_tcp {
            return;
        }
        let guesses = if need_udp {
            symmetric_targets(&nat_info.nat_info, &plan.udp4)
        } else {
            Vec::new()
        };
        if ((!need_udp || plan.udp4.is_empty())
            && (!need_tcp || plan.tcp4.is_empty())
            && guesses.is_empty())
            || !ctx.punch_backoff.reserve_ipv4(dest_ip)
        {
            return;
        }
        let sockets: Vec<_> = puncher
            .udp_sockets()
            .into_iter()
            .filter(|s| s.local_addr().is_ok_and(|a| a.is_ipv4()))
            .take(5)
            .collect();
        ctx.local_nat.record_punch_event(format_args!(
            "peer={dest_ip} IPv4 public punch sockets={} symmetric port guesses={}",
            sockets.len(),
            guesses.len()
        ));
        let udp = |index: usize, addr: SocketAddr, log_endpoint: bool| {
            let socket = &sockets[index];
            let payload = &buf;
            let cancelled = &stopped;
            IPV4_PACER.run(move || {
                if !cancelled() {
                    let result = socket.try_send_to(payload, addr);
                    if log_endpoint {
                        ctx.local_nat.record_punch_event(format_args!(
                            "peer={dest_ip} IPv4 UDP endpoint={addr} result={:?}",
                            result.as_ref().map_err(std::io::Error::kind)
                        ));
                    }
                    if let Err(err) = result {
                        log::debug!("IPv4 punch to {addr} failed: {err}");
                    }
                }
            })
        };
        let udp_probes = async {
            // First send to known endpoints on the primary socket, then use
            // assistants for public mappings only. Never fan guesses out.
            for index in 0..sockets.len() {
                for &addr in &plan.udp4 {
                    if done(PunchPolicy::IPv4Udp) {
                        return;
                    }
                    if index == 0
                        || nat_info
                            .nat_info
                            .public_ips
                            .iter()
                            .any(|ip| addr.ip() == *ip)
                    {
                        udp(index, addr, index == 0).await;
                    }
                }
            }
            if !sockets.is_empty() {
                for (i, addr) in guesses.into_iter().enumerate() {
                    if done(PunchPolicy::IPv4Udp) {
                        return;
                    }
                    udp(i % sockets.len(), addr, false).await;
                }
            }
        };
        let tcp_probes = async {
            for addr in plan.tcp4 {
                IPV4_PACER.run(|| {}).await;
                if done(PunchPolicy::IPv4Tcp) {
                    return;
                }
                ctx.local_nat.record_punch_event(format_args!(
                    "peer={dest_ip} IPv4 TCP attempt endpoint={addr}"
                ));
                puncher
                    .connect_tcp_punch(Some(buf.clone()), addr, None, Duration::from_millis(500))
                    .await;
            }
        };
        tokio::join!(udp_probes, tcp_probes);
    };
    tokio::join!(ipv6, lan, public);
    Ok(())
}

fn build_punch_request(
    src_ip: Ipv4Addr,
    dest_ip: Ipv4Addr,
    packet_crypto: &PacketCrypto,
    network_code_hash: [u8; NETWORK_CODE_HASH_LEN],
) -> anyhow::Result<NetPacket<TransmissionBytes>> {
    let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
        HEAD_LENGTH + network_code_hash.len(),
        packet_crypto.encrypt_reserve(),
    ))?;
    packet.set_msg_type(MsgType::PunchReq);
    packet.set_ttl(1);
    packet.set_src_id(src_ip.into());
    packet.set_dest_id(dest_ip.into());
    packet.set_payload(&network_code_hash)?;
    packet_crypto.encrypt_in_place(&mut packet)?;
    Ok(packet)
}

/// Starts NAT negotiation with identities learned from Gossip. The control
/// packet follows the normal multi-hop route, so a server is not required.
pub async fn gossip_punch_task(
    outbound: BasicOutbound,
    route_table: RouteTable,
    ctx: PunchTaskContext,
) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let Some(src_ip) = ctx.network.ip() else {
            continue;
        };
        let Some(net) = ctx.network.get() else {
            continue;
        };
        let mut candidates = ctx.node_info_map.list();
        if ctx.policy.load().punch_disabled_globally() {
            continue;
        }
        candidates.shuffle(&mut rand::rng());
        candidates.sort_by_cached_key(|node| route_table.p2p_num(&node.ip) > 0);
        let mut budget = ctx.punch_backoff.available_slots();
        for node in candidates {
            if budget == 0 {
                break;
            }
            let dest_ip = node.ip;
            if !is_other_peer(src_ip, dest_ip)
                || !ctx.policy.load().allows_punch_with(dest_ip)
                || ctx.server_info.is_peer_punch_disabled(&dest_ip)
                || !ctx.punch_backoff.should_punch(dest_ip)
            {
                continue;
            }
            let Some(self_info) = reserve_round(&ctx, &route_table, dest_ip) else {
                continue;
            };
            budget -= 1;
            let payload = self_info.encode();
            let mut packet = NetPacket::new(TransmissionBytes::zeroed_size(
                HEAD_LENGTH + payload.len(),
                outbound.encrypt_reserve(),
            ))?;
            packet.set_msg_type(MsgType::PunchStart1);
            packet.set_ttl(15);
            packet.set_src_id(src_ip.into());
            packet.set_dest_id(dest_ip.into());
            packet.set_payload(&payload)?;
            if let Err(error) = outbound.send_encrypted_packet(net, dest_ip, packet).await {
                log::debug!("gossip punch negotiation failed for {dest_ip}: {error}");
            }
        }
    }
}

fn effective_punch_model(
    rules: &[PunchRule],
    dest_ip: Ipv4Addr,
    peer_model: PunchPolicySet,
) -> Option<(PunchModel, PunchPolicySet)> {
    let local_model = punch_model_for(rules, &dest_ip);
    let effective_policies = intersect_punch_policies(&local_model, &peer_model);
    has_any_punch_policy(&effective_policies)
        .then(|| (local_model & peer_model, effective_policies))
}

fn intersect_punch_policies(left: &PunchPolicySet, right: &PunchPolicySet) -> PunchPolicySet {
    let mut intersection = PunchPolicySet::empty();
    for policy in PUNCH_POLICIES {
        if left.is_match(policy) && right.is_match(policy) {
            intersection.or(policy);
        }
    }
    intersection
}

fn has_any_punch_policy(policies: &PunchPolicySet) -> bool {
    PUNCH_POLICIES
        .into_iter()
        .any(|policy| policies.is_match(policy))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_contact_releases_permit_before_public_punch_when_lan_succeeds() {
        let clock = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(2), round_limit(true, || false, || true))
            .await
            .unwrap();
        assert!(clock.elapsed() >= Duration::from_millis(200));
        // A supplemental round must not terminate just because a route exists.
        assert!(
            tokio::time::timeout(
                Duration::from_millis(300),
                round_limit(false, || false, || true)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn punch_pacing_is_shared_and_does_not_burst() {
        let pacer = Ipv4Pacer(tokio::sync::Mutex::new(None));
        let times = std::sync::Mutex::new(Vec::new());
        let sender = || async {
            for _ in 0..4 {
                pacer
                    .run(|| times.lock().unwrap().push(tokio::time::Instant::now()))
                    .await;
            }
        };
        tokio::join!(sender(), sender());
        let times = times.into_inner().unwrap();
        assert_eq!(times.len(), 8);
        assert!(
            times
                .windows(2)
                .all(|pair| pair[1] - pair[0] >= Duration::from_millis(20))
        );
    }

    #[test]
    fn symmetric_punch_budget_is_per_peer() {
        use rustp2p_core::nat::NatType;
        let mut peer = NatInfo {
            nat_type: NatType::Symmetric,
            public_ips: vec![Ipv4Addr::new(223, 1, 2, 3)],
            public_udp_ports: vec![65535],
            ..Default::default()
        };
        let known = peer.public_ipv4_addr();
        let targets = symmetric_targets(&peer, &known);
        assert_eq!(targets.len(), 50);
        assert!(
            targets[..20]
                .iter()
                .all(|a| (65515..65535).contains(&a.port()))
        );
        assert_eq!(
            targets
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            50
        );
        assert!(
            targets
                .iter()
                .all(|a| a.ip() == peer.public_ips[0] && a.port() >= 1024)
        );
        assert_eq!(symmetric_targets(&peer, &[]).len(), 30);
        peer.nat_type = NatType::Cone;
        assert!(symmetric_targets(&peer, &known).is_empty());
        peer.nat_type = NatType::Symmetric;
        peer.public_ips = vec![Ipv4Addr::LOCALHOST];
        assert!(symmetric_targets(&peer, &known).is_empty());
    }

    #[tokio::test]
    async fn lan_probe_records_only_completed_failures_and_retries_changed_ips() {
        let overlay = "10.26.0.0/24".parse().unwrap();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let first = Ipv4Addr::new(192, 168, 1, 8);
        let second = Ipv4Addr::new(172, 16, 2, 8);
        let info = NatInfo {
            local_ipv4: peer,
            local_ipv4s: vec![first, second, peer, first],
            ..Default::default()
        };
        let remote = lan_addresses(&info, Some(overlay));
        assert_eq!(remote, vec![second, first]);
        let failures = Mutex::new(HashMap::new());
        let addresses = |local| LanAddresses {
            underlay_revision: 0,
            transports: (true, true),
            local: vec![local],
            remote: remote.clone(),
        };
        let round = || {
            run_lan_probe(
                &failures,
                peer,
                addresses(first),
                || false,
                std::future::pending(),
            )
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(10), round())
                .await
                .is_err()
        );
        assert!(failures.lock().is_empty());
        run_lan_probe(&failures, peer, addresses(first), || false, async { false }).await;
        assert!(failures.lock().is_empty());
        run_lan_probe(&failures, peer, addresses(first), || false, async { true }).await;
        run_lan_probe(&failures, peer, addresses(first), || false, async {
            panic!("unchanged failed addresses must be skipped")
        })
        .await;
        run_lan_probe(&failures, peer, addresses(second), || false, async { true }).await;
        assert!(failures.lock().get(&peer) == Some(&addresses(second)));
    }

    #[tokio::test]
    async fn lan_probe_can_run_again_after_a_successful_route_drops() {
        let failures = Mutex::new(HashMap::new());
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let addresses = LanAddresses {
            underlay_revision: 0,
            transports: (true, true),
            local: vec![],
            remote: vec![Ipv4Addr::new(192, 168, 1, 8)],
        };
        let direct = std::cell::Cell::new(false);
        run_lan_probe(&failures, peer, addresses.clone(), || direct.get(), async {
            direct.set(true);
            true
        })
        .await;
        assert!(failures.lock().is_empty());
        direct.set(false);
        run_lan_probe(&failures, peer, addresses.clone(), || direct.get(), async {
            true
        })
        .await;
        assert!(failures.lock().get(&peer) == Some(&addresses));
    }

    #[test]
    fn balanced_probes_respect_policy_and_endpoint_limits() {
        use rustp2p_core::nat::NatType;
        let peer = NatInfo {
            nat_type: NatType::Symmetric,
            ipv6: Some("2408::1".parse().unwrap()),
            local_ipv4: Ipv4Addr::new(192, 168, 1, 8),
            local_ipv4s: vec![Ipv4Addr::new(192, 168, 1, 8)],
            local_udp_ports: vec![
                0, 3001, 3001, 3010, 3011, 3012, 3013, 3014, 3015, 3016, 3017,
            ],
            local_tcp_port: 3001,
            ..Default::default()
        };
        let mixed = Probes::new(&peer, true, &PunchModel::all());
        assert_eq!(mixed.udp6.len(), 2);
        assert!(mixed.udp4.is_empty());
        assert!(mixed.tcp6.is_some());
        assert!(mixed.tcp4.is_empty());
        let no_local = Probes::new(&peer, false, &PunchModel::all());
        assert!(no_local.udp6.is_empty() && no_local.tcp6.is_none());
        let udp6 = PunchPolicySet::empty() | PunchPolicy::IPv6Udp;
        let only = Probes::new(&peer, true, &(udp6 & PunchPolicySet::all()));
        assert!(!only.udp6.is_empty());
        assert!(only.udp4.is_empty() && only.tcp4.is_empty() && only.tcp6.is_none());
        let no_peer = Probes::new(&NatInfo::default(), true, &PunchModel::all());
        assert!(no_peer.udp4.is_empty() && no_peer.udp6.is_empty());
    }

    #[test]
    fn automatic_probes_fill_missing_transports_after_expiry() {
        use crate::tunnel_core::p2p::route_table::Route;
        use rustp2p_core::route_table::{Protocol, RouteKey};
        let routes = RouteTable::new();
        let backoff = PunchBackoff::default();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let v4 = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2345".parse().unwrap(),
            "127.0.0.1:2346".parse().unwrap(),
        );
        let v6 = RouteKey::new(
            Protocol::UDP,
            "[::1]:2345".parse().unwrap(),
            "[::1]:2346".parse().unwrap(),
        );
        let configured = PunchPolicySet::all();
        assert!(backoff.try_begin(peer));
        assert!(backoff.reserve_ipv4(peer));
        assert!(!backoff.reserve_ipv4(peer));
        routes.add_owner_route(peer, v6);
        routes.add_probe_route(peer, Route::from(v6, 1, 100), false);
        let cutoff = std::time::Instant::now();
        std::thread::sleep(Duration::from_millis(1));
        routes.add_owner_route(peer, v4);
        routes.add_probe_route(peer, Route::from(v4, 1, 10), false);
        assert_eq!(routes.get_route_by_id(&peer).unwrap().route_key(), v6);
        let missing = automatic_policies(&routes, &peer, &configured, None);
        assert!(missing.is_match(PunchPolicy::IPv4Tcp));
        assert!(missing.is_match(PunchPolicy::IPv6Tcp));
        assert!(!missing.is_match(PunchPolicy::IPv6Udp));
        routes.remove_oldest_route(cutoff, &backoff);
        assert!(
            !backoff.should_punch(peer),
            "route loss must preserve peer cooldown"
        );
        assert_eq!(routes.get_route_by_id(&peer).unwrap().route_key(), v4);
        let next = automatic_policies(&routes, &peer, &configured, None);
        assert!(next.is_match(PunchPolicy::IPv6Udp));
        assert!(!next.is_match(PunchPolicy::IPv4Udp));
        routes.remove_route_key(&v4);
        assert!(
            automatic_policies(&routes, &peer, &configured, None).is_match(PunchPolicy::IPv4Udp)
        );
    }

    #[test]
    fn both_ip_directions_are_candidates_but_self_is_not() {
        let src = Ipv4Addr::new(10, 26, 0, 2);

        assert!(is_other_peer(src, Ipv4Addr::new(10, 26, 0, 1)));
        assert!(is_other_peer(src, Ipv4Addr::new(10, 26, 0, 3)));
        assert!(!is_other_peer(src, src));
    }

    #[test]
    fn current_punch_request_contains_only_the_16_byte_network_hash() {
        let crypto = PacketCrypto::new_from_str(None).unwrap();
        let expected = network_code_hash("mesh-a");
        let packet = build_punch_request(
            Ipv4Addr::new(10, 26, 0, 2),
            Ipv4Addr::new(10, 26, 0, 3),
            &crypto,
            expected,
        )
        .unwrap();
        assert_eq!(packet.msg_type().unwrap(), MsgType::PunchReq);
        assert_eq!(packet.payload(), expected);
        assert_eq!(packet.payload().len(), 16);
    }

    #[tokio::test]
    async fn supplemental_tcp_uses_both_attempts_inside_round() {
        let start = tokio::time::Instant::now();
        let mut attempts = Vec::new();
        let probe = probe_ipv6(
            false,
            false,
            Some("[::1]:1234".parse().unwrap()),
            || panic!(),
            |_, timeout| {
                attempts.push((start.elapsed(), timeout));
                tokio::time::sleep(timeout)
            },
            |_| false,
        );
        tokio::select! {
            _ = probe => {},
            _ = round_limit(false, || false, || true) => panic!("supplemental TCP exceeded budget"),
        }
        assert_eq!(attempts.len(), 2);
        assert!(attempts[1].0 >= Duration::from_millis(1500));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn punch_ipv6_udp_continues_while_tcp_is_pending() {
        let start = tokio::time::Instant::now();
        let mut udp = Vec::new();
        let mut tcp = Vec::new();
        let addr = "[::1]:1234".parse().unwrap();
        probe_ipv6(
            true,
            true,
            Some(addr),
            || udp.push(start.elapsed()),
            |_, _| {
                tcp.push(start.elapsed());
                tokio::time::sleep(Duration::from_secs(2))
            },
            |_| false,
        )
        .await;
        assert_eq!(udp.len(), 20);
        assert_eq!(tcp.len(), 2);
        assert!(tcp[0] < Duration::from_secs(1) && tcp[1] >= Duration::from_secs(4));
        assert!(
            udp.iter()
                .any(|t| *t > tcp[0] && *t < tcp[0] + Duration::from_secs(2))
        );
        assert!(start.elapsed() < Duration::from_secs(8));
    }

    #[tokio::test]
    async fn punch_ipv6_skips_missing_candidates_and_stops_after_success() {
        use std::cell::Cell;
        let count = Cell::new(0);
        tokio::time::timeout(Duration::from_secs(2), async {
            probe_ipv6(
                true,
                false,
                None,
                || panic!(),
                |_, _| async { panic!() },
                |_| false,
            )
            .await;
            probe_ipv6(
                true,
                true,
                Some("[::1]:1234".parse().unwrap()),
                || count.set(count.get() + 1),
                |_, _| async { panic!() },
                |_| count.get() > 0,
            )
            .await;
        })
        .await
        .unwrap();
        assert_eq!(count.get(), 1);
    }

    #[test]
    fn punch_model_uses_local_and_peer_intersection() {
        let rules = vec!["10.26.0.2,IPv4Tcp,IPv6Udp".parse::<PunchRule>().unwrap()];
        let mut peer = PunchPolicySet::empty();
        peer.or(PunchPolicy::IPv4Tcp);
        peer.or(PunchPolicy::IPv4Udp);

        let (effective, effective_policies) =
            effective_punch_model(&rules, Ipv4Addr::new(10, 26, 0, 2), peer)
                .expect("IPv4Tcp is allowed by both peers");
        assert!(effective.is_match(PunchPolicy::IPv4Tcp));
        assert!(!effective.is_match(PunchPolicy::IPv4Udp));
        assert!(!effective.is_match(PunchPolicy::IPv6Udp));
        assert!(effective_policies.is_match(PunchPolicy::IPv4Tcp));
        assert!(!effective_policies.is_match(PunchPolicy::IPv4Udp));
        assert!(!effective_policies.is_match(PunchPolicy::IPv6Udp));

        let mut incompatible = PunchPolicySet::empty();
        incompatible.or(PunchPolicy::IPv6Tcp);
        assert!(effective_punch_model(&rules, Ipv4Addr::new(10, 26, 0, 2), incompatible).is_none());
    }
}
