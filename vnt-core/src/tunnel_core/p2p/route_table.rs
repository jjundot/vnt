use crate::context::nat::PunchBackoff;
use parking_lot::RwLock;
use rustp2p_core::punch::{PunchPolicy, PunchPolicySet};
use rustp2p_core::route_table::{DEFAULT_RTT, Protocol, RouteKey};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_ROUTES_PER_NODE: usize = 5;
const UNREACHABLE_TTL: Duration = Duration::from_secs(10);
const UNREACHABLE_BACKOFF_WINDOW: Duration = Duration::from_secs(120);
const MAX_UNREACHABLE_PATHS: usize = 8192;

#[derive(Copy, Clone, Debug)]
struct UnreachableEntry {
    expires_at: Instant,
    strikes: u8,
}

impl UnreachableEntry {
    fn ttl_for_strikes(strikes: u8) -> Duration {
        match strikes {
            0 | 1 => UNREACHABLE_TTL,
            2 => Duration::from_secs(30),
            _ => Duration::from_secs(60),
        }
    }
}
// The peer echoes this opaque token. Wall clock adjustments must not change RTT.
pub(crate) fn probe_time_ms() -> i64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as i64
}

const DIRECT_SWITCH_PROBES: u8 = 3;
const DIRECT_HOLD: Duration = Duration::from_secs(30);
const MISSED_LIMIT: u8 = 3;
const DIRECT_PROBE_MAX_GAP: Duration = Duration::from_secs(15);

#[derive(Copy, Clone, Debug)]
pub struct Route {
    route_key: RouteKey,
    metric: u8,
    rtt: u32,
    /// 丢包率，万分率（0-10000，10000 表示 100% 丢包）
    loss_rate: u16,
    /// 路由评分
    score: u32,
    health: ProbeHealth,
}
impl Route {
    pub fn from(route_key: RouteKey, metric: u8, rtt: u32) -> Self {
        let is_relay = metric > 1;
        let score = get_channel_score(rtt, 0, is_relay, route_key.protocol().is_tcp())
            / u32::from(metric.max(1));
        Self {
            route_key,
            metric,
            rtt,
            loss_rate: 0,
            score,
            health: ProbeHealth::default(),
        }
    }
    pub fn from_with_loss(route_key: RouteKey, metric: u8, rtt: u32, loss_rate: u16) -> Self {
        let is_relay = metric > 1;
        let score = get_channel_score(
            rtt,
            loss_rate as u32,
            is_relay,
            route_key.protocol().is_tcp(),
        ) / u32::from(metric.max(1));
        Self {
            route_key,
            metric,
            rtt,
            loss_rate,
            score,
            health: ProbeHealth::default(),
        }
    }
    pub fn from_default_rt(route_key: RouteKey, metric: u8) -> Self {
        let is_relay = metric > 1;
        let score = get_channel_score(DEFAULT_RTT, 0, is_relay, route_key.protocol().is_tcp())
            / u32::from(metric.max(1));
        Self {
            route_key,
            metric,
            rtt: DEFAULT_RTT,
            loss_rate: 0,
            score,
            health: ProbeHealth::default(),
        }
    }
    pub fn route_key(&self) -> RouteKey {
        self.route_key
    }

    pub fn is_direct(&self) -> bool {
        self.metric == 1
    }
    pub(crate) fn unresponsive(&self) -> bool {
        self.is_direct()
            && (self.health.missed >= MISSED_LIMIT
                || (self.health.blocked_tcp >= 2
                    && self.health.missed.saturating_add(self.health.blocked_tcp) >= MISSED_LIMIT))
    }
    pub fn rtt(&self) -> u32 {
        self.rtt
    }
    pub fn metric(&self) -> u8 {
        self.metric
    }
    pub fn loss_rate(&self) -> u16 {
        self.loss_rate
    }
    pub fn score(&self) -> u32 {
        self.score
    }
}

/// 计算路由评分
///
/// # 参数
/// - `rtt`: 往返时延（毫秒）
/// - `loss_v`: 丢包率（万分率，0-10000）
/// - `is_relay`: 是否为中继路由
/// - `is_tcp`: 是否为 TCP 路由，TCP 权重略高，使同质量下 TCP 评分稍高
///
/// # 返回
/// 评分值，越高表示路由质量越好
pub fn get_channel_score(rtt: u32, loss_v: u32, is_relay: bool, is_tcp: bool) -> u32 {
    let rtt = rtt.max(1);
    let loss_v = loss_v.min(10000);

    // 权重配置
    let base_weight = if is_relay { 100 } else { 120 };
    // TCP 权重略高（+5），质量相当时优先选择 TCP 路由
    let weight = if is_tcp { base_weight + 5 } else { base_weight };
    let k_adj = 10; // 丢包惩罚系数

    // 用 u64 计算避免溢出：分母最大 rtt * 110000，rtt > 约39s 时 u32 溢出
    // 分子：代表"有效做功"的放大值
    let numerator = weight as u64 * (10000 - loss_v) as u64 * 100;

    // 分母：代表"链路阻力"
    let denominator = rtt as u64 * (10000 + loss_v * k_adj) as u64;

    (numerator / denominator).min(u32::MAX as u64) as u32
}

#[derive(Clone)]
pub struct RouteTable {
    inner: Arc<RouteTableInner>,
}

#[derive(Default)]
struct RouteTableInner {
    state: RwLock<RouteState>,
}

#[derive(Default)]
struct RouteState {
    route_table: HashMap<Ipv4Addr, Vec<Route>>,
    route_key_time: HashMap<(Ipv4Addr, RouteKey), Instant>,
    /// Confirmed physical tunnel owner. A RouteKey reused by relayed routes
    /// still belongs only to its directly connected peer.
    route_key_owner: HashMap<RouteKey, Ipv4Addr>,
    /// Temporary negative reachability keyed by (destination, direct next hop).
    /// One peer may own several RouteKeys, so suppression must not be keyed by
    /// the physical route itself.
    unreachable_paths: HashMap<(Ipv4Addr, Ipv4Addr), UnreachableEntry>,
    direct_choices: HashMap<Ipv4Addr, DirectChoice>,
}

struct DirectChoice {
    active: RouteKey,
    hold_until: Instant,
    challenger: Option<(RouteKey, u8, Instant, Option<i64>)>,
}

#[derive(Clone, Copy, Debug, Default)]
struct ProbeHealth {
    pending: Option<i64>,
    previous: Option<i64>,
    missed: u8,
    blocked_tcp: u8,
    losses: u16,
    samples: u8,
    queue_full: u16,
    penalty: u8,
    quiet: u8,
    busy_intervals: u8,
    hold: u8,
}

impl ProbeHealth {
    fn sample(&mut self, lost: bool) -> u16 {
        self.losses = ((self.losses << 1) | u16::from(lost)) & 0x3ff;
        self.samples = (self.samples + 1).min(10);
        self.missed = if lost {
            self.missed.saturating_add(1)
        } else {
            0
        };
        (self.losses.count_ones() * 10_000 / u32::from(self.samples)) as u16
    }

    fn tick(&mut self) {
        self.previous = self.pending.take();
        if self.previous.is_some() {
            self.sample(true);
        }
        // Ignore isolated bursts. Repeated congestion extends the recovery
        // interval, which decays only after a sustained quiet period.
        let busy = std::mem::take(&mut self.queue_full) >= 8;
        self.busy_intervals = if busy {
            self.busy_intervals.saturating_add(1)
        } else {
            0
        };
        if self.busy_intervals >= 2 {
            if self.busy_intervals == 2 {
                self.penalty = (self.penalty.saturating_mul(2)).clamp(6, 48);
            }
            self.hold = self.penalty;
            self.quiet = 0;
        } else {
            self.hold = self.hold.saturating_sub(1);
            self.quiet = self.quiet.saturating_add(1);
            if self.quiet >= 60 {
                self.penalty = 0;
            }
        }
    }
}

fn direct_rank(route: &Route) -> (u8, bool, u32) {
    if route.unresponsive() || route.health.missed >= MISSED_LIMIT {
        return (0, false, 0);
    }
    let measured = route.is_direct() && route.rtt() < DEFAULT_RTT;
    let healthy =
        measured && route.loss_rate() < 2000 && route.rtt() <= 500 && route.health.hold == 0;
    let tier = if healthy {
        if route.route_key().protocol().is_tcp() {
            4
        } else {
            3
        }
    } else if measured {
        2
    } else {
        1
    };
    (
        tier,
        healthy && route.route_key().peer_addr().is_ipv6() && route.loss_rate() < 500,
        route.score(),
    )
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteTable {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RouteTableInner::default()),
        }
    }

    /// 获取指定 ID 的最优路由
    pub fn get_route_by_id(&self, id: &Ipv4Addr) -> anyhow::Result<Route> {
        self.inner
            .get_by_id(id, None, |_| true)
            .ok_or_else(|| anyhow::anyhow!("route not found for {}", id))
    }

    pub(crate) fn route_by_key(&self, dest: Ipv4Addr, key: RouteKey) -> Option<Route> {
        self.inner
            .state
            .read()
            .route_table
            .get(&dest)?
            .iter()
            .find(|r| r.route_key() == key)
            .copied()
    }

    pub(crate) fn select_route(
        &self,
        destination: Ipv4Addr,
        exclude: Option<&RouteKey>,
        allowed: impl Fn(&Route) -> bool,
    ) -> Option<Route> {
        self.inner.get_by_id(&destination, exclude, allowed)
    }

    pub(crate) fn select_relay(
        &self,
        destination: Ipv4Addr,
        peer: Option<Ipv4Addr>,
        exclude: Option<&RouteKey>,
        allowed: impl Fn(&Route) -> bool,
    ) -> Option<Route> {
        match peer {
            Some(peer) => self
                .inner
                .direct_route_to_peer(destination, peer, exclude, allowed),
            None => self
                .inner
                .direct_candidate(destination, exclude, allowed)
                .map(|(_, route)| route),
        }
    }

    /// 检查是否存在到指定 ID 的路由
    pub fn exists(&self, id: &Ipv4Addr) -> bool {
        self.inner.state.read().route_table.contains_key(id)
    }

    /// 返回配置允许、但当前尚未建立直连路由的打洞类型。
    pub fn missing_punch_policies(
        &self,
        id: &Ipv4Addr,
        configured: &PunchPolicySet,
    ) -> PunchPolicySet {
        let guard = self.inner.state.read();
        let routes = guard
            .route_table
            .get(id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut missing = PunchPolicySet::empty();
        for policy in [
            PunchPolicy::IPv4Tcp,
            PunchPolicy::IPv4Udp,
            PunchPolicy::IPv6Tcp,
            PunchPolicy::IPv6Udp,
        ] {
            if configured.is_match(policy)
                && !routes
                    .iter()
                    .any(|route| direct_route_matches_policy(route, policy))
            {
                missing.or(policy);
            }
        }
        missing
    }

    /// 获取直连路由数量（用于判断是否直连）
    pub fn p2p_num(&self, id: &Ipv4Addr) -> usize {
        let guard = self.inner.state.read();
        let Some(list) = guard.route_table.get(id) else {
            return 0;
        };
        list.iter()
            .filter(|r| r.is_direct() && !r.unresponsive())
            .count()
    }

    /// 检查指定传输协议和物理地址是否已有直连路由。
    pub fn has_direct_endpoint(&self, protocol: Protocol, address: SocketAddr) -> bool {
        let guard = self.inner.state.read();
        guard.route_table.values().any(|routes| {
            routes.iter().any(|route| {
                route.is_direct()
                    && !route.unresponsive()
                    && route.route_key().protocol() == protocol
                    && route.route_key().peer_addr() == address
            })
        })
    }

    /// 添加 owner 路由（打洞请求响应时调用）
    pub fn add_owner_route(&self, id: Ipv4Addr, key: RouteKey) -> bool {
        self.inner.add_owner_route(id, key, false)
    }

    pub(crate) fn confirm_owner_response(&self, id: Ipv4Addr, key: RouteKey) {
        self.inner.add_owner_route(id, key, true);
    }

    /// Adds or refreshes one Gossip path. Returns false when the route is
    /// rejected by the hop limit.
    pub fn add_gossip_route(&self, id: Ipv4Addr, route: Route) -> bool {
        if route.metric() > 15 {
            return false;
        }
        // Gossip/discovery supplies an initial next hop and refreshes its
        // lifetime. Once Ping/Pong has measured this route, repeated
        // announcements must not replace its RTT/loss/score with defaults.
        self.inner.add_route(id, route, true, true);
        true
    }

    /// 每个直连对端的所有 RouteKey（含排除语义）。仅测试用作 owner 注册
    /// 行为的观测原语；生产路径的泛洪请用 [`RouteTable::best_direct_routes`]。
    #[cfg(test)]
    pub fn direct_routes(&self, exclude: Option<&RouteKey>) -> Vec<RouteKey> {
        let state = self.inner.state.read();
        let owners = &state.route_key_owner;
        let excluded_node = exclude.and_then(|key| owners.get(key).copied());
        owners
            .iter()
            .filter_map(|(key, peer_ip)| {
                (exclude != Some(key) && excluded_node != Some(*peer_ip)).then_some(*key)
            })
            .collect()
    }

    /// 每个直连对端各取当前最优的一条 `(peer_ip, RouteKey)`（按评分，选择规则同
    /// [`RouteTable::best_direct_route`]）。拓扑泛洪按对端发送一条，
    /// 不再借泛洪为对端的每个备用边保活——备用路由的存活统一由
    /// ping_all 的探测上限控制。`exclude` 为入境路由时其归属对端整体
    /// 跳过，避免泛洪回环。
    pub fn best_direct_peer_routes(&self, exclude: Option<&RouteKey>) -> Vec<(Ipv4Addr, RouteKey)> {
        let excluded_peer = exclude.and_then(|key| self.route_owner(key));
        self.direct_peer_ips()
            .into_iter()
            .filter(|peer| Some(*peer) != excluded_peer)
            .filter_map(|peer| {
                self.best_direct_route(peer)
                    .map(|route| (peer, route.route_key()))
            })
            .collect()
    }

    #[cfg(test)]
    pub fn best_direct_routes(&self, exclude: Option<&RouteKey>) -> Vec<RouteKey> {
        self.best_direct_peer_routes(exclude)
            .into_iter()
            .map(|(_, key)| key)
            .collect()
    }

    /// Returns unique virtual IPs currently reachable over a direct tunnel.
    pub fn direct_peer_ips(&self) -> Vec<Ipv4Addr> {
        let state = self.inner.state.read();
        let mut ips = state
            .route_key_owner
            .values()
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        ips.sort_unstable();
        ips
    }

    /// Returns the deterministic opportunity-forwarding candidate for a
    /// destination. Candidates are grouped by direct peer identity and the
    /// best physical RouteKey of that peer is selected.
    #[cfg(test)]
    pub fn direct_candidate(
        &self,
        destination: Ipv4Addr,
        exclude: Option<&RouteKey>,
    ) -> Option<(Ipv4Addr, Route)> {
        self.inner.direct_candidate(destination, exclude, |_| true)
    }

    pub fn route_owner(&self, route_key: &RouteKey) -> Option<Ipv4Addr> {
        self.inner
            .state
            .read()
            .route_key_owner
            .get(route_key)
            .copied()
    }

    pub fn suppress_path(&self, destination: Ipv4Addr, next_hop: Ipv4Addr) {
        self.inner
            .suppress_path(destination, next_hop, Instant::now());
    }

    pub fn is_route_suppressed(&self, destination: Ipv4Addr, key: &RouteKey) -> bool {
        let now = Instant::now();
        let state = self.inner.state.read();
        state
            .route_key_owner
            .get(key)
            .copied()
            .is_some_and(|next_hop| is_suppressed(&state, destination, next_hop, now))
    }

    pub fn clear_suppressed_path(&self, destination: Ipv4Addr, next_hop: Ipv4Addr) {
        self.inner
            .state
            .write()
            .unreachable_paths
            .remove(&(destination, next_hop));
    }

    /// 添加路由（心跳时调用，用于更新路由时间和添加跨节点转发路由）
    #[cfg(test)]
    pub fn add_route(&self, id: Ipv4Addr, route: Route, is_default: bool) {
        self.inner.add_route(id, route, false, is_default);
    }

    fn update_health(&self, key: RouteKey, update: impl FnOnce(&mut ProbeHealth)) {
        let mut state = self.inner.state.write();
        let Some(peer) = state.route_key_owner.get(&key).copied() else {
            return;
        };
        if let Some(route) = state.route_table.get_mut(&peer).and_then(|routes| {
            routes
                .iter_mut()
                .find(|r| r.route_key() == key && r.is_direct())
        }) {
            update(&mut route.health);
        }
    }

    // Keep one late response eligible until a newer response arrives.
    pub(crate) fn heartbeat_started(&self, id: Ipv4Addr, key: RouteKey, sent_at: i64) -> bool {
        let mut state = self.inner.state.write();
        let Some(route) = state
            .route_table
            .get_mut(&id)
            .and_then(|list| list.iter_mut().find(|r| r.route_key() == key))
        else {
            return false;
        };
        route.health.tick();
        route.health.pending = Some(sent_at);
        if route.is_direct() && route.health.missed > 0 {
            state.missed_probe(id, key);
        }
        true
    }

    pub(crate) fn heartbeat_failed(&self, id: Ipv4Addr, key: RouteKey, sent_at: i64) {
        let mut state = self.inner.state.write();
        let Some(route) = state
            .route_table
            .get_mut(&id)
            .and_then(|list| list.iter_mut().find(|r| r.route_key() == key))
        else {
            return;
        };
        if route.health.pending != Some(sent_at) {
            return;
        }
        route.health.pending = None;
        route.health.previous = None;
        route.health.sample(true);
        if route.is_direct() {
            state.missed_probe(id, key);
        }
    }

    pub(crate) fn accept_pong(
        &self,
        id: Ipv4Addr,
        key: RouteKey,
        metric: u8,
        sent_at: i64,
        now_ms: i64,
    ) -> bool {
        let Some(elapsed) = now_ms
            .checked_sub(sent_at)
            .filter(|t| (0..20_000).contains(t))
        else {
            return false;
        };
        let mut state = self.inner.state.write();
        let Some(route) = state
            .route_table
            .get_mut(&id)
            .and_then(|list| list.iter_mut().find(|r| r.route_key() == key))
        else {
            return false;
        };
        if route.metric() != metric {
            return false;
        }
        let health = &mut route.health;
        let loss = if health.pending == Some(sent_at) {
            health.pending = None;
            health.previous = None;
            health.sample(false)
        } else if health.previous == Some(sent_at) {
            // Replace the provisional miss, without consuming the newer Ping.
            health.previous = None;
            health.losses &= !1;
            health.missed = 0;
            (health.losses.count_ones() * 10_000 / u32::from(health.samples)) as u16
        } else {
            return false;
        };
        health.blocked_tcp = 0;
        let now = Instant::now();
        add_route_locked(
            &mut state,
            id,
            Route::from_with_loss(key, metric, elapsed as u32, loss),
            false,
            false,
            now,
        );
        clear_unreachable_for_route(&mut state, id, key);
        if metric == 1 {
            state.refresh_direct_choice(id, Some((key, Some(sent_at))), now);
        }
        true
    }

    pub(crate) fn heartbeat_congested(&self, id: Ipv4Addr, key: RouteKey, sent_at: i64) {
        let mut state = self.inner.state.write();
        if let Some(route) = state
            .route_table
            .get_mut(&id)
            .and_then(|list| list.iter_mut().find(|r| r.route_key() == key))
            && route.health.pending == Some(sent_at)
        {
            route.health.pending = None;
            route.health.queue_full = route.health.queue_full.saturating_add(1);
            // TCP has a dedicated writer. A shared UDP queue cannot prove peer failure.
            if route.is_direct() && key.protocol().is_tcp() {
                route.health.blocked_tcp = route.health.blocked_tcp.saturating_add(1);
                if route.unresponsive() {
                    state.missed_probe(id, key);
                    return;
                }
            }
            if let Some(choice) = state.direct_choices.get_mut(&id)
                && choice
                    .challenger
                    .is_some_and(|(candidate, ..)| candidate == key)
            {
                choice.challenger = None;
            }
        }
    }

    pub(crate) fn queue_full(&self, key: RouteKey) {
        self.update_health(key, |health| {
            health.queue_full = health.queue_full.saturating_add(1)
        });
    }

    /// Learns a route from Ping/Pong. A one-hop probe proves that the
    /// physical tunnel terminates at `id`, so it may also refresh or migrate
    /// the RouteKey owner. Relayed probes must never claim the ingress tunnel.
    pub fn add_probe_route(&self, id: Ipv4Addr, route: Route, is_default: bool) {
        self.inner.add_probe_route(id, route, is_default, None);
    }

    #[cfg(test)]
    fn record_pong_route(&self, id: Ipv4Addr, route: Route, sent_at: i64) {
        self.inner.add_probe_route(id, route, false, Some(sent_at));
    }

    /// Adds a two-hop route advertised by a directly connected Gossip peer.
    /// The target identity is learned separately from its own announcement.
    pub fn add_gossip_relay_route(&self, id: Ipv4Addr, route: Route) {
        if route.is_direct() {
            return;
        }
        self.inner.add_route(id, route, true, true);
    }

    /// 获取所有路由表
    pub fn route_table(&self) -> Vec<(Ipv4Addr, Vec<Route>)> {
        let guard = self.inner.state.read();
        guard
            .route_table
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Snapshot of every usable broadcast path, annotated with the directly
    /// connected peer which owns the physical RouteKey. Relayed routes whose
    /// physical owner is no longer known are deliberately omitted.
    pub fn broadcast_routes(&self) -> Vec<(Ipv4Addr, Vec<(Ipv4Addr, Route)>)> {
        let now = Instant::now();
        let state = self.inner.state.read();
        state
            .route_table
            .iter()
            .filter_map(|(destination, routes)| {
                let candidates = routes
                    .iter()
                    .filter_map(|route| {
                        let owner = state.route_key_owner.get(&route.route_key()).copied()?;
                        (!route.unresponsive() && !is_suppressed(&state, *destination, owner, now))
                            .then_some((owner, *route))
                    })
                    .collect::<Vec<_>>();
                (!candidates.is_empty()).then_some((*destination, candidates))
            })
            .collect()
    }

    /// Best physical route to one direct peer. A peer can own several UDP/TCP
    /// tunnels, but a broadcast must consume only the best one.
    pub fn best_direct_route(&self, peer: Ipv4Addr) -> Option<Route> {
        let state = self.inner.state.read();
        state
            .route_table
            .get(&peer)?
            .iter()
            .filter(|route| {
                route.is_direct()
                    && !route.unresponsive()
                    && state.route_key_owner.get(&route.route_key()).copied() == Some(peer)
            })
            .max_by(|left, right| {
                let active = |route: &Route| {
                    state
                        .direct_choices
                        .get(&peer)
                        .is_some_and(|choice| choice.active == route.route_key())
                };
                active(left)
                    .cmp(&active(right))
                    .then_with(|| direct_rank(left).cmp(&direct_rank(right)))
                    .then_with(|| right.loss_rate().cmp(&left.loss_rate()))
                    .then_with(|| right.rtt().cmp(&left.rtt()))
                    .then_with(|| right.route_key().cmp(&left.route_key()))
            })
            .copied()
    }

    /// Removes every logical route carried by one physical tunnel.
    pub fn remove_route_key(&self, route_key: &RouteKey) -> Vec<(Ipv4Addr, RouteKey)> {
        let mut state = self.inner.state.write();
        let mut removed = Vec::new();

        state.route_table.retain(|id, routes| {
            let old_len = routes.len();
            routes.retain(|route| route.route_key() != *route_key);
            if routes.len() != old_len {
                removed.push((*id, *route_key));
            }
            !routes.is_empty()
        });
        let removed_owner = state.route_key_owner.remove(route_key);
        state.route_key_time.retain(|(_, key), _| key != route_key);
        for (id, _) in &removed {
            state.refresh_direct_choice(*id, None, Instant::now());
        }
        if let Some(owner) = removed_owner
            && !state
                .route_key_owner
                .values()
                .any(|candidate| *candidate == owner)
        {
            state
                .unreachable_paths
                .retain(|(_, next_hop), _| *next_hop != owner);
        }
        prune_unreachable(&mut state, Instant::now());
        removed
    }

    /// 移除过期的路由
    pub fn remove_oldest_route(
        &self,
        expired_time: Instant,
        backoff: &PunchBackoff,
    ) -> Vec<(Ipv4Addr, RouteKey)> {
        self.inner.remove_oldest_route(expired_time, backoff)
    }

    pub fn clear(&self) {
        let mut state = self.inner.state.write();
        state.route_table.clear();
        state.route_key_time.clear();
        state.route_key_owner.clear();
        state.unreachable_paths.clear();
        state.direct_choices.clear();
    }
}

impl RouteTableInner {
    fn get_by_id(
        &self,
        id: &Ipv4Addr,
        exclude: Option<&RouteKey>,
        allowed: impl Fn(&Route) -> bool,
    ) -> Option<Route> {
        let now = Instant::now();
        let state = self.state.read();
        let excluded_owner = exclude.and_then(|key| state.route_key_owner.get(key).copied());
        let list = state.route_table.get(id)?;
        let usable = |route: &&Route| {
            let key = route.route_key();
            if route.unresponsive() || !allowed(route) || exclude == Some(&key) {
                return false;
            }
            let owner = state.route_key_owner.get(&key).copied();
            if owner.is_some() && owner == excluded_owner {
                return false;
            }
            owner.is_none_or(|next_hop| !is_suppressed(&state, *id, next_hop, now))
        };
        let mut routes = list.iter().filter(usable);
        let preferred = routes.clone().min_by_key(|route| {
            let (tier, v6, _) = direct_rank(route);
            (std::cmp::Reverse(tier), !v6)
        })?;
        if preferred.is_direct()
            && let Some(choice) = state.direct_choices.get(id)
            && let Some(active) =
                routes.find(|route| route.is_direct() && route.route_key() == choice.active)
        {
            return Some(*active);
        }
        Some(*preferred)
    }

    fn direct_route_to_peer(
        &self,
        destination: Ipv4Addr,
        peer: Ipv4Addr,
        exclude: Option<&RouteKey>,
        allowed: impl Fn(&Route) -> bool,
    ) -> Option<Route> {
        let now = Instant::now();
        let state = self.state.read();
        if exclude.and_then(|key| state.route_key_owner.get(key).copied()) == Some(peer) {
            return None;
        }
        if is_suppressed(&state, destination, peer, now) {
            return None;
        }
        let routes = state.route_table.get(&peer)?.iter().filter(|route| {
            route.is_direct()
                && !route.unresponsive()
                && allowed(route)
                && exclude != Some(&route.route_key())
                && state.route_key_owner.get(&route.route_key()).copied() == Some(peer)
        });
        let preferred = routes.clone().max_by_key(|route| direct_rank(route))?;
        if let Some(choice) = state.direct_choices.get(&peer)
            && let Some(active) = routes
                .clone()
                .find(|route| route.route_key() == choice.active)
        {
            return Some(*active);
        }
        Some(*preferred)
    }

    fn direct_candidate(
        &self,
        destination: Ipv4Addr,
        exclude: Option<&RouteKey>,
        allowed: impl Fn(&Route) -> bool,
    ) -> Option<(Ipv4Addr, Route)> {
        let now = Instant::now();
        let state = self.state.read();
        let excluded_owner = exclude.and_then(|key| state.route_key_owner.get(key).copied());
        let mut selected = None;

        for (peer, routes) in &state.route_table {
            if excluded_owner == Some(*peer) || is_suppressed(&state, destination, *peer, now) {
                continue;
            }
            let Some(route) = routes
                .iter()
                .filter(|route| {
                    route.is_direct()
                        && !route.unresponsive()
                        && allowed(route)
                        && exclude != Some(&route.route_key())
                        && state.route_key_owner.get(&route.route_key()).copied() == Some(*peer)
                })
                .max_by_key(|route| {
                    (
                        state
                            .direct_choices
                            .get(peer)
                            .is_some_and(|choice| choice.active == route.route_key()),
                        direct_rank(route),
                    )
                })
                .copied()
            else {
                continue;
            };
            let rank = (opportunity_hash(destination, *peer), u32::from(*peer));
            if selected
                .as_ref()
                .is_none_or(|(_, _, selected_rank)| rank > *selected_rank)
            {
                selected = Some((*peer, route, rank));
            }
        }
        selected.map(|(peer, route, _)| (peer, route))
    }

    fn suppress_path(&self, destination: Ipv4Addr, next_hop: Ipv4Addr, now: Instant) {
        let mut state = self.state.write();
        prune_unreachable(&mut state, now);
        let strikes = match state.unreachable_paths.get(&(destination, next_hop)).copied() {
            Some(previous) if now <= previous.expires_at + UNREACHABLE_BACKOFF_WINDOW => {
                previous.strikes.saturating_add(1).min(3)
            }
            _ => 1,
        };
        if state.unreachable_paths.len() >= MAX_UNREACHABLE_PATHS
            && !state
                .unreachable_paths
                .contains_key(&(destination, next_hop))
            && let Some(oldest) = state
                .unreachable_paths
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| *key)
        {
            state.unreachable_paths.remove(&oldest);
        }
        state.unreachable_paths.insert(
            (destination, next_hop),
            UnreachableEntry {
                expires_at: now + UnreachableEntry::ttl_for_strikes(strikes),
                strikes,
            },
        );
    }

    fn add_owner_route(&self, id: Ipv4Addr, key: RouteKey, response: bool) -> bool {
        let now = Instant::now();
        let mut state = self.state.write();
        state.route_key_owner.insert(key, id);
        // Only a validated response can revive a failed same-key path.
        // Discard its stale RTT and let normal probes qualify it again.
        let recovered = response
            && state.route_table.get_mut(&id).is_some_and(|routes| {
                let before = routes.len();
                routes.retain(|r| r.route_key() != key || !r.unresponsive());
                routes.len() != before
            });
        // The handshake supplies only an initial route. Repeated Punch or
        // DirectConnect packets must refresh its lifetime without replacing
        // RTT/loss measurements learned from Ping/Pong.
        let added = add_route_locked(
            &mut state,
            id,
            Route::from_default_rt(key, 1),
            false,
            true,
            now,
        );
        if recovered {
            state.refresh_direct_choice(id, None, now);
        }
        clear_unreachable_for_route(&mut state, id, key);
        added
    }

    fn add_route(
        &self,
        id: Ipv4Addr,
        route: Route,
        allow_relay_bootstrap: bool,
        is_default: bool,
    ) -> bool {
        let now = Instant::now();
        let mut state = self.state.write();
        if allow_relay_bootstrap
            && !route.is_direct()
            && state
                .route_key_owner
                .get(&route.route_key())
                .copied()
                .is_some_and(|next_hop| is_suppressed(&state, id, next_hop, now))
        {
            return false;
        }
        let added = add_route_locked(
            &mut state,
            id,
            route,
            allow_relay_bootstrap,
            is_default,
            now,
        );
        // Only measured/real traffic evidence clears negative reachability.
        // Gossip/bootstrap announcements must not re-enable a policy-rejected relay.
        if !is_default {
            clear_unreachable_for_route(&mut state, id, route.route_key());
        }
        added
    }

    fn add_probe_route(&self, id: Ipv4Addr, route: Route, is_default: bool, sent_at: Option<i64>) {
        let now = Instant::now();
        let mut state = self.state.write();
        if route.metric() == 1 {
            state.route_key_owner.insert(route.route_key(), id);
        }
        add_route_locked(&mut state, id, route, false, is_default, now);
        clear_unreachable_for_route(&mut state, id, route.route_key());
        if route.is_direct() && !is_default {
            state.refresh_direct_choice(id, Some((route.route_key(), sent_at)), now);
        }
    }

    fn remove_oldest_route(
        &self,
        expired_time: Instant,
        backoff: &PunchBackoff,
    ) -> Vec<(Ipv4Addr, RouteKey)> {
        let now = Instant::now();
        let mut state = self.state.write();
        prune_unreachable(&mut state, now);
        let mut expired_keys = Vec::new();
        state.route_key_time.retain(|(id, route_key), time| {
            if *time <= expired_time {
                expired_keys.push((*id, *route_key));
                false
            } else {
                true
            }
        });

        for (id, route_key) in &expired_keys {
            if let Some(list) = state.route_table.get_mut(id) {
                list.retain(|route| route.route_key() != *route_key);
                if list.is_empty() {
                    state.route_table.remove(id);
                }
            }
            let owner = state.route_key_owner.get(route_key).copied();
            if owner == Some(*id) {
                state.route_key_owner.remove(route_key);
                backoff.route_lost(*id, route_policy(*route_key));
                if !state
                    .route_key_owner
                    .values()
                    .any(|candidate| Some(*candidate) == owner)
                {
                    state
                        .unreachable_paths
                        .retain(|(_, next_hop), _| Some(*next_hop) != owner);
                }
            }
        }
        for (id, _) in &expired_keys {
            state.refresh_direct_choice(*id, None, now);
        }

        expired_keys
    }
}

impl RouteState {
    fn missed_probe(&mut self, id: Ipv4Addr, key: RouteKey) {
        if let Some(choice) = self.direct_choices.get_mut(&id)
            && choice
                .challenger
                .is_some_and(|(candidate, ..)| candidate == key)
        {
            choice.challenger = None;
        }
        self.refresh_direct_choice(id, None, Instant::now());
    }

    fn refresh_direct_choice(
        &mut self,
        id: Ipv4Addr,
        probe: Option<(RouteKey, Option<i64>)>,
        now: Instant,
    ) {
        let Some(routes) = self.route_table.get(&id) else {
            self.direct_choices.remove(&id);
            return;
        };
        let measured = || {
            routes
                .iter()
                .filter(|r| r.is_direct() && r.rtt() < DEFAULT_RTT)
        };
        let Some(best) = measured().max_by_key(|route| direct_rank(route)) else {
            self.direct_choices.remove(&id);
            return;
        };
        let choice = self.direct_choices.entry(id).or_insert(DirectChoice {
            active: best.route_key(),
            hold_until: now,
            challenger: None,
        });
        let Some(active) = measured().find(|route| route.route_key() == choice.active) else {
            choice.active = best.route_key();
            choice.hold_until = now;
            choice.challenger = None;
            return;
        };
        // Require distinct winning probes for upgrades and recovery alike.
        // A removed active route already failed over above.
        let (tier, v6, score) = direct_rank(best);
        let (current_tier, current_v6, current_score) = direct_rank(active);
        if active.unresponsive() && !best.unresponsive() && best.health.missed == 0 {
            choice.active = best.route_key();
            choice.challenger = None;
            choice.hold_until = now;
            return;
        }
        if best.health.missed > 0
            || best.health.blocked_tcp > 0
            || (now < choice.hold_until && active.rtt() <= 500 && active.loss_rate() < 2000)
        {
            choice.challenger = None;
            return;
        }
        // A small RTT fluctuation must not replace a path in the same class.
        if (tier, v6) == (current_tier, current_v6) && score <= current_score + current_score / 10 {
            choice.challenger = None;
            return;
        }
        let key = best.route_key();
        if choice.challenger.is_some_and(|(candidate, _, last, _)| {
            candidate != key || now.duration_since(last) > DIRECT_PROBE_MAX_GAP
        }) {
            choice.challenger = None;
        }
        if let Some((probed_key, sent_at)) = probe
            && probed_key == key
        {
            if let Some(sent_at) = sent_at
                && choice.challenger.is_some_and(|(_, _, _, previous)| {
                    previous.is_some_and(|previous| sent_at <= previous)
                })
            {
                return;
            }
            let wins = choice.challenger.map_or(1, |(_, wins, _, _)| wins + 1);
            if wins == DIRECT_SWITCH_PROBES {
                choice.active = key;
                choice.hold_until = now + DIRECT_HOLD;
                choice.challenger = None;
            } else {
                choice.challenger = Some((key, wins, now, sent_at));
            }
        }
    }
}

fn add_route_locked(
    state: &mut RouteState,
    id: Ipv4Addr,
    route: Route,
    allow_relay_bootstrap: bool,
    is_default: bool,
    now: Instant,
) -> bool {
    let key = route.route_key();
    let had_direct = state
        .route_table
        .get(&id)
        .is_some_and(|routes| routes.iter().any(Route::is_direct));

    if !route.is_direct() && !allow_relay_bootstrap && !state.route_table.contains_key(&id) {
        return false;
    }

    // An incoming Ping alone cannot prove the reverse direction works.
    // Let a one-way path age out unless a matching Pong restores it.
    if is_default
        && state.route_table.get(&id).is_some_and(|routes| {
            routes
                .iter()
                .any(|r| r.route_key() == key && r.unresponsive())
        })
    {
        return false;
    }
    state.route_key_time.insert((id, key), now);

    let list = state
        .route_table
        .entry(id)
        .or_insert_with(|| Vec::with_capacity(6));

    // 如果路由已存在，更新并重新排序
    if let Some(idx) = list.iter().position(|v| v.route_key() == key) {
        let mut route = if is_default {
            let current = list[idx];
            if current.metric() == route.metric() {
                return false;
            }
            // Handshakes and Gossip know the current hop count but do not
            // carry quality measurements. Keep measured RTT/loss while
            // still allowing a relayed RouteKey to become direct (or a
            // changed Gossip path to update its metric).
            Route::from_with_loss(key, route.metric(), current.rtt(), current.loss_rate())
        } else {
            route
        };
        if route.metric() != list[idx].metric() {
            list[idx].health = ProbeHealth::default();
        }
        route.health = list[idx].health;
        if list[idx].metric() == route.metric()
            && list[idx].rtt() == route.rtt()
            && list[idx].loss_rate() == route.loss_rate()
        {
            return false;
        }
        list[idx] = route;
        // 向前冒泡（如果评分更高）
        let mut i = idx;
        while i > 0 && list[i].score() > list[i - 1].score() {
            list.swap(i, i - 1);
            i -= 1;
        }
        // 向后冒泡（如果评分更低）
        while i + 1 < list.len() && list[i].score() < list[i + 1].score() {
            list.swap(i, i + 1);
            i += 1;
        }
        return route.is_direct() && !had_direct;
    }

    // 插入新路由，保持按评分降序排序（评分高的在前）
    let mut pos = list.len();
    for (i, r) in list.iter().enumerate() {
        if route.score() > r.score() {
            pos = i;
            break;
        }
    }
    list.insert(pos, route);

    // Bound the number of learned alternatives so routes which are never
    // probed do not expire and get recreated by every announcement. Direct
    // tunnels are physical connectivity and are therefore never evicted by
    // this logical route cap.
    while list.len() > MAX_ROUTES_PER_NODE {
        let Some(index) = list.iter().rposition(|candidate| !candidate.is_direct()) else {
            break;
        };
        let removed = list.remove(index);
        state.route_key_time.remove(&(id, removed.route_key()));
    }
    route.is_direct() && !had_direct
}

fn clear_unreachable_for_route(state: &mut RouteState, destination: Ipv4Addr, route_key: RouteKey) {
    if let Some(next_hop) = state.route_key_owner.get(&route_key).copied() {
        state.unreachable_paths.remove(&(destination, next_hop));
    }
}

fn is_suppressed(
    state: &RouteState,
    destination: Ipv4Addr,
    next_hop: Ipv4Addr,
    now: Instant,
) -> bool {
    state
        .unreachable_paths
        .get(&(destination, next_hop))
        .is_some_and(|entry| entry.expires_at > now)
}

fn prune_unreachable(state: &mut RouteState, now: Instant) {
    state
        .unreachable_paths
        .retain(|_, entry| entry.expires_at + UNREACHABLE_BACKOFF_WINDOW > now);
}

fn opportunity_hash(destination: Ipv4Addr, peer: Ipv4Addr) -> u64 {
    // SplitMix64 finalizer over a stable pair of IPv4 addresses. Do not use
    // DefaultHasher here because its ordering is not a protocol invariant.
    let mut value = (u64::from(u32::from(destination)) << 32) | u64::from(u32::from(peer));
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
fn best_direct_route(routes: &[Route]) -> Option<Route> {
    routes
        .iter()
        .filter(|route| route.is_direct())
        .max_by_key(|route| direct_rank(route))
        .copied()
}

pub(super) fn route_policy(key: RouteKey) -> PunchPolicy {
    match (key.protocol().is_tcp(), key.peer_addr().is_ipv6()) {
        (true, true) => PunchPolicy::IPv6Tcp,
        (true, false) => PunchPolicy::IPv4Tcp,
        (false, true) => PunchPolicy::IPv6Udp,
        (false, false) => PunchPolicy::IPv4Udp,
    }
}

fn direct_route_matches_policy(route: &Route, policy: PunchPolicy) -> bool {
    route.is_direct() && !route.unresponsive() && route_policy(route.route_key()) == policy
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel_core::p2p::node_info::{NodeInfo, NodeInfoMap};

    /// rtt 极大（>39s）时分母不能 u32 溢出（debug 构建下溢出会 panic）
    #[test]
    fn transport_filter_uses_an_allowed_alternate_and_relay_hop() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let target = Ipv4Addr::new(10, 26, 0, 3);
        let udp = RouteKey::new(
            Protocol::UDP,
            "[::1]:2101".parse().unwrap(),
            "[::1]:3101".parse().unwrap(),
        );
        let tcp = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2102".parse().unwrap(),
            "127.0.0.1:3102".parse().unwrap(),
        );
        table.add_owner_route(peer, udp);
        table.add_owner_route(peer, tcp);
        table.add_probe_route(peer, Route::from(udp, 1, 1), false);
        for time in 1..=3 {
            table.record_pong_route(peer, Route::from(tcp, 1, 100), time);
        }
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), tcp);
        assert_eq!(table.best_direct_route(peer).unwrap().route_key(), tcp);
        let transport_allowed = |route: &Route| route.route_key().protocol().is_tcp();
        assert_eq!(
            table
                .select_route(peer, None, transport_allowed)
                .unwrap()
                .route_key(),
            tcp
        );
        assert_eq!(
            table
                .select_relay(target, Some(peer), None, transport_allowed)
                .unwrap()
                .route_key(),
            tcp
        );
        assert!(
            table
                .select_relay(target, None, Some(&udp), transport_allowed)
                .is_none()
        );
        assert!(table.select_route(peer, None, |_| false).is_none());
        table.remove_route_key(&tcp);
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), udp);
    }

    #[test]
    fn test_get_channel_score_large_rtt_no_overflow() {
        let score = get_channel_score(u32::MAX, 0, false, false);
        assert_eq!(score, 0);
        let score = get_channel_score(u32::MAX, 10000, true, true);
        assert_eq!(score, 0);
        // 正常值结果与预期一致：低 rtt 零丢包得分高
        let good = get_channel_score(10, 0, false, false);
        let bad = get_channel_score(1000, 5000, true, false);
        assert!(good > bad);
    }

    /// tcp 路由在相同质量下评分略高于 udp
    #[test]
    fn tcp_scores_slightly_higher_than_udp() {
        let udp = get_channel_score(50, 0, false, false);
        let tcp = get_channel_score(50, 0, false, true);
        assert!(tcp > udp);
        // 中继路由同样生效
        let udp_relay = get_channel_score(50, 0, true, false);
        let tcp_relay = get_channel_score(50, 0, true, true);
        assert!(tcp_relay > udp_relay);
    }

    #[test]
    fn gossip_hint_can_bootstrap_route_but_regular_updates_cannot() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 8);
        let route = Route::from_default_rt(RouteKey::default(), 2);

        table.add_route(target, route, true);
        assert!(!table.exists(&target));

        table.add_gossip_relay_route(target, route);
        let inserted = table.get_route_by_id(&target).unwrap();
        assert_eq!(inserted.metric(), 2);
    }

    #[test]
    fn repeated_owner_handshake_preserves_measured_route_quality() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1990".parse().unwrap(),
            "127.0.0.1:2990".parse().unwrap(),
        );

        assert!(table.add_owner_route(peer, key));
        table.add_route(peer, Route::from_with_loss(key, 1, 37, 125), false);
        assert!(!table.add_owner_route(peer, key));

        let route = table.get_route_by_id(&peer).unwrap();
        assert_eq!(route.rtt(), 37);
        assert_eq!(route.loss_rate(), 125);
    }

    #[test]
    fn one_hop_probe_migrates_route_owner_to_new_ip() {
        let table = RouteTable::new();
        let old_ip = Ipv4Addr::new(10, 0, 0, 2);
        let new_ip = Ipv4Addr::new(10, 0, 0, 9);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1991".parse().unwrap(),
            "127.0.0.1:2991".parse().unwrap(),
        );

        table.add_owner_route(old_ip, key);
        table.add_probe_route(new_ip, Route::from_with_loss(key, 1, 17, 25), false);

        assert_eq!(table.route_owner(&key), Some(new_ip));
        let route = table.get_route_by_id(&new_ip).unwrap();
        assert_eq!(route.rtt(), 17);
        assert_eq!(route.loss_rate(), 25);

        // Expiring the old logical IP must not remove the migrated owner.
        table
            .inner
            .state
            .write()
            .route_key_time
            .insert((old_ip, key), Instant::now() - Duration::from_secs(11));
        table.remove_oldest_route(
            Instant::now() - Duration::from_secs(10),
            &PunchBackoff::default(),
        );
        assert!(!table.exists(&old_ip));
        assert!(table.exists(&new_ip));
        assert_eq!(table.route_owner(&key), Some(new_ip));
    }

    #[test]
    fn relayed_probe_does_not_steal_route_owner() {
        let table = RouteTable::new();
        let direct_peer = Ipv4Addr::new(10, 0, 0, 2);
        let relayed_peer = Ipv4Addr::new(10, 0, 0, 9);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1992".parse().unwrap(),
            "127.0.0.1:2992".parse().unwrap(),
        );

        table.add_owner_route(direct_peer, key);
        table.add_gossip_relay_route(relayed_peer, Route::from_default_rt(key, 2));
        table.add_probe_route(relayed_peer, Route::from_with_loss(key, 2, 31, 50), false);

        assert_eq!(table.route_owner(&key), Some(direct_peer));
        assert_eq!(table.get_route_by_id(&relayed_peer).unwrap().metric(), 2);
    }

    #[test]
    fn broadcast_uses_only_the_best_physical_route_to_a_direct_peer() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let slow = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2100".parse().unwrap(),
            "127.0.0.1:3100".parse().unwrap(),
        );
        let fast = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2101".parse().unwrap(),
            "127.0.0.1:3101".parse().unwrap(),
        );
        table.add_owner_route(peer, slow);
        table.add_owner_route(peer, fast);
        table.add_route(peer, Route::from_with_loss(slow, 1, 80, 200), false);
        table.add_route(peer, Route::from_with_loss(fast, 1, 12, 0), false);
        assert_eq!(table.best_direct_route(peer).unwrap().route_key(), fast);
    }

    #[test]
    fn owner_handshake_updates_metric_without_discarding_measured_quality() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 0, 0, 6);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1994".parse().unwrap(),
            "127.0.0.1:2994".parse().unwrap(),
        );

        table.add_gossip_relay_route(peer, Route::from_with_loss(key, 2, 51, 375));
        assert!(table.add_owner_route(peer, key));

        let route = table.get_route_by_id(&peer).unwrap();
        assert!(route.is_direct());
        assert_eq!(route.rtt(), 51);
        assert_eq!(route.loss_rate(), 375);
    }

    #[test]
    fn repeated_gossip_preserves_measured_route_quality_and_refreshes_identity() {
        let table = RouteTable::new();
        let nodes = NodeInfoMap::default();
        let peer = Ipv4Addr::new(10, 0, 0, 3);
        let key = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:1991".parse().unwrap(),
            "127.0.0.1:2991".parse().unwrap(),
        );
        let mut node = NodeInfo {
            ip: peer,
            name: "before".to_string(),
            version: "2".to_string(),
            advertised_subnets: Vec::new(),
        };

        assert!(table.add_gossip_route(peer, Route::from_default_rt(key, 2)));
        nodes.upsert(node.clone());
        table.add_route(peer, Route::from_with_loss(key, 2, 43, 250), false);
        node.name = "after".to_string();
        assert!(table.add_gossip_route(peer, Route::from_default_rt(key, 2)));
        nodes.upsert(node.clone());

        let route = table.get_route_by_id(&peer).unwrap();
        assert_eq!(route.rtt(), 43);
        assert_eq!(route.loss_rate(), 250);
        assert_eq!(nodes.get(&peer), Some(node));
    }

    #[test]
    fn node_identity_survives_a_switch_to_an_unidentified_best_route() {
        let table = RouteTable::new();
        let nodes = NodeInfoMap::default();
        let peer = Ipv4Addr::new(10, 0, 0, 4);
        let gossip_key = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:1992".parse().unwrap(),
            "127.0.0.1:2992".parse().unwrap(),
        );
        let direct_key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:1993".parse().unwrap(),
            "127.0.0.1:2993".parse().unwrap(),
        );
        let node = NodeInfo {
            ip: peer,
            name: "known-via-gossip".to_string(),
            version: "2".to_string(),
            advertised_subnets: vec!["192.168.4.0/24".parse().unwrap()],
        };

        table.add_gossip_route(peer, Route::from_default_rt(gossip_key, 2));
        nodes.upsert(node.clone());
        table.add_owner_route(peer, direct_key);

        assert_eq!(
            table.get_route_by_id(&peer).unwrap().route_key(),
            direct_key
        );
        assert_eq!(nodes.get(&peer), Some(node));
    }

    #[test]
    fn learned_route_count_is_bounded() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 0, 0, 5);
        for index in 0..=MAX_ROUTES_PER_NODE {
            let key = RouteKey::new(
                Protocol::UDP,
                format!("127.0.0.1:{}", 2100 + index).parse().unwrap(),
                format!("127.0.0.1:{}", 3100 + index).parse().unwrap(),
            );
            table.add_gossip_route(peer, Route::from_default_rt(key, 2));
        }

        assert_eq!(
            table
                .route_table()
                .into_iter()
                .find(|(ip, _)| *ip == peer)
                .unwrap()
                .1
                .len(),
            MAX_ROUTES_PER_NODE
        );
    }

    #[test]
    fn remove_route_key_cleans_direct_relay_owner_and_timestamps() {
        let table = RouteTable::new();
        let owner = Ipv4Addr::new(10, 0, 0, 2);
        let relayed = Ipv4Addr::new(10, 0, 0, 3);
        let unrelated = Ipv4Addr::new(10, 0, 0, 4);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2000".parse().unwrap(),
            "127.0.0.1:3000".parse().unwrap(),
        );
        let other_key = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2001".parse().unwrap(),
            "127.0.0.1:3001".parse().unwrap(),
        );

        table.add_owner_route(owner, key);
        table.add_gossip_relay_route(relayed, Route::from_default_rt(key, 2));
        table.add_owner_route(unrelated, other_key);

        assert_eq!(
            table.inner.state.read().route_key_owner.get(&key),
            Some(&owner)
        );
        assert_eq!(
            table
                .inner
                .state
                .read()
                .route_key_time
                .keys()
                .filter(|(_, route_key)| *route_key == key)
                .count(),
            2
        );

        let mut removed = table.remove_route_key(&key);
        removed.sort_unstable();
        assert_eq!(removed, vec![(owner, key), (relayed, key)]);
        assert!(!table.exists(&owner));
        assert!(!table.exists(&relayed));
        assert!(table.exists(&unrelated));
        assert!(!table.inner.state.read().route_key_owner.contains_key(&key));
        assert!(
            table
                .inner
                .state
                .read()
                .route_key_time
                .keys()
                .all(|(_, route_key)| *route_key != key)
        );
    }

    #[test]
    fn all_routes_on_tunnel_are_released_together() {
        let table = RouteTable::new();
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2100".parse().unwrap(),
            "127.0.0.1:3100".parse().unwrap(),
        );
        let direct = Ipv4Addr::new(10, 26, 0, 2);
        let relayed = Ipv4Addr::new(10, 26, 0, 3);
        table.add_owner_route(direct, key);
        table.add_gossip_route(relayed, Route::from_default_rt(key, 2));

        table.remove_route_key(&key);
        assert!(table.route_table().is_empty());
    }

    #[test]
    fn graph_flood_excludes_every_tunnel_owned_by_the_ingress_node() {
        let table = RouteTable::new();
        let keys = [
            RouteKey::new(
                Protocol::TCP,
                "127.0.0.1:2110".parse().unwrap(),
                "127.0.0.1:3110".parse().unwrap(),
            ),
            RouteKey::new(
                Protocol::UDP,
                "127.0.0.1:2111".parse().unwrap(),
                "127.0.0.1:3111".parse().unwrap(),
            ),
            RouteKey::new(
                Protocol::TCP,
                "127.0.0.1:2112".parse().unwrap(),
                "127.0.0.1:3112".parse().unwrap(),
            ),
        ];
        for (key, ip) in [
            (keys[0], "10.26.0.2"),
            (keys[1], "10.26.0.2"),
            (keys[2], "10.26.0.3"),
        ] {
            table.add_owner_route(ip.parse().unwrap(), key);
        }
        assert_eq!(table.direct_routes(Some(&keys[0])), vec![keys[2]]);
        assert_eq!(
            table.direct_peer_ips(),
            vec![Ipv4Addr::new(10, 26, 0, 2), Ipv4Addr::new(10, 26, 0, 3)]
        );
    }

    #[test]
    fn best_direct_routes_keeps_one_best_route_per_peer() {
        let table = RouteTable::new();
        let peer_a = Ipv4Addr::new(10, 26, 0, 2);
        let peer_b = Ipv4Addr::new(10, 26, 0, 3);
        let slow = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2115".parse().unwrap(),
            "127.0.0.1:3115".parse().unwrap(),
        );
        let fast = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2116".parse().unwrap(),
            "127.0.0.1:3116".parse().unwrap(),
        );
        let other = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2117".parse().unwrap(),
            "127.0.0.1:3117".parse().unwrap(),
        );

        // 同一对端的两条直连路由：一条只有默认 RTT，一条实测更优
        table.add_owner_route(peer_a, slow);
        table.add_probe_route(peer_a, Route::from_with_loss(fast, 1, 5, 0), false);
        table.add_owner_route(peer_b, other);

        // 每个对端只保留最优的一条，按对端顺序稳定输出
        assert_eq!(table.best_direct_routes(None), vec![fast, other]);
        // 排除最优路由的归属对端后，该对端整体跳过（泛洪回环防护）
        assert_eq!(table.best_direct_routes(Some(&fast)), vec![other]);
    }

    #[test]
    fn relayed_routes_reuse_the_direct_peer_key_without_changing_its_owner() {
        let table = RouteTable::new();
        let direct_peer = Ipv4Addr::new(10, 26, 0, 2);
        let relayed_peer = Ipv4Addr::new(10, 26, 0, 3);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2113".parse().unwrap(),
            "127.0.0.1:3113".parse().unwrap(),
        );

        table.add_owner_route(direct_peer, key);
        table.add_gossip_relay_route(relayed_peer, Route::from_default_rt(key, 2));

        assert_eq!(
            table.inner.state.read().route_key_owner.get(&key),
            Some(&direct_peer)
        );
        assert_eq!(table.direct_peer_ips(), vec![direct_peer]);
        assert!(table.exists(&relayed_peer));
    }

    #[test]
    fn metric_one_gossip_does_not_confirm_a_direct_tunnel_owner() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2114".parse().unwrap(),
            "127.0.0.1:3114".parse().unwrap(),
        );

        assert!(table.add_gossip_route(peer, Route::from_default_rt(key, 1)));
        assert!(table.direct_routes(None).is_empty());
        assert!(!table.inner.state.read().route_key_owner.contains_key(&key));

        table.add_owner_route(peer, key);
        assert_eq!(table.direct_routes(None), vec![key]);
    }

    #[test]
    fn route_quality_refresh_cannot_restore_an_old_node_identity() {
        let table = RouteTable::new();
        let nodes = NodeInfoMap::default();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let old_key = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2115".parse().unwrap(),
            "127.0.0.1:3115".parse().unwrap(),
        );
        let new_key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2116".parse().unwrap(),
            "127.0.0.1:3116".parse().unwrap(),
        );
        let mut identity = NodeInfo {
            ip: peer,
            name: "before".to_string(),
            version: "2".to_string(),
            advertised_subnets: Vec::new(),
        };

        table.add_gossip_route(peer, Route::from_default_rt(old_key, 2));
        nodes.upsert(identity.clone());
        table.add_gossip_route(peer, Route::from_default_rt(new_key, 2));
        identity.name = "after".to_string();
        nodes.upsert(identity.clone());

        table.add_route(peer, Route::from(old_key, 2, 12), false);
        assert_eq!(nodes.get(&peer), Some(identity));
    }

    #[test]
    fn gossip_hint_keeps_alternatives_from_distinct_direct_routes() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 26, 0, 9);
        let keys = [
            RouteKey::new(
                Protocol::TCP,
                "127.0.0.1:2120".parse().unwrap(),
                "127.0.0.1:3120".parse().unwrap(),
            ),
            RouteKey::new(
                Protocol::UDP,
                "127.0.0.1:2121".parse().unwrap(),
                "127.0.0.1:3121".parse().unwrap(),
            ),
        ];

        for key in keys {
            table.add_gossip_relay_route(target, Route::from_default_rt(key, 2));
        }

        let routes = table
            .route_table()
            .into_iter()
            .find_map(|(ip, routes)| (ip == target).then_some(routes))
            .unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|route| route.metric() == 2));
    }

    #[test]
    fn unidentified_legacy_route_is_a_graph_next_hop_and_identity_can_arrive_later() {
        let table = RouteTable::new();
        let nodes = NodeInfoMap::default();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2190".parse().unwrap(),
            "127.0.0.1:3190".parse().unwrap(),
        );
        table.add_owner_route(peer, key);
        assert_eq!(table.direct_routes(None), vec![key]);
        assert!(nodes.get(&peer).is_none());

        let node = NodeInfo {
            ip: peer,
            name: "legacy-peer".to_string(),
            version: "2".to_string(),
            advertised_subnets: Vec::new(),
        };
        table.add_gossip_route(peer, Route::from_default_rt(key, 1));
        nodes.upsert(node.clone());
        assert_eq!(nodes.get(&peer), Some(node));
    }

    #[test]
    fn announcement_arriving_before_punch_response_keeps_identity() {
        let table = RouteTable::new();
        let nodes = NodeInfoMap::default();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2191".parse().unwrap(),
            "127.0.0.1:3191".parse().unwrap(),
        );
        let node = NodeInfo {
            ip: peer,
            name: "early-announcement".to_string(),
            version: "2".to_string(),
            advertised_subnets: Vec::new(),
        };

        table.add_gossip_route(peer, Route::from_default_rt(key, 1));
        nodes.upsert(node.clone());
        table.add_owner_route(peer, key);

        assert_eq!(nodes.get(&peer), Some(node));
        assert_eq!(table.direct_routes(None), vec![key]);
    }

    #[test]
    fn four_node_chain_converges_through_an_initially_unidentified_edge() {
        let table = RouteTable::new();
        let nodes = NodeInfoMap::default();
        let via_b = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2200".parse().unwrap(),
            "127.0.0.1:3200".parse().unwrap(),
        );
        for (index, (ip, name)) in [("10.26.0.2", "B"), ("10.26.0.3", "C"), ("10.26.0.4", "D")]
            .into_iter()
            .enumerate()
        {
            let node = NodeInfo {
                ip: ip.parse().unwrap(),
                name: name.to_string(),
                version: "2".to_string(),
                advertised_subnets: Vec::new(),
            };
            if index == 0 {
                table.add_owner_route(node.ip, via_b);
                table.add_gossip_route(node.ip, Route::from_default_rt(via_b, 1));
            } else {
                table.add_gossip_route(node.ip, Route::from_default_rt(via_b, index as u8 + 1));
            }
            nodes.upsert(node);
        }
        assert_eq!(
            table
                .get_route_by_id(&"10.26.0.4".parse().unwrap())
                .unwrap()
                .metric(),
            3
        );
        assert_eq!(nodes.list().len(), 3);

        table.remove_route_key(&via_b);
        assert!(table.route_table().is_empty());
    }

    #[test]
    fn hop_count_penalizes_otherwise_equal_routes() {
        let one = Route::from_default_rt(RouteKey::default(), 1);
        let three = Route::from_default_rt(RouteKey::default(), 3);
        assert!(one.score() > three.score());
    }

    #[test]
    fn direct_route_lookup_ignores_higher_scored_relay_route() {
        let relay = Route::from(RouteKey::default(), 2, 1);
        let direct = Route::from(RouteKey::default(), 1, 1000);
        assert!(relay.score() > direct.score());
        assert_eq!(best_direct_route(&[relay, direct]).unwrap().metric(), 1);
    }

    #[test]
    fn missing_punch_policies_only_returns_configured_routes_without_direct_match() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 2);
        let ipv4_tcp = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2000".parse().unwrap(),
            "127.0.0.1:3000".parse().unwrap(),
        );
        let ipv4_udp = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2001".parse().unwrap(),
            "127.0.0.1:3001".parse().unwrap(),
        );
        let mut configured = PunchPolicySet::empty();
        configured.or(PunchPolicy::IPv4Tcp);
        configured.or(PunchPolicy::IPv4Udp);

        table.add_owner_route(target, ipv4_tcp);
        table.add_gossip_relay_route(target, Route::from_default_rt(ipv4_udp, 2));

        let missing = table.missing_punch_policies(&target, &configured);
        assert!(!missing.is_match(PunchPolicy::IPv4Tcp));
        assert!(missing.is_match(PunchPolicy::IPv4Udp));
        assert!(!missing.is_match(PunchPolicy::IPv6Tcp));
        assert!(!missing.is_match(PunchPolicy::IPv6Udp));

        table.add_owner_route(target, ipv4_udp);
        let missing = table.missing_punch_policies(&target, &configured);
        assert!(!missing.is_match(PunchPolicy::IPv4Tcp));
        assert!(!missing.is_match(PunchPolicy::IPv4Udp));
    }

    #[test]
    fn missing_punch_policies_distinguishes_ip_family_and_protocol() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 2);
        let ipv6_udp = RouteKey::new(
            Protocol::UDP,
            "[::1]:2000".parse().unwrap(),
            "[::1]:3000".parse().unwrap(),
        );
        table.add_owner_route(target, ipv6_udp);

        let missing = table.missing_punch_policies(&target, &PunchPolicySet::all());
        assert!(missing.is_match(PunchPolicy::IPv4Tcp));
        assert!(missing.is_match(PunchPolicy::IPv4Udp));
        assert!(missing.is_match(PunchPolicy::IPv6Tcp));
        assert!(!missing.is_match(PunchPolicy::IPv6Udp));
    }

    #[test]
    fn unreachable_next_hop_suppresses_all_of_its_route_keys_for_one_target() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 26, 0, 9);
        let via_b = Ipv4Addr::new(10, 26, 0, 2);
        let via_c = Ipv4Addr::new(10, 26, 0, 3);
        let b_udp = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2300".parse().unwrap(),
            "127.0.0.1:3300".parse().unwrap(),
        );
        let b_tcp = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2301".parse().unwrap(),
            "127.0.0.1:3301".parse().unwrap(),
        );
        let c_udp = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2302".parse().unwrap(),
            "127.0.0.1:3302".parse().unwrap(),
        );
        table.add_owner_route(via_b, b_udp);
        table.add_owner_route(via_b, b_tcp);
        table.add_owner_route(via_c, c_udp);
        table.add_gossip_relay_route(target, Route::from(b_udp, 2, 5));
        table.add_gossip_relay_route(target, Route::from(b_tcp, 2, 4));
        table.add_gossip_relay_route(target, Route::from(c_udp, 2, 50));

        assert_eq!(
            table.route_owner(&table.get_route_by_id(&target).unwrap().route_key()),
            Some(via_b)
        );
        table.suppress_path(target, via_b);
        assert_eq!(
            table.route_owner(&table.get_route_by_id(&target).unwrap().route_key()),
            Some(via_c)
        );
        assert!(table.get_route_by_id(&via_b).is_ok());
    }

    #[test]
    fn opportunity_candidate_is_stable_and_rotates_after_unreachable() {
        let target = Ipv4Addr::new(10, 26, 0, 99);
        let peers = [
            (
                Ipv4Addr::new(10, 26, 0, 2),
                RouteKey::new(
                    Protocol::UDP,
                    "127.0.0.1:2310".parse().unwrap(),
                    "127.0.0.1:3310".parse().unwrap(),
                ),
            ),
            (
                Ipv4Addr::new(10, 26, 0, 3),
                RouteKey::new(
                    Protocol::TCP,
                    "127.0.0.1:2311".parse().unwrap(),
                    "127.0.0.1:3311".parse().unwrap(),
                ),
            ),
        ];
        let first = RouteTable::new();
        let second = RouteTable::new();
        for (peer, key) in peers {
            first.add_owner_route(peer, key);
        }
        for (peer, key) in peers.into_iter().rev() {
            second.add_owner_route(peer, key);
        }

        let selected = first.direct_candidate(target, None).unwrap().0;
        assert_eq!(second.direct_candidate(target, None).unwrap().0, selected);
        first.suppress_path(target, selected);
        let alternate = first.direct_candidate(target, None).unwrap().0;
        assert_ne!(alternate, selected);
        first.suppress_path(target, alternate);
        assert!(first.direct_candidate(target, None).is_none());
    }

    #[test]
    fn upstream_node_is_excluded_across_all_route_keys() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 26, 0, 99);
        let upstream = Ipv4Addr::new(10, 26, 0, 2);
        let other = Ipv4Addr::new(10, 26, 0, 3);
        let ingress = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2320".parse().unwrap(),
            "127.0.0.1:3320".parse().unwrap(),
        );
        let upstream_tcp = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2321".parse().unwrap(),
            "127.0.0.1:3321".parse().unwrap(),
        );
        let other_key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2322".parse().unwrap(),
            "127.0.0.1:3322".parse().unwrap(),
        );
        table.add_owner_route(upstream, ingress);
        table.add_owner_route(upstream, upstream_tcp);
        table.add_owner_route(other, other_key);

        assert_eq!(
            table.direct_candidate(target, Some(&ingress)).unwrap().0,
            other
        );
    }

    #[test]
    fn positive_route_evidence_and_expiry_restore_suppressed_path() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 26, 0, 9);
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2330".parse().unwrap(),
            "127.0.0.1:3330".parse().unwrap(),
        );
        table.add_owner_route(peer, key);
        table.add_gossip_relay_route(target, Route::from_default_rt(key, 2));
        table.suppress_path(target, peer);
        assert!(table.get_route_by_id(&target).is_err());

        table.add_route(target, Route::from(key, 2, 10), false);
        assert!(table.get_route_by_id(&target).is_ok());

        table.inner.suppress_path(
            target,
            peer,
            Instant::now() - UNREACHABLE_TTL - Duration::from_secs(1),
        );
        assert!(table.get_route_by_id(&target).is_ok());
    }

    #[test]
    fn gossip_does_not_clear_suppressed_relay_and_repeated_rejections_back_off() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 26, 0, 9);
        let denied_relay = Ipv4Addr::new(10, 26, 0, 2);
        let backup_relay = Ipv4Addr::new(10, 26, 0, 3);
        let denied_key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2335".parse().unwrap(),
            "127.0.0.1:3335".parse().unwrap(),
        );
        let backup_key = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2336".parse().unwrap(),
            "127.0.0.1:3336".parse().unwrap(),
        );
        table.add_owner_route(denied_relay, denied_key);
        table.add_owner_route(backup_relay, backup_key);
        table.add_gossip_relay_route(target, Route::from_default_rt(denied_key, 2));
        table.add_gossip_relay_route(target, Route::from_default_rt(backup_key, 2));

        // First rejection suppresses denied_relay for UNREACHABLE_TTL (10s).
        let t0 = Instant::now();
        table.inner.suppress_path(target, denied_relay, t0);
        assert!(table.is_route_suppressed(target, &denied_key));
        assert_eq!(
            table.get_route_by_id(&target).unwrap().route_key(),
            backup_key
        );

        // Repeated Gossip announcements through denied_relay MUST NOT clear suppression.
        table.add_gossip_relay_route(target, Route::from_default_rt(denied_key, 2));
        assert!(table.is_route_suppressed(target, &denied_key));
        assert_eq!(
            table.get_route_by_id(&target).unwrap().route_key(),
            backup_key
        );

        // Consecutive rejection backs off to 30s, then 60s.
        table
            .inner
            .suppress_path(target, denied_relay, t0 + Duration::from_secs(11));
        let entry2 = *table
            .inner
            .state
            .read()
            .unreachable_paths
            .get(&(target, denied_relay))
            .unwrap();
        assert_eq!(entry2.strikes, 2);
        assert_eq!(entry2.expires_at, t0 + Duration::from_secs(41));

        table
            .inner
            .suppress_path(target, denied_relay, t0 + Duration::from_secs(42));
        let entry3 = *table
            .inner
            .state
            .read()
            .unreachable_paths
            .get(&(target, denied_relay))
            .unwrap();
        assert_eq!(entry3.strikes, 3);
        assert_eq!(entry3.expires_at, t0 + Duration::from_secs(102));
    }

    fn heartbeat_fixture() -> (RouteTable, Ipv4Addr, RouteKey, RouteKey) {
        let table = RouteTable::new();
        let peer = Ipv4Addr::LOCALHOST;
        let addr = "127.0.0.1:5001".parse().unwrap();
        let tcp = RouteKey::new(Protocol::TCP, addr, addr);
        let udp = RouteKey::new(Protocol::UDP, addr, addr);
        table.add_owner_route(peer, tcp);
        table.add_owner_route(peer, udp);
        (table, peer, tcp, udp)
    }

    #[test]
    fn missed_probe_interrupts_challenger_even_within_max_gap() {
        let (table, peer, tcp, udp) = heartbeat_fixture();
        table.heartbeat_started(peer, udp, 0);
        assert!(table.accept_pong(peer, udp, 1, 0, 10));
        for t in 1..=4 {
            table.heartbeat_started(peer, tcp, t);
            if t != 3 {
                assert!(table.accept_pong(peer, tcp, 1, t, t + 30));
            }
        }
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), udp);
        assert!(
            table.inner.state.read().direct_choices[&peer]
                .challenger
                .is_none()
        );
    }

    #[test]
    fn delayed_reply_corrects_loss_without_consuming_current_ping() {
        let (table, peer, tcp, _) = heartbeat_fixture();
        table.heartbeat_started(peer, tcp, 0);
        for t in 1..=6 {
            let now = 5000 * t;
            table.heartbeat_started(peer, tcp, now);
            assert!(table.accept_pong(peer, tcp, 1, now - 5000, now + 500));
            assert!(!table.accept_pong(peer, tcp, 1, now - 5000, now + 501));
            let route = table.best_direct_route(peer).unwrap();
            assert_eq!(route.loss_rate(), 0);
            assert_eq!(route.rtt(), 5500);
        }
        assert!(table.accept_pong(peer, tcp, 1, 30000, 30010));
    }

    #[test]
    fn transient_tcp_pressure_does_not_mark_peer_unreachable() {
        let (table, peer, tcp, _) = heartbeat_fixture();
        for t in 0..2 {
            table.heartbeat_started(peer, tcp, t);
            table.heartbeat_congested(peer, tcp, t);
            assert!(!table.accept_pong(peer, tcp, 1, t, t + 1));
        }
        let route = table
            .select_route(peer, None, |r| r.route_key() == tcp)
            .unwrap();
        assert_eq!(route.health.missed, 0);
        assert_eq!(route.health.hold, 0);
    }

    #[test]
    fn stalled_tcp_writer_fails_over_despite_incoming_ping() {
        let (table, peer, tcp, udp) = heartbeat_fixture();
        table.record_pong_route(peer, Route::from(tcp, 1, 10), 0);
        table.record_pong_route(peer, Route::from(udp, 1, 20), 0);
        for t in 1..=4 {
            table.heartbeat_started(peer, tcp, t);
            if t > 2 {
                table.heartbeat_congested(peer, tcp, t);
            }
            table.add_probe_route(peer, Route::from_default_rt(tcp, 1), true);
            assert_eq!(
                table.get_route_by_id(&peer).unwrap().route_key(),
                if t < 4 { tcp } else { udp }
            );
        }
        table.heartbeat_started(peer, tcp, 5);
        assert!(table.accept_pong(peer, tcp, 1, 5, 15));
        assert!(
            table
                .select_route(peer, None, |r| r.route_key() == tcp)
                .is_some()
        );
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), udp);
    }

    #[test]
    fn sustained_queue_pressure_only_disables_dedicated_tcp_writer() {
        let (table, peer, tcp, udp) = heartbeat_fixture();
        for key in [tcp, udp] {
            for t in 1..=3 {
                table.heartbeat_started(peer, key, t);
                table.heartbeat_congested(peer, key, t);
            }
        }
        assert!(
            table
                .select_route(peer, None, |r| r.route_key() == tcp)
                .is_none()
        );
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), udp);
    }

    #[test]
    fn same_udp_key_needs_response_to_restore_lifetime() {
        let (table, peer, _, udp) = heartbeat_fixture();
        for t in 1..=3 {
            table.heartbeat_started(peer, udp, t);
            table.heartbeat_failed(peer, udp, t);
        }
        table.add_owner_route(peer, udp);
        assert!(
            table
                .select_route(peer, None, |r| r.route_key() == udp)
                .is_none()
        );
        let cutoff = Instant::now();
        std::thread::sleep(Duration::from_millis(1));
        table.confirm_owner_response(peer, udp);
        table.remove_oldest_route(cutoff, &PunchBackoff::default());
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), udp);
        assert!(!table.accept_pong(peer, udp, 1, 3, 4));
        table.heartbeat_started(peer, udp, 10);
        assert!(table.accept_pong(peer, udp, 1, 10, 30));
        assert_eq!(table.get_route_by_id(&peer).unwrap().rtt(), 20);
    }

    #[test]
    fn stale_or_duplicate_pong_cannot_refresh_or_recreate_route() {
        let (table, peer, tcp, _) = heartbeat_fixture();
        table.heartbeat_started(peer, tcp, 100);
        table.heartbeat_started(peer, tcp, 200);
        assert!(!table.accept_pong(peer, tcp, 1, 99, 205));
        assert!(!table.accept_pong(peer, tcp, 2, 200, 205));
        assert!(table.accept_pong(peer, tcp, 1, 200, 210));
        assert!(!table.accept_pong(peer, tcp, 1, 200, 211));
        assert!(!table.accept_pong(peer, tcp, 1, 100, 212));
        table.heartbeat_started(peer, tcp, 300);
        table.remove_route_key(&tcp);
        assert!(!table.accept_pong(peer, tcp, 1, 300, 310));
        assert!(
            table
                .missing_punch_policies(&peer, &PunchPolicySet::all())
                .is_match(PunchPolicy::IPv4Tcp)
        );
    }

    #[test]
    fn one_way_failure_fails_over_to_slow_responsive_route_during_hold() {
        let (table, peer, tcp, udp) = heartbeat_fixture();
        table.heartbeat_started(peer, tcp, 0);
        assert!(table.accept_pong(peer, tcp, 1, 0, 10));
        table
            .inner
            .state
            .write()
            .direct_choices
            .get_mut(&peer)
            .unwrap()
            .hold_until = Instant::now() + DIRECT_HOLD;
        for t in 1..=4 {
            table.heartbeat_started(peer, tcp, t);
            table.add_probe_route(peer, Route::from_default_rt(tcp, 1), true);
            table.heartbeat_started(peer, udp, t);
            assert!(table.accept_pong(peer, udp, 1, t, t + 510));
        }
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), udp);
        assert_eq!(table.best_direct_route(peer).unwrap().route_key(), udp);
        assert!(
            table
                .select_route(peer, None, |r| r.route_key() == tcp)
                .is_none()
        );
    }

    #[test]
    fn failed_enqueue_is_counted_once_and_cannot_accept_a_pong() {
        let (table, peer, tcp, udp) = heartbeat_fixture();
        table.heartbeat_started(peer, tcp, 0);
        assert!(table.accept_pong(peer, tcp, 1, 0, 10));
        table.heartbeat_started(peer, udp, 0);
        assert!(table.accept_pong(peer, udp, 1, 0, 15));
        for t in 1..=3 {
            table.heartbeat_started(peer, tcp, t);
            table.heartbeat_failed(peer, tcp, t);
            assert!(!table.accept_pong(peer, tcp, 1, t, t + 10));
            assert_eq!(
                table.get_route_by_id(&peer).unwrap().route_key(),
                if t == 3 { udp } else { tcp }
            );
        }
    }

    #[test]
    fn missing_one_of_three_good_recovery_pongs_resets_wins_even_at_low_loss() {
        let (table, peer, tcp, udp) = heartbeat_fixture();
        table.record_pong_route(peer, Route::from(udp, 1, 10), 0);
        for t in 1..=10 {
            table.heartbeat_started(peer, tcp, t);
            assert!(table.accept_pong(peer, tcp, 1, t, t + 600));
        }
        for t in 11..=16 {
            table.heartbeat_started(peer, tcp, t);
            if t != 13 {
                assert!(table.accept_pong(peer, tcp, 1, t, t + 20));
            }
            assert_eq!(
                table.get_route_by_id(&peer).unwrap().route_key(),
                if t == 16 { tcp } else { udp }
            );
        }
    }

    #[test]
    fn loss_window_forgets_old_failures_after_ten_successes() {
        let mut health = ProbeHealth::default();
        for _ in 0..5 {
            health.sample(true);
        }
        for _ in 0..8 {
            health.sample(false);
        }
        assert_eq!(health.sample(false), 1000);
        assert_eq!(health.sample(false), 0);
        assert_eq!(health.samples, 10);
    }

    #[test]
    fn tcp_recovery_and_degradation_require_sustained_evidence() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let key = |protocol| {
            RouteKey::new(
                protocol,
                "127.0.0.1:2300".parse().unwrap(),
                "127.0.0.1:3300".parse().unwrap(),
            )
        };
        let tcp = key(Protocol::TCP);
        let udp = key(Protocol::UDP);
        let selected = || table.get_route_by_id(&peer).unwrap().route_key();
        let pong = |key, loss, time| {
            table.record_pong_route(peer, Route::from_with_loss(key, 1, 20, loss), time)
        };
        pong(udp, 0, 0);
        for t in [1, 1, 2] {
            pong(tcp, 0, t);
        }
        assert_eq!(selected(), udp);
        assert_eq!(table.best_direct_route(peer).unwrap().route_key(), udp);
        pong(tcp, 0, 3);
        assert_eq!(selected(), tcp);
        pong(tcp, 3000, 4);
        pong(udp, 0, 4);
        pong(tcp, 0, 5);
        assert_eq!(selected(), tcp);
        for t in 6..=8 {
            pong(tcp, 3000, t);
            pong(udp, 0, t);
        }
        assert_eq!(selected(), udp);
        for t in 9..=11 {
            pong(tcp, 0, t);
        }
        assert_eq!(selected(), udp);
        table
            .inner
            .state
            .write()
            .direct_choices
            .get_mut(&peer)
            .unwrap()
            .hold_until = Instant::now();
        for t in 12..=14 {
            pong(tcp, 0, t);
        }
        assert_eq!(selected(), tcp);
        table.remove_route_key(&tcp);
        assert_eq!(selected(), udp);
        pong(tcp, 0, 15);
        assert_eq!(selected(), udp);
    }

    #[test]
    fn queue_pressure_alone_cannot_bypass_normal_switch_hold() {
        let (table, peer, tcp, udp) = heartbeat_fixture();
        table.record_pong_route(peer, Route::from(tcp, 1, 20), 0);
        table
            .inner
            .state
            .write()
            .direct_choices
            .get_mut(&peer)
            .unwrap()
            .hold_until = Instant::now() + DIRECT_HOLD;
        for t in 1..=6 {
            for _ in 0..8 {
                table.queue_full(tcp);
            }
            table.heartbeat_started(peer, tcp, t);
            assert!(table.accept_pong(peer, tcp, 1, t, t + 20));
            table.record_pong_route(peer, Route::from(udp, 1, 10), t);
        }
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), tcp);
        table
            .inner
            .state
            .write()
            .direct_choices
            .get_mut(&peer)
            .unwrap()
            .hold_until = Instant::now();
        for t in 7..=9 {
            table.record_pong_route(peer, Route::from(udp, 1, 10), t);
        }
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), udp);
    }

    #[test]
    fn incoming_ping_cannot_keep_a_one_way_route_alive_forever() {
        let (table, peer, tcp, _) = heartbeat_fixture();
        for t in 1..=3 {
            table.heartbeat_started(peer, tcp, t);
            table.heartbeat_failed(peer, tcp, t);
        }
        let cutoff = Instant::now();
        std::thread::sleep(Duration::from_millis(1));
        table.add_probe_route(peer, Route::from_default_rt(tcp, 1), true);
        table.remove_oldest_route(cutoff, &PunchBackoff::default());
        assert!(table.route_owner(&tcp).is_none());
    }

    #[test]
    fn congestion_counts_busy_intervals_and_recovery_has_a_hold_down() {
        let mut health = ProbeHealth::default();
        for _ in 0..100 {
            health.queue_full += 1;
        }
        health.tick();
        assert_eq!(health.hold, 0);
        health.tick();
        assert_eq!(health.busy_intervals, 0);
        for _ in 0..2 {
            health.queue_full = 8;
            health.tick();
        }
        assert_eq!(health.hold, 6);
        for _ in 0..6 {
            health.tick();
        }
        assert_eq!(health.hold, 0);
        for _ in 0..3 {
            health.queue_full = 1;
            health.tick();
        }
        assert_eq!(health.hold, 0);
        for _ in 0..2 {
            health.queue_full = 8;
            health.tick();
        }
        assert_eq!(health.hold, 12);
    }

    #[test]
    fn unanswered_heartbeats_demote_tcp_until_fresh_pongs_arrive() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::LOCALHOST;
        let addr = "127.0.0.1:3000".parse().unwrap();
        let tcp = RouteKey::new(Protocol::TCP, addr, addr);
        let udp = RouteKey::new(Protocol::UDP, addr, addr);
        table.record_pong_route(peer, Route::from(tcp, 1, 20), 0);
        for t in 1..=6 {
            table.heartbeat_started(peer, tcp, t);
            table.record_pong_route(peer, Route::from(udp, 1, 5), t);
        }
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), udp);
        for t in 7..=18 {
            table.heartbeat_started(peer, tcp, t);
            assert!(table.accept_pong(peer, tcp, 1, t, t + 20));
        }
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), tcp);
    }

    #[test]
    fn marginal_score_improvement_does_not_switch_routes() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::LOCALHOST;
        let key = |port| {
            let addr = SocketAddr::from((peer, port));
            RouteKey::new(Protocol::UDP, addr, addr)
        };
        table.record_pong_route(peer, Route::from(key(1), 1, 100), 0);
        for t in 1..=6 {
            table.record_pong_route(peer, Route::from(key(2), 1, 95), t);
        }
        assert_eq!(table.get_route_by_id(&peer).unwrap().route_key(), key(1));
    }

    #[test]
    fn same_protocol_switch_requires_three_distinct_consecutive_wins_and_fails_over_on_removal() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let udp = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2340".parse().unwrap(),
            "127.0.0.1:3340".parse().unwrap(),
        );
        let alternate = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2341".parse().unwrap(),
            "127.0.0.1:3341".parse().unwrap(),
        );
        let probe = |key, rtt, time| table.record_pong_route(peer, Route::from(key, 1, rtt), time);
        let selected = || table.get_route_by_id(&peer).unwrap().route_key();
        probe(udp, 30, 1);
        probe(alternate, 8, 2);
        probe(alternate, 8, 2); // Duplicate reply.
        probe(alternate, 8, 3);
        assert_eq!(selected(), udp);
        probe(alternate, 70, 4); // Breaks the winning streak.
        probe(alternate, 8, 5);
        probe(alternate, 8, 6);
        assert_eq!(selected(), udp);
        probe(alternate, 8, 7);
        assert_eq!(selected(), alternate);
        table.remove_route_key(&alternate);
        assert_eq!(selected(), udp);
        probe(alternate, 8, 8);
        assert_eq!(selected(), udp);
    }

    #[test]
    fn suppression_tracks_peer_lifetime_not_one_route_key() {
        let table = RouteTable::new();
        let target = Ipv4Addr::new(10, 26, 0, 9);
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let first = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2340".parse().unwrap(),
            "127.0.0.1:3340".parse().unwrap(),
        );
        let second = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2341".parse().unwrap(),
            "127.0.0.1:3341".parse().unwrap(),
        );
        table.add_owner_route(peer, first);
        table.add_owner_route(peer, second);
        table.suppress_path(target, peer);

        table.remove_route_key(&first);
        assert!(
            table
                .inner
                .state
                .read()
                .unreachable_paths
                .contains_key(&(target, peer))
        );
        table.remove_route_key(&second);
        assert!(table.inner.state.read().unreachable_paths.is_empty());
    }

    #[test]
    fn concurrent_route_reads_and_updates_keep_state_coherent() {
        let table = RouteTable::new();
        let peer = Ipv4Addr::new(10, 26, 0, 2);
        let target = Ipv4Addr::new(10, 26, 0, 9);
        let primary = RouteKey::new(
            Protocol::UDP,
            "127.0.0.1:2400".parse().unwrap(),
            "127.0.0.1:3400".parse().unwrap(),
        );
        let alternate = RouteKey::new(
            Protocol::TCP,
            "127.0.0.1:2401".parse().unwrap(),
            "127.0.0.1:3401".parse().unwrap(),
        );
        table.add_owner_route(peer, primary);
        table.add_gossip_relay_route(target, Route::from_default_rt(primary, 2));

        let readers = (0..4)
            .map(|_| {
                let table = table.clone();
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        let route = table.get_route_by_id(&peer).unwrap();
                        assert!(route.is_direct());
                        let _ = table.get_route_by_id(&target);
                        let _ = table.direct_candidate(target, None);
                    }
                })
            })
            .collect::<Vec<_>>();

        let writer_table = table.clone();
        let writer = std::thread::spawn(move || {
            for rtt in 1..=2_000 {
                writer_table.add_route(peer, Route::from(primary, 1, rtt), false);
                writer_table.suppress_path(target, peer);
                writer_table.clear_suppressed_path(target, peer);
                writer_table.add_owner_route(peer, alternate);
                writer_table.remove_route_key(&alternate);
            }
        });

        for reader in readers {
            reader.join().unwrap();
        }
        writer.join().unwrap();

        let route = table.get_route_by_id(&peer).unwrap();
        assert_eq!(route.route_key(), primary);
        assert_eq!(table.route_owner(&primary), Some(peer));
        assert_eq!(table.route_owner(&alternate), None);
    }
}
