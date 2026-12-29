use parking_lot::{Mutex, RwLock};
use rustp2p_core::nat::{NatInfo, NatType};
use rustp2p_core::punch::{PunchPolicy, PunchPolicySet};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

type NatChangeCallback = Arc<dyn Fn() + Send + Sync>;

/// 判断 NAT 信息是否发生了“身份级”变化（网络切换/NAT 重启等）。
/// 对称 NAT 的公网映射端口会随每次连接重新分配，
/// 因此仅端口类字段的变化不算 NAT 变化。
pub(crate) fn nat_identity_changed(a: &NatInfo, b: &NatInfo) -> bool {
    let identity_changed = a.nat_type != b.nat_type
        || a.public_ips != b.public_ips
        || a.local_ipv4 != b.local_ipv4
        || a.local_ipv4s != b.local_ipv4s
        || a.ipv6 != b.ipv6
        || a.local_udp_ports != b.local_udp_ports
        || a.local_tcp_port != b.local_tcp_port
        || a.ipv6_tcp_punch_port != b.ipv6_tcp_punch_port;
    let mapping_changed = a.public_udp_ports != b.public_udp_ports
        || a.public_tcp_port != b.public_tcp_port
        || a.mapping_tcp_addr != b.mapping_tcp_addr
        || a.mapping_udp_addr != b.mapping_udp_addr;
    // 映射端口在非对称 NAT 下应保持稳定，变化说明映射被重建；
    // 对称 NAT 下端口变化是常态，不视为变化
    identity_changed || (b.nat_type != NatType::Symmetric && mapping_changed)
}

pub(crate) fn has_new_public_ipv6(old: Option<Ipv6Addr>, new: Option<Ipv6Addr>) -> bool {
    old != new
        && new
            .as_ref()
            .is_some_and(rustp2p_core::util::addr::is_ipv6_global)
}

#[derive(Default)]
struct WifiIpv4Candidates {
    addresses: Vec<ipnet::Ipv4Net>,
    udp_port: Option<u16>,
}

#[derive(Clone, Copy, Default)]
pub struct UdpStunStatus {
    pub state: &'static str,
    pub mapping: Option<SocketAddr>,
    replies: u64,
}

#[derive(Clone, Default)]
pub struct MyNatInfo {
    nat_info: Arc<RwLock<Option<NatInfo>>>,
    udp_stun: Arc<Mutex<UdpStunStatus>>,
    wifi_ipv4: Arc<RwLock<WifiIpv4Candidates>>,
    lan_diagnostics: Arc<Mutex<HashMap<Ipv4Addr, (&'static str, Option<SocketAddr>)>>>,
    punch_events: Arc<Mutex<std::collections::VecDeque<String>>>,
    underlay_revision: Arc<tokio::sync::watch::Sender<u64>>,
    /// 本机 NAT 信息实际变化时触发（用于压缩打洞退避）
    on_change: Arc<Mutex<Option<NatChangeCallback>>>,
}
impl MyNatInfo {
    pub(crate) fn record_punch_event(&self, event: std::fmt::Arguments<'_>) {
        if !cfg!(target_os = "android") {
            return;
        }
        const MAX_EVENTS: usize = 120;
        let mut events = self.punch_events.lock();
        if events.len() == MAX_EVENTS {
            events.pop_front();
        }
        let timestamp = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
        events.push_back(format!("{timestamp} {event}"));
    }

    pub(crate) fn punch_events(&self) -> Vec<String> {
        self.punch_events.lock().iter().cloned().collect()
    }

    pub(crate) fn subscribe_underlay(&self) -> tokio::sync::watch::Receiver<u64> {
        self.underlay_revision.subscribe()
    }

    #[cfg(any(target_os = "android", windows, test))]
    pub(crate) fn underlay_changed(&self) {
        self.lan_diagnostics.lock().clear();
        *self.udp_stun.lock() = UdpStunStatus::default();
        self.underlay_revision
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub fn get(&self) -> Option<NatInfo> {
        let info = self.nat_info.read().clone();
        let wifi = self.wifi_ipv4.read();
        if info.is_none() && (wifi.addresses.is_empty() || wifi.udp_port.is_none()) {
            return None;
        }
        let mut info = info.unwrap_or_default();
        if let Some(first) = wifi.addresses.first() {
            info.local_ipv4 = first.addr();
            if let Some(port) = wifi.udp_port {
                info.local_udp_ports.retain(|existing| *existing != port);
                info.local_udp_ports.insert(0, port);
            }
            let mut candidates: Vec<_> = wifi.addresses.iter().map(ipnet::Ipv4Net::addr).collect();
            for ip in info.local_ipv4s {
                if !candidates.contains(&ip) {
                    candidates.push(ip);
                }
            }
            info.local_ipv4s = candidates;
        }
        Some(info)
    }
    #[cfg(any(target_os = "android", test))]
    pub(crate) fn set_wifi_ipv4(&self, mut addresses: Vec<ipnet::Ipv4Net>, udp_port: Option<u16>) {
        addresses.retain(|address| {
            !address.addr().is_unspecified()
                && !address.addr().is_loopback()
                && !address.addr().is_multicast()
                && !address.addr().is_broadcast()
        });
        addresses.sort_unstable();
        addresses.dedup();
        *self.wifi_ipv4.write() = WifiIpv4Candidates {
            addresses,
            udp_port: udp_port.filter(|port| *port != 0),
        };
    }

    pub(crate) fn wifi_ipv4(&self) -> Vec<ipnet::Ipv4Net> {
        self.wifi_ipv4.read().addresses.clone()
    }

    pub(crate) fn lan_diagnostic(
        &self,
        peer: Ipv4Addr,
    ) -> Option<(&'static str, Option<SocketAddr>)> {
        self.lan_diagnostics.lock().get(&peer).copied()
    }

    pub(crate) fn record_lan_diagnostic(
        &self,
        peer: Ipv4Addr,
        status: &'static str,
        endpoint: Option<SocketAddr>,
    ) {
        self.lan_diagnostics.lock().insert(peer, (status, endpoint));
        self.record_punch_event(format_args!(
            "peer={peer} LAN {status} endpoint={endpoint:?}"
        ));
    }

    /// 注册 NAT 信息变化回调（同一实例的 clone 共享）
    pub fn set_on_change(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.on_change.lock() = Some(Arc::new(f));
    }
    fn notify_change(&self) {
        let cb = self.on_change.lock().clone();
        if let Some(cb) = cb {
            cb();
        }
    }
    pub(crate) fn udp_stun_status(&self) -> UdpStunStatus {
        *self.udp_stun.lock()
    }

    pub(crate) fn udp_stun_attempt(&self) -> u64 {
        let mut status = self.udp_stun.lock();
        if status.mapping.is_none() && status.state.is_empty() {
            status.state = "waiting";
        }
        status.replies
    }

    pub(crate) fn udp_stun_result(&self, previous_replies: u64, state: &'static str) {
        let mut status = self.udp_stun.lock();
        if status.replies == previous_replies {
            status.state = state;
        }
    }

    pub fn update_public_addr(&self, addr: SocketAddr) {
        let (ip, port) = if let Some(r) = mapping_addr(addr) {
            r
        } else {
            return;
        };
        if !rustp2p_core::util::addr::is_ipv4_global(&ip) || port == 0 {
            return;
        }
        {
            let mut status = self.udp_stun.lock();
            status.replies = status.replies.wrapping_add(1);
            status.mapping = Some(SocketAddr::from((ip, port)));
            status.state = "success";
        }
        log::debug!("public_addr:{ip},{port}");
        let changed = {
            let mut guard = self.nat_info.write();
            let Some(info) = guard.as_mut() else {
                return;
            };
            let old = info.clone();
            if !info.public_ips.contains(&ip) {
                info.public_ips.push(ip);
            }
            if let Some(public_port) = info.public_udp_ports.first_mut() {
                *public_port = port;
            } else {
                info.public_udp_ports.push(port);
            }
            nat_identity_changed(&old, info)
        }; // 写锁在此释放
        if changed {
            self.notify_change();
        }
    }
    pub fn update_tcp_public_addr(&self, addr: SocketAddr) {
        let SocketAddr::V4(addr) = addr else {
            return;
        };
        let ip = *addr.ip();
        let port = addr.port();
        log::info!("tcp_public_addr, {}:{}", ip, port);
        let changed = {
            let mut guard = self.nat_info.write();
            let Some(info) = guard.as_mut() else {
                return;
            };
            if ip.is_unspecified() && port == 0 {
                info.public_tcp_port = 0;
                return;
            }
            if !rustp2p_core::util::addr::is_ipv4_global(&ip) {
                log::debug!("not public addr: {addr:?}");
                return;
            }
            let old = info.clone();
            if !info.public_ips.contains(&ip) {
                info.public_ips.push(ip);
            }
            info.public_tcp_port = port;
            nat_identity_changed(&old, info)
        }; // 写锁在此释放
        if changed {
            self.notify_change();
        }
    }
    pub(crate) fn update_local_ipv4(&self, local: NatInfo) {
        if local.local_ipv4s.is_empty() && self.wifi_ipv4.read().addresses.is_empty() {
            return;
        }
        let changed = {
            let mut guard = self.nat_info.write();
            let info = guard.get_or_insert_with(NatInfo::default);
            let old = info.clone();
            info.local_ipv4 = local.local_ipv4;
            info.local_ipv4s = local.local_ipv4s;
            info.local_udp_ports = local.local_udp_ports;
            info.local_tcp_port = local.local_tcp_port;
            info.ipv6_tcp_punch_port = local.ipv6_tcp_punch_port;
            nat_identity_changed(&old, info)
        };
        if changed {
            self.notify_change();
        }
    }

    pub fn replace_nat_info(&self, nat_info: NatInfo) -> bool {
        let (changed, new_ipv6) = {
            let mut w = self.nat_info.write();
            let old = w.as_ref();
            let changed = old.is_some_and(|old| nat_identity_changed(old, &nat_info));
            let new_ipv6 = has_new_public_ipv6(old.and_then(|info| info.ipv6), nat_info.ipv6);
            *w = Some(nat_info);
            (changed, new_ipv6)
        };
        if changed {
            self.notify_change();
        }
        new_ipv6
    }

    #[cfg(target_os = "android")]
    pub(crate) fn update_ipv6(&self, ip: Ipv6Addr, listeners: NatInfo) -> bool {
        let mut guard = self.nat_info.write();
        let info = guard.get_or_insert_with(NatInfo::default);
        if !has_new_public_ipv6(info.ipv6, Some(ip)) {
            return false;
        }
        info.ipv6 = Some(ip);
        info.local_udp_ports = listeners.local_udp_ports;
        info.local_tcp_port = listeners.local_tcp_port;
        info.ipv6_tcp_punch_port = listeners.ipv6_tcp_punch_port;
        true
    }

    pub fn clear(&self) {
        *self.nat_info.write() = None;
    }
}
fn mapping_addr(addr: SocketAddr) -> Option<(Ipv4Addr, u16)> {
    match addr {
        SocketAddr::V4(addr) => Some((*addr.ip(), addr.port())),
        SocketAddr::V6(addr) => addr.ip().to_ipv4_mapped().map(|ip| (ip, addr.port())),
    }
}

#[derive(Clone, Copy, Debug)]
struct Retry {
    count: usize,
    until: Instant,
    last: Option<Instant>,
    negotiate_after: Instant,
    unanswered: u8,
}

impl Retry {
    fn new(now: Instant) -> Self {
        Self {
            count: 0,
            until: now,
            last: None,
            negotiate_after: now,
            unanswered: 0,
        }
    }

    fn negotiate(&mut self, now: Instant, backup: bool) {
        let delays: &[u64] = if backup {
            &[60, 120, 300, 900, 1800]
        } else {
            &[10, 30, 60, 300, 900, 1800]
        };
        self.negotiate_after =
            now + Duration::from_secs(delays[usize::from(self.unanswered).min(delays.len() - 1)]);
        self.unanswered = self.unanswered.saturating_add(1);
    }

    fn advance(&mut self, now: Instant, has_direct: bool, backup: bool) {
        let delays: &[u64] = if backup {
            &[60, 300, 900, 1800]
        } else if has_direct {
            &[10, 30, 60, 300]
        } else {
            &[10, 30, 60, 300, 900]
        };
        self.unanswered = 0;
        self.negotiate_after = now;
        self.last = Some(now);
        self.until = now + Duration::from_secs(delays[self.count.min(delays.len() - 1)]);
        self.count = self.count.saturating_add(1);
    }
}

#[derive(Copy, Clone, Debug)]
pub struct PunchState {
    /// 该目标下次允许打洞的时刻，到点之前不应再次打洞。
    /// 用单调时钟 Instant，不受系统时间调整影响。
    pub backoff_until: Instant,
    /// 该目标下次允许实际启动底层打洞的时刻。
    /// 与主动协商退避分离，避免双方同时发起时互相阻塞协商响应。
    pub punch_cooldown_until: Instant,
    ipv4_after: Instant,
    retries: [Retry; 4],
    peer_punch_disabled: bool,
}

impl PunchState {
    fn new(now: Instant) -> Self {
        Self {
            backoff_until: now,
            punch_cooldown_until: now,
            ipv4_after: now,
            retries: [Retry::new(now); 4],
            peer_punch_disabled: false,
        }
    }
}

const MAX_CONCURRENT_PUNCHES: usize = 2;

#[derive(Default)]
struct PunchSlots {
    pending: HashMap<Ipv4Addr, Instant>,
    active: HashSet<Ipv4Addr>,
    supplemental: Option<Ipv4Addr>,
}

impl PunchSlots {
    fn supplemental_busy(&self, peer: Ipv4Addr) -> bool {
        self.supplemental.is_some_and(|other| {
            other != peer && (self.pending.contains_key(&other) || self.active.contains(&other))
        })
    }
}

pub(crate) struct PunchPermit {
    slots: Arc<Mutex<PunchSlots>>,
    peer: Ipv4Addr,
}

impl Drop for PunchPermit {
    fn drop(&mut self) {
        let mut slots = self.slots.lock();
        slots.active.remove(&self.peer);
        if slots.supplemental == Some(self.peer) {
            slots.supplemental = None;
        }
    }
}

#[derive(Clone, Default)]
pub struct PunchBackoff {
    slots: Arc<Mutex<PunchSlots>>,
    inner: Arc<RwLock<HashMap<Ipv4Addr, PunchState>>>,
}

impl PunchBackoff {
    const PUNCH_COOLDOWN: Duration = Duration::from_secs(5);
    const NAT_CHANGE_CAP: Duration = Duration::from_secs(600); // NAT 变化后最多等待 10 分钟
    const IPV4_COOLDOWN: Duration = Duration::from_secs(10);

    pub(crate) fn available_slots(&self) -> usize {
        let mut slots = self.slots.lock();
        let now = Instant::now();
        slots.pending.retain(|_, deadline| *deadline > now);
        MAX_CONCURRENT_PUNCHES.saturating_sub(slots.active.len() + slots.pending.len())
    }

    // Both discovery tasks reserve capacity before sending a request. An
    // unanswered request consumes only a short lease, never an actual attempt.
    pub(crate) fn reserve_missing(
        &self,
        ip: Ipv4Addr,
        missing: &PunchPolicySet,
        has_direct: bool,
        has_tcp: bool,
    ) -> Option<PunchPolicySet> {
        let mut slots = self.slots.lock();
        let now = Instant::now();
        slots.pending.retain(|_, deadline| *deadline > now);
        if (has_direct && slots.supplemental_busy(ip))
            || slots.active.contains(&ip)
            || slots.pending.contains_key(&ip)
            || slots.active.len() + slots.pending.len() >= MAX_CONCURRENT_PUNCHES
        {
            return None;
        }
        let policies = self.select_policies(ip, missing, has_direct, has_tcp, false)?;
        if has_direct {
            slots.supplemental = Some(ip);
        }
        slots.pending.insert(ip, now + Self::PUNCH_COOLDOWN);
        Some(policies)
    }

    pub(crate) fn start_round(
        &self,
        ip: Ipv4Addr,
        missing: &PunchPolicySet,
        has_direct: bool,
        has_tcp: bool,
    ) -> Option<(PunchPermit, PunchPolicySet)> {
        let mut slots = self.slots.lock();
        // A simultaneous request from the same peer converts its reservation
        // into an active permit, without consuming a second slot.
        let now = Instant::now();
        slots.pending.retain(|_, deadline| *deadline > now);
        if (has_direct && slots.supplemental_busy(ip))
            || slots.active.contains(&ip)
            || (!slots.pending.contains_key(&ip)
                && slots.active.len() + slots.pending.len() >= MAX_CONCURRENT_PUNCHES)
        {
            return None;
        }
        let policies = self.select_policies(ip, missing, has_direct, has_tcp, true)?;
        slots.pending.remove(&ip);
        if has_direct {
            slots.supplemental = Some(ip);
        }
        slots.active.insert(ip);
        Some((
            PunchPermit {
                slots: self.slots.clone(),
                peer: ip,
            },
            policies,
        ))
    }

    fn select_policies(
        &self,
        ip: Ipv4Addr,
        missing: &PunchPolicySet,
        has_direct: bool,
        has_tcp: bool,
        actual: bool,
    ) -> Option<PunchPolicySet> {
        use PunchPolicy::*;
        let mut map = self.inner.write();
        let now = Instant::now();
        let state = map.entry(ip).or_insert_with(|| PunchState::new(now));
        if state.peer_punch_disabled
            || (!actual && now < state.backoff_until)
            || now < state.punch_cooldown_until
        {
            return None;
        }
        let mut result = PunchPolicySet::empty();
        let mut reserved = false;
        for policy in [IPv4Tcp, IPv4Udp, IPv6Tcp, IPv6Udp] {
            let retry = &mut state.retries[policy as usize];
            let backup = has_tcp || (has_direct && matches!(policy, IPv4Udp | IPv6Udp));
            if !missing.is_match(policy)
                || now < retry.until
                || (!actual && now < retry.negotiate_after)
                || (backup
                    && retry
                        .last
                        .is_some_and(|last| now.duration_since(last) < Duration::from_secs(60)))
                || (matches!(policy, IPv4Tcp | IPv4Udp) && now < state.ipv4_after)
            {
                continue;
            }
            if actual {
                retry.advance(now, has_direct, backup);
            } else {
                retry.negotiate(now, backup);
            }
            result.or(policy);
            reserved = true;
        }
        if !reserved {
            return None;
        }
        if actual {
            state.punch_cooldown_until = now + Self::PUNCH_COOLDOWN;
        } else {
            state.backoff_until = now + Self::PUNCH_COOLDOWN;
        }
        Some(result)
    }

    pub(crate) fn route_lost(&self, ip: Ipv4Addr, policy: PunchPolicy) {
        if let Some(state) = self.inner.write().get_mut(&ip) {
            state.retries[policy as usize] = Retry::new(Instant::now());
        }
    }

    #[cfg(test)]
    fn record(&self, ip: Ipv4Addr) {
        let now = Instant::now();
        let mut map = self.inner.write();
        let entry = map.entry(ip).or_insert_with(|| PunchState::new(now));
        entry.retries[0].advance(now, true, true);
        entry.backoff_until = now + Self::PUNCH_COOLDOWN;
    }

    #[cfg(test)]
    pub(crate) fn try_begin(&self, ip: Ipv4Addr) -> bool {
        self.reserve_missing(ip, &PunchPolicySet::all(), false, false)
            .is_some()
    }

    #[cfg(test)]
    fn try_begin_punch(&self, ip: Ipv4Addr) -> bool {
        self.start_round(ip, &PunchPolicySet::all(), false, false)
            .is_some()
    }

    /// Shared by inbound and outbound attempts. A peer reset invalidates the round.
    pub fn reserve_ipv4(&self, ip: Ipv4Addr) -> bool {
        let mut map = self.inner.write();
        let Some(state) = map.get_mut(&ip) else {
            return false;
        };
        let now = Instant::now();
        if now < state.ipv4_after {
            return false;
        }
        state.ipv4_after = now + Self::IPV4_COOLDOWN;
        true
    }

    pub fn should_punch(&self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let map = self.inner.read();
        map.get(&ip).is_none_or(|state| {
            !state.peer_punch_disabled
                && now >= state.backoff_until
                && now >= state.punch_cooldown_until
        })
    }

    pub fn mark_peer_punch_disabled(&self, ip: Ipv4Addr) {
        self.slots.lock().pending.remove(&ip);
        let now = Instant::now();
        let mut map = self.inner.write();
        let state = map.entry(ip).or_insert_with(|| PunchState::new(now));
        state.peer_punch_disabled = true;
    }

    pub fn clear_peer_punch_disabled(&self, ip: Ipv4Addr) {
        if let Some(state) = self.inner.write().get_mut(&ip) {
            state.peer_punch_disabled = false;
        }
    }

    /// 节点在线状态变化后，忘记该节点的历史失败。
    pub fn reset(&self, ip: Ipv4Addr) {
        self.slots.lock().pending.remove(&ip);
        self.inner.write().remove(&ip);
    }

    /// 对端 NAT 变化：不删除退避记录，把该目标的退避截止时刻压缩到
    /// 「当前 + NAT_CHANGE_CAP」以内，并归零增长指数，允许尽快重新尝试打洞。
    pub fn cap(&self, ip: Ipv4Addr) {
        self.cap_impl(Some(ip));
    }

    /// 本机 NAT 变化：把所有目标的退避截止时刻压缩到 10 分钟以内，并归零增长指数。
    pub fn cap_all(&self) {
        self.cap_impl(None);
    }

    // Negative capability information is temporary. A newly announced IPv6
    // address clears it immediately, even while other transports back off.
    pub(crate) fn peer_without_ipv6(&self, ip: Ipv4Addr) {
        let mut states = self.inner.write();
        let now = Instant::now();
        let state = states.entry(ip).or_insert_with(|| PunchState::new(now));
        for policy in [PunchPolicy::IPv6Tcp, PunchPolicy::IPv6Udp] {
            let retry = &mut state.retries[policy as usize];
            retry.negotiate_after = retry.negotiate_after.max(now + Duration::from_secs(900));
        }
    }

    /// A newly usable IPv6 candidate warrants a prompt negotiation.
    /// Leave the active-round cooldown and IPv4 rate limit in place.
    pub(crate) fn ipv6_candidate_ready(&self, peer: Option<Ipv4Addr>) {
        let mut states = self.inner.write();
        let now = Instant::now();
        for (ip, state) in states.iter_mut() {
            if peer.is_none_or(|peer| peer == *ip) {
                state.backoff_until = now;
                for policy in [PunchPolicy::IPv6Tcp, PunchPolicy::IPv6Udp] {
                    state.retries[policy as usize] = Retry::new(now);
                }
            }
        }
    }

    fn cap_impl(&self, ip: Option<Ipv4Addr>) {
        let limit = Instant::now() + Self::NAT_CHANGE_CAP;
        let mut map = self.inner.write();
        for (peer, state) in map.iter_mut() {
            if ip.is_some_and(|id| id != *peer) {
                continue;
            }
            state.backoff_until = state.backoff_until.min(limit);
            for retry in &mut state.retries {
                retry.count = 0;
                retry.unanswered = 0;
                retry.negotiate_after = retry.negotiate_after.min(limit);
                retry.until = retry.until.min(limit);
            }
        }
    }

    /// 网络停止时清空全部退避状态
    pub fn clear(&self) {
        self.slots.lock().pending.clear();
        self.inner.write().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn nat_info(
        nat_type: NatType,
        public_ips: Vec<Ipv4Addr>,
        public_udp_ports: Vec<u16>,
        local_ipv4: Ipv4Addr,
    ) -> NatInfo {
        NatInfo {
            nat_type,
            public_ips,
            public_udp_ports,
            mapping_tcp_addr: vec![],
            mapping_udp_addr: vec![],
            public_port_range: 0,
            local_ipv4,
            local_ipv4s: vec![local_ipv4],
            ipv6: None,
            local_udp_ports: vec![],
            local_tcp_port: 0,
            public_tcp_port: 0,
            ipv6_tcp_punch_port: 0,
            stun_mapped_ports: vec![],
        }
    }

    #[test]
    fn udp_stun_reply_supersedes_timeout_and_records_actual_port() {
        let nat = MyNatInfo::default();
        let attempt = nat.udp_stun_attempt();
        nat.udp_stun_result(attempt, "timeout");
        assert_eq!(nat.udp_stun_status().state, "timeout");
        let addr = "8.8.8.8:43210".parse().unwrap();
        nat.update_public_addr(addr);
        nat.udp_stun_result(attempt, "timeout");
        assert_eq!(nat.udp_stun_status().state, "success");
        assert_eq!(nat.udp_stun_status().mapping, Some(addr));
        nat.underlay_changed();
        assert!(nat.udp_stun_status().mapping.is_none());
    }

    #[test]
    fn wifi_candidate_uses_bound_port_without_nat_information() {
        let nat = MyNatInfo::default();
        let wifi = "192.168.60.101/24".parse::<ipnet::Ipv4Net>().unwrap();
        nat.set_wifi_ipv4(vec![wifi], Some(45123));
        assert_eq!(
            nat.get().unwrap().local_ipv4_addrs(),
            vec![SocketAddr::from((wifi.addr(), 45123))]
        );
        nat.clear();
        assert!(nat.get().is_some());
        nat.set_wifi_ipv4(vec![], None);
        assert!(nat.get().is_none());
    }

    #[test]
    fn wifi_address_is_preferred_and_clearing_it_restores_native_candidates() {
        let nat = MyNatInfo::default();
        let native = Ipv4Addr::new(10, 1, 2, 3);
        let wifi = "192.168.60.101/24".parse::<ipnet::Ipv4Net>().unwrap();
        nat.update_local_ipv4(NatInfo {
            local_ipv4: native,
            local_ipv4s: vec![native],
            local_udp_ports: vec![45123],
            ..Default::default()
        });
        nat.set_wifi_ipv4(vec![wifi], Some(45123));
        let info = nat.get().unwrap();
        assert_eq!(info.local_ipv4, wifi.addr());
        assert_eq!(
            info.local_ipv4_addrs()[0],
            SocketAddr::from((wifi.addr(), 45123))
        );
        nat.set_wifi_ipv4(vec![], None);
        assert_eq!(nat.get().unwrap().local_ipv4, native);
    }

    #[tokio::test]
    async fn underlay_change_wakes_every_subscriber_and_keeps_latest_revision() {
        let nat = MyNatInfo::default();
        let mut discovery = nat.subscribe_underlay();
        let mut punching = nat.subscribe_underlay();
        nat.underlay_changed();
        nat.underlay_changed();
        discovery.changed().await.unwrap();
        punching.changed().await.unwrap();
        assert_eq!(*discovery.borrow(), 2);
        assert_eq!(*punching.borrow(), 2);
        assert!(!punching.has_changed().unwrap());
    }

    #[test]
    fn new_ipv6_candidate_clears_negotiation_backoff_but_preserves_cooldown() {
        let backoff = PunchBackoff::default();
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let other = Ipv4Addr::new(10, 0, 0, 3);
        assert!(backoff.try_begin(peer));
        assert!(backoff.try_begin(other));
        assert!(backoff.try_begin_punch(peer));
        let previous = backoff.inner.read()[&peer];
        backoff.ipv6_candidate_ready(Some(peer));
        let states = backoff.inner.read();
        assert!(states[&peer].backoff_until <= Instant::now());
        assert_eq!(
            states[&peer].punch_cooldown_until,
            previous.punch_cooldown_until
        );
        assert_eq!(states[&peer].ipv4_after, previous.ipv4_after);
        assert!(states[&other].backoff_until > Instant::now());
        let ip = Some("2408::1".parse().unwrap());
        assert!(has_new_public_ipv6(None, ip));
        assert!(!has_new_public_ipv6(ip, ip));
        assert!(!has_new_public_ipv6(ip, None));
    }

    #[test]
    fn local_ipv4_candidates_are_available_without_stun_and_preserve_public_state() {
        let nat = MyNatInfo::default();
        let wifi = Ipv4Addr::new(192, 168, 4, 10);
        let local = NatInfo {
            local_ipv4: wifi,
            local_ipv4s: vec![wifi],
            local_udp_ports: vec![49152],
            local_tcp_port: 49153,
            ipv6_tcp_punch_port: 49154,
            ..Default::default()
        };
        nat.update_local_ipv4(local.clone());
        assert_eq!(nat.get().unwrap().ipv6_tcp_punch_port, 49154);
        assert_eq!(
            nat.get().unwrap().local_ipv4_addrs(),
            vec![SocketAddr::from((wifi, 49152))]
        );
        let public = Ipv4Addr::new(8, 8, 8, 8);
        nat.update_public_addr(SocketAddr::from((public, 40000)));
        nat.update_local_ipv4(local);
        let info = nat.get().unwrap();
        assert_eq!(info.public_ips, vec![public]);
        assert_eq!(info.public_udp_ports, vec![40000]);
    }

    #[test]
    fn symmetric_port_jitter_is_not_identity_change() {
        let local = Ipv4Addr::new(192, 168, 1, 2);
        let a = nat_info(NatType::Symmetric, vec![], vec![1000], local);
        let b = nat_info(NatType::Symmetric, vec![], vec![2000], local);
        assert!(!nat_identity_changed(&a, &b), "对称NAT端口抖动不算变化");
    }

    #[test]
    fn cone_port_change_is_identity_change() {
        let local = Ipv4Addr::new(192, 168, 1, 2);
        let a = nat_info(NatType::Cone, vec![], vec![1000], local);
        let b = nat_info(NatType::Cone, vec![], vec![2000], local);
        assert!(nat_identity_changed(&a, &b), "非对称NAT映射重建算变化");
    }

    #[test]
    fn public_ip_change_always_counts() {
        let local = Ipv4Addr::new(192, 168, 1, 2);
        let a = nat_info(
            NatType::Symmetric,
            vec![Ipv4Addr::new(1, 1, 1, 1)],
            vec![1000],
            local,
        );
        let b = nat_info(
            NatType::Symmetric,
            vec![Ipv4Addr::new(2, 2, 2, 2)],
            vec![2000],
            local,
        );
        assert!(nat_identity_changed(&a, &b), "出口IP变化必算变化");
    }

    #[test]
    fn identical_info_is_not_change() {
        let local = Ipv4Addr::new(192, 168, 1, 2);
        let a = nat_info(NatType::Cone, vec![], vec![1000], local);
        assert!(!nat_identity_changed(&a, &a.clone()));
    }

    #[test]
    fn lost_tcp_only_reopens_its_own_retry_after_shared_cooldown() {
        use PunchPolicy::*;
        let b = PunchBackoff::default();
        let ip = Ipv4Addr::LOCALHOST;
        let all = PunchPolicySet::all();
        assert!(b.reserve_missing(ip, &all, false, false).is_some());
        assert!(b.try_begin_punch(ip));
        b.route_lost(ip, IPv6Tcp);
        assert!(b.reserve_missing(ip, &all, true, false).is_none());
        {
            let mut map = b.inner.write();
            let state = map.get_mut(&ip).unwrap();
            state.backoff_until = Instant::now();
            state.punch_cooldown_until = Instant::now();
        }
        let allowed = b.reserve_missing(ip, &all, true, false).unwrap();
        assert!(allowed.is_match(IPv6Tcp));
        for p in [IPv4Tcp, IPv4Udp, IPv6Udp] {
            assert!(!allowed.is_match(p));
        }
    }

    #[test]
    fn backup_probes_slow_down_after_tcp_is_established() {
        let b = PunchBackoff::default();
        let ip = Ipv4Addr::LOCALHOST;
        let udp = PunchPolicySet::empty() | PunchPolicy::IPv6Udp;
        b.start_round(ip, &udp, false, false).unwrap();
        {
            let mut map = b.inner.write();
            let state = map.get_mut(&ip).unwrap();
            state.backoff_until = Instant::now();
            state.punch_cooldown_until = Instant::now();
            state.retries[PunchPolicy::IPv6Udp as usize].until = Instant::now();
        }
        assert!(b.reserve_missing(ip, &udp, true, true).is_none());
        let now = Instant::now();
        for (direct, backup, delays) in [
            (false, false, [10, 30, 60, 300, 900]),
            (true, false, [10, 30, 60, 300, 300]),
            (true, true, [60, 300, 900, 1800, 1800]),
        ] {
            let mut retry = Retry::new(now);
            for seconds in delays {
                retry.advance(now, direct, backup);
                assert_eq!(retry.until - now, Duration::from_secs(seconds));
            }
        }
    }

    #[test]
    fn punch_retry_intervals_and_reset() {
        let ip = Ipv4Addr::new(10, 26, 0, 2);
        let b = PunchBackoff::default();
        for seconds in [60, 300, 900, 1800, 1800] {
            let before = Instant::now();
            b.record(ip);
            let until = b.inner.read()[&ip].retries[0].until;
            assert!(until >= before + Duration::from_secs(seconds));
            assert!(until <= Instant::now() + Duration::from_secs(seconds));
        }
        b.reset(ip);
        assert!(b.try_begin(ip));
        assert!(b.inner.read()[&ip].backoff_until <= Instant::now() + Duration::from_secs(10));
    }

    #[test]
    fn record_delays_until_deadline() {
        let backoff = PunchBackoff::default();
        let ip = Ipv4Addr::new(10, 26, 0, 2);
        assert!(backoff.should_punch(ip));
        backoff.record(ip);
        assert!(!backoff.should_punch(ip), "record后退避期内不应打洞");
        // 把退避截止时刻拨到过去 → 应立即允许
        backoff.inner.write().get_mut(&ip).unwrap().backoff_until =
            Instant::now() - Duration::from_secs(1);
        assert!(backoff.should_punch(ip));
    }

    #[test]
    fn negotiation_without_a_permit_never_advances_actual_retry() {
        let b = PunchBackoff::default();
        let ip = Ipv4Addr::LOCALHOST;
        assert!(b.try_begin(ip));
        assert!(!b.try_begin(ip));
        assert_eq!(b.inner.read()[&ip].retries[0].count, 0);
        assert!(b.try_begin_punch(ip));
        assert_eq!(b.inner.read()[&ip].retries[0].count, 1);
        b.inner.write().get_mut(&ip).unwrap().punch_cooldown_until = Instant::now();
        assert!(!b.try_begin_punch(ip));
        b.inner.write().get_mut(&ip).unwrap().retries[0].until = Instant::now();
        let now = Instant::now();
        assert!(b.try_begin_punch(ip));
        let retry = b.inner.read()[&ip].retries[0];
        assert_eq!(retry.count, 2);
        assert!(retry.until - now >= Duration::from_secs(30));
    }

    #[test]
    fn unanswered_negotiation_slows_down_without_consuming_attempts() {
        let now = Instant::now();
        let mut retry = Retry::new(now);
        for delay in [10, 30, 60, 300, 900, 1800, 1800] {
            retry.negotiate(now, false);
            assert_eq!(retry.negotiate_after - now, Duration::from_secs(delay));
            assert_eq!(retry.count, 0);
        }
        retry.advance(now, true, true);
        assert_eq!(retry.unanswered, 0);
        assert_eq!(retry.until - now, Duration::from_secs(60));
    }

    #[test]
    fn ipv4_only_peer_does_not_consume_ipv6_negotiation_slot() {
        let b = PunchBackoff::default();
        let ip = Ipv4Addr::LOCALHOST;
        b.peer_without_ipv6(ip);
        assert!(
            b.reserve_missing(ip, &PunchPolicySet::ipv6(), true, false)
                .is_none()
        );
        assert_eq!(b.available_slots(), 2);
        b.ipv6_candidate_ready(Some(ip));
        assert!(
            b.reserve_missing(ip, &PunchPolicySet::ipv6(), true, false)
                .is_some()
        );
    }

    #[test]
    fn supplemental_attempts_leave_capacity_for_first_contact() {
        let b = PunchBackoff::default();
        let a = Ipv4Addr::new(10, 0, 0, 1);
        let c = Ipv4Addr::new(10, 0, 0, 2);
        let all = PunchPolicySet::all();
        assert!(b.reserve_missing(a, &all, true, true).is_some());
        assert!(b.reserve_missing(c, &all, true, true).is_none());
        let (_permit, _) = b.start_round(a, &all, true, true).unwrap();
        assert!(b.start_round(c, &all, true, false).is_none());
        assert!(b.try_begin(c));
        assert!(b.try_begin_punch(c));
    }

    #[test]
    fn pending_and_active_share_capacity_and_unanswered_leases_expire() {
        let b = PunchBackoff::default();
        let a = Ipv4Addr::new(10, 0, 0, 1);
        let c = Ipv4Addr::new(10, 0, 0, 2);
        let d = Ipv4Addr::new(10, 0, 0, 3);
        assert!(b.try_begin(a));
        assert!(b.clone().try_begin(c));
        assert!(!b.try_begin(d));
        assert_eq!(b.available_slots(), 0);
        assert!(!b.try_begin_punch(d));
        let (permit, _) = b
            .start_round(a, &PunchPolicySet::all(), false, false)
            .unwrap();
        assert!(!b.try_begin(d));
        b.slots.lock().pending.insert(c, Instant::now());
        assert!(b.try_begin(d));
        let (second, _) = b
            .start_round(d, &PunchPolicySet::all(), false, false)
            .unwrap();
        assert!(!b.try_begin_punch(c));
        assert_eq!(b.inner.read()[&c].retries[0].count, 0);
        drop(permit);
        assert!(b.try_begin_punch(c));
        drop(second);
    }

    #[test]
    fn actual_punch_has_a_shared_per_target_cooldown() {
        let backoff = PunchBackoff::default();
        let clone = backoff.clone();
        let first_ip = Ipv4Addr::new(10, 26, 0, 2);
        let second_ip = Ipv4Addr::new(10, 26, 0, 3);

        assert!(backoff.try_begin_punch(first_ip));
        assert!(
            !clone.try_begin_punch(first_ip),
            "克隆必须共享同一目标的实际打洞冷却"
        );
        assert!(
            clone.try_begin_punch(second_ip),
            "不同目标的实际打洞冷却必须相互独立"
        );

        backoff
            .inner
            .write()
            .get_mut(&first_ip)
            .unwrap()
            .punch_cooldown_until = Instant::now() - Duration::from_secs(1);
        assert!(!backoff.try_begin_punch(first_ip)); // Per-protocol cooldown remains.
    }

    #[test]
    fn outbound_reservation_allows_one_simultaneous_inbound_punch() {
        let backoff = PunchBackoff::default();
        let ip = Ipv4Addr::new(10, 26, 0, 2);

        assert!(backoff.try_begin(ip), "主动协商应成功占用重试机会");
        assert!(
            backoff.try_begin_punch(ip),
            "主动协商不应阻止响应对端同时发起的打洞"
        );
        assert!(
            !backoff.try_begin_punch(ip),
            "同一轮后续 PunchStart2 不应重复启动底层打洞"
        );
        assert!(
            !backoff.should_punch(ip),
            "实际打洞冷却期间不应再次主动协商"
        );
    }

    #[test]
    fn reset_forgets_previous_failures() {
        let backoff = PunchBackoff::default();
        let ip = Ipv4Addr::new(10, 26, 0, 2);
        assert!(backoff.try_begin(ip));
        assert!(!backoff.should_punch(ip));

        backoff.reset(ip);

        assert!(backoff.should_punch(ip));
        assert!(backoff.try_begin(ip));
        assert!(backoff.try_begin_punch(ip));
        assert_eq!(backoff.inner.read()[&ip].retries[0].count, 1);
    }

    #[test]
    fn record_after_expiry_keeps_growth() {
        let backoff = PunchBackoff::default();
        let ip = Ipv4Addr::new(10, 26, 0, 2);
        for _ in 0..1200 {
            backoff.record(ip);
        }
        // 模拟上一次退避已到期后才再次 record（两次交互间隔较长）：
        // 退避必须继续按累计次数增长，而不是被重置回 BASE。
        let now = Instant::now();
        {
            let mut map = backoff.inner.write();
            map.get_mut(&ip).unwrap().retries[0].until = now - Duration::from_secs(1);
        }
        backoff.record(ip);
        let until = backoff.inner.read().get(&ip).unwrap().retries[0].until;
        assert!(
            until - now >= Duration::from_secs(1_799),
            "退避到期后再 record 应继续增长, until-now={:?}",
            until - now
        );
    }

    #[test]
    fn cap_compresses_backoff_to_nat_change_window() {
        let backoff = PunchBackoff::default();
        let ip = Ipv4Addr::new(10, 26, 0, 2);
        // 连续 record 多次把退避推高到接近 30分钟 上限
        for _ in 0..2000 {
            backoff.record(ip);
        }
        let now = Instant::now();
        {
            let state = backoff.inner.read();
            let until = state.get(&ip).unwrap().retries[0].until;
            assert!(
                until - now >= Duration::from_secs(1_799),
                "退避应逼近30分钟上限, until-now={:?}",
                until - now
            );
        }
        backoff.cap(ip);
        backoff.cap_all();
        let now = Instant::now();
        {
            let state = backoff.inner.read();
            let state = state.get(&ip).unwrap();
            assert_eq!(state.retries[0].count, 0, "NAT变化后增长指数应归零");
            let until = state.retries[0].until;
            assert!(
                until >= now && until - now <= Duration::from_secs(600),
                "NAT变化后退避应压缩到10分钟内, until-now={:?}",
                until.saturating_duration_since(now)
            );
        }
    }

    #[test]
    fn record_after_cap_restarts_from_base() {
        let backoff = PunchBackoff::default();
        let ip = Ipv4Addr::new(10, 26, 0, 2);
        for _ in 0..2000 {
            backoff.record(ip);
        }
        backoff.cap(ip);
        // cap 后再 record：退避应从 BASE 重新起步，而不是瞬间涨回原高度
        backoff.record(ip);
        let now = Instant::now();
        let until = backoff.inner.read().get(&ip).unwrap().retries[0].until;
        assert!(
            until - now <= Duration::from_secs(600),
            "cap后再record不应瞬间涨回30分钟, until-now={:?}",
            until - now
        );
    }

    #[test]
    fn my_nat_info_notifies_only_on_identity_change() {
        let nat = MyNatInfo::default();
        let notified = Arc::new(AtomicUsize::new(0));
        let counter = notified.clone();
        nat.set_on_change(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let local = Ipv4Addr::new(192, 168, 1, 2);
        let cone = nat_info(NatType::Cone, vec![], vec![1000], local);
        // 首次设置不算变化
        nat.replace_nat_info(cone.clone());
        assert_eq!(notified.load(Ordering::SeqCst), 0);
        // 完全相同不触发
        nat.replace_nat_info(cone.clone());
        assert_eq!(notified.load(Ordering::SeqCst), 0);
        // Cone 端口变化 → 触发
        nat.replace_nat_info(nat_info(NatType::Cone, vec![], vec![2000], local));
        assert_eq!(notified.load(Ordering::SeqCst), 1);
        // NAT 类型变化 → 触发
        nat.replace_nat_info(nat_info(NatType::Symmetric, vec![], vec![3000], local));
        assert_eq!(notified.load(Ordering::SeqCst), 2);
        // 对称 NAT 端口抖动 → 不触发
        nat.replace_nat_info(nat_info(NatType::Symmetric, vec![], vec![3001], local));
        assert_eq!(notified.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn update_public_addr_notifies_per_rules() {
        let nat = MyNatInfo::default();
        let notified = Arc::new(AtomicUsize::new(0));
        let counter = notified.clone();
        nat.set_on_change(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let local = Ipv4Addr::new(192, 168, 1, 2);
        let exit_ip = Ipv4Addr::new(8, 8, 8, 8);
        nat.replace_nat_info(nat_info(
            NatType::Symmetric,
            vec![exit_ip],
            vec![1000],
            local,
        ));
        assert_eq!(notified.load(Ordering::SeqCst), 0);

        let addr: SocketAddr = "8.8.8.8:2222".parse().unwrap();
        // 对称 NAT：公网 IP 不变、仅同索引端口更新 → 不触发
        nat.update_public_addr(addr);
        assert_eq!(notified.load(Ordering::SeqCst), 0);

        // Cone：端口更新 → 触发
        nat.replace_nat_info(nat_info(NatType::Cone, vec![exit_ip], vec![1000], local));
        assert_eq!(notified.load(Ordering::SeqCst), 1);
        nat.update_public_addr(addr);
        assert_eq!(notified.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn peer_punch_disabled_blocks_rounds_across_nat_cap_until_cleared_or_reset() {
        let backoff = PunchBackoff::default();
        let peer = Ipv4Addr::new(10, 26, 0, 5);
        assert!(backoff.should_punch(peer));

        backoff.mark_peer_punch_disabled(peer);
        assert!(!backoff.should_punch(peer));
        assert!(
            backoff
                .reserve_missing(peer, &PunchPolicySet::all(), false, false)
                .is_none()
        );

        // Local NAT change must not start punching a peer that refused P2P.
        backoff.cap_all();
        assert!(!backoff.should_punch(peer));

        // Peer re-initiating a punch clears the disabled mark immediately.
        backoff.clear_peer_punch_disabled(peer);
        assert!(backoff.should_punch(peer));

        backoff.mark_peer_punch_disabled(peer);
        assert!(!backoff.should_punch(peer));
        // Online/offline transition resets backoff completely.
        backoff.reset(peer);
        assert!(backoff.should_punch(peer));
    }
}
