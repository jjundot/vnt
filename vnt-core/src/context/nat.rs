use parking_lot::{Mutex, RwLock};
use rustp2p_core::nat::{NatInfo, NatType};
use std::collections::HashMap;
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
        || a.local_tcp_port != b.local_tcp_port;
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
        self.record_punch_event(format_args!("peer={peer} LAN {status} endpoint={endpoint:?}"));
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

#[derive(Copy, Clone, Debug)]
pub struct PunchState {
    /// 连续失败的打洞轮次，成功或节点上下线时清零。
    pub count: u32,
    /// 该目标下次允许打洞的时刻，到点之前不应再次打洞。
    /// 用单调时钟 Instant，不受系统时间调整影响。
    pub backoff_until: Instant,
    /// 该目标下次允许实际启动底层打洞的时刻。
    /// 与主动协商退避分离，避免双方同时发起时互相阻塞协商响应。
    pub punch_cooldown_until: Instant,
    ipv4_after: Instant,
}

#[derive(Clone, Default)]
pub struct PunchBackoff {
    inner: Arc<RwLock<HashMap<Ipv4Addr, PunchState>>>,
}

impl PunchBackoff {
    const PUNCH_COOLDOWN: Duration = Duration::from_secs(5);
    const NAT_CHANGE_CAP: Duration = Duration::from_secs(600); // NAT 变化后最多等待 10 分钟
    const RETRY_BACKOFF: [Duration; 6] = [
        Duration::from_secs(10),
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(300),
        Duration::from_secs(900),
        Duration::from_secs(1_800),
    ];

    #[cfg(test)]
    fn record(&self, ip: Ipv4Addr) {
        let now = Instant::now();
        let mut map = self.inner.write();
        let entry = map.entry(ip).or_insert(PunchState {
            count: 0,
            backoff_until: now,
            punch_cooldown_until: now,
            ipv4_after: now,
        });
        Self::record_entry(entry, now);
    }

    /// 原子地检查并占用一轮打洞机会。
    ///
    /// 返回 `true` 时已经立即更新退避期，即使后续协商包丢失，
    /// 也不会在下一调度周期中无限重发。
    pub fn try_begin(&self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let mut map = self.inner.write();
        let entry = map.entry(ip).or_insert(PunchState {
            count: 0,
            backoff_until: now,
            punch_cooldown_until: now,
            ipv4_after: now,
        });
        if now < entry.backoff_until || now < entry.punch_cooldown_until {
            return false;
        }
        Self::record_entry(entry, now);
        true
    }

    /// 原子地占用一次实际打洞机会。
    ///
    /// 该冷却与主动协商退避相互独立：本机刚发送 PunchStart1 时，
    /// 仍允许响应对端同时发送的 PunchStart1；但随后同一目标产生的
    /// PunchStart2 不会再次启动底层打洞。
    pub fn try_begin_punch(&self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let mut map = self.inner.write();
        let entry = map.entry(ip).or_insert(PunchState {
            count: 0,
            backoff_until: now,
            punch_cooldown_until: now,
            ipv4_after: now,
        });
        if now < entry.punch_cooldown_until {
            return false;
        }
        entry.punch_cooldown_until = now + Self::PUNCH_COOLDOWN;
        true
    }

    /// Shared by inbound and outbound attempts. A removed entry means the
    /// round has been invalidated by a successful handshake or a peer reset.
    pub fn reserve_ipv4(&self, ip: Ipv4Addr) -> bool {
        let mut map = self.inner.write();
        let Some(state) = map.get_mut(&ip) else {
            return false;
        };
        let now = Instant::now();
        if now < state.ipv4_after {
            return false;
        }
        state.ipv4_after = now + Self::RETRY_BACKOFF[0];
        true
    }

    fn record_entry(entry: &mut PunchState, now: Instant) {
        entry.count = entry.count.saturating_add(1);
        let index = (entry.count.saturating_sub(1) as usize).min(Self::RETRY_BACKOFF.len() - 1);
        entry.backoff_until = now + Self::RETRY_BACKOFF[index];
    }

    pub fn should_punch(&self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let map = self.inner.read();
        map.get(&ip)
            .is_none_or(|state| now >= state.backoff_until && now >= state.punch_cooldown_until)
    }

    /// 直连建立成功或节点在线状态变化后，忘记该节点的历史失败。
    pub fn reset(&self, ip: Ipv4Addr) {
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

    /// A newly usable IPv6 candidate warrants a prompt negotiation.
    /// Leave the active-round cooldown and IPv4 rate limit in place.
    pub(crate) fn ipv6_candidate_ready(&self, peer: Option<Ipv4Addr>) {
        let mut states = self.inner.write();
        let now = Instant::now();
        for (ip, state) in states.iter_mut() {
            if peer.is_none_or(|peer| peer == *ip) {
                state.count = 0;
                state.backoff_until = now;
            }
        }
    }

    fn cap_impl(&self, ip: Option<Ipv4Addr>) {
        let limit = Instant::now() + Self::NAT_CHANGE_CAP;
        let mut map = self.inner.write();
        match ip {
            Some(ip) => {
                if let Some(state) = map.get_mut(&ip) {
                    // 归零指数避免下一次 record 瞬间把退避涨回原高度
                    state.count = 0;
                    if state.backoff_until > limit {
                        state.backoff_until = limit;
                    }
                }
            }
            None => {
                for state in map.values_mut() {
                    state.count = 0;
                    if state.backoff_until > limit {
                        state.backoff_until = limit;
                    }
                }
            }
        }
    }

    /// 网络停止时清空全部退避状态
    pub fn clear(&self) {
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
            ..Default::default()
        };
        nat.update_local_ipv4(local.clone());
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
    fn punch_retry_intervals_and_reset() {
        let ip = Ipv4Addr::new(10, 26, 0, 2);
        let b = PunchBackoff::default();
        for seconds in [10, 30, 60, 300, 900, 1800, 1800] {
            let before = Instant::now();
            b.record(ip);
            let until = b.inner.read()[&ip].backoff_until;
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
    fn try_begin_atomically_reserves_attempt_and_advances_schedule() {
        let backoff = PunchBackoff::default();
        let ip = Ipv4Addr::new(10, 26, 0, 2);

        assert!(backoff.try_begin(ip));
        assert!(!backoff.try_begin(ip), "同一退避期只能占用一次");

        backoff.inner.write().get_mut(&ip).unwrap().backoff_until =
            Instant::now() - Duration::from_secs(1);
        let now = Instant::now();
        assert!(backoff.try_begin(ip));
        let state = backoff.inner.read()[&ip];
        assert_eq!(state.count, 2);
        assert!(state.backoff_until - now >= Duration::from_secs(9));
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
        assert!(backoff.try_begin_punch(first_ip));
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
        assert_eq!(backoff.inner.read()[&ip].count, 1);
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
            map.get_mut(&ip).unwrap().backoff_until = now - Duration::from_secs(1);
        }
        backoff.record(ip);
        let until = backoff.inner.read().get(&ip).unwrap().backoff_until;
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
            let until = state.get(&ip).unwrap().backoff_until;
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
            assert_eq!(state.count, 0, "NAT变化后增长指数应归零");
            let until = state.backoff_until;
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
        let until = backoff.inner.read().get(&ip).unwrap().backoff_until;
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
}
