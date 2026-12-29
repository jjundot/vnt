use crate::context::AppState;
use crate::runtime_config::RuntimePolicyStore;
use crate::utils::dns_query::resolve_transport_address;
use rustp2p_core::nat::NatType;
use rustp2p_core::punch::Puncher;
use rustp2p_core::socket::LocalInterface;
use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Android can change underlays without tearing down the VPN. Refresh the
/// interface candidate independently of the public STUN schedule.
#[cfg(target_os = "android")]
pub(crate) async fn refresh_ipv6_candidate(
    state: AppState,
    puncher: Puncher,
    interface: Option<LocalInterface>,
    policy: RuntimePolicyStore,
) {
    let mut underlay = state.nat_info.subscribe_underlay();
    let mut timer = tokio::time::interval(Duration::from_secs(2));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = timer.tick() => {},
            _ = underlay.changed() => {},
        }
        if policy.load().punch_disabled_globally() {
            continue;
        }
        // UDP connect selects the active IPv6 source without sending any
        // datagrams and also works if Android hides cellular interfaces.
        let current = state.nat_info.get().and_then(|info| info.ipv6);
        let next = match rustp2p_core::util::addr::local_ipv6(interface.as_ref(), &[]).await {
            Some(ip) => Some(ip),
            None => {
                let addresses = rustp2p_core::util::addr::local_ips(interface.as_ref()).ipv6s;
                current
                    .filter(|ip| addresses.contains(ip))
                    .or_else(|| addresses.first().copied())
            }
        };
        if let Some(ip) = next.filter(|ip| Some(*ip) != current)
            && state
                .nat_info
                .update_ipv6(ip, puncher.local_ipv4_nat_info())
        {
            state.punch_backoff.ipv6_candidate_ready(None);
        }
    }
}

pub async fn my_nat_info(
    app_context: AppState,
    puncher: Puncher,
    default_interface: Option<LocalInterface>,
    policy: RuntimePolicyStore,
) {
    let mut underlay = app_context.nat_info.subscribe_underlay();
    let mut changes = policy.subscribe_stun();
    let mut punch_changes = policy.subscribe_punch();
    loop {
        if policy.load().punch_disabled_globally() {
            if punch_changes.changed().await.is_err() {
                return;
            }
            continue;
        }
        tokio::select! {
            biased;
            _ = underlay.changed() => continue,
            _ = my_nat_info_impl(&app_context, &puncher, &default_interface, &policy) => {},
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60 * 30)) => {}
            _ = underlay.changed() => {},
            changed = changes.changed() => if changed.is_err() { return },
            changed = punch_changes.changed() => if changed.is_err() { return },
        }
    }
}
async fn my_nat_info_impl(
    app_context: &AppState,
    puncher: &Puncher,
    default_interface: &Option<LocalInterface>,
    policy: &RuntimePolicyStore,
) {
    // LAN peers only need the real listener address. DNS or public STUN
    // failures must not suppress the exchange of those candidates.
    let mut local = puncher.local_ipv4_nat_info();
    if local.local_ipv4s.is_empty()
        && let Some(ip) =
            rustp2p_core::util::addr::local_ipv4(default_interface.as_ref(), &[]).await
    {
        local.local_ipv4 = ip;
        local.local_ipv4s.push(ip);
    }
    app_context.nat_info.update_local_ipv4(local);
    let mut stun_server = policy.load().udp_stun.as_ref().clone();
    if stun_server.is_empty() {
        stun_server = default_udp_stun();
    }
    let resolved = futures::future::join_all(stun_server.iter().map(|server| async move {
        match resolve_transport_address(server, default_interface).await {
            Ok(addresses) => addresses
                .into_iter()
                .map(|address| address.to_string())
                .collect(),
            Err(error) => {
                log::debug!("cannot resolve STUN server {server}: {error}");
                Vec::new()
            }
        }
    }))
    .await
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    if resolved.is_empty() {
        return;
    }
    match puncher.nat_info_with_servers(&resolved).await {
        Ok(mut nat_info) => {
            // STUN NAT classification uses temporary sockets. The public
            // mapping of the P2P socket is learned separately by sending a
            // request through Puncher::send_to.
            // VNT tracks one public mapping for the Puncher-owned main UDP
            // endpoint and does not expose the core's IPv4/IPv6 socket layout.
            nat_info.public_udp_ports = vec![0];
            nat_info.stun_mapped_ports.clear();
            let nat_type = nat_info.nat_type;
            log::info!(
                "nat_type:{nat_type:?},public_ips:{:?},port_range={}",
                nat_info.public_ips,
                nat_info.public_port_range
            );
            if app_context.nat_info.replace_nat_info(nat_info) {
                app_context.punch_backoff.ipv6_candidate_ready(None);
            }
            if let Err(error) = puncher.apply_nat_model(nat_type) {
                log::error!("apply_nat_model error: {error:?}");
            }
        }
        Err(error) => log::warn!("nat_info_with_servers {error:?}"),
    }
}

pub async fn query_udp_public_addr_loop(
    app_context: AppState,
    puncher: Puncher,
    default_interface: Option<LocalInterface>,
    policy: RuntimePolicyStore,
) {
    let mut udp_count = 0;
    let stun_request = rustp2p_core::stun::send_stun_request();
    let mut underlay = app_context.nat_info.subscribe_underlay();
    let mut changes = policy.subscribe_stun();
    let mut punch_changes = policy.subscribe_punch();
    loop {
        if policy.load().punch_disabled_globally() {
            let attempt = app_context.nat_info.udp_stun_attempt();
            app_context.nat_info.udp_stun_result(attempt, "disabled");
            if punch_changes.changed().await.is_err() {
                return;
            }
            continue;
        }
        if app_context
            .get_nat_info()
            .is_some_and(|info| info.nat_type == NatType::Symmetric)
        {
            let attempt = app_context.nat_info.udp_stun_attempt();
            app_context.nat_info.udp_stun_result(attempt, "symmetric");
            // NAT type can change while the task is alive. Keep polling so
            // UDP public-port discovery resumes after returning to Cone NAT.
            wait_or_policy_change(
                Duration::from_secs(60),
                &mut changes,
                &mut punch_changes,
                &mut underlay,
            )
            .await;
            continue;
        }
        let configured = policy.load().udp_stun.clone();
        let defaults;
        let udp_stun_servers = if configured.is_empty() {
            defaults = default_udp_stun();
            defaults.as_slice()
        } else {
            configured.as_slice()
        };
        let udp_len = udp_stun_servers.len();
        let stun = &udp_stun_servers[udp_count % udp_len];
        udp_count += 1;
        let revision = *underlay.borrow();
        let attempt = app_context.nat_info.udp_stun_attempt();
        let failure = match resolve_transport_address(stun, &default_interface).await {
            Ok(addresses) => match addresses.into_iter().next() {
                Some(addr) if puncher.send_to(&stun_request, addr).is_ok() => None,
                Some(_) => Some("send_failed"),
                None => Some("dns_failed"),
            },
            Err(error) => {
                log::info!("query_public_addr resolve address {error:?} {stun:?}");
                Some("dns_failed")
            }
        };
        if *underlay.borrow() == revision {
            if let Some(failure) = failure {
                app_context.nat_info.udp_stun_result(attempt, failure);
            }
        }
        let sent_at = tokio::time::Instant::now();
        let not_port = app_context
            .get_nat_info()
            .map(|v| !v.public_udp_ports.iter().any(|&port| port != 0))
            .unwrap_or(true);
        if not_port {
            wait_or_policy_change(
                Duration::from_secs(2),
                &mut changes,
                &mut punch_changes,
                &mut underlay,
            )
            .await;
        } else {
            wait_or_policy_change(
                Duration::from_secs(60),
                &mut changes,
                &mut punch_changes,
                &mut underlay,
            )
            .await;
        }
        if failure.is_none()
            && *underlay.borrow() == revision
            && sent_at.elapsed() >= Duration::from_secs(2)
        {
            app_context.nat_info.udp_stun_result(attempt, "timeout");
        }
    }
}

pub(crate) async fn query_tcp_public_addr_loop(
    app_context: AppState,
    local_tcp_port: u16,
    default_interface: Option<LocalInterface>,
    policy: RuntimePolicyStore,
) {
    use rand::RngExt;

    if local_tcp_port == 0 {
        log::warn!("P2P TCP listener is disabled; skip TCP public address detection");
        return;
    }

    let stun_request = rustp2p_core::stun::send_stun_request();
    let mut underlay = app_context.nat_info.subscribe_underlay();
    let mut changes = policy.subscribe_stun();
    let mut punch_changes = policy.subscribe_punch();
    loop {
        if policy.load().punch_disabled_globally() {
            if punch_changes.changed().await.is_err() {
                return;
            }
            continue;
        }
        let tcp_stun_servers = {
            let servers = policy.load().tcp_stun.as_ref().clone();
            if servers.is_empty() {
                default_tcp_stun()
            } else {
                servers
            }
        };
        let target_count = tcp_stun_servers.len().min(2);
        if target_count == 0 {
            log::warn!("TCP STUN server list is empty");
            wait_or_policy_change(
                Duration::from_secs(30),
                &mut changes,
                &mut punch_changes,
                &mut underlay,
            )
            .await;
            continue;
        }
        let Some(local_ipv4) = app_context
            .get_nat_info()
            .map(|info| info.local_ipv4)
            .filter(|ip| !ip.is_unspecified())
        else {
            log::debug!("local IPv4 is not available for TCP STUN port reuse");
            wait_or_policy_change(
                Duration::from_secs(30),
                &mut changes,
                &mut punch_changes,
                &mut underlay,
            )
            .await;
            continue;
        };
        let candidates = resolve_tcp_stun_candidates(&tcp_stun_servers, &default_interface).await;
        let request = &stun_request;
        let interface = default_interface.as_ref();
        let attempts = candidates.into_iter().map(|(stun, addr)| async move {
            match connect_tcp_stun(stun, addr, local_tcp_port, local_ipv4, interface, request).await
            {
                Ok(connection) => Some(connection),
                Err(error) => {
                    log::debug!("TCP STUN connection failed: {error}");
                    None
                }
            }
        });
        let (mut connections, replies) = tokio::select! {
            biased;
            _ = underlay.changed() => continue,
            result = select_tcp_stun_matches(attempts, target_count, |c| c.public_addr) => result,
        };
        let Some(public_addr) =
            matching_tcp_public_addr(connections.iter().map(|connection| connection.public_addr))
        else {
            let delay = if replies >= target_count {
                log::warn!("TCP STUN public address mismatch after trying all candidates");
                app_context
                    .nat_info
                    .update_tcp_public_addr(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into());
                Duration::from_secs(5 * 60)
            } else {
                log::debug!("TCP STUN returned {replies} of {target_count} required replies");
                Duration::from_secs(30)
            };
            wait_or_policy_change(delay, &mut changes, &mut punch_changes, &mut underlay).await;
            continue;
        };
        app_context.nat_info.update_tcp_public_addr(public_addr);

        loop {
            let sleep_secs = rand::rng().random_range(10u64..=15);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
                _ = underlay.changed() => break,
                changed = changes.changed() => {
                    if changed.is_err() { return; }
                    break;
                }
                changed = punch_changes.changed() => {
                    if changed.is_err() { return; }
                    break;
                }
            }
            if !keep_tcp_stun_connections_alive(&mut connections, &stun_request).await {
                break;
            }
            // NAT classification periodically replaces NatInfo and initializes
            // its TCP mapping to zero. Reapply the address while the validated
            // STUN connection set is still healthy.
            app_context.nat_info.update_tcp_public_addr(public_addr);
        }
    }
}

async fn wait_or_policy_change(
    duration: Duration,
    changes: &mut tokio::sync::watch::Receiver<u64>,
    punch_changes: &mut tokio::sync::watch::Receiver<u64>,
    underlay: &mut tokio::sync::watch::Receiver<u64>,
) {
    tokio::select! {
        _ = tokio::time::sleep(duration) => {}
        _ = changes.changed() => {}
        _ = punch_changes.changed() => {}
        _ = underlay.changed() => {}
    }
}

struct TcpStunConnection {
    stun: String,
    remote_addr: SocketAddr,
    stream: TcpStream,
    public_addr: SocketAddr,
}

async fn resolve_tcp_stun_candidates(
    servers: &[String],
    default_interface: &Option<LocalInterface>,
) -> Vec<(String, SocketAddr)> {
    use rand::seq::SliceRandom;

    let mut servers = servers.to_vec();
    servers.shuffle(&mut rand::rng());
    let mut remote_addrs = HashSet::new();
    let mut candidates = Vec::with_capacity(servers.len());
    for stun in servers {
        match resolve_transport_address(&stun, default_interface).await {
            Ok(addrs) => {
                if let Some(addr) = addrs
                    .into_iter()
                    .filter(SocketAddr::is_ipv4)
                    .find(|addr| remote_addrs.insert(*addr))
                {
                    candidates.push((stun.clone(), addr));
                }
            }
            Err(error) => log::debug!("STUN address resolution failed {stun} {error}"),
        }
    }
    candidates
}

// Keep at most two probes in flight and retain successful connections while
// trying replacements. A failed pair does not rule out a matching third server.
async fn select_tcp_stun_matches<T>(
    attempts: impl IntoIterator<Item = impl Future<Output = Option<T>>>,
    required: usize,
    mapping: impl Fn(&T) -> SocketAddr,
) -> (Vec<T>, usize) {
    use futures::StreamExt;
    use std::collections::HashMap;

    let attempts = futures::stream::iter(attempts).buffer_unordered(2);
    futures::pin_mut!(attempts);
    let mut by_mapping: HashMap<SocketAddr, Vec<T>> = HashMap::new();
    let mut replies = 0;
    while let Some(result) = attempts.next().await {
        if let Some(connection) = result {
            replies += 1;
            let matching = by_mapping.entry(mapping(&connection)).or_default();
            matching.push(connection);
            if matching.len() == required {
                return (std::mem::take(matching), replies);
            }
        }
    }
    (Vec::new(), replies)
}

fn matching_tcp_public_addr(
    public_addrs: impl IntoIterator<Item = SocketAddr>,
) -> Option<SocketAddr> {
    let mut public_addrs = public_addrs.into_iter();
    let first = public_addrs.next()?;
    public_addrs
        .all(|public_addr| public_addr == first)
        .then_some(first)
}

async fn connect_tcp_stun(
    stun: String,
    remote_addr: SocketAddr,
    local_tcp_port: u16,
    local_ipv4: Ipv4Addr,
    default_interface: Option<&LocalInterface>,
    stun_request: &[u8],
) -> io::Result<TcpStunConnection> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        crate::utils::socket::connect_tcp_reuse_port(
            remote_addr,
            local_tcp_port,
            local_ipv4,
            default_interface,
        ),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(stun_request))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let public_addr = stun_tcp_read(&mut stream).await?;
    log::debug!("TCP STUN {stun} {remote_addr} -> {public_addr}");
    Ok(TcpStunConnection {
        stun,
        remote_addr,
        stream,
        public_addr,
    })
}

async fn keep_tcp_stun_connections_alive(
    connections: &mut [TcpStunConnection],
    stun_request: &[u8],
) -> bool {
    for connection in connections {
        let mut buf = [0u8; 1024];
        match connection.stream.try_read(&mut buf) {
            Ok(0) => {
                log::warn!(
                    "TCP STUN connection closed: {} {}",
                    connection.stun,
                    connection.remote_addr
                );
                return false;
            }
            Err(error) if error.kind() != io::ErrorKind::WouldBlock => {
                log::warn!(
                    "TCP STUN read failed: {} {} {error}",
                    connection.stun,
                    connection.remote_addr
                );
                return false;
            }
            _ => {}
        }
        match tokio::time::timeout(
            Duration::from_secs(3),
            connection.stream.write_all(stun_request),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                log::warn!(
                    "TCP STUN write failed: {} {} {error}",
                    connection.stun,
                    connection.remote_addr
                );
                return false;
            }
            Err(_) => {
                log::warn!(
                    "TCP STUN write timeout: {} {}",
                    connection.stun,
                    connection.remote_addr
                );
                return false;
            }
        }
    }
    true
}

async fn stun_tcp_read(tcp_stream: &mut TcpStream) -> io::Result<SocketAddr> {
    let mut head = [0; 20];
    match tokio::time::timeout(Duration::from_secs(5), tcp_stream.read_exact(&mut head)).await {
        Ok(rs) => rs?,
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut))?,
    };
    let len = u16::from_be_bytes([head[2], head[3]]) as usize;
    let mut buf = vec![0; len + 20];
    buf[..20].copy_from_slice(&head);
    match tokio::time::timeout(
        Duration::from_secs(5),
        tcp_stream.read_exact(&mut buf[20..]),
    )
    .await
    {
        Ok(rs) => rs?,
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut))?,
    };
    if let Some(addr) = rustp2p_core::stun::recv_stun_response(&buf) {
        Ok(addr)
    } else {
        log::debug!("stun_tcp_read {buf:?}");
        Err(io::Error::from(io::ErrorKind::InvalidData))
    }
}

fn default_udp_stun() -> Vec<String> {
    vec![
        "stun.miwifi.com:3478".to_string(),
        "stun.chat.bilibili.com:3478".to_string(),
        "stun.l.google.com:19302".to_string(),
    ]
}

fn default_tcp_stun() -> Vec<String> {
    vec![
        "stun.flashdance.cx:3478".to_string(),
        "stun.sipnet.net:3478".to_string(),
        "stun.nextcloud.com:443".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::{matching_tcp_public_addr, select_tcp_stun_matches};

    #[tokio::test]
    async fn tcp_stun_falls_back_after_failures_and_mapping_mismatches() {
        let a: SocketAddr = "1.1.1.1:10000".parse().unwrap();
        let b: SocketAddr = "1.1.1.1:10001".parse().unwrap();
        let attempts = [None, Some(a), Some(b), Some(a)].map(std::future::ready);
        let (connections, replies) = select_tcp_stun_matches(attempts, 2, |addr| *addr).await;
        assert_eq!(connections, vec![a, a]);
        assert_eq!(replies, 3);
    }

    #[tokio::test]
    async fn tcp_stun_stops_when_enough_mappings_agree() {
        let addr: SocketAddr = "1.1.1.1:10000".parse().unwrap();
        let started = std::cell::Cell::new(0);
        let attempts = (0..4).map(|_| async {
            started.set(started.get() + 1);
            Some(addr)
        });
        let (connections, _) = select_tcp_stun_matches(attempts, 2, |addr| *addr).await;
        assert_eq!(connections, vec![addr, addr]);
        assert_eq!(started.get(), 2);
    }
    use std::net::SocketAddr;

    #[test]
    fn one_tcp_stun_result_is_usable() {
        let public_addrs = ["1.1.1.1:10000".parse::<SocketAddr>().unwrap()];
        assert_eq!(
            matching_tcp_public_addr(public_addrs),
            Some("1.1.1.1:10000".parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn two_matching_tcp_stun_results_are_usable() {
        let public_addrs = [
            "1.1.1.1:10000".parse::<SocketAddr>().unwrap(),
            "1.1.1.1:10000".parse::<SocketAddr>().unwrap(),
        ];
        assert_eq!(
            matching_tcp_public_addr(public_addrs),
            Some("1.1.1.1:10000".parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn tcp_stun_ip_or_port_mismatch_is_unusable() {
        let ip_mismatch = [
            "1.1.1.1:10000".parse::<SocketAddr>().unwrap(),
            "2.2.2.2:10000".parse::<SocketAddr>().unwrap(),
        ];
        assert_eq!(matching_tcp_public_addr(ip_mismatch), None);

        let port_mismatch = [
            "1.1.1.1:10000".parse::<SocketAddr>().unwrap(),
            "1.1.1.1:20000".parse::<SocketAddr>().unwrap(),
        ];
        assert_eq!(matching_tcp_public_addr(port_mismatch), None);
    }
}
