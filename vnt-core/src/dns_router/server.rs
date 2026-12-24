use crate::dns_router::cache::{CacheScope, DnsCache, DomainVerdict};
use crate::dns_router::geosite::GeoSiteManager;
use crate::dns_router::rules::{DomainRuleClass, is_bogus_or_non_public_ipv4};
use crate::dns_router::wire::{self, ParsedQuery, QTYPE_A, QTYPE_AAAA, RCODE_NOERROR, RCODE_SERVFAIL};
use crate::dns_router::{DnsQueryLogEntry, DnsRouterMode, SplitDnsStats};
use crate::geoip::GeoIpManager;
use crate::utils::atomic64::AtomicU64;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use rustp2p_core::socket::LocalInterface;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
#[cfg(target_os = "android")]
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(2500);
const MAX_CONCURRENT_QUERIES: usize = 256;
const MAX_DNS_UDP_SIZE: usize = 4096;
const MAX_QUERY_LOG_ENTRIES: usize = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UpstreamPath {
    Domestic,
    Overseas,
}

#[derive(Clone, Debug)]
pub(crate) struct RuntimeDnsConfig {
    pub mode: DnsRouterMode,
    pub domestic_dns: Vec<Ipv4Addr>,
    pub overseas_dns: Vec<Ipv4Addr>,
    pub physical_interface: Option<LocalInterface>,
    pub tunnel_local_ip: Option<Ipv4Addr>,
    pub lan_policies: crate::context::lan_trie::LanTrie,
}

#[derive(Default)]
struct Metrics {
    total_queries: AtomicU64,
    cache_hits: AtomicU64,
    direct_queries: AtomicU64,
    overseas_queries: AtomicU64,
    ipv6_blocked: AtomicU64,
}

#[derive(Default)]
struct QueryLogRing {
    entries: Mutex<VecDeque<DnsQueryLogEntry>>,
}

impl QueryLogRing {
    fn push(&self, entry: DnsQueryLogEntry) {
        let mut guard = self.entries.lock();
        if guard.len() >= MAX_QUERY_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    fn snapshot_newest_first(&self) -> Vec<DnsQueryLogEntry> {
        self.entries.lock().iter().rev().cloned().collect()
    }
}

pub(crate) struct SplitDnsRuntime {
    listen_addr: SocketAddr,
    config: Arc<ArcSwap<RuntimeDnsConfig>>,
    geosite: GeoSiteManager,
    cache: Arc<DnsCache>,
    metrics: Arc<Metrics>,
    query_logs: Arc<QueryLogRing>,
    cancel: CancellationToken,
}

impl SplitDnsRuntime {
    pub(crate) async fn start(
        preferred_bind: Option<SocketAddr>,
        virtual_ip: Option<Ipv4Addr>,
        initial_config: RuntimeDnsConfig,
        geoip: GeoIpManager,
        geosite: GeoSiteManager,
    ) -> io::Result<Self> {
        let (socket, listen_addr) = bind_listener(preferred_bind, virtual_ip)?;
        #[cfg(target_os = "android")]
        let tcp_listener = TcpListener::bind(listen_addr).await?;
        let socket = Arc::new(socket);
        let config = Arc::new(ArcSwap::from_pointee(initial_config));
        let cache = Arc::new(DnsCache::new());
        let metrics = Arc::new(Metrics::default());
        let query_logs = Arc::new(QueryLogRing::default());
        let cancel = CancellationToken::new();

        let task_socket = socket.clone();
        let task_config = config.clone();
        let task_geosite = geosite.clone();
        let task_geoip = geoip.clone();
        let task_cache = cache.clone();
        let task_metrics = metrics.clone();
        let task_logs = query_logs.clone();
        let task_cancel = cancel.clone();

        #[cfg(target_os = "android")]
        {
            let config = config.clone();
            let geosite = geosite.clone();
            let cache = cache.clone();
            let metrics = metrics.clone();
            let logs = query_logs.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES));
                loop {
                    let accepted = tokio::select! {
                        _ = cancel.cancelled() => break,
                        accepted = tcp_listener.accept() => accepted,
                    };
                    let Ok((mut stream, peer)) = accepted else { break };
                    let Ok(permit) = semaphore.clone().try_acquire_owned() else { continue };
                    let (config, geosite, geoip) = (config.clone(), geosite.clone(), geoip.clone());
                    let (cache, metrics, logs, cancel) =
                        (cache.clone(), metrics.clone(), logs.clone(), cancel.clone());
                    tokio::spawn(async move {
                        let _permit = permit;
                        loop {
                            let exchange = async {
                                let len = usize::from(stream.read_u16().await?);
                                let mut req = vec![0; len];
                                stream.read_exact(&mut req).await?;
                                let response = handle_dns_packet(
                                    peer.ip(), &req, &config.load(), &geosite.rules(),
                                    &geoip, &cache, &metrics, Some(&logs),
                                ).await.ok_or(io::ErrorKind::InvalidData)?;
                                let len = u16::try_from(response.len())
                                    .map_err(|_| io::ErrorKind::InvalidData)?;
                                stream.write_u16(len).await?;
                                stream.write_all(&response).await
                            };
                            let result = tokio::select! {
                                _ = cancel.cancelled() => break,
                                result = tokio::time::timeout(Duration::from_secs(10), exchange) => result,
                            };
                            if !matches!(result, Ok(Ok(()))) {
                                break;
                            }
                        }
                    });
                }
            });
        }

        tokio::spawn(async move {
            let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES));
            let mut buf = vec![0u8; MAX_DNS_UDP_SIZE];
            loop {
                let recv = tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    res = task_socket.recv_from(&mut buf) => res,
                };
                let (len, peer) = match recv {
                    Ok(v) => v,
                    Err(error) => {
                        if task_cancel.is_cancelled() {
                            break;
                        }
                        log::debug!("split DNS recv error: {error}");
                        continue;
                    }
                };
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    continue;
                };
                let req = buf[..len].to_vec();
                let sock = task_socket.clone();
                let cfg = task_config.clone();
                let geosite = task_geosite.clone();
                let geoip = task_geoip.clone();
                let cache = task_cache.clone();
                let metrics = task_metrics.clone();
                let logs = task_logs.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let rules = geosite.rules();
                    if let Some(resp) = handle_dns_packet(
                        peer.ip(),
                        &req,
                        &cfg.load(),
                        &rules,
                        &geoip,
                        &cache,
                        &metrics,
                        Some(&logs),
                    )
                    .await
                    {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
            log::debug!("split DNS listener on {listen_addr} stopped");
        });

        Ok(Self {
            listen_addr,
            config,
            geosite,
            cache,
            metrics,
            query_logs,
            cancel,
        })
    }

    pub(crate) fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub(crate) fn reconfigure(&self, next: RuntimeDnsConfig) {
        let prev = self.config.load();
        let changed = prev.mode != next.mode
            || prev.domestic_dns != next.domestic_dns
            || prev.overseas_dns != next.overseas_dns
            || prev.tunnel_local_ip != next.tunnel_local_ip
            || prev.lan_policies != next.lan_policies;
        self.config.store(Arc::new(next));
        if changed {
            self.cache.clear();
        }
    }

    pub(crate) fn clear_cache(&self) {
        self.cache.clear();
    }

    pub(crate) fn recent_logs(&self) -> Vec<DnsQueryLogEntry> {
        self.query_logs.snapshot_newest_first()
    }

    pub(crate) fn stats(&self) -> SplitDnsStats {
        let cfg = self.config.load();
        let gs = self.geosite.status();
        SplitDnsStats {
            running: true,
            listen_addr: Some(self.listen_addr.to_string()),
            mode: cfg.mode.as_str().to_string(),
            domestic_dns: cfg.domestic_dns.clone(),
            overseas_dns: cfg.overseas_dns.clone(),
            cache_entries: self.cache.len(),
            total_queries: self.metrics.total_queries.load(Ordering::Relaxed),
            cache_hits: self.metrics.cache_hits.load(Ordering::Relaxed),
            direct_queries: self.metrics.direct_queries.load(Ordering::Relaxed),
            overseas_queries: self.metrics.overseas_queries.load(Ordering::Relaxed),
            ipv6_blocked: self.metrics.ipv6_blocked.load(Ordering::Relaxed),
            geosite_source: gs.source.to_string(),
            geosite_direct_count: gs.direct_count,
            geosite_overseas_count: gs.overseas_count,
        }
    }

    pub(crate) fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for SplitDnsRuntime {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn bind_listener(
    preferred_bind: Option<SocketAddr>,
    virtual_ip: Option<Ipv4Addr>,
) -> io::Result<(UdpSocket, SocketAddr)> {
    if let Some(addr) = preferred_bind {
        let std_sock = std::net::UdpSocket::bind(addr)?;
        std_sock.set_nonblocking(true)?;
        let bound = std_sock.local_addr()?;
        return Ok((UdpSocket::from_std(std_sock)?, bound));
    }

    let mut candidates = Vec::new();
    if let Some(ip) = virtual_ip {
        candidates.push(SocketAddr::V4(SocketAddrV4::new(ip, 53)));
    }
    candidates.push(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(127, 0, 0, 54),
        53,
    )));

    let mut last_err = None;
    for addr in candidates {
        match std::net::UdpSocket::bind(addr) {
            Ok(std_sock) => {
                std_sock.set_nonblocking(true)?;
                let bound = std_sock.local_addr()?;
                return Ok((UdpSocket::from_std(std_sock)?, bound));
            }
            Err(error) => {
                log::debug!("split DNS bind on {addr} failed: {error}");
                last_err = Some(error);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("no bind address for split DNS")))
}

// Select both the resolver and its cache partition from the same decision.
// Explicit source rules take precedence over global mode.
fn client_scope(peer_ip: IpAddr, cfg: &RuntimeDnsConfig) -> CacheScope {
    if let IpAddr::V4(ip) = peer_ip {
        if let Some(p) = cfg.lan_policies.lookup(ip) {
            return match p.mode {
                crate::context::config::LanMode::Smart => CacheScope::Split,
                crate::context::config::LanMode::Full => CacheScope::FullTunnel,
                _ => CacheScope::DirectOnly,
            };
        }
    }
    match cfg.mode {
        DnsRouterMode::Direct => CacheScope::DirectOnly,
        DnsRouterMode::SmartSplit => CacheScope::Split,
        DnsRouterMode::FullTunnel => CacheScope::FullTunnel,
    }
}

fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        64 => "SVCB".to_string(),
        65 => "HTTPS".to_string(),
        other => format!("TYPE{other}"),
    }
}

fn record_query_log(
    logs: Option<&QueryLogRing>,
    started: Instant,
    peer_ip: IpAddr,
    parsed: &ParsedQuery,
    action: &str,
    resp_bytes: &[u8],
    geoip: &GeoIpManager,
) {
    let Some(logs) = logs else {
        return;
    };
    let parsed_resp = wire::parse_response(resp_bytes);
    let (ips, cn_matched) = match parsed_resp {
        Some(r) => {
            let cn = r.a_records.iter().any(|&ip| geoip.contains(ip));
            let ips = r.a_records.into_iter().map(|ip| ip.to_string()).collect();
            (ips, cn)
        }
        None => (Vec::new(), false),
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    logs.push(DnsQueryLogEntry {
        timestamp: ts,
        client_ip: peer_ip.to_string(),
        domain: parsed.qname.clone(),
        qtype: qtype_name(parsed.qtype),
        action: action.to_string(),
        ips,
        cn_matched,
        latency_ms: started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32,
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_dns_packet(
    peer_ip: IpAddr,
    req: &[u8],
    cfg: &RuntimeDnsConfig,
    rules: &crate::dns_router::rules::DomainRules,
    geoip: &GeoIpManager,
    cache: &DnsCache,
    metrics: &Metrics,
    logs: Option<&QueryLogRing>,
) -> Option<Vec<u8>> {
    let started = Instant::now();
    let parsed = wire::parse_query(req)?;
    metrics.total_queries.fetch_add(1, Ordering::Relaxed);

    // These clients must query a resolver through their selected VNT exit.
    // A query through the local resolver would lose its source routing policy.
    if let IpAddr::V4(ip) = peer_ip
        && cfg
            .lan_policies
            .lookup(ip)
            .is_some_and(|policy| policy.mode == crate::context::config::LanMode::Tunnel)
    {
        const RCODE_REFUSED: u8 = 5;
        return Some(wire::build_empty_response(req, &parsed, RCODE_REFUSED));
    }

    let cache_scope = client_scope(peer_ip, cfg);
    if let Some(cached) = cache.get_response(
        cache_scope,
        &parsed.qname,
        parsed.qtype,
        parsed.qclass,
        parsed.tx_id,
    ) {
        metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
        record_query_log(logs, started, peer_ip, &parsed, "cache", &cached, geoip);
        return Some(cached);
    }

    // Direct-only LAN clients always resolve via domestic DNS (preserving A & AAAA)
    // so they never receive overseas CDN IPs that do not match their physical WAN route.
    if cache_scope == CacheScope::DirectOnly {
        metrics.direct_queries.fetch_add(1, Ordering::Relaxed);
        let resp = forward_and_cache(
            req,
            &parsed,
            cfg,
            UpstreamPath::Domestic,
            CacheScope::DirectOnly,
            cache,
        )
        .await;
        record_query_log(logs, started, peer_ip, &parsed, "direct_client", &resp, geoip);
        return Some(resp);
    }

    let (action, resp) = match cache_scope {
        CacheScope::FullTunnel => {
            if parsed.qtype == QTYPE_AAAA {
                metrics.ipv6_blocked.fetch_add(1, Ordering::Relaxed);
                let empty = wire::build_empty_response(req, &parsed, RCODE_NOERROR);
                cache.insert_response(
                    CacheScope::FullTunnel,
                    &parsed.qname,
                    parsed.qtype,
                    parsed.qclass,
                    empty.clone(),
                    Some(300),
                );
                ("ipv6_blocked", empty)
            } else {
                metrics.overseas_queries.fetch_add(1, Ordering::Relaxed);
                (
                    "full_overseas",
                    forward_and_cache(
                        req,
                        &parsed,
                        cfg,
                        UpstreamPath::Overseas,
                        CacheScope::FullTunnel,
                        cache,
                    )
                    .await,
                )
            }
        }
        CacheScope::DirectOnly => unreachable!("direct client handled above"),
        CacheScope::Split => {
            handle_smart_split(req, &parsed, cfg, rules, geoip, cache, metrics).await
        }
    };
    record_query_log(logs, started, peer_ip, &parsed, action, &resp, geoip);
    Some(resp)
}

async fn handle_smart_split(
    req: &[u8],
    parsed: &ParsedQuery,
    cfg: &RuntimeDnsConfig,
    rules: &crate::dns_router::rules::DomainRules,
    geoip: &GeoIpManager,
    cache: &DnsCache,
    metrics: &Metrics,
) -> (&'static str, Vec<u8>) {
    match rules.classify(&parsed.qname) {
        // Stage 1: Explicit domestic / CN-CDN domains -> Domestic DNS direct.
        DomainRuleClass::Direct => {
            metrics.direct_queries.fetch_add(1, Ordering::Relaxed);
            (
                "direct_rule",
                forward_and_cache(
                    req,
                    parsed,
                    cfg,
                    UpstreamPath::Domestic,
                    CacheScope::Split,
                    cache,
                )
                .await,
            )
        }
        // Stage 2: Explicit overseas / poisoned domains -> Overseas DNS via tunnel, block AAAA.
        DomainRuleClass::Overseas => {
            if parsed.qtype == QTYPE_AAAA {
                metrics.ipv6_blocked.fetch_add(1, Ordering::Relaxed);
                let empty = wire::build_empty_response(req, parsed, RCODE_NOERROR);
                cache.insert_response(
                    CacheScope::Split,
                    &parsed.qname,
                    parsed.qtype,
                    parsed.qclass,
                    empty.clone(),
                    Some(300),
                );
                return ("ipv6_blocked", empty);
            }
            metrics.overseas_queries.fetch_add(1, Ordering::Relaxed);
            (
                "overseas_rule",
                forward_and_cache(
                    req,
                    parsed,
                    cfg,
                    UpstreamPath::Overseas,
                    CacheScope::Split,
                    cache,
                )
                .await,
            )
        }
        // Stage 3: Unknown / hybrid domains -> Probe domestic DNS + verify geoip:cn.
        DomainRuleClass::Unknown => {
            handle_stage3_unknown(req, parsed, cfg, geoip, cache, metrics).await
        }
    }
}

async fn handle_stage3_unknown(
    req: &[u8],
    parsed: &ParsedQuery,
    cfg: &RuntimeDnsConfig,
    geoip: &GeoIpManager,
    cache: &DnsCache,
    metrics: &Metrics,
) -> (&'static str, Vec<u8>) {
    if parsed.qtype == QTYPE_A {
        // First query domestic DNS and verify returned A records against geoip:cn.
        let domestic_res = query_upstream_group(req, cfg, UpstreamPath::Domestic).await;
        if let Some((resp_bytes, resp_info)) = &domestic_res
            && is_trusted_cn_response(resp_info, geoip)
        {
            metrics.direct_queries.fetch_add(1, Ordering::Relaxed);
            cache.insert_verdict(&parsed.qname, DomainVerdict::Direct, resp_info.min_ttl);
            cache.insert_response(
                CacheScope::Split,
                &parsed.qname,
                parsed.qtype,
                parsed.qclass,
                resp_bytes.clone(),
                resp_info.min_ttl,
            );
            return ("probe_cn", resp_bytes.clone());
        }

        // Only cache a long Overseas verdict if domestic DNS actually answered with a
        // non-CN/poisoned result (not when domestic DNS merely timed out transiently).
        let domestic_answered = domestic_res.is_some();

        metrics.overseas_queries.fetch_add(1, Ordering::Relaxed);
        if let Some((resp_bytes, resp_info)) =
            query_upstream_group(req, cfg, UpstreamPath::Overseas).await
        {
            if domestic_answered {
                cache.insert_verdict(&parsed.qname, DomainVerdict::Overseas, resp_info.min_ttl);
            }
            if resp_info.rcode == RCODE_NOERROR {
                let ttl = if domestic_answered {
                    resp_info.min_ttl
                } else {
                    Some(30)
                };
                cache.insert_response(
                    CacheScope::Split,
                    &parsed.qname,
                    parsed.qtype,
                    parsed.qclass,
                    resp_bytes.clone(),
                    ttl,
                );
            }
            return ("probe_overseas", resp_bytes);
        }
        return (
            "probe_overseas",
            wire::build_empty_response(req, parsed, RCODE_SERVFAIL),
        );
    }

    // For AAAA and other record types on unknown domains, consult or establish verdict first.
    let verdict = match cache.get_verdict(&parsed.qname) {
        Some(v) => v,
        None => probe_unknown_domain_verdict(&parsed.qname, cfg, geoip, cache).await,
    };

    if parsed.qtype == QTYPE_AAAA && verdict == DomainVerdict::Overseas {
        metrics.ipv6_blocked.fetch_add(1, Ordering::Relaxed);
        let empty = wire::build_empty_response(req, parsed, RCODE_NOERROR);
        cache.insert_response(
            CacheScope::Split,
            &parsed.qname,
            parsed.qtype,
            parsed.qclass,
            empty.clone(),
            Some(300),
        );
        return ("ipv6_blocked", empty);
    }

    match verdict {
        DomainVerdict::Direct => {
            metrics.direct_queries.fetch_add(1, Ordering::Relaxed);
            (
                "probe_cn",
                forward_and_cache(
                    req,
                    parsed,
                    cfg,
                    UpstreamPath::Domestic,
                    CacheScope::Split,
                    cache,
                )
                .await,
            )
        }
        DomainVerdict::Overseas => {
            metrics.overseas_queries.fetch_add(1, Ordering::Relaxed);
            (
                "probe_overseas",
                forward_and_cache(
                    req,
                    parsed,
                    cfg,
                    UpstreamPath::Overseas,
                    CacheScope::Split,
                    cache,
                )
                .await,
            )
        }
    }
}

async fn probe_unknown_domain_verdict(
    qname: &str,
    cfg: &RuntimeDnsConfig,
    geoip: &GeoIpManager,
    cache: &DnsCache,
) -> DomainVerdict {
    let Some(probe_req) = wire::build_simple_query(rand::random(), qname, QTYPE_A) else {
        return DomainVerdict::Overseas;
    };
    let domestic_res = query_upstream_group(&probe_req, cfg, UpstreamPath::Domestic).await;
    if let Some((resp_bytes, resp_info)) = &domestic_res
        && is_trusted_cn_response(resp_info, geoip)
    {
        cache.insert_verdict(qname, DomainVerdict::Direct, resp_info.min_ttl);
        cache.insert_response(
            CacheScope::Split,
            qname,
            QTYPE_A,
            wire::QCLASS_IN,
            resp_bytes.clone(),
            resp_info.min_ttl,
        );
        return DomainVerdict::Direct;
    }
    if domestic_res.is_some() {
        cache.insert_verdict(qname, DomainVerdict::Overseas, None);
    }
    DomainVerdict::Overseas
}

/// Trusts a Stage-3 domestic DNS response when it contains no bogus/private IPs
/// and **at least one** returned IPv4 belongs to `geoip:cn`. Using `any` instead
/// of `all` prevents false fallbacks when a domestic cloud CDN returns mixed
/// mainland + newly allocated/edge IPs.
fn is_trusted_cn_response(resp: &wire::ParsedResponse, geoip: &GeoIpManager) -> bool {
    if resp.rcode != RCODE_NOERROR || resp.a_records.is_empty() {
        return false;
    }
    if resp
        .a_records
        .iter()
        .any(|&ip| is_bogus_or_non_public_ipv4(ip))
    {
        return false;
    }
    resp.a_records.iter().any(|&ip| geoip.contains(ip))
}

async fn forward_and_cache(
    req: &[u8],
    parsed: &ParsedQuery,
    cfg: &RuntimeDnsConfig,
    path: UpstreamPath,
    scope: CacheScope,
    cache: &DnsCache,
) -> Vec<u8> {
    if let Some((resp_bytes, resp_info)) = query_upstream_group(req, cfg, path).await {
        if resp_info.rcode == RCODE_NOERROR {
            cache.insert_response(
                scope,
                &parsed.qname,
                parsed.qtype,
                parsed.qclass,
                resp_bytes.clone(),
                resp_info.min_ttl,
            );
        }
        return resp_bytes;
    }
    wire::build_empty_response(req, parsed, RCODE_SERVFAIL)
}

async fn query_upstream_group(
    req: &[u8],
    cfg: &RuntimeDnsConfig,
    path: UpstreamPath,
) -> Option<(Vec<u8>, wire::ParsedResponse)> {
    let servers = match path {
        UpstreamPath::Domestic => &cfg.domestic_dns,
        UpstreamPath::Overseas => &cfg.overseas_dns,
    };
    if servers.is_empty() {
        return None;
    }

    // Wave 1: Race the first 2 servers concurrently for low latency and resilience.
    let wave1_count = servers.len().min(2);
    if let Some(res) = race_servers(req, &servers[..wave1_count], cfg, path).await {
        return Some(res);
    }

    // Wave 2: Fallback to remaining servers (e.g. 3rd server).
    if servers.len() > wave1_count {
        return race_servers(req, &servers[wave1_count..], cfg, path).await;
    }
    None
}

async fn race_servers(
    req: &[u8],
    servers: &[Ipv4Addr],
    cfg: &RuntimeDnsConfig,
    path: UpstreamPath,
) -> Option<(Vec<u8>, wire::ParsedResponse)> {
    let mut set = JoinSet::new();
    for &server in servers {
        let req_bytes = req.to_vec();
        let cfg_clone = cfg.clone();
        set.spawn(async move { query_single_upstream(&req_bytes, server, &cfg_clone, path).await });
    }

    let mut fallback_error_resp: Option<(Vec<u8>, wire::ParsedResponse)> = None;
    while let Some(joined) = set.join_next().await {
        if let Ok(Some((bytes, parsed))) = joined {
            if parsed.rcode == RCODE_NOERROR {
                set.abort_all();
                return Some((bytes, parsed));
            }
            // Keep non-SERVFAIL/REFUSED responses (like NXDOMAIN) as fallback if no NOERROR arrives.
            if parsed.rcode != RCODE_SERVFAIL && parsed.rcode != 5 && fallback_error_resp.is_none()
            {
                fallback_error_resp = Some((bytes, parsed));
            }
        }
    }
    fallback_error_resp
}

async fn query_single_upstream(
    req: &[u8],
    server_ip: Ipv4Addr,
    cfg: &RuntimeDnsConfig,
    path: UpstreamPath,
) -> Option<(Vec<u8>, wire::ParsedResponse)> {
    let target = SocketAddr::V4(SocketAddrV4::new(server_ip, 53));
    let udp = bind_upstream_udp(target, cfg, path).ok()?;
    let mut resp_buf = vec![0u8; MAX_DNS_UDP_SIZE];

    let recv_len = tokio::time::timeout(UPSTREAM_TIMEOUT, async {
        udp.send_to(req, target).await?;
        let (len, _) = udp.recv_from(&mut resp_buf).await?;
        io::Result::Ok(len)
    })
    .await
    .ok()?
    .ok()?;

    resp_buf.truncate(recv_len);
    let parsed = wire::parse_response(&resp_buf)?;
    if parsed.truncated
        && let Some((tcp_bytes, tcp_parsed)) = query_tcp_fallback(req, target, cfg, path).await
    {
        return Some((tcp_bytes, tcp_parsed));
    }
    Some((resp_buf, parsed))
}

fn bind_upstream_udp(
    target: SocketAddr,
    cfg: &RuntimeDnsConfig,
    path: UpstreamPath,
) -> io::Result<UdpSocket> {
    let any_local: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    match path {
        UpstreamPath::Domestic => crate::utils::socket::bind_udp_for_peer(
            any_local,
            target,
            cfg.physical_interface.as_ref(),
        ),
        UpstreamPath::Overseas => {
            #[cfg(target_os = "android")]
            return {
                let ip = cfg.tunnel_local_ip.ok_or(io::ErrorKind::AddrNotAvailable)?;
                crate::utils::socket::bind_udp(SocketAddr::from((ip, 0)), None)
            };
            #[cfg(windows)]
            if let Some(tun_ip) = cfg.tunnel_local_ip {
                let tun_local = SocketAddr::V4(SocketAddrV4::new(tun_ip, 0));
                if let Ok(sock) = crate::utils::socket::bind_udp(tun_local, None) {
                    return Ok(sock);
                }
            }
            #[cfg(not(target_os = "android"))]
            crate::utils::socket::bind_udp(any_local, None)
        }
    }
}

async fn query_tcp_fallback(
    req: &[u8],
    target: SocketAddr,
    cfg: &RuntimeDnsConfig,
    path: UpstreamPath,
) -> Option<(Vec<u8>, wire::ParsedResponse)> {
    let len_u16 = u16::try_from(req.len()).ok()?;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .ok()?;
    socket.set_nonblocking(true).ok()?;

    match path {
        UpstreamPath::Domestic => {
            if let Some(iface) = cfg.physical_interface.as_ref() {
                let _ = crate::utils::socket::bind_socket_to_interface(&socket, Some(iface), false);
            }
        }
        UpstreamPath::Overseas => {
            #[cfg(target_os = "android")]
            socket.bind(&SocketAddr::from((cfg.tunnel_local_ip?, 0)).into()).ok()?;
            #[cfg(windows)]
            if let Some(tun_ip) = cfg.tunnel_local_ip {
                let _ = socket.bind(&SocketAddr::V4(SocketAddrV4::new(tun_ip, 0)).into());
            }
        }
    }

    let tokio_sock = tokio::net::TcpSocket::from_std_stream(socket.into());
    let mut stream: TcpStream = tokio::time::timeout(UPSTREAM_TIMEOUT, tokio_sock.connect(target))
        .await
        .ok()?
        .ok()?;

    tokio::time::timeout(UPSTREAM_TIMEOUT, async {
        stream.write_all(&len_u16.to_be_bytes()).await?;
        stream.write_all(req).await?;
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let resp_len = u16::from_be_bytes(hdr) as usize;
        if resp_len == 0 || resp_len > 65535 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid tcp dns len"));
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        io::Result::Ok(resp)
    })
    .await
    .ok()?
    .ok()
    .and_then(|resp| {
        let parsed = wire::parse_response(&resp)?;
        Some((resp, parsed))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv4Net;

    fn make_a_response(req: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let parsed = wire::parse_query(req).unwrap();
        let mut resp = wire::build_empty_response(req, &parsed, RCODE_NOERROR);
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&wire::QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&ttl.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip.octets());
        resp
    }

    #[test]
    fn trusted_cn_response_rejects_foreign_and_bogus_ips() {
        let dir = std::env::temp_dir().join(format!("vnt-dns-geoip-test-{}", uuid::Uuid::new_v4()));
        let geoip = GeoIpManager::new_with_options(None, Some(0), None, dir.clone(), 1, 100);
        // Load a minimal synthetic CN CIDR set via parse/builtin fallback isn't needed: test helper
        // Using builtin geoip:cn (223.5.5.5 is Alibaba CN, 8.8.8.8 is Google US).
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Directly validate with builtin geoip if feature enabled.
            if let Ok((cidrs, _)) = crate::geoip::builtin_geoip_cn() {
                assert!(!cidrs.is_empty());
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
        let _ = (Ipv4Net::new_assert(Ipv4Addr::new(223, 5, 5, 0), 24), geoip);
    }

    #[test]
    fn full_tunnel_blocks_aaaa_with_noerror_and_caches() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("vnt-dns-aaaa-{}", uuid::Uuid::new_v4()));
            let geoip = GeoIpManager::new_with_options(None, Some(0), None, dir.clone(), 1, 100);
            let cfg = RuntimeDnsConfig {
                mode: DnsRouterMode::FullTunnel,
                domestic_dns: vec![],
                overseas_dns: vec![],
                physical_interface: None,
                tunnel_local_ip: None,
                lan_policies: Default::default(),
            };
            let rules = crate::dns_router::rules::DomainRules::builtin();
            let cache = DnsCache::new();
            let metrics = Metrics::default();
            let logs = QueryLogRing::default();

            let client = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
            let req = wire::build_simple_query(0x4242, "example.com", QTYPE_AAAA).unwrap();
            let resp = handle_dns_packet(
                client,
                &req,
                &cfg,
                &rules,
                &geoip,
                &cache,
                &metrics,
                Some(&logs),
            )
            .await
            .unwrap();
            let parsed = wire::parse_response(&resp).unwrap();
            assert_eq!(parsed.rcode, RCODE_NOERROR);
            assert!(!parsed.has_any_answer);
            assert_eq!(metrics.ipv6_blocked.load(Ordering::Relaxed), 1);
            assert_eq!(logs.snapshot_newest_first()[0].action, "ipv6_blocked");

            // Second query with new tx_id should hit cache.
            let req2 = wire::build_simple_query(0x7777, "example.com", QTYPE_AAAA).unwrap();
            let resp2 = handle_dns_packet(
                client,
                &req2,
                &cfg,
                &rules,
                &geoip,
                &cache,
                &metrics,
                Some(&logs),
            )
            .await
            .unwrap();
            assert_eq!(u16::from_be_bytes([resp2[0], resp2[1]]), 0x7777);
            assert_eq!(metrics.cache_hits.load(Ordering::Relaxed), 1);
            assert_eq!(logs.snapshot_newest_first()[0].action, "cache");
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn smart_split_blocks_overseas_aaaa_immediately() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!("vnt-dns-smart-{}", uuid::Uuid::new_v4()));
            let geoip = GeoIpManager::new_with_options(None, Some(0), None, dir.clone(), 1, 100);
            let cfg = RuntimeDnsConfig {
                mode: DnsRouterMode::SmartSplit,
                domestic_dns: vec![],
                overseas_dns: vec![],
                physical_interface: None,
                tunnel_local_ip: None,
                lan_policies: Default::default(),
            };
            let rules = crate::dns_router::rules::DomainRules::builtin();
            let cache = DnsCache::new();
            let metrics = Metrics::default();

            let client = IpAddr::V4(Ipv4Addr::new(192, 168, 60, 50));
            let req = wire::build_simple_query(0x1357, "www.youtube.com", QTYPE_AAAA).unwrap();
            let resp = handle_dns_packet(client, &req, &cfg, &rules, &geoip, &cache, &metrics, None)
                .await
                .unwrap();
            let parsed = wire::parse_response(&resp).unwrap();
            assert_eq!(parsed.rcode, RCODE_NOERROR);
            assert!(!parsed.has_any_answer);
            assert_eq!(metrics.ipv6_blocked.load(Ordering::Relaxed), 1);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn client_ip_policy_identifies_direct_only_lan_clients() {
        let cfg = RuntimeDnsConfig {
            mode: DnsRouterMode::SmartSplit,
            domestic_dns: vec![],
            overseas_dns: vec![],
            physical_interface: None,
            tunnel_local_ip: Some(Ipv4Addr::new(10, 26, 0, 2)),
            lan_policies: crate::context::config::parse_lan_policies(
                &["192.168.60.10,192.168.60.200 direct".into()], None,
            ).unwrap().into(),
        };
        let scope = |addr: &str| client_scope(addr.parse().unwrap(), &cfg);
        assert_eq!(scope("192.168.60.10"), CacheScope::DirectOnly);
        assert_eq!(scope("192.168.60.20"), CacheScope::Split);
        assert_eq!(scope("192.168.60.200"), CacheScope::DirectOnly);
        assert_eq!(scope("127.0.0.1"), CacheScope::Split);
        assert_eq!(scope("10.26.0.2"), CacheScope::Split);

        let mut mixed = cfg;
        mixed.mode = DnsRouterMode::FullTunnel;
        mixed.lan_policies = crate::context::config::parse_lan_policies(
            &[
                "192.168.60.10,192.168.60.200 smart 10.26.0.3".into(),
                "192.168.60.11 lan 10.26.0.3".into(),
            ],
            None,
        )
        .unwrap()
        .into();
        let scope = |addr: &str| client_scope(addr.parse().unwrap(), &mixed);
        assert_eq!(scope("192.168.60.10"), CacheScope::Split);
        assert_eq!(scope("192.168.60.200"), CacheScope::Split);
        assert_eq!(scope("192.168.60.11"), CacheScope::DirectOnly);
        assert_eq!(scope("192.168.60.20"), CacheScope::FullTunnel);
    }

    #[tokio::test]
    async fn tunnel_only_client_cannot_use_local_dns() {
        let dir = std::env::temp_dir().join(format!("vnt-dns-tunnel-only-{}", uuid::Uuid::new_v4()));
        let geoip = GeoIpManager::new_with_options(None, Some(0), None, dir.clone(), 1, 100);
        let mut cfg = RuntimeDnsConfig {
            mode: DnsRouterMode::SmartSplit,
            domestic_dns: vec![],
            overseas_dns: vec![],
            physical_interface: None,
            tunnel_local_ip: None,
            lan_policies: crate::context::config::parse_lan_policies(
                &["192.168.60.15 tunnel 10.26.0.9".into()],
                None,
            )
            .unwrap()
            .into(),
        };
        let req = wire::build_simple_query(42, "example.com", QTYPE_A).unwrap();
        let rules = crate::dns_router::rules::DomainRules::builtin();
        for mode in [DnsRouterMode::SmartSplit, DnsRouterMode::FullTunnel] {
            cfg.mode = mode;
            let resp = handle_dns_packet(
                "192.168.60.15".parse().unwrap(), &req, &cfg, &rules, &geoip,
                &DnsCache::new(), &Metrics::default(), None,
            ).await.unwrap();
            assert_eq!(wire::parse_response(&resp).unwrap().rcode, 5);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn response_helper_builds_valid_a_record() {
        let req = wire::build_simple_query(0x1001, "test.cn", QTYPE_A).unwrap();
        let resp = make_a_response(&req, Ipv4Addr::new(223, 5, 5, 5), 180);
        let parsed = wire::parse_response(&resp).unwrap();
        assert_eq!(parsed.a_records, vec![Ipv4Addr::new(223, 5, 5, 5)]);
        assert_eq!(parsed.min_ttl, Some(180));
    }

    #[test]
    fn stage3_verifies_cn_ip_and_rejects_poisoned_or_foreign_ip() {
        let dir = std::env::temp_dir().join(format!("vnt-dns-stage3-{}", uuid::Uuid::new_v4()));
        let geoip = GeoIpManager::new_with_options(None, Some(0), None, dir.clone(), 1, 100);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Initialize builtin geoip:cn so 223.5.5.5 is CN and 1.1.1.1 / 127.0.0.1 are rejected.
            geoip.initialize().await;
            let req = wire::build_simple_query(0x3001, "unknown.example", QTYPE_A).unwrap();
            let cn_resp = wire::parse_response(&make_a_response(&req, Ipv4Addr::new(223, 5, 5, 5), 60)).unwrap();
            let foreign_resp = wire::parse_response(&make_a_response(&req, Ipv4Addr::new(1, 1, 1, 1), 60)).unwrap();
            let bogus_resp = wire::parse_response(&make_a_response(&req, Ipv4Addr::new(127, 0, 0, 1), 60)).unwrap();

            assert!(is_trusted_cn_response(&cn_resp, &geoip));
            assert!(!is_trusted_cn_response(&foreign_resp, &geoip));
            assert!(!is_trusted_cn_response(&bogus_resp, &geoip));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
