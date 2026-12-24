pub mod cache;
pub mod geosite;
pub mod rules;
#[cfg(not(any(target_os = "ios", target_os = "tvos")))]
pub(crate) mod server;
pub mod wire;

pub use geosite::{GeoSiteManager, GeoSiteSource, GeoSiteStatus};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::{self, Display, Formatter};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::Arc;

/// Maps an in-flight local overseas DNS socket `(ip_proto, local_port)` to the
/// exact remote VNT gateway IP that should carry its tunnelled DNS query.
#[derive(Clone, Default, Debug)]
pub(crate) struct DnsGatewayOverrides {
    entries: Arc<Mutex<HashMap<(u8, u16), Ipv4Addr>>>,
}

pub(crate) struct DnsGatewayGuard {
    entries: Arc<Mutex<HashMap<(u8, u16), Ipv4Addr>>>,
    key: (u8, u16),
}

impl Drop for DnsGatewayGuard {
    fn drop(&mut self) {
        self.entries.lock().remove(&self.key);
    }
}

impl DnsGatewayOverrides {
    pub(crate) fn register(&self, proto: u8, local_port: u16, gateway: Ipv4Addr) -> DnsGatewayGuard {
        let key = (proto, local_port);
        self.entries.lock().insert(key, gateway);
        DnsGatewayGuard {
            entries: self.entries.clone(),
            key,
        }
    }

    pub(crate) fn lookup(&self, proto: u8, local_port: u16) -> Option<Ipv4Addr> {
        self.entries.lock().get(&(proto, local_port)).copied()
    }
}

/// Default domestic DNS servers (Alibaba, Tencent DNSPod, 114 fallback).
pub const DEFAULT_DOMESTIC_DNS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(223, 5, 5, 5),
    Ipv4Addr::new(119, 29, 29, 29),
    Ipv4Addr::new(114, 114, 114, 114),
];

/// Default overseas DNS servers (Cloudflare, Google, OpenDNS).
pub const DEFAULT_OVERSEAS_DNS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(208, 67, 222, 222),
];

/// One-click routing policy mode for VNT egress & DNS handling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutePolicyMode {
    /// Only explicit source policies may send external traffic through VNT.
    Direct,
    /// Smart split: `geoip:cn` direct via physical WAN + overseas via tunnel + 3-stage split DNS.
    #[serde(alias = "smart-split", alias = "smart_split")]
    Smart,
    /// Full tunnel: all public IPv4 traffic via tunnel + overseas DNS (IPv6 AAAA blocked).
    #[serde(alias = "full-tunnel", alias = "full_tunnel")]
    Full,
    /// Intranet/LAN only: keep overlay and explicit subnet routes, strip `0.0.0.0/0` and restore OS DNS.
    #[serde(alias = "lan-only", alias = "lan_only", alias = "intranet")]
    Lan,
}

impl RoutePolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Smart => "smart",
            Self::Full => "full",
            Self::Lan => "lan",
        }
    }
}

impl Display for RoutePolicyMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RoutePolicyMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(Self::Direct),
            "smart" | "smart-split" | "smart_split" => Ok(Self::Smart),
            "full" | "full-tunnel" | "full_tunnel" => Ok(Self::Full),
            "lan" | "lan-only" | "lan_only" | "intranet" => Ok(Self::Lan),
            other => Err(format!(
                "无效的路由策略模式 '{other}'，可选: direct（默认直连）、smart（智能分流）、full（全隧道）、lan（仅内网组网）"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DnsRouterMode {
    Direct,
    SmartSplit,
    FullTunnel,
}

impl DnsRouterMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::SmartSplit => "smart",
            Self::FullTunnel => "full",
        }
    }
}

/// Live telemetry snapshot of the built-in split DNS server.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SplitDnsStats {
    pub running: bool,
    pub listen_addr: Option<String>,
    pub mode: String,
    pub domestic_dns: Vec<Ipv4Addr>,
    pub overseas_dns: Vec<Ipv4Addr>,
    pub cache_entries: usize,
    pub total_queries: u64,
    pub cache_hits: u64,
    pub direct_queries: u64,
    pub overseas_queries: u64,
    pub ipv6_blocked: u64,
    pub geosite_source: String,
    pub geosite_direct_count: usize,
    pub geosite_overseas_count: usize,
}

/// One recent DNS query record stored in the bounded in-memory diagnostic ring buffer.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsQueryLogEntry {
    pub timestamp: i64,
    pub client_ip: String,
    pub domain: String,
    pub qtype: String,
    /// `"direct_rule"`, `"overseas_rule"`, `"probe_cn"`, `"probe_overseas"`,
    /// `"full_overseas"`, `"direct_client"`, `"ipv6_blocked"`, `"cache"`.
    pub action: String,
    pub ips: Vec<String>,
    /// Whether any returned IPv4 matched `geoip:cn` (helps spot CDN ranges outside `geoip:cn`).
    pub cn_matched: bool,
    pub latency_ms: u32,
}

pub fn effective_domestic_dns(configured: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    if configured.is_empty() {
        DEFAULT_DOMESTIC_DNS.to_vec()
    } else {
        configured.to_vec()
    }
}

pub fn effective_overseas_dns(configured: &[Ipv4Addr], legacy_dns: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    if !configured.is_empty() {
        configured.to_vec()
    } else if !legacy_dns.is_empty() {
        legacy_dns.to_vec()
    } else {
        DEFAULT_OVERSEAS_DNS.to_vec()
    }
}

/// Validates a Linux network interface name for `ip rule iif <iface>` (IFNAMSIZ <= 15,
/// restricted to safe interface characters to avoid shell/batch ambiguity).
pub fn validate_lan_iface_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 15 {
        return Err(format!("无效的入接口名称 '{trimmed}'（长度需为 1–15 字符）"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!(
            "无效的入接口名称 '{trimmed}'（仅允许字母、数字及 - _ . :）"
        ));
    }
    Ok(trimmed.to_owned())
}
