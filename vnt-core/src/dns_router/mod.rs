pub mod cache;
pub mod rules;
#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
pub(crate) mod server;
pub mod wire;

use serde::{Deserialize, Serialize};
use std::fmt::{self, Display, Formatter};
use std::net::Ipv4Addr;
use std::str::FromStr;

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
            "smart" | "smart-split" | "smart_split" => Ok(Self::Smart),
            "full" | "full-tunnel" | "full_tunnel" => Ok(Self::Full),
            "lan" | "lan-only" | "lan_only" | "intranet" => Ok(Self::Lan),
            other => Err(format!(
                "无效的路由策略模式 '{other}'，可选: smart（智能分流）、full（全隧道）、lan（仅内网组网）"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DnsRouterMode {
    SmartSplit,
    FullTunnel,
}

impl DnsRouterMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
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
    pub geosite_direct_count: usize,
    pub geosite_overseas_count: usize,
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
