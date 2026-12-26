use ipnet::Ipv4Net;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::{self, Display, Formatter};
use std::net::Ipv4Addr;
use std::str::FromStr;

/// A local direct-route rule whose matching traffic bypasses the VNT tunnel
/// and exits via the operating system's default physical gateway.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum DirectRouteRule {
    /// Built-in / dynamically updated Mainland China IPv4 CIDR set (`geoip:cn`).
    GeoIpCn,
    /// Explicit IPv4 CIDR (or host IP normalized to `/32`).
    Cidr(Ipv4Net),
}

impl DirectRouteRule {
    pub fn is_geoip_cn(&self) -> bool {
        matches!(self, Self::GeoIpCn)
    }
}

impl FromStr for DirectRouteRule {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("geoip:cn") {
            return Ok(Self::GeoIpCn);
        }
        if trimmed.contains('/') {
            let net = Ipv4Net::from_str(trimmed)
                .map_err(|error| format!("直连路由 CIDR 格式错误 '{trimmed}': {error}"))?
                .trunc();
            if net.prefix_len() == 0 {
                return Err("直连路由不允许配置 0.0.0.0/0".to_string());
            }
            return Ok(Self::Cidr(net));
        }
        if let Ok(ip) = Ipv4Addr::from_str(trimmed) {
            return Ok(Self::Cidr(Ipv4Net::new_assert(ip, 32)));
        }
        Err(format!(
            "无效的直连路由规则 '{trimmed}'，支持 geoip:cn 或 IPv4 CIDR（如 192.168.0.0/16）"
        ))
    }
}

impl Display for DirectRouteRule {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::GeoIpCn => f.write_str("geoip:cn"),
            Self::Cidr(net) => write!(f, "{net}"),
        }
    }
}

impl Serialize for DirectRouteRule {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for DirectRouteRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// Half-open IPv4 range `[start, end)` in `0..=2^32`.
pub type Ipv4Range = (u64, u64);

pub const ALL_IPV4_RANGE: Ipv4Range = (0, 1u64 << 32);

/// Special/reserved IPv4 ranges that should never be hijacked by a complement
/// split-tunnel route table (Windows W1 strategy).
pub fn reserved_non_routable_cidrs() -> [Ipv4Net; 5] {
    [
        Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
        Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4),
        Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4),
    ]
}

/// Private / carrier-grade NAT IPv4 ranges that should stay direct unless
/// explicitly forced into the VNT tunnel (e.g. virtual overlay or inbound subnets).
pub fn private_non_routable_cidrs() -> [Ipv4Net; 4] {
    [
        Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
        Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
        Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
        Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
    ]
}

#[inline]
pub fn cidr_to_range(net: Ipv4Net) -> Ipv4Range {
    let net = net.trunc();
    (
        u32::from(net.network()) as u64,
        u32::from(net.broadcast()) as u64 + 1,
    )
}

pub fn cidrs_to_intervals(nets: impl IntoIterator<Item = Ipv4Net>) -> Vec<Ipv4Range> {
    merge_interval_list(nets.into_iter().map(cidr_to_range).collect())
}

pub fn merge_interval_list(mut ranges: Vec<Ipv4Range>) -> Vec<Ipv4Range> {
    ranges.retain(|(start, end)| start < end);
    ranges.sort_unstable();
    let mut merged: Vec<Ipv4Range> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

/// Computes `base \ remove` where both inputs are sorted, merged, disjoint half-open ranges.
pub fn subtract_intervals(base: &[Ipv4Range], remove: &[Ipv4Range]) -> Vec<Ipv4Range> {
    if base.is_empty() || remove.is_empty() {
        return base.to_vec();
    }
    let mut result = Vec::with_capacity(base.len() + remove.len());
    let mut r_idx = 0;
    for &(mut cur_start, cur_end) in base {
        while r_idx < remove.len() && remove[r_idx].1 <= cur_start {
            r_idx += 1;
        }
        let mut idx = r_idx;
        while idx < remove.len() && remove[idx].0 < cur_end {
            let (rem_start, rem_end) = remove[idx];
            if rem_start > cur_start {
                result.push((cur_start, rem_start));
            }
            if rem_end >= cur_end {
                cur_start = cur_end;
                break;
            }
            cur_start = rem_end;
            idx += 1;
        }
        if cur_start < cur_end {
            result.push((cur_start, cur_end));
        }
    }
    result
}

pub fn intervals_to_cidrs(ranges: &[Ipv4Range]) -> Vec<Ipv4Net> {
    let mut result = Vec::new();
    for &(mut start, end) in ranges {
        while start < end {
            let alignment_bits = if start == 0 {
                32
            } else {
                (start as u32).trailing_zeros()
            };
            let remaining = end - start;
            let remaining_bits = 63 - remaining.leading_zeros();
            let host_bits = alignment_bits.min(remaining_bits).min(32);
            let prefix_len = (32 - host_bits) as u8;
            result.push(Ipv4Net::new_assert(
                Ipv4Addr::from(start as u32),
                prefix_len,
            ));
            start += 1u64 << host_bits;
        }
    }
    result
}

/// Canonicalizes a CIDR list by merging overlapping/adjacent blocks into the
/// minimal set of non-overlapping CIDRs.
pub fn canonicalize_cidrs(nets: impl IntoIterator<Item = Ipv4Net>) -> Vec<Ipv4Net> {
    let merged = cidrs_to_intervals(nets);
    intervals_to_cidrs(&merged)
}

/// Computes `(base \ exclude) ∪ force_include` as minimal canonical CIDRs.
/// Used by the Windows W1 split-tunnel engine to anchor all non-direct routes
/// onto Wintun without overriding the OS physical default route.
pub fn compute_complement_cidrs(
    exclude: impl IntoIterator<Item = Ipv4Net>,
    force_include: impl IntoIterator<Item = Ipv4Net>,
) -> Vec<Ipv4Net> {
    let excluded = cidrs_to_intervals(exclude);
    let mut kept = subtract_intervals(&[ALL_IPV4_RANGE], &excluded);
    let forced = cidrs_to_intervals(force_include);
    if !forced.is_empty() {
        kept.extend(forced);
        kept = merge_interval_list(kept);
    }
    intervals_to_cidrs(&kept)
}

/// Disjoint sorted IPv4 interval lookup table supporting O(log N) longest-prefix-match
/// forwarding lookups without per-packet linear scans.
#[derive(Clone, Debug, Default)]
pub(crate) struct FastIpv4RouteTable {
    /// Sorted, non-overlapping inclusive intervals `(start, end, target_ip)`.
    entries: Vec<(u32, u32, Ipv4Addr)>,
}

impl FastIpv4RouteTable {
    /// Builds a flattened disjoint interval table from longest-prefix-match rules.
    /// More specific prefixes win over shorter ones; ties preserve earlier order.
    pub(crate) fn build(rules: &[(Ipv4Net, Ipv4Addr)]) -> Self {
        if rules.is_empty() {
            return Self::default();
        }
        let mut sorted: Vec<(Ipv4Net, Ipv4Addr, usize)> = rules
            .iter()
            .enumerate()
            .map(|(idx, (net, target))| (net.trunc(), *target, idx))
            .collect();
        sorted.sort_by_key(|(net, _, idx)| (std::cmp::Reverse(net.prefix_len()), *idx));

        let mut boundaries = Vec::with_capacity(sorted.len() * 2);
        for (net, _, _) in &sorted {
            let (start, end) = cidr_to_range(*net);
            boundaries.push(start);
            boundaries.push(end);
        }
        boundaries.sort_unstable();
        boundaries.dedup();

        // Sweep-line or direct match per elementary segment.
        // `applied_routes` on the forwarding plane is small (usually < 100 entries,
        // even with geoip:cn since OS handles the split), and this runs only on
        // route snapshot updates—never on the packet hot path.
        let mut entries: Vec<(u32, u32, Ipv4Addr)> = Vec::new();
        for window in boundaries.windows(2) {
            let start = window[0];
            let end = window[1];
            if start >= end {
                continue;
            }
            let sample = Ipv4Addr::from(start as u32);
            if let Some((_, target, _)) = sorted.iter().find(|(net, _, _)| net.contains(&sample)) {
                let start_u32 = start as u32;
                let end_u32 = (end - 1) as u32;
                if let Some(last) = entries.last_mut()
                    && last.2 == *target
                    && u64::from(last.1) + 1 == u64::from(start_u32)
                {
                    last.1 = end_u32;
                } else {
                    entries.push((start_u32, end_u32, *target));
                }
            }
        }
        Self { entries }
    }

    #[inline]
    pub(crate) fn lookup(&self, ip: &Ipv4Addr) -> Option<Ipv4Addr> {
        let key = u32::from(*ip);
        let idx = self.entries.partition_point(|(start, _, _)| *start <= key);
        if idx == 0 {
            return None;
        }
        let (_, end, target) = self.entries[idx - 1];
        if key <= end { Some(target) } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_direct_route_rules() {
        assert_eq!(
            "geoip:cn".parse::<DirectRouteRule>().unwrap(),
            DirectRouteRule::GeoIpCn
        );
        assert_eq!(
            "GEOIP:CN".parse::<DirectRouteRule>().unwrap(),
            DirectRouteRule::GeoIpCn
        );
        assert_eq!(
            "192.168.1.99/24".parse::<DirectRouteRule>().unwrap(),
            DirectRouteRule::Cidr("192.168.1.0/24".parse().unwrap())
        );
        assert_eq!(
            "114.114.114.114".parse::<DirectRouteRule>().unwrap(),
            DirectRouteRule::Cidr("114.114.114.114/32".parse().unwrap())
        );
        assert!("0.0.0.0/0".parse::<DirectRouteRule>().is_err());
        assert!("geoip:us".parse::<DirectRouteRule>().is_err());
    }

    #[test]
    fn complement_excludes_direct_and_keeps_forced_dns() {
        let direct = vec!["223.5.0.0/16".parse::<Ipv4Net>().unwrap()];
        let dns = vec!["223.5.5.5/32".parse::<Ipv4Net>().unwrap()];
        let cidrs = compute_complement_cidrs(
            direct.into_iter().chain(reserved_non_routable_cidrs()),
            dns,
        );
        let contains = |ip: &str| {
            let ip: Ipv4Addr = ip.parse().unwrap();
            cidrs.iter().any(|net| net.contains(&ip))
        };
        // DNS /32 must be forced back into tunnel even though 223.5.0.0/16 is excluded
        assert!(contains("223.5.5.5"));
        // Neighbors inside 223.5.0.0/16 remain excluded (direct)
        assert!(!contains("223.5.5.6"));
        // Reserved ranges are excluded
        assert!(!contains("127.0.0.1"));
        assert!(!contains("224.0.0.1"));
        // Normal foreign IP is included
        assert!(contains("8.8.8.8"));
        assert!(contains("1.1.1.1"));
    }

    #[test]
    fn fast_route_table_honors_longest_prefix_match() {
        let table = FastIpv4RouteTable::build(&[
            ("0.0.0.0/0".parse().unwrap(), Ipv4Addr::new(10, 26, 0, 2)),
            ("192.168.0.0/16".parse().unwrap(), Ipv4Addr::new(10, 26, 0, 3)),
            ("192.168.1.0/24".parse().unwrap(), Ipv4Addr::new(10, 26, 0, 4)),
            ("8.8.8.8/32".parse().unwrap(), Ipv4Addr::new(10, 26, 0, 5)),
        ]);
        assert_eq!(
            table.lookup(&"1.1.1.1".parse().unwrap()),
            Some(Ipv4Addr::new(10, 26, 0, 2))
        );
        assert_eq!(
            table.lookup(&"192.168.2.5".parse().unwrap()),
            Some(Ipv4Addr::new(10, 26, 0, 3))
        );
        assert_eq!(
            table.lookup(&"192.168.1.5".parse().unwrap()),
            Some(Ipv4Addr::new(10, 26, 0, 4))
        );
        assert_eq!(
            table.lookup(&"8.8.8.8".parse().unwrap()),
            Some(Ipv4Addr::new(10, 26, 0, 5))
        );
    }
}
