use crate::crypto::PacketCrypto;
use crate::dns_router::RoutePolicyMode;
use crate::nat::{DirectRouteRule, NetInput, SubnetMapping};
use crate::port_mapping::PortMapping;
use crate::tls::verifier::CertValidationMode;
#[cfg(not(feature = "dynamic-http"))]
use crate::tunnel_core::server::transport::config::ProtocolType;
use crate::tunnel_core::server::transport::config::{ConnectRegConfig, ProtocolAddress};
use crate::utils::atomic64::AtomicU64;
use crate::utils::http_get;
use anyhow::{anyhow, bail};
use ipnet::Ipv4Net;
use rustp2p_core::punch::{PunchPolicy, PunchPolicySet};
use rustp2p_core::route_table::Protocol;
use rustp2p_core::socket::LocalInterface;
use std::collections::HashSet;
use std::fmt::{Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, atomic::Ordering};

pub const MAX_NETWORK_CODE_LEN: usize = 32;
pub const MAX_DEVICE_ID_LEN: usize = 64;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_VERSION_LEN: usize = 32;
pub const MAX_MTU: u16 = 1500;

/// A fixed overlay node address. Plain IPv4 values keep the historical
/// configuration shape and use /24 when no prefix is provided.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct VirtualIp {
    ip: Ipv4Addr,
    prefix_len: u8,
}

impl VirtualIp {
    pub fn new(ip: Ipv4Addr, prefix_len: u8) -> anyhow::Result<Self> {
        let net = Ipv4Net::new(ip, prefix_len)?;
        if prefix_len > 30 {
            bail!("virtual IP prefix must be between 0 and 30")
        }
        if ip == net.network() || ip == net.broadcast() {
            bail!("virtual IP {ip}/{prefix_len} cannot be the network or broadcast address")
        }
        Ok(Self { ip, prefix_len })
    }

    pub fn ip(self) -> Ipv4Addr {
        self.ip
    }

    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    pub fn network(self) -> Ipv4Net {
        Ipv4Net::new_assert(self.ip, self.prefix_len)
    }
}

impl FromStr for VirtualIp {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let (ip, prefix_len) = if let Some((ip, prefix)) = value.split_once('/') {
            (
                ip.parse::<Ipv4Addr>()
                    .map_err(|error| anyhow::anyhow!("invalid virtual IP '{value}': {error}"))?,
                prefix.parse::<u8>().map_err(|error| {
                    anyhow::anyhow!("invalid virtual IP prefix '{value}': {error}")
                })?,
            )
        } else {
            (
                value
                    .parse::<Ipv4Addr>()
                    .map_err(|error| anyhow::anyhow!("invalid virtual IP '{value}': {error}"))?,
                24,
            )
        };
        Self::new(ip, prefix_len)
    }
}

impl Display for VirtualIp {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.ip, self.prefix_len)
    }
}

impl serde::Serialize for VirtualIp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for VirtualIp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

const PUNCH_POLICIES: [PunchPolicy; 4] = [
    PunchPolicy::IPv4Tcp,
    PunchPolicy::IPv4Udp,
    PunchPolicy::IPv6Tcp,
    PunchPolicy::IPv6Udp,
];

#[derive(Debug, Clone)]
pub struct PunchRule {
    target: Ipv4Net,
    policies: PunchPolicySet,
}

impl PartialEq for PunchRule {
    fn eq(&self, other: &Self) -> bool {
        self.target == other.target
            && PUNCH_POLICIES
                .iter()
                .all(|policy| self.policies.is_match(*policy) == other.policies.is_match(*policy))
    }
}

impl PunchRule {
    pub fn target(&self) -> Ipv4Net {
        self.target
    }

    pub fn policies(&self) -> PunchPolicySet {
        self.policies.clone()
    }

    pub fn matches(&self, ip: &Ipv4Addr) -> bool {
        self.target.contains(ip)
    }

    fn merge(&mut self, other: &Self) {
        for policy in PUNCH_POLICIES {
            if other.policies.is_match(policy) {
                self.policies.or(policy);
            }
        }
    }
}

impl FromStr for PunchRule {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parts = value.split(',').map(str::trim).collect::<Vec<_>>();
        if parts.len() < 2 || parts.iter().any(|part| part.is_empty()) {
            bail!("invalid punch model rule '{value}', expected target_ip_or_cidr,mode[,mode...]")
        }
        let target = if parts[0].contains('/') {
            parts[0]
                .parse::<Ipv4Net>()
                .map_err(|error| anyhow::anyhow!("invalid punch target '{}': {error}", parts[0]))?
        } else {
            let ip = parts[0]
                .parse::<Ipv4Addr>()
                .map_err(|error| anyhow::anyhow!("invalid punch target '{}': {error}", parts[0]))?;
            Ipv4Net::new(ip, 32)?
        };
        let mut policies = PunchPolicySet::empty();
        for value in &parts[1..] {
            policies.or(parse_punch_policy(value)?);
        }
        Ok(Self { target, policies })
    }
}

impl Display for PunchRule {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.target.prefix_len() == 32 {
            write!(f, "{}", self.target.addr())?;
        } else {
            write!(f, "{}", self.target)?;
        }
        for policy in PUNCH_POLICIES {
            if self.policies.is_match(policy) {
                write!(f, ",{}", punch_policy_name(policy))?;
            }
        }
        Ok(())
    }
}

fn parse_punch_policy(value: &str) -> anyhow::Result<PunchPolicy> {
    let normalized = value.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "ipv4tcp" => Ok(PunchPolicy::IPv4Tcp),
        "ipv4udp" => Ok(PunchPolicy::IPv4Udp),
        "ipv6tcp" => Ok(PunchPolicy::IPv6Tcp),
        "ipv6udp" => Ok(PunchPolicy::IPv6Udp),
        _ => bail!(
            "invalid punch mode '{value}', expected one of: IPv4Tcp, IPv4Udp, IPv6Tcp, IPv6Udp"
        ),
    }
}

fn punch_policy_name(policy: PunchPolicy) -> &'static str {
    match policy {
        PunchPolicy::IPv4Tcp => "IPv4Tcp",
        PunchPolicy::IPv4Udp => "IPv4Udp",
        PunchPolicy::IPv6Tcp => "IPv6Tcp",
        PunchPolicy::IPv6Udp => "IPv6Udp",
    }
}

pub fn punch_model_for(rules: &[PunchRule], target: &Ipv4Addr) -> PunchPolicySet {
    rules
        .iter()
        .filter(|rule| rule.matches(target))
        .max_by_key(|rule| rule.target.prefix_len())
        .map(PunchRule::policies)
        .unwrap_or_else(PunchPolicySet::all)
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct TurnRule {
    target: Ipv4Net,
    turn_ips: Vec<Ipv4Addr>,
    strict: bool,
}

impl TurnRule {
    pub fn target(&self) -> Ipv4Net {
        self.target
    }

    pub fn turn_ip(&self) -> Ipv4Addr {
        self.turn_ips[0]
    }

    pub fn turn_ips(&self) -> &[Ipv4Addr] {
        &self.turn_ips
    }

    pub fn is_strict(&self) -> bool {
        self.strict
    }

    pub fn matches(&self, ip: &Ipv4Addr) -> bool {
        self.target.contains(ip)
    }
}

impl FromStr for TurnRule {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parts = value.split(',').map(str::trim).collect::<Vec<_>>();
        if parts.len() < 2 || parts.iter().any(|part| part.is_empty()) {
            bail!(
                "invalid turn rule '{value}', expected target_ip_or_cidr,turn_ip[,turn_ip...][,strict]"
            )
        }

        let target = if parts[0].contains('/') {
            parts[0]
                .parse::<Ipv4Net>()
                .map_err(|error| anyhow::anyhow!("invalid turn target '{}': {error}", parts[0]))?
                .trunc()
        } else {
            let ip = parts[0]
                .parse::<Ipv4Addr>()
                .map_err(|error| anyhow::anyhow!("invalid turn target '{}': {error}", parts[0]))?;
            Ipv4Net::new(ip, 32)?
        };
        let (relay_parts, strict) = if parts
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case("strict"))
        {
            (&parts[1..parts.len() - 1], true)
        } else {
            (&parts[1..], false)
        };
        if relay_parts.is_empty() {
            bail!(
                "invalid turn rule '{value}', expected at least one relay IP before 'strict'"
            )
        }
        let mut turn_ips = Vec::with_capacity(relay_parts.len());
        for part in relay_parts {
            let turn_ip = part
                .parse::<Ipv4Addr>()
                .map_err(|error| anyhow::anyhow!("invalid turn IP '{part}': {error}"))?;
            if !turn_ips.contains(&turn_ip) {
                turn_ips.push(turn_ip);
            }
        }

        Ok(Self {
            target,
            turn_ips,
            strict,
        })
    }
}

impl Display for TurnRule {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.target.prefix_len() == 32 {
            write!(f, "{}", self.target.addr())?;
        } else {
            write!(f, "{}", self.target)?;
        }
        for ip in &self.turn_ips {
            write!(f, ",{ip}")?;
        }
        if self.strict {
            write!(f, ",strict")?;
        }
        Ok(())
    }
}

pub fn turn_rule_for<'a>(rules: &'a [TurnRule], target: &Ipv4Addr) -> Option<&'a TurnRule> {
    rules
        .iter()
        .filter(|rule| rule.matches(target))
        .max_by_key(|rule| rule.target.prefix_len())
}

pub fn turn_ip_for(rules: &[TurnRule], target: &Ipv4Addr) -> Option<Ipv4Addr> {
    turn_rule_for(rules, target).map(TurnRule::turn_ip)
}

pub fn is_turn_ip(rules: &[TurnRule], ip: &Ipv4Addr) -> bool {
    rules.iter().any(|rule| rule.turn_ips.contains(ip))
}

/// A configured relay remains punchable even when it is covered by a target rule.
pub fn allow_punch(rules: &[TurnRule], ip: &Ipv4Addr) -> bool {
    is_turn_ip(rules, ip) || turn_rule_for(rules, ip).is_none()
}

fn parse_ipv4_net_or_any(value: &str, label: &str) -> anyhow::Result<Ipv4Net> {
    let trimmed = value.trim();
    if trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
        return Ok(Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0));
    }
    if trimmed.contains('/') {
        Ok(trimmed
            .parse::<Ipv4Net>()
            .map_err(|error| anyhow::anyhow!("invalid {label} '{trimmed}': {error}"))?
            .trunc())
    } else {
        let ip = trimmed
            .parse::<Ipv4Addr>()
            .map_err(|error| anyhow::anyhow!("invalid {label} '{trimmed}': {error}"))?;
        Ok(Ipv4Net::new_assert(ip, 32))
    }
}

fn format_ipv4_net_compact(net: Ipv4Net, f: &mut Formatter<'_>) -> std::fmt::Result {
    if net.prefix_len() == 32 {
        write!(f, "{}", net.addr())
    } else {
        write!(f, "{net}")
    }
}

/// Relay node allowlist rule restricting which virtual source/destination CIDR
/// pairs this client is willing to forward when `allow_client_relay` is on.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct ClientRelayAllowRule {
    src: Ipv4Net,
    dest: Ipv4Net,
    bidirectional: bool,
}

impl ClientRelayAllowRule {
    pub fn src(&self) -> Ipv4Net {
        self.src
    }

    pub fn dest(&self) -> Ipv4Net {
        self.dest
    }

    pub fn is_bidirectional(&self) -> bool {
        self.bidirectional
    }

    pub fn matches(&self, src: &Ipv4Addr, dest: &Ipv4Addr) -> bool {
        (self.src.contains(src) && self.dest.contains(dest))
            || (self.bidirectional && self.dest.contains(src) && self.src.contains(dest))
    }

    pub fn matches_endpoint(&self, ip: &Ipv4Addr) -> bool {
        self.src.contains(ip) || self.dest.contains(ip)
    }
}

impl FromStr for ClientRelayAllowRule {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parts = value.split(',').map(str::trim).collect::<Vec<_>>();
        if parts.is_empty() || parts.len() > 3 || parts.iter().any(|part| part.is_empty()) {
            bail!(
                "invalid client_relay_allow rule '{value}', expected src_cidr[,dest_cidr[,both]]"
            )
        }
        match parts.as_slice() {
            [single] => {
                let src = parse_ipv4_net_or_any(single, "client_relay_allow source")?;
                Ok(Self {
                    src,
                    dest: Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0),
                    bidirectional: true,
                })
            }
            [src, dest] => Ok(Self {
                src: parse_ipv4_net_or_any(src, "client_relay_allow source")?,
                dest: parse_ipv4_net_or_any(dest, "client_relay_allow destination")?,
                bidirectional: false,
            }),
            [src, dest, mode] => {
                let bidirectional = if mode.eq_ignore_ascii_case("both")
                    || mode.eq_ignore_ascii_case("bidirectional")
                {
                    true
                } else {
                    bail!(
                        "invalid client_relay_allow mode '{mode}' in '{value}', expected 'both'"
                    )
                };
                Ok(Self {
                    src: parse_ipv4_net_or_any(src, "client_relay_allow source")?,
                    dest: parse_ipv4_net_or_any(dest, "client_relay_allow destination")?,
                    bidirectional,
                })
            }
            _ => unreachable!(),
        }
    }
}

impl Display for ClientRelayAllowRule {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        format_ipv4_net_compact(self.src, f)?;
        write!(f, ",")?;
        format_ipv4_net_compact(self.dest, f)?;
        if self.bidirectional {
            write!(f, ",both")?;
        }
        Ok(())
    }
}

pub fn allows_client_relay_pair(
    rules: &[ClientRelayAllowRule],
    src: &Ipv4Addr,
    dest: &Ipv4Addr,
) -> bool {
    rules.is_empty() || rules.iter().any(|rule| rule.matches(src, dest))
}

pub fn allows_client_relay_endpoint(rules: &[ClientRelayAllowRule], ip: &Ipv4Addr) -> bool {
    rules.is_empty() || rules.iter().any(|rule| rule.matches_endpoint(ip))
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum PeerProtocol {
    Both,
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct PeerAddress {
    kind: PeerAddressKind,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
enum PeerAddressKind {
    Static {
        protocol: PeerProtocol,
        /// host 为 IP 字面量或域名；IPv6 存储时不含方括号。
        host: String,
        port: u16,
    },
    /// `dynamic://` 后的 DNS 域名或 HTTP(S) 地址列表 URL。
    Dynamic { source: String },
}

impl PeerAddress {
    pub fn protocol(&self) -> PeerProtocol {
        match &self.kind {
            PeerAddressKind::Static { protocol, .. } => *protocol,
            // 保持此公共方法的兼容性；动态地址实际协议由解析结果决定。
            PeerAddressKind::Dynamic { .. } => PeerProtocol::Both,
        }
    }

    pub fn is_dynamic(&self) -> bool {
        matches!(self.kind, PeerAddressKind::Dynamic { .. })
    }

    /// 解析动态地址列表。DNS TXT 或 HTTP(S) 响应的每个非空行均为一条普通
    /// peer_address；无效条目仅告警，不影响同一列表中的其他地址。
    pub async fn resolve_dynamic(
        &self,
        default_interface: &Option<LocalInterface>,
    ) -> anyhow::Result<Vec<Self>> {
        let PeerAddressKind::Dynamic { source } = &self.kind else {
            return Ok(vec![self.clone()]);
        };
        let entries: Vec<String> = if http_get::is_http_url(source) {
            http_get::http_get_text_on_interface(source, default_interface.as_ref())
                .await?
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect()
        } else {
            crate::utils::dns_query::dns_query_txt(source, vec![], default_interface)
                .await?
                .into_iter()
                .flat_map(|entry| {
                    entry
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .collect()
        };

        let mut peers = Vec::new();
        for entry in entries {
            match entry.parse::<PeerAddress>() {
                Ok(peer) if !peer.is_dynamic() => peers.push(peer),
                Ok(_) => log::warn!(
                    "dynamic peer address {self} contains nested dynamic entry {entry:?}; skipping"
                ),
                Err(error) => log::warn!(
                    "invalid dynamic peer address entry {entry:?} from {self}: {error}; skipping"
                ),
            }
        }
        if peers.is_empty() {
            bail!("no valid peer addresses resolved for {self}")
        }
        Ok(peers)
    }

    /// 在使用时解析出实际地址：
    /// - IP 字面量直接使用
    /// - 域名通过 DNS 查询解析（A/AAAA），解析失败返回错误
    pub(crate) async fn endpoints(
        &self,
        default_interface: &Option<LocalInterface>,
    ) -> anyhow::Result<Vec<(Protocol, SocketAddr)>> {
        let PeerAddressKind::Static {
            protocol,
            host,
            port,
        } = &self.kind
        else {
            bail!("dynamic peer address {self} must be resolved before probing")
        };
        let addrs = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, *port)]
        } else {
            crate::utils::dns_query::dns_query_all(host, &vec![], default_interface)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect::<Vec<_>>()
        };
        let mut endpoints = Vec::with_capacity(addrs.len() * 2);
        for addr in addrs {
            match protocol {
                PeerProtocol::Both => {
                    endpoints.push((Protocol::TCP, addr));
                    endpoints.push((Protocol::UDP, addr));
                }
                PeerProtocol::Tcp => endpoints.push((Protocol::TCP, addr)),
                PeerProtocol::Udp => endpoints.push((Protocol::UDP, addr)),
            }
        }
        Ok(endpoints)
    }
}

impl FromStr for PeerAddress {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let lower = value.to_ascii_lowercase();
        if lower.starts_with("dynamic://") {
            let source = value[10..].trim();
            if source.is_empty() {
                bail!("dynamic peer address source must not be empty")
            }
            return Ok(Self {
                kind: PeerAddressKind::Dynamic {
                    source: source.to_owned(),
                },
            });
        }
        let (protocol, address) = if lower.starts_with("tcp://") {
            (PeerProtocol::Tcp, &value[6..])
        } else if lower.starts_with("udp://") {
            (PeerProtocol::Udp, &value[6..])
        } else if value.contains("://") {
            bail!("invalid peer protocol in '{value}', expected tcp://, udp://, or dynamic://")
        } else {
            (PeerProtocol::Both, value)
        };
        let (host, port) = crate::utils::addr::split_host_port(address)
            .map_err(|error| anyhow!("invalid peer address '{value}': {error}"))?;
        if port == 0 {
            bail!("invalid peer address '{value}': port must not be 0")
        }
        Ok(Self {
            kind: PeerAddressKind::Static {
                protocol,
                host: host.to_string(),
                port,
            },
        })
    }
}

impl Display for PeerAddress {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            PeerAddressKind::Dynamic { source } => write!(f, "dynamic://{source}"),
            PeerAddressKind::Static {
                protocol,
                host,
                port,
            } => {
                let address = if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
                match protocol {
                    PeerProtocol::Both => write!(f, "{address}"),
                    PeerProtocol::Tcp => write!(f, "tcp://{address}"),
                    PeerProtocol::Udp => write!(f, "udp://{address}"),
                }
            }
        }
    }
}

#[derive(Debug, Copy, Clone, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceMode {
    No,
    #[default]
    Tun,
    Tap,
}

impl DeviceMode {
    pub fn has_device(self) -> bool {
        !matches!(self, Self::No)
    }
}

impl Display for DeviceMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Tun => "tun",
            Self::Tap => "tap",
        })
    }
}

impl FromStr for DeviceMode {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "no" => Ok(Self::No),
            "tun" => Ok(Self::Tun),
            "tap" => Ok(Self::Tap),
            _ => bail!("invalid device_mode '{value}', expected one of: no, tun, tap"),
        }
    }
}

/// Allowed physical transport for the local hop of an overlay data path.
#[derive(Debug, Copy, Clone, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum P2pTransport {
    Tcp6,
    Udp6,
    Tcp4,
    Udp4,
}

impl P2pTransport {
    pub(crate) fn from_endpoint(tcp: bool, addr: SocketAddr) -> Self {
        let ipv4 = match addr.ip() {
            std::net::IpAddr::V4(_) => true,
            std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some(),
        };
        match (tcp, ipv4) {
            (true, false) => Self::Tcp6,
            (false, false) => Self::Udp6,
            (true, true) => Self::Tcp4,
            (false, true) => Self::Udp4,
        }
    }
}

impl From<PunchPolicy> for P2pTransport {
    fn from(policy: PunchPolicy) -> Self {
        match policy {
            PunchPolicy::IPv4Tcp => Self::Tcp4,
            PunchPolicy::IPv4Udp => Self::Udp4,
            PunchPolicy::IPv6Tcp => Self::Tcp6,
            PunchPolicy::IPv6Udp => Self::Udp6,
        }
    }
}

pub(crate) fn restrict_punch_model(
    model: PunchPolicySet,
    transports: Option<&[P2pTransport]>,
) -> PunchPolicySet {
    let Some(transports) = transports else {
        return model;
    };
    let mut allowed = PunchPolicySet::empty();
    for policy in PUNCH_POLICIES {
        if model.is_match(policy) && transports.contains(&policy.into()) {
            allowed.or(policy);
        }
    }
    allowed
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum P2pConnectionMode {
    Direct,
    ClientRelay,
    ServerRelay,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub server_addr: Vec<ProtocolAddress>,
    pub peer_address: Vec<PeerAddress>,
    pub turn: Vec<TurnRule>,
    pub punch_model: Vec<PunchRule>,
    /// Absent preserves automatic selection. An explicit empty list permits no data paths.
    pub p2p_transports: Option<Vec<P2pTransport>>,
    pub p2p_connection_modes: Option<Vec<P2pConnectionMode>>,
    pub cert_mode: CertValidationMode,
    /// `ws://` 明文 WebSocket 握手默认伪装的 HTTP Host 域名；留空默认 `speedtest.cn`。
    pub ws_host: Option<String>,
    pub network_code: String,
    pub device_id: String,
    pub device_name: String,
    pub tun_name: Option<String>,
    /// 绑定 VNT 对外通信 Socket 的物理网卡名称。
    pub outbound_interface: Option<String>,
    pub ip: Option<VirtualIp>,
    pub password: Option<String>,
    pub no_punch: bool,
    /// Whether this client forwards traffic for other VNT clients.
    pub allow_client_relay: Option<bool>,
    /// Optional allowlist of source/destination virtual CIDR pairs allowed to
    /// relay through this client when `allow_client_relay` is enabled.
    pub client_relay_allow: Vec<ClientRelayAllowRule>,
    pub no_broadcast: bool,
    /// 允许与由服务端终结的 IKEv2/IPsec 客户端互通。
    pub allow_ikev2: bool,
    /// 允许与由服务端终结的 WireGuard 客户端互通。
    pub allow_wireguard: bool,
    pub compress: bool,
    pub rtx: bool,
    pub fec: bool,
    pub input: Vec<NetInput>,
    /// 直连分流规则（如 `geoip:cn` 或 IPv4 CIDR），命中规则自动走默认物理网关直连。
    pub direct_route: Vec<DirectRouteRule>,
    /// 自定义 `geoip:cn` 动态数据库上游 URL；留空使用内置默认公用地址。
    pub geoip_url: Option<String>,
    /// `geoip:cn` 动态数据库后台刷新间隔（小时），默认 24；设为 0 关闭定时刷新。
    pub geoip_update_interval_hours: Option<u32>,
    pub subnet_mapping: Vec<SubnetMapping>,
    pub output: Vec<Ipv4Net>,
    pub auto_sync_subnet: bool,
    pub no_nat: bool,
    pub device_mode: DeviceMode,
    pub mtu: Option<u16>,
    /// 隧道 DNS 服务器地址列表（严格 IPv4 点分十进制），按顺序即主备顺序，
    /// 第 1 条为主用，其余为备用；为空时使用系统 DNS。
    pub dns: Vec<Ipv4Addr>,
    /// 一键路由策略模式：`direct`（默认直连）、`smart`（智能分流：CN直连+分流DNS）、`full`（全隧道）、`lan`（仅内网组网）。
    /// 未设置时沿用 `input`/`direct_route`/`dns` 的显式配置。
    pub route_policy: Option<RoutePolicyMode>,
    /// 国内直连 DNS 列表（智能分流模式使用；留空默认阿里/腾讯/114）。
    pub domestic_dns: Vec<Ipv4Addr>,
    /// 海外隧道 DNS 列表（智能分流/全隧道模式使用；留空依次沿用 `dns` 或默认 Cloudflare/Google/OpenDNS）。
    pub overseas_dns: Vec<Ipv4Addr>,
    /// 可选本地分流 DNS 监听地址（如 `127.0.0.1:5353` 对接 OpenWrt dnsmasq）；
    /// 留空时自动绑定虚拟网卡 IP:53（冲突时回退 `127.0.0.54:53`）。
    pub dns_listen: Option<SocketAddr>,
    /// Linux/OpenWrt 源地址规则，支持 IPv4、CIDR、起止范围及逗号列表，后接策略和远端节点 IP。
    pub lan_policies: Vec<String>,
    /// Linux/OpenWrt 可选入接口白名单（`ip rule iif <iface>`，如 macvlan 接口 `vnt_lan` 配合 60.1/60.2 双网关）。
    pub lan_proxy_ifaces: Vec<String>,
    /// 自定义强制直连域名后缀/精确列表（优先级高于 GeoSite，命中后走国内 DNS）。
    pub direct_domains: Vec<String>,
    /// 自定义强制海外域名后缀/精确列表（优先级高于 GeoSite，命中后走海外 DNS 且屏蔽 IPv6）。
    pub overseas_domains: Vec<String>,
    pub port_mapping: Vec<PortMapping>,
    pub allow_port_mapping: bool,
    pub allow_reverse_proxy: bool,
    pub udp_stun: Vec<String>,
    pub tcp_stun: Vec<String>,
    /// P2P 隧道监听地址；每个地址族最多一个地址，且必须使用同一端口。
    pub tunnel_addr: Vec<SocketAddr>,
    /// 旧版仅端口配置，保留用于兼容。
    pub tunnel_port: Option<u16>,
    /// 事件脚本路径/命令；网卡创建成功、掉线、重连成功、IP 变化时以参数方式调用
    pub event_script: Option<String>,
    /// Opaque server-management credential. Its Debug implementation is
    /// deliberately redacted.
    pub managed: Option<ManagedRegistration>,
}

#[derive(Clone)]
pub struct ManagedRegistration {
    credential_key: Vec<u8>,
    pub network_code: String,
    pub device_id: String,
    pub instance_id: Vec<u8>,
    revision: Arc<AtomicU64>,
}

impl PartialEq for ManagedRegistration {
    fn eq(&self, other: &Self) -> bool {
        // revision 是运行期回执状态而非配置，比较时刻意排除
        self.credential_key == other.credential_key
            && self.network_code == other.network_code
            && self.device_id == other.device_id
            && self.instance_id == other.instance_id
    }
}

impl ManagedRegistration {
    pub fn new(
        credential_key: Vec<u8>,
        network_code: String,
        device_id: String,
        instance_id: Vec<u8>,
        revision: u64,
    ) -> Self {
        Self {
            credential_key,
            network_code,
            device_id,
            instance_id,
            revision: Arc::new(AtomicU64::new(revision)),
        }
    }

    pub(crate) fn create_registration(
        &self,
        _runtime_network_code: &str,
        _runtime_device_id: &str,
    ) -> crate::protocol::control_message::SubscriptionRegistration {
        let client_nonce = crate::managed_config::random_nonce();
        let client_proof = crate::managed_config::client_proof(&self.credential_key, &client_nonce);
        crate::protocol::control_message::SubscriptionRegistration {
            network_code: self.network_code.clone(),
            device_id: self.device_id.clone(),
            client_nonce,
            client_proof,
            instance_id: self.instance_id.clone(),
            applied_revision: self.revision.load(Ordering::Acquire),
        }
    }

    /// 已应用的服务端配置 revision（0 表示尚未应用）。
    pub(crate) fn applied_revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub(crate) fn verify_server_proof(
        &self,
        registration: &crate::protocol::control_message::SubscriptionRegistration,
        proof: &crate::protocol::control_message::SubscriptionServerProof,
    ) -> bool {
        crate::managed_config::verify_server_proof(
            &self.credential_key,
            &registration.client_nonce,
            &proof.server_nonce,
            &proof.server_proof,
        )
    }

    pub(crate) fn mark_applied(&self, revision: u64) {
        self.revision.fetch_max(revision, Ordering::AcqRel);
    }
}

impl std::fmt::Debug for ManagedRegistration {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManagedRegistration")
            .field("credential_key", &"[REDACTED]")
            .field("network_code", &self.network_code)
            .field("device_id", &self.device_id)
            .field("instance_id", &"[REDACTED]")
            .field("revision", &self.revision.load(Ordering::Acquire))
            .finish()
    }
}
impl Config {
    /// 序列化为配置文件（TOML）文本，用于查看实例当前生效的配置。
    ///
    /// 只输出与默认值不同的字段（布尔项仅在为 true 时输出），身份字段
    /// （network_code/device_id）始终输出；订阅托管时把已应用的 revision
    /// 以注释形式标注在头部。键名与配置文件一致（如 server 对应
    /// server_addr、allow_mapping 对应 allow_port_mapping）。
    pub fn to_toml_string(&self) -> String {
        let mut table = toml::Table::new();
        table.insert("network_code".into(), self.network_code.clone().into());
        table.insert("device_id".into(), self.device_id.clone().into());
        if !self.device_name.is_empty() {
            table.insert("device_name".into(), self.device_name.clone().into());
        }
        if !self.server_addr.is_empty() {
            table.insert(
                "server".into(),
                toml_string_array(self.server_addr.iter().map(ToString::to_string)),
            );
        }
        if let Some(ip) = &self.ip {
            table.insert("ip".into(), ip.to_string().into());
        }
        insert_string_array(&mut table, "peer_address", &self.peer_address);
        insert_string_array(&mut table, "turn", &self.turn);
        insert_string_array(&mut table, "punch_model", &self.punch_model);
        if let Some(values) = &self.p2p_transports {
            table.insert(
                "p2p_transports".into(),
                toml::Value::try_from(values).expect("serializable P2P policy"),
            );
        }
        if let Some(values) = &self.p2p_connection_modes {
            table.insert(
                "p2p_connection_modes".into(),
                toml::Value::try_from(values).expect("serializable P2P policy"),
            );
        }
        if self.cert_mode != CertValidationMode::default() {
            table.insert("cert_mode".into(), self.cert_mode.to_string().into());
        }
        if let Some(ws_host) = self
            .ws_host
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            && ws_host != crate::tunnel_core::server::transport::config::DEFAULT_WS_HOST
        {
            table.insert("ws_host".into(), ws_host.into());
        }
        if let Some(password) = &self.password {
            table.insert("password".into(), password.clone().into());
        }
        if let Some(outbound_interface) = &self.outbound_interface {
            table.insert(
                "outbound_interface".into(),
                outbound_interface.clone().into(),
            );
        }
        if let Some(tun_name) = &self.tun_name {
            table.insert("tun_name".into(), tun_name.clone().into());
        }
        if self.device_mode != DeviceMode::default() {
            table.insert("device_mode".into(), self.device_mode.to_string().into());
        }
        if let Some(mtu) = self.mtu {
            table.insert("mtu".into(), i64::from(mtu).into());
        }
        // 空列表使用系统 DNS，无需输出。
        insert_string_array(&mut table, "dns", &self.dns);
        if let Some(route_policy) = self.route_policy {
            table.insert("route_policy".into(), route_policy.to_string().into());
        }
        insert_string_array(&mut table, "domestic_dns", &self.domestic_dns);
        insert_string_array(&mut table, "overseas_dns", &self.overseas_dns);
        if let Some(dns_listen) = self.dns_listen {
            table.insert("dns_listen".into(), dns_listen.to_string().into());
        }
        insert_string_array(&mut table, "lan_policies", &self.lan_policies);
        insert_string_array(&mut table, "lan_proxy_ifaces", &self.lan_proxy_ifaces);
        insert_string_array(&mut table, "direct_domains", &self.direct_domains);
        insert_string_array(&mut table, "overseas_domains", &self.overseas_domains);
        if let Some(tunnel_port) = self.tunnel_port {
            table.insert("tunnel_port".into(), i64::from(tunnel_port).into());
        }
        insert_string_array(&mut table, "tunnel_addr", &self.tunnel_addr);
        insert_string_array(&mut table, "input", &self.input);
        insert_string_array(&mut table, "direct_route", &self.direct_route);
        if let Some(geoip_url) = self
            .geoip_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
        {
            table.insert("geoip_url".into(), geoip_url.into());
        }
        if let Some(hours) = self.geoip_update_interval_hours {
            table.insert(
                "geoip_update_interval_hours".into(),
                i64::from(hours).into(),
            );
        }
        insert_string_array(&mut table, "subnet_mapping", &self.subnet_mapping);
        insert_string_array(&mut table, "output", &self.output);
        insert_string_array(&mut table, "port_mapping", &self.port_mapping);
        insert_string_array(&mut table, "udp_stun", &self.udp_stun);
        insert_string_array(&mut table, "tcp_stun", &self.tcp_stun);
        if let Some(value) = self.allow_client_relay {
            table.insert("allow_client_relay".into(), value.into());
        }
        insert_string_array(&mut table, "client_relay_allow", &self.client_relay_allow);
        for (key, value) in [
            ("no_punch", self.no_punch),
            ("no_broadcast", self.no_broadcast),
            ("allow_ikev2", self.allow_ikev2),
            ("allow_wireguard", self.allow_wireguard),
            ("rtx", self.rtx),
            ("compress", self.compress),
            ("fec", self.fec),
            ("auto_sync_subnet", self.auto_sync_subnet),
            ("no_nat", self.no_nat),
            // 配置文件里的键名是 allow_mapping
            ("allow_mapping", self.allow_port_mapping),
            ("allow_reverse_proxy", self.allow_reverse_proxy),
        ] {
            if value {
                table.insert(key.into(), value.into());
            }
        }
        if let Some(event_script) = &self.event_script {
            table.insert("event_script".into(), event_script.clone().into());
        }
        let mut text = toml::to_string(&table).unwrap_or_default();
        let mut header = String::from(
            "# 当前生效配置（本地配置与服务端下发合并后的结果）
",
        );
        if let Some(managed) = &self.managed {
            header.push_str(&format!(
                "# 服务端管理: 已应用 revision {}
",
                managed.applied_revision()
            ));
        }
        text.insert_str(0, &header);
        text
    }

    pub fn normalize(&mut self) -> anyhow::Result<()> {
        validate_lan_policies(&self.lan_policies, self.ip)?;
        self.check_turn_rules()?;
        if let Some(url) = self
            .geoip_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            && !http_get::is_http_url(url)
        {
            bail!("geoip_url 必须以 http:// 或 https:// 开头: '{url}'");
        }
        self.check_tunnel_addr()?;
        let mut seen = HashSet::new();
        self.turn.retain(|rule| seen.insert(rule.clone()));
        let mut seen_relay_allow = HashSet::new();
        self.client_relay_allow
            .retain(|rule| seen_relay_allow.insert(*rule));
        let mut merged = Vec::<PunchRule>::new();
        for rule in self.punch_model.drain(..) {
            if let Some(existing) = merged.iter_mut().find(|item| item.target == rule.target) {
                existing.merge(&rule);
            } else {
                merged.push(rule);
            }
        }
        self.punch_model = merged;
        let mut seen_direct = HashSet::new();
        self.direct_route
            .retain(|rule| seen_direct.insert(rule.clone()));
        let mut seen_domestic = HashSet::new();
        self.domestic_dns.retain(|ip| seen_domestic.insert(*ip));
        let mut seen_overseas = HashSet::new();
        self.overseas_dns.retain(|ip| seen_overseas.insert(*ip));
        let mut normalized_ifaces = Vec::with_capacity(self.lan_proxy_ifaces.len());
        let mut seen_ifaces = HashSet::new();
        for raw in &self.lan_proxy_ifaces {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let valid = crate::dns_router::validate_lan_iface_name(trimmed)
                .map_err(anyhow::Error::msg)?;
            if seen_ifaces.insert(valid.clone()) {
                normalized_ifaces.push(valid);
            }
        }
        self.lan_proxy_ifaces = normalized_ifaces;
        self.direct_domains = normalize_domain_rules(&self.direct_domains);
        self.overseas_domains = normalize_domain_rules(&self.overseas_domains);
        self.geoip_url = self
            .geoip_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(str::to_owned);
        crate::nat::subnet_mapping::normalize_and_validate(&mut self.subnet_mapping, &self.output)?;
        Ok(())
    }

    fn check_tunnel_addr(&self) -> anyhow::Result<()> {
        if !self.tunnel_addr.is_empty() && self.tunnel_port.is_some() {
            bail!("tunnel_addr and tunnel_port cannot be configured together")
        }
        let mut ipv4 = false;
        let mut ipv6 = false;
        let mut port = None;
        for addr in &self.tunnel_addr {
            let seen = match addr {
                SocketAddr::V4(_) => &mut ipv4,
                SocketAddr::V6(_) => &mut ipv6,
            };
            if *seen {
                bail!("tunnel_addr supports at most one address per IP family")
            }
            *seen = true;
            if let Some(expected) = port
                && expected != addr.port()
            {
                bail!("all tunnel_addr entries must use the same port")
            }
            port = Some(addr.port());
        }
        Ok(())
    }

    fn check_turn_rules(&self) -> anyhow::Result<()> {
        for (index, rule) in self.turn.iter().enumerate() {
            if let Some(conflict) = self.turn[index + 1..].iter().find(|other| {
                other.target == rule.target
                    && (other.turn_ips != rule.turn_ips || other.strict != rule.strict)
            }) {
                bail!(
                    "conflicting turn rules for {}: '{}' and '{}'",
                    rule.target,
                    rule,
                    conflict
                )
            }
        }
        Ok(())
    }

    pub(crate) fn check_transport_features(&self) -> anyhow::Result<()> {
        for addr in &self.server_addr {
            if let Some(protocol) = addr.protocol_type.disabled_protocol() {
                bail!("{protocol} is disabled in this build; use a tcp:// server");
            }
            #[cfg(not(feature = "dynamic-http"))]
            if addr.protocol_type == ProtocolType::Dynamic && http_get::is_http_url(&addr.address)
            {
                bail!(http_get::DISABLED);
            }
        }
        #[cfg(not(feature = "dynamic-http"))]
        for peer in &self.peer_address {
            if let PeerAddressKind::Dynamic { source } = &peer.kind
                && http_get::is_http_url(source)
            {
                bail!(http_get::DISABLED);
            }
        }
        #[cfg(not(feature = "quic"))]
        if self.rtx || !self.port_mapping.is_empty() || self.allow_port_mapping {
            bail!("rtx, port_mapping and allow_mapping require a build with QUIC enabled");
        }
        #[cfg(not(feature = "fec"))]
        if self.fec {
            bail!("FEC is disabled in this build; set fec = false");
        }
        Ok(())
    }

    pub fn effective_ws_host(&self) -> &str {
        self.ws_host
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(crate::tunnel_core::server::transport::config::DEFAULT_WS_HOST)
    }

    fn check_ws_host(&self) -> anyhow::Result<()> {
        if let Some(ws_host) = self
            .ws_host
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if ws_host.bytes().any(|b| b.is_ascii_whitespace())
                || ws_host.contains(['/', '?', '#', '@'])
            {
                bail!("invalid ws_host '{ws_host}'");
            }
        }
        Ok(())
    }

    pub fn check(&self) -> anyhow::Result<()> {
        parse_lan_policies(&self.lan_policies, self.ip)?;
        self.check_transport_features()?;
        self.check_ws_host()?;
        self.check_tunnel_addr()?;
        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
        if self.device_mode == DeviceMode::Tap {
            bail!("TAP mode is not supported on mobile VPN interfaces");
        }
        if self.server_addr.is_empty() && self.ip.is_none() {
            bail!("未配置服务器时必须指定虚拟 IP");
        }
        if self.server_addr.len() > 1 {
            let mut set = HashSet::new();

            for a in self.server_addr.iter() {
                if !set.insert(a.to_string()) {
                    bail!("服务器地址不能相同")
                }
            }
            if self.ip.is_none() {
                bail!("配置多个服务器时必须指定虚拟 IP")
            }
        }
        self.check_turn_rules()?;
        if let Some(url) = self
            .geoip_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            && !http_get::is_http_url(url)
        {
            bail!("geoip_url 必须以 http:// 或 https:// 开头: '{url}'");
        }

        if self.network_code.len() > MAX_NETWORK_CODE_LEN {
            bail!(
                "network_code length exceeds {} characters (current: {})",
                MAX_NETWORK_CODE_LEN,
                self.network_code.len()
            )
        }

        if self.device_id.len() > MAX_DEVICE_ID_LEN {
            bail!(
                "device_id length exceeds {} characters (current: {})",
                MAX_DEVICE_ID_LEN,
                self.device_id.len()
            )
        }

        if self.device_name.len() > MAX_NAME_LEN {
            bail!(
                "name length exceeds {} characters (current: {})",
                MAX_NAME_LEN,
                self.device_name.len()
            )
        }
        if let Some(mtu) = self.mtu
            && mtu > MAX_MTU
        {
            bail!("MTU is too large (Maximum mtu: {MAX_MTU})",)
        }
        Ok(())
    }
    pub fn key_sign(&self) -> Option<String> {
        self.password.as_ref().map(|p| PacketCrypto::key_sign(p))
    }
    pub fn is_punch_disabled_globally(&self) -> bool {
        let allows_mode = |mode: P2pConnectionMode| {
            self.p2p_connection_modes
                .as_ref()
                .is_none_or(|list| list.contains(&mode))
        };
        self.no_punch
            || (!allows_mode(P2pConnectionMode::Direct)
                && !allows_mode(P2pConnectionMode::ClientRelay))
            || self.p2p_transports.as_ref().is_some_and(Vec::is_empty)
    }

    pub(crate) fn to_connect_config(
        &self,
        index: usize,
        default_interface: Option<rustp2p_core::socket::LocalInterface>,
        network: crate::context::SharedNetworkAddr,
        identity: crate::protocol::client_message::SharedNodeIdentity,
        client_instance_id: std::sync::Arc<Vec<u8>>,
    ) -> ConnectRegConfig {
        ConnectRegConfig {
            server_addr: self.server_addr[index].clone(),
            ws_host: self.ws_host.clone(),
            cert_mode: self.cert_mode.clone(),
            network_code: self.network_code.clone(),
            device_id: self.device_id.clone(),
            identity,
            ip: network,
            key_sign: self.key_sign(),
            ip_variable: self.ip.is_none(),
            allow_ikev2: self.allow_ikev2,
            allow_wireguard: self.allow_wireguard,
            no_punch: self.is_punch_disabled_globally(),
            default_interface,
            managed: self.managed.clone(),
            client_instance_id,
        }
    }
}

/// 把实现了 Display 的集合序列化为 TOML 字符串数组。
fn insert_string_array<T: std::fmt::Display>(table: &mut toml::Table, key: &str, values: &[T]) {
    if values.is_empty() {
        return;
    }
    table.insert(
        key.into(),
        toml::Value::Array(
            values
                .iter()
                .map(|value| toml::Value::String(value.to_string()))
                .collect(),
        ),
    );
}

fn toml_string_array<I: IntoIterator<Item = String>>(values: I) -> toml::Value {
    toml::Value::Array(values.into_iter().map(toml::Value::String).collect())
}

fn normalize_domain_rules(values: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = if let Some(rest) = trimmed.strip_prefix("full:") {
            crate::dns_router::rules::normalize_domain(rest).map(|d| format!("full:{d}"))
        } else if let Some(rest) = trimmed.strip_prefix("domain:") {
            crate::dns_router::rules::normalize_domain(rest)
        } else {
            crate::dns_router::rules::normalize_domain(trimmed)
        };
        if let Some(rule) = normalized
            && seen.insert(rule.clone())
        {
            out.push(rule);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "dynamic-http")]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(feature = "dynamic-http")]
    async fn spawn_http_server(response: String) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 2048];
            let _ = stream.read(&mut request).await.unwrap();
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        address
    }

    #[test]
    fn p2p_allow_lists_preserve_absence_and_explicit_empty_lists() {
        let default = Config::default().to_toml_string();
        assert!(!default.contains("p2p_transports"));
        assert!(!default.contains("p2p_connection_modes"));

        let config = Config {
            p2p_transports: Some(vec![P2pTransport::Tcp6, P2pTransport::Tcp4]),
            p2p_connection_modes: Some(vec![]),
            ..Config::default()
        };
        let toml = config.to_toml_string().parse::<toml::Table>().unwrap();
        assert_eq!(toml["p2p_transports"].as_array().unwrap()[0].as_str(), Some("tcp6"));
        assert!(toml["p2p_connection_modes"].as_array().unwrap().is_empty());
    }

    #[test]
    fn virtual_ip_accepts_cidr_and_defaults_to_24() {
        let plain: VirtualIp = "10.26.0.2".parse().unwrap();
        assert_eq!(plain.ip(), Ipv4Addr::new(10, 26, 0, 2));
        assert_eq!(plain.prefix_len(), 24);
        assert_eq!(plain.to_string(), "10.26.0.2/24");

        let cidr: VirtualIp = "10.26.8.2/20".parse().unwrap();
        assert_eq!(cidr.prefix_len(), 20);
        assert!("10.26.0.0/24".parse::<VirtualIp>().is_err());
        assert!("10.26.0.255/24".parse::<VirtualIp>().is_err());
        assert!("10.26.0.2/31".parse::<VirtualIp>().is_err());
    }

    #[test]
    fn managed_registration_reports_latest_locally_applied_revision() {
        let managed = ManagedRegistration::new(
            vec![7; 32],
            "managed-network".into(),
            "managed-device".into(),
            vec![9; 32],
            3,
        );
        assert_eq!(
            managed
                .create_registration("managed-network", "managed-device")
                .applied_revision,
            3
        );

        managed.mark_applied(5);
        assert_eq!(
            managed
                .create_registration("managed-network", "managed-device")
                .applied_revision,
            5
        );

        // Late completion of an older update must never move registration
        // backwards and trigger a stale server catch-up on reconnect.
        managed.mark_applied(4);
        assert_eq!(
            managed
                .create_registration("managed-network", "managed-device")
                .applied_revision,
            5
        );
    }

    #[test]
    fn serverless_requires_a_fixed_virtual_ip() {
        assert!(Config::default().check().is_err());
        let config = Config {
            ip: Some("10.26.0.2/24".parse().unwrap()),
            ..Default::default()
        };
        assert!(config.check().is_ok());
    }

    #[test]
    fn device_mode_parse_and_display() {
        for (text, mode) in [
            ("no", DeviceMode::No),
            ("tun", DeviceMode::Tun),
            ("tap", DeviceMode::Tap),
        ] {
            assert_eq!(text.parse::<DeviceMode>().unwrap(), mode);
            assert_eq!(mode.to_string(), text);
        }
        assert!("bridge".parse::<DeviceMode>().is_err());
        assert_eq!(DeviceMode::default(), DeviceMode::Tun);
    }

    #[test]
    fn tunnel_addr_validation_accepts_dual_stack_with_one_port() {
        let mut config = Config {
            tunnel_addr: vec![
                "192.168.1.10:29873".parse().unwrap(),
                "[2001:db8::10]:29873".parse().unwrap(),
            ],
            ..Default::default()
        };
        config.normalize().unwrap();
    }

    #[test]
    fn tunnel_addr_validation_rejects_ambiguous_bindings() {
        for addrs in [
            vec![
                "192.168.1.10:29873".parse().unwrap(),
                "192.168.1.11:29873".parse().unwrap(),
            ],
            vec![
                "192.168.1.10:29873".parse().unwrap(),
                "[2001:db8::10]:29874".parse().unwrap(),
            ],
        ] {
            let mut config = Config {
                tunnel_addr: addrs,
                ..Default::default()
            };
            assert!(config.normalize().is_err());
        }

        let mut config = Config {
            tunnel_addr: vec!["192.168.1.10:29873".parse().unwrap()],
            tunnel_port: Some(29873),
            ..Default::default()
        };
        assert!(config.normalize().is_err());
    }

    #[test]
    fn multiple_servers_require_a_fixed_virtual_ip() {
        let first: ProtocolAddress = "tcp://127.0.0.1:29872".parse().unwrap();
        let second: ProtocolAddress = "tcp://127.0.0.1:29873".parse().unwrap();

        assert!(Config::default().check().is_err());

        let single = Config {
            server_addr: vec![first.clone()],
            ..Default::default()
        };
        assert!(single.check().is_ok());

        let dynamic_ip = Config {
            server_addr: vec![first.clone(), second.clone()],
            ..Default::default()
        };
        let error = dynamic_ip.check().unwrap_err().to_string();
        assert!(error.contains("多个服务器"));
        assert!(error.contains("虚拟 IP"));

        let fixed_ip = Config {
            server_addr: vec![first.clone(), second],
            ip: Some("10.26.0.2".parse().unwrap()),
            ..Default::default()
        };
        assert!(fixed_ip.check().is_ok());

        let duplicate = Config {
            server_addr: vec![first.clone(), first],
            ip: Some("10.26.0.2".parse().unwrap()),
            ..Default::default()
        };
        assert!(
            duplicate
                .check()
                .unwrap_err()
                .to_string()
                .contains("不能相同")
        );
    }

    #[test]
    fn server_relay_clients_allow_no_device_mode() {
        let config = Config {
            server_addr: vec!["tcp://127.0.0.1:29872".parse().unwrap()],
            device_mode: DeviceMode::No,
            allow_ikev2: true,
            allow_wireguard: true,
            ..Default::default()
        };
        assert!(config.check().is_ok());
    }

    #[test]
    fn wss_server_requires_the_wss_feature() {
        let config = Config {
            server_addr: vec!["wss://127.0.0.1:29872".parse().unwrap()],
            ..Default::default()
        };
        if cfg!(feature = "wss") {
            assert!(config.check().is_ok());
        } else {
            let error = config.check().unwrap_err().to_string();
            assert!(error.contains("WSS is disabled"), "{error}");
        }
    }

    #[test]
    fn fec_configuration_requires_the_fec_feature() {
        let config = Config {
            fec: true,
            ..Default::default()
        };
        if cfg!(feature = "fec") {
            assert!(config.check_transport_features().is_ok());
        } else {
            let error = config.check_transport_features().unwrap_err().to_string();
            assert!(error.contains("FEC is disabled"), "{error}");
        }
    }

    #[cfg(not(feature = "quic"))]
    #[test]
    fn quic_free_build_rejects_quic_configuration() {
        let mut config = Config {
            server_addr: vec!["quic://127.0.0.1:29872".parse().unwrap()],
            ..Default::default()
        };
        assert!(config.check().unwrap_err().to_string().contains("tcp://"));

        config.server_addr = vec!["tcp://127.0.0.1:29872".parse().unwrap()];
        config.rtx = true;
        assert!(config.check().unwrap_err().to_string().contains("rtx"));
        config.rtx = false;
        config.allow_port_mapping = true;
        assert!(
            config
                .check()
                .unwrap_err()
                .to_string()
                .contains("allow_mapping")
        );
        config.allow_port_mapping = false;
        config.port_mapping = vec![
            "tcp://127.0.0.1:9000-10.26.0.2-127.0.0.1:9000"
                .parse()
                .unwrap(),
        ];
        assert!(
            config
                .check()
                .unwrap_err()
                .to_string()
                .contains("port_mapping")
        );
        config.port_mapping.clear();
        assert!(config.check().is_ok());
    }

    #[tokio::test]
    async fn peer_address_parse_and_display() {
        let both = " 127.0.0.1:29872 ".parse::<PeerAddress>().unwrap();
        assert_eq!(both.protocol(), PeerProtocol::Both);
        assert_eq!(both.to_string(), "127.0.0.1:29872");
        // IP 字面量在使用时直接构建 endpoint，无需 DNS
        let endpoints = both.endpoints(&None).await.unwrap();
        assert_eq!(endpoints.len(), 2);
        assert!(endpoints.iter().any(|(protocol, _)| protocol.is_tcp()));
        assert!(endpoints.iter().any(|(protocol, _)| protocol.is_udp()));

        let tcp = "TCP://127.0.0.1:29872".parse::<PeerAddress>().unwrap();
        assert_eq!(tcp.protocol(), PeerProtocol::Tcp);
        assert_eq!(tcp.to_string(), "tcp://127.0.0.1:29872");

        let udp = "udp://[::1]:29872".parse::<PeerAddress>().unwrap();
        assert_eq!(udp.protocol(), PeerProtocol::Udp);
        assert_eq!(udp.to_string(), "udp://[::1]:29872");

        let dynamic = "DYNAMIC://https://Example.com/Peers?token=AbC"
            .parse::<PeerAddress>()
            .unwrap();
        assert!(dynamic.is_dynamic());
        assert_eq!(dynamic.protocol(), PeerProtocol::Both);
        assert_eq!(
            dynamic.to_string(),
            "dynamic://https://Example.com/Peers?token=AbC"
        );
    }

    #[cfg(feature = "dynamic-http")]
    #[tokio::test]
    async fn dynamic_peer_address_http_skips_invalid_entries() {
        let body = "127.0.0.1:30001\ntcp://127.0.0.1:30002\nudp://[::1]:30003\nquic://127.0.0.1:30004\ndynamic://nested.example\n";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let address = spawn_http_server(response).await;
        let dynamic: PeerAddress = format!("dynamic://http://{address}/peers").parse().unwrap();

        let peers = dynamic.resolve_dynamic(&None).await.unwrap();
        assert_eq!(
            peers.iter().map(ToString::to_string).collect::<Vec<_>>(),
            vec![
                "127.0.0.1:30001",
                "tcp://127.0.0.1:30002",
                "udp://[::1]:30003",
            ]
        );
    }

    #[cfg(not(feature = "dynamic-http"))]
    #[tokio::test]
    async fn dns_only_build_rejects_dynamic_http_sources() {
        let mut config = Config {
            server_addr: vec!["dynamic://HTTPS://example.com/servers".parse().unwrap()],
            ..Default::default()
        };
        assert_eq!(config.check().unwrap_err().to_string(), http_get::DISABLED);

        config.server_addr = vec!["dynamic://servers.example.com".parse().unwrap()];
        config.ip = Some("10.26.0.2".parse().unwrap());
        let peer: PeerAddress = "dynamic://http://example.com/peers".parse().unwrap();
        config.peer_address = vec![peer.clone()];
        assert_eq!(config.check().unwrap_err().to_string(), http_get::DISABLED);
        assert_eq!(
            peer.resolve_dynamic(&None).await.unwrap_err().to_string(),
            http_get::DISABLED
        );
        config.peer_address = vec!["dynamic://peers.example.com".parse().unwrap()];
        assert!(config.check().is_ok());
    }

    #[test]
    fn peer_address_supports_domain_without_resolving() {
        // 域名只做 host:port 拆分，解析时不做 DNS
        let domain = "peer.example.com:29872".parse::<PeerAddress>().unwrap();
        assert_eq!(domain.protocol(), PeerProtocol::Both);
        assert_eq!(domain.to_string(), "peer.example.com:29872");

        let tcp = "tcp://peer.example.com:29873"
            .parse::<PeerAddress>()
            .unwrap();
        assert_eq!(tcp.to_string(), "tcp://peer.example.com:29873");
    }

    #[test]
    fn peer_address_rejects_invalid_values() {
        for value in [
            "quic://127.0.0.1:29872",
            "dynamic://",
            "127.0.0.1",
            "example.com",
            "127.0.0.1:0",
            "example.com:0",
        ] {
            assert!(
                value.parse::<PeerAddress>().is_err(),
                "{value} must be rejected"
            );
        }
    }

    #[test]
    fn punch_rule_parses_aliases_and_rejects_invalid_values() {
        let host = "10.26.0.2,ipv4-udp".parse::<PunchRule>().unwrap();
        assert_eq!(host.target().prefix_len(), 32);
        assert!(host.policies().is_match(PunchPolicy::IPv4Udp));
        assert_eq!(host.to_string(), "10.26.0.2,IPv4Udp");

        let cidr = "10.26.1.0/24,IPv4Tcp,ipv6_udp"
            .parse::<PunchRule>()
            .unwrap();
        assert!(cidr.policies().is_match(PunchPolicy::IPv4Tcp));
        assert!(cidr.policies().is_match(PunchPolicy::IPv6Udp));
        assert_eq!(cidr.to_string(), "10.26.1.0/24,IPv4Tcp,IPv6Udp");

        for value in ["10.26.0.2", "10.26.0.2,", "bad,IPv4Udp", "10.26.0.2,quic"] {
            assert!(value.parse::<PunchRule>().is_err(), "{value} must fail");
        }
    }

    #[test]
    fn punch_rules_merge_and_use_longest_prefix() {
        let mut config = Config {
            punch_model: vec![
                "10.26.0.0/16,IPv4Tcp".parse().unwrap(),
                "10.26.1.0/24,IPv4Udp".parse().unwrap(),
                "10.26.1.0/24,IPv6Tcp,IPv4Udp".parse().unwrap(),
            ],
            ..Default::default()
        };
        config.normalize().unwrap();
        assert_eq!(config.punch_model.len(), 2);

        let narrow = punch_model_for(&config.punch_model, &Ipv4Addr::new(10, 26, 1, 9));
        assert!(narrow.is_match(PunchPolicy::IPv4Udp));
        assert!(narrow.is_match(PunchPolicy::IPv6Tcp));
        assert!(!narrow.is_match(PunchPolicy::IPv4Tcp));

        let broad = punch_model_for(&config.punch_model, &Ipv4Addr::new(10, 26, 2, 9));
        assert!(broad.is_match(PunchPolicy::IPv4Tcp));
        assert!(!broad.is_match(PunchPolicy::IPv4Udp));

        let unmatched = punch_model_for(&config.punch_model, &Ipv4Addr::new(10, 27, 0, 1));
        for policy in PUNCH_POLICIES {
            assert!(unmatched.is_match(policy));
        }
    }

    #[test]
    fn turn_rule_parses_ip_and_cidr_and_uses_longest_prefix() {
        let host = "10.26.1.9,10.26.0.3".parse::<TurnRule>().unwrap();
        assert_eq!(host.target().prefix_len(), 32);
        assert_eq!(host.to_string(), "10.26.1.9,10.26.0.3");

        let broad = "10.26.0.0/16,10.26.0.2".parse::<TurnRule>().unwrap();
        let narrow = "10.26.1.0/24,10.26.0.4".parse::<TurnRule>().unwrap();
        let rules = vec![narrow, broad];
        assert_eq!(
            turn_ip_for(&rules, &Ipv4Addr::new(10, 26, 1, 8)),
            Some(Ipv4Addr::new(10, 26, 0, 4))
        );
        assert_eq!(
            turn_ip_for(&rules, &Ipv4Addr::new(10, 26, 2, 8)),
            Some(Ipv4Addr::new(10, 26, 0, 2))
        );
        assert_eq!(turn_ip_for(&rules, &Ipv4Addr::new(10, 27, 1, 8)), None);
    }

    #[test]
    fn turn_rule_rejects_invalid_values_and_conflicts() {
        for value in ["10.26.0.0/24", "bad,10.26.0.2", "10.26.0.1,bad"] {
            assert!(value.parse::<TurnRule>().is_err(), "{value} must fail");
        }

        let mut config = Config {
            turn: vec![
                "10.26.0.0/24,10.26.0.2".parse().unwrap(),
                "10.26.0.0/24,10.26.0.3".parse().unwrap(),
            ],
            ..Default::default()
        };
        assert!(config.normalize().is_err());

        config.turn = vec![
            "10.26.0.0/24,10.26.0.2".parse().unwrap(),
            "10.26.0.0/24,10.26.0.2".parse().unwrap(),
        ];
        config.normalize().unwrap();
        assert_eq!(config.turn.len(), 1);
    }

    #[test]
    fn configured_turn_ip_remains_punchable_inside_target_network() {
        let rules = vec!["10.26.0.0/16,10.26.0.2,10.26.0.3,strict".parse().unwrap()];
        assert!(!allow_punch(&rules, &Ipv4Addr::new(10, 26, 0, 9)));
        assert!(allow_punch(&rules, &Ipv4Addr::new(10, 26, 0, 2)));
        assert!(allow_punch(&rules, &Ipv4Addr::new(10, 26, 0, 3)));
        assert!(allow_punch(&rules, &Ipv4Addr::new(10, 27, 0, 9)));
    }

    #[test]
    fn turn_rule_supports_priority_list_and_strict_mode() {
        let rule: TurnRule = "10.26.1.5/24, 10.26.0.2, 10.26.0.3, 10.26.0.2, STRICT"
            .parse()
            .unwrap();
        assert_eq!(rule.target(), "10.26.1.0/24".parse().unwrap());
        assert_eq!(
            rule.turn_ips(),
            &[Ipv4Addr::new(10, 26, 0, 2), Ipv4Addr::new(10, 26, 0, 3)]
        );
        assert!(rule.is_strict());
        assert_eq!(rule.to_string(), "10.26.1.0/24,10.26.0.2,10.26.0.3,strict");

        let host_strict: TurnRule = "10.26.1.9,10.26.0.2,strict".parse().unwrap();
        assert_eq!(host_strict.to_string(), "10.26.1.9,10.26.0.2,strict");

        for bad in [
            "10.26.0.0/24,strict",
            "10.26.0.0/24,strict,10.26.0.2",
            "10.26.0.0/24,10.26.0.2,",
            "10.26.0.0/24,10.26.0.2,bad",
        ] {
            assert!(bad.parse::<TurnRule>().is_err(), "{bad} must fail");
        }

        let mut config = Config {
            turn: vec![
                "10.26.0.0/24,10.26.0.2".parse().unwrap(),
                "10.26.0.0/24,10.26.0.2,strict".parse().unwrap(),
            ],
            ..Default::default()
        };
        assert!(config.normalize().is_err());
    }

    #[test]
    fn client_relay_allow_rule_parses_and_matches_cidrs() {
        let single: ClientRelayAllowRule = "10.26.1.5/24".parse().unwrap();
        assert_eq!(single.to_string(), "10.26.1.0/24,0.0.0.0/0,both");
        assert!(single.matches(&Ipv4Addr::new(10, 26, 1, 9), &Ipv4Addr::new(10, 26, 9, 2)));
        assert!(single.matches(&Ipv4Addr::new(10, 26, 9, 2), &Ipv4Addr::new(10, 26, 1, 9)));
        assert!(!single.matches(&Ipv4Addr::new(10, 26, 2, 1), &Ipv4Addr::new(10, 26, 9, 2)));

        let uni: ClientRelayAllowRule = "10.26.1.0/24,10.26.2.8".parse().unwrap();
        assert_eq!(uni.to_string(), "10.26.1.0/24,10.26.2.8");
        assert!(uni.matches(&Ipv4Addr::new(10, 26, 1, 3), &Ipv4Addr::new(10, 26, 2, 8)));
        assert!(!uni.matches(&Ipv4Addr::new(10, 26, 2, 8), &Ipv4Addr::new(10, 26, 1, 3)));

        let bi: ClientRelayAllowRule = "10.26.1.0/24,*,both".parse().unwrap();
        assert_eq!(bi.to_string(), "10.26.1.0/24,0.0.0.0/0,both");
        assert!(bi.matches(&Ipv4Addr::new(10, 26, 9, 9), &Ipv4Addr::new(10, 26, 1, 4)));

        assert!(allows_client_relay_pair(
            &[],
            &Ipv4Addr::new(10, 26, 8, 8),
            &Ipv4Addr::new(10, 26, 9, 9),
        ));
        assert!(!allows_client_relay_pair(
            &[uni],
            &Ipv4Addr::new(10, 26, 2, 8),
            &Ipv4Addr::new(10, 26, 1, 3),
        ));

        for bad in [
            "",
            "bad",
            "10.26.1.0/24,both",
            "10.26.1.0/24,10.26.2.0/24,invalid",
            "10.26.1.0/24,10.26.2.0/24,both,extra",
        ] {
            assert!(
                bad.parse::<ClientRelayAllowRule>().is_err(),
                "{bad} must fail"
            );
        }
    }

    #[test]
    fn to_toml_string_emits_non_default_fields_and_identity() {
        let config = Config {
            network_code: "net".to_string(),
            device_id: "dev".to_string(),
            device_name: "node".to_string(),
            compress: true,
            mtu: Some(1380),
            server_addr: vec!["tcp://127.0.0.1:29872".parse().unwrap()],
            ..Config::default()
        };
        let text = config.to_toml_string();
        assert!(text.contains("network_code = \"net\""), "{text}");
        assert!(text.contains("device_id = \"dev\""), "{text}");
        assert!(text.contains("device_name = \"node\""), "{text}");
        assert!(
            text.contains("server = [\"tcp://127.0.0.1:29872\"]"),
            "{text}"
        );
        assert!(text.contains("compress = true"), "{text}");
        assert!(text.contains("mtu = 1380"), "{text}");
        // 默认值字段不输出
        assert!(!text.contains("rtx"), "{text}");
        assert!(!text.contains("no_punch"), "{text}");
        assert!(!text.contains("password"), "{text}");
        // 隧道 DNS 默认不输出
        assert!(!text.contains("dns_tunnel"), "{text}");
        assert!(!text.contains("dns ="), "{text}");
        // 输出本身是合法 TOML
        assert!(toml::from_str::<toml::Table>(&text).is_ok(), "{text}");
    }

    #[test]
    fn to_toml_string_emits_dns_without_a_separate_switch() {
        let config = Config {
            network_code: "net".to_string(),
            device_id: "dev".to_string(),
            dns: vec![
                Ipv4Addr::new(10, 26, 0, 3),
                Ipv4Addr::new(223, 5, 5, 5),
            ],
            ..Config::default()
        };
        let text = config.to_toml_string();
        assert!(!text.contains("dns_tunnel"), "{text}");
        assert!(
            text.contains("dns = [\"10.26.0.3\", \"223.5.5.5\"]"),
            "{text}"
        );
        assert!(toml::from_str::<toml::Table>(&text).is_ok(), "{text}");
    }

    #[test]
    fn tunnel_dns_defaults_to_system_dns() {
        let config = Config::default();
        assert!(config.dns.is_empty());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LanMode {
    Direct,
    Smart,
    Lan,
    Full,
    Tunnel,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct LanPolicy {
    pub src: Ipv4Net,
    pub mode: LanMode,
    pub gateway: Option<Ipv4Addr>,
}
pub fn validate_lan_policies(rows: &[String], ip: Option<VirtualIp>) -> anyhow::Result<()> {
    parse_lan_policies(rows, ip).map(|_| ())
}
pub(crate) fn parse_lan_policies(
    rows: &[String],
    ip: Option<VirtualIp>,
) -> anyhow::Result<Vec<LanPolicy>> {
    let mut seen = HashSet::new();
    let mut rules = Vec::new();
    for row in rows {
        let mut fields = row.split_whitespace();
        let sources = fields.next().unwrap_or_default();
        let mode = match fields.next() {
            Some("direct") => LanMode::Direct,
            Some("smart") => LanMode::Smart,
            Some("lan") => LanMode::Lan,
            Some("full") => LanMode::Full,
            Some("tunnel") => LanMode::Tunnel,
            _ => bail!("lan_policies 策略应为 direct、smart、lan、full 或 tunnel: {row}"),
        };
        let gateway = fields.next().map(str::parse::<Ipv4Addr>).transpose()?;
        if fields.next().is_some() || (mode != LanMode::Direct && gateway.is_none()) {
            bail!("lan_policies 格式: 源地址 策略 远端网关: {row}")
        }
        if let Some(g) = gateway {
            if g.is_unspecified()
                || g.is_multicast()
                || g.is_loopback()
                || g.is_broadcast()
                || ip.is_some_and(|i| {
                    !i.network().contains(&g)
                        || i.ip() == g
                        || g == i.network().network()
                        || g == i.network().broadcast()
                })
            {
                bail!("lan_policies 网关必须为 VNT 网段中的其他节点: {g}")
            }
        }
        for item in sources.split(',') {
            let nets = if let Some((first, last)) = item.split_once('-') {
                let first = u32::from(first.parse::<Ipv4Addr>()?);
                let last = u32::from(last.parse::<Ipv4Addr>()?);
                if first > last {
                    bail!("lan_policies 地址范围起点大于终点: {item}")
                }
                // Inclusive user range, half-open u64 intervals (including 255.255.255.255).
                crate::nat::cidr_set::intervals_to_cidrs(&[(u64::from(first), u64::from(last) + 1)])
            } else if item.contains('/') {
                vec![item.parse::<Ipv4Net>()?.trunc()]
            } else {
                vec![Ipv4Net::new_assert(item.parse()?, 32)]
            };
            for src in nets {
                if src.prefix_len() == 0 || !seen.insert(src) {
                    bail!("lan_policies 源网段重复或为 /0: {src}")
                }
                rules.push(LanPolicy { src, mode, gateway });
            }
        }
    }
    rules.sort_by_key(|r| std::cmp::Reverse(r.src.prefix_len()));
    Ok(rules)
}
