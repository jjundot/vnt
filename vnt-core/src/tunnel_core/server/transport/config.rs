use crate::context::SharedNetworkAddr;
use crate::protocol::client_message::SharedNodeIdentity;
use crate::protocol::control_message::{RegRequestMsg, RegistrationMode};
use crate::tls::verifier::CertValidationMode;
use crate::utils::http_get;
use anyhow::bail;
use rand::seq::SliceRandom;
use rustp2p_core::socket::LocalInterface;
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

pub const DEFAULT_WS_HOST: &str = "speedtest.cn";

#[derive(Debug, Clone)]
pub(crate) struct ConnectRegConfig {
    pub server_addr: ProtocolAddress,
    pub ws_host: Option<String>,
    pub cert_mode: CertValidationMode,
    pub network_code: String,
    pub device_id: String,
    pub identity: SharedNodeIdentity,
    pub ip: SharedNetworkAddr,
    pub key_sign: Option<String>,
    pub ip_variable: bool,
    pub allow_ikev2: bool,
    pub allow_wireguard: bool,
    pub no_punch: bool,
    pub default_interface: Option<LocalInterface>,
    pub managed: Option<crate::context::config::ManagedRegistration>,
    pub client_instance_id: Arc<Vec<u8>>,
}
#[derive(Debug, Clone)]
pub(crate) struct ConnectConfig {
    pub protocol_type: ProtocolType,
    pub server_addr: SocketAddr,
    pub server_domain: String,
    #[cfg_attr(not(feature = "wss"), allow(dead_code))]
    pub ws_host: Option<String>,
    #[cfg_attr(not(feature = "wss"), allow(dead_code))]
    pub ws_path: Option<String>,
    pub cert_mode: CertValidationMode,
    pub default_interface: Option<LocalInterface>,
}
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum ProtocolType {
    Quic,
    #[default]
    TlsTcp,
    Ws,
    Wss,
    Dynamic,
}

impl ProtocolType {
    pub(crate) fn disabled_protocol(self) -> Option<&'static str> {
        match self {
            #[cfg(not(feature = "quic"))]
            Self::Quic => Some("QUIC"),
            #[cfg(not(feature = "wss"))]
            Self::Ws => Some("WS"),
            #[cfg(not(feature = "wss"))]
            Self::Wss => Some("WSS"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ProtocolAddress {
    pub protocol_type: ProtocolType,
    pub address: String,
}
impl Default for ProtocolAddress {
    fn default() -> Self {
        Self {
            protocol_type: ProtocolType::default(),
            address: "127.0.0.1:29872".to_string(),
        }
    }
}
impl FromStr for ProtocolAddress {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (protocol_type, server_addr) = parse_server(s)?;
        Ok(Self {
            protocol_type,
            address: server_addr,
        })
    }
}
impl fmt::Display for ProtocolAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = match self.protocol_type {
            ProtocolType::Quic => "quic://",
            ProtocolType::TlsTcp => "tcp://",
            ProtocolType::Ws => "ws://",
            ProtocolType::Wss => "wss://",
            ProtocolType::Dynamic => "dynamic://",
        };
        write!(f, "{}{}", prefix, self.address)
    }
}
pub fn parse_server(val: &str) -> Result<(ProtocolType, String), String> {
    let trimmed = val.trim();
    let lower = trimmed.to_lowercase();
    // 前缀匹配不区分大小写；返回的地址保留原始大小写，
    // 因为 dynamic://http(s):// 及 ws(s):// 的 URL 路径/查询串是区分大小写的
    if lower.starts_with("quic://") {
        return Ok((ProtocolType::Quic, trimmed[7..].to_string()));
    }
    if lower.starts_with("tcp://") {
        return Ok((ProtocolType::TlsTcp, trimmed[6..].to_string()));
    }
    if lower.starts_with("ws://") {
        return Ok((ProtocolType::Ws, trimmed[5..].to_string()));
    }
    if lower.starts_with("wss://") {
        return Ok((ProtocolType::Wss, trimmed[6..].to_string()));
    }
    if lower.starts_with("dynamic://") {
        return Ok((ProtocolType::Dynamic, trimmed[10..].to_string()));
    }
    if trimmed.contains("://") {
        return Err(format!("Unknown protocol in server address: {}", val));
    }
    Ok((ProtocolType::TlsTcp, trimmed.to_string()))
}
impl ConnectRegConfig {
    pub fn reg_msg_request(
        &self,
        server_id: u32,
        registration_mode: RegistrationMode,
    ) -> RegRequestMsg {
        let identity = self.identity.get();
        RegRequestMsg {
            network_code: self.network_code.to_string(),
            device_id: self.device_id.to_string(),
            ip: self.ip.get().map(|network| network.ip),
            name: identity.name,
            version: env!("CARGO_PKG_VERSION").to_string(),
            key_sign: self.key_sign.clone(),
            ip_variable: self.ip_variable,
            server_id,
            registration_mode,
            advertised_subnets: identity.advertised_subnets,
            allow_ikev2: self.allow_ikev2,
            allow_wireguard: self.allow_wireguard,
            no_punch: self.no_punch,
            subscription: self
                .managed
                .as_ref()
                .map(|managed| managed.create_registration(&self.network_code, &self.device_id)),
            client_instance_id: self.client_instance_id.as_ref().clone(),
        }
    }
    /// 解析出全部候选服务器地址：动态地址（DNS TXT 记录或 http(s) 接口返回的
    /// 地址列表）与静态地址解析出的每个 IP 对应一个 ConnectConfig，
    /// 调用方逐个尝试连接直到成功。
    pub async fn to_connect_config(&self) -> anyhow::Result<Vec<ConnectConfig>> {
        let server_domains: Vec<(ProtocolType, String)> = match self.server_addr.protocol_type {
            ProtocolType::Dynamic => {
                // 动态发现：默认用 DNS TXT 记录；也支持填入 http(s) 接口，
                // 如 dynamic://https://example.com/servers，响应为换行分隔的
                // 服务器地址列表（每行同样支持 tcp:// quic:// wss:// 前缀）
                let address = &self.server_addr.address;
                let entries: Vec<String> = if http_get::is_http_url(address) {
                    // HTTP(S) 接口：按返回顺序连接，服务端可自行控制优先级
                    let body = http_get::http_get_text_on_interface(address, self.default_interface.as_ref()).await?;
                    body.lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .map(str::to_string)
                        .collect()
                } else {
                    // DNS TXT 记录的顺序无意义，随机化以分散负载
                    let mut txt = crate::utils::dns_query::dns_query_txt(
                        address,
                        vec![],
                        &self.default_interface,
                    )
                    .await?;
                    txt.shuffle(&mut rand::rng());
                    txt
                };
                entries
                    .into_iter()
                    .map(|x| {
                        let (protocol_type, domain) = parse_dynamic_txt(&x);
                        (protocol_type, domain.to_owned())
                    })
                    .collect()
            }
            v => vec![(v, self.server_addr.address.to_string())],
        };

        let mut connect_configs = Vec::new();
        for (protocol_type, server_domain) in server_domains {
            if let Some(protocol) = protocol_type.disabled_protocol() {
                log::debug!(
                    "skipping {protocol} server {server_domain}: {protocol} is disabled in this build"
                );
                continue;
            }
            let (authority, ws_host, ws_path) =
                if matches!(protocol_type, ProtocolType::Ws | ProtocolType::Wss) {
                    let (authority, url_host, path) = split_ws_authority_host_path(&server_domain);
                    let configured_host = self
                        .ws_host
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned);
                    let effective_host = url_host.or(configured_host).or_else(|| {
                        (protocol_type == ProtocolType::Ws).then(|| DEFAULT_WS_HOST.to_string())
                    });
                    (authority, effective_host, path)
                } else {
                    (server_domain.as_str(), None, None)
                };
            // DNS 只负责解析 IP，端口由调用方从地址中解析后自行拼装
            let (host, port) = match crate::utils::addr::split_host_port(authority) {
                Ok(v) => v,
                Err(error) => {
                    log::warn!("invalid server address {server_domain:?}: {error:#}");
                    continue;
                }
            };
            let addrs = match crate::utils::dns_query::dns_query_all(
                host,
                &vec![],
                &self.default_interface,
            )
            .await
            {
                Ok(addrs) => addrs,
                Err(error) => {
                    log::warn!("DNS query failed for {host:?}: {error:#}");
                    continue;
                }
            };
            connect_configs.extend(addrs.into_iter().map(|ip| ConnectConfig {
                protocol_type,
                server_addr: SocketAddr::new(ip, port),
                server_domain: host.to_owned(),
                ws_host: ws_host.clone(),
                ws_path: ws_path.clone(),
                cert_mode: self.cert_mode.clone(),
                default_interface: self.default_interface.clone(),
            }));
        }
        if connect_configs.is_empty() {
            bail!(
                "no server address resolved for {}",
                self.server_addr.address
            );
        }
        Ok(connect_configs)
    }
}
/// 解析动态 DNS TXT 记录或 HTTP 列表中的协议前缀。
/// 协议前缀按不区分大小写匹配，地址及路径部分保留原始大小写。
fn parse_dynamic_txt(txt: &str) -> (ProtocolType, &str) {
    let lower = txt.to_ascii_lowercase();
    if lower.starts_with("udp://") {
        (ProtocolType::Quic, &txt[6..])
    } else if lower.starts_with("quic://") {
        (ProtocolType::Quic, &txt[7..])
    } else if lower.starts_with("tcp://") {
        (ProtocolType::TlsTcp, &txt[6..])
    } else if lower.starts_with("ws://") {
        (ProtocolType::Ws, &txt[5..])
    } else if lower.starts_with("wss://") {
        (ProtocolType::Wss, &txt[6..])
    } else {
        (ProtocolType::TlsTcp, txt)
    }
}
fn split_ws_authority_host_path(input: &str) -> (&str, Option<String>, Option<String>) {
    let (before_query, query) = match input.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (input, None),
    };
    let (authority, path) = match before_query.find('/') {
        Some(pos) => (&before_query[..pos], Some(before_query[pos..].to_owned())),
        None => (before_query, None),
    };
    let ws_host = query.and_then(|q| {
        q.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            (k.eq_ignore_ascii_case("host") && !v.trim().is_empty())
                .then(|| v.trim().to_owned())
        })
    });
    (authority, ws_host, path)
}

impl ConnectConfig {
    pub(crate) fn data_transport(&self) -> crate::context::config::P2pTransport {
        crate::context::config::P2pTransport::from_endpoint(
            self.protocol_type != ProtocolType::Quic, self.server_addr,
        )
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }
    pub fn server_name(&self) -> &String {
        &self.server_domain
    }
    #[cfg(feature = "wss")]
    pub fn ws_host(&self) -> Option<&str> {
        self.ws_host.as_deref()
    }
    #[cfg(feature = "wss")]
    pub fn ws_path(&self) -> Option<&str> {
        self.ws_path.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn registration_request_reads_latest_shared_ip_and_identity() {
        let initial_ip = Ipv4Addr::new(10, 26, 0, 2);
        let updated_ip = Ipv4Addr::new(10, 26, 0, 9);
        let shared_ip = SharedNetworkAddr::default();
        shared_ip.set(crate::context::NetworkAddr {
            ip: initial_ip,
            gateway: None,
            prefix_len: 24,
            broadcast: Ipv4Addr::new(10, 26, 0, 255),
        });
        let shared_identity =
            SharedNodeIdentity::new(crate::protocol::client_message::NodeIdentityTemplate {
                name: "device".to_string(),
                version: "test".to_string(),
                network_code: "test".to_string(),
                advertised_subnets: Vec::new(),
            });
        let config = ConnectRegConfig {
            server_addr: ProtocolAddress::default(),
            ws_host: None,
            cert_mode: CertValidationMode::default(),
            network_code: "test".to_string(),
            device_id: "device".to_string(),
            identity: shared_identity.clone(),
            ip: shared_ip.clone(),
            key_sign: None,
            ip_variable: true,
            allow_ikev2: false,
            allow_wireguard: false,
            no_punch: false,
            default_interface: None,
            managed: None,
            client_instance_id: Arc::new(vec![1; 32]),
        };

        assert_eq!(
            config.reg_msg_request(0, RegistrationMode::Normal).ip,
            Some(initial_ip)
        );
        shared_ip.set(crate::context::NetworkAddr {
            ip: updated_ip,
            gateway: None,
            prefix_len: 24,
            broadcast: Ipv4Addr::new(10, 26, 0, 255),
        });
        shared_identity.set(crate::protocol::client_message::NodeIdentityTemplate {
            name: "renamed".to_string(),
            version: "test".to_string(),
            network_code: "test".to_string(),
            advertised_subnets: Vec::new(),
        });
        let request = config.reg_msg_request(0, RegistrationMode::Normal);
        assert_eq!(request.ip, Some(updated_ip));
        assert_eq!(request.name, "renamed");
    }

    /// 动态 DNS TXT 记录中的 wss:// 必须映射为 Wss，
    /// 其余前缀维持原有映射不变
    #[test]
    fn test_parse_dynamic_txt() {
        assert_eq!(
            parse_dynamic_txt("wss://example.com:443"),
            (ProtocolType::Wss, "example.com:443")
        );
        assert_eq!(
            parse_dynamic_txt("quic://example.com:29872"),
            (ProtocolType::Quic, "example.com:29872")
        );
        assert_eq!(
            parse_dynamic_txt("udp://example.com:29872"),
            (ProtocolType::Quic, "example.com:29872")
        );
        assert_eq!(
            parse_dynamic_txt("tcp://example.com:29872"),
            (ProtocolType::TlsTcp, "example.com:29872")
        );
        assert_eq!(
            parse_dynamic_txt("ws://example.com:80"),
            (ProtocolType::Ws, "example.com:80")
        );
        assert_eq!(
            parse_dynamic_txt("WS://example.com:80/speed/doAnalsLoad.do"),
            (ProtocolType::Ws, "example.com:80/speed/doAnalsLoad.do")
        );
        assert_eq!(
            parse_dynamic_txt("example.com:29872"),
            (ProtocolType::TlsTcp, "example.com:29872")
        );
    }

    /// 协议前缀不区分大小写，但 dynamic://http(s):// 的 URL 地址必须保留
    /// 原始大小写（路径/查询串区分大小写）
    #[test]
    fn test_parse_server_preserves_url_case() {
        assert_eq!(
            parse_server("dynamic://HTTPS://Example.com/API/GetServers?token=AbC"),
            Ok((
                ProtocolType::Dynamic,
                "HTTPS://Example.com/API/GetServers?token=AbC".to_string()
            ))
        );
        assert_eq!(
            parse_server("DYNAMIC://http://127.0.0.1:8080/servers"),
            Ok((
                ProtocolType::Dynamic,
                "http://127.0.0.1:8080/servers".to_string()
            ))
        );
        assert_eq!(
            parse_server("TCP://Example.com:29872"),
            Ok((ProtocolType::TlsTcp, "Example.com:29872".to_string()))
        );
        assert_eq!(
            parse_server("WS://Example.com:29872/speed/doAnalsLoad.do"),
            Ok((
                ProtocolType::Ws,
                "Example.com:29872/speed/doAnalsLoad.do".to_string()
            ))
        );
        assert_eq!(
            ProtocolAddress::from_str("ws://127.0.0.1:29872")
                .unwrap()
                .to_string(),
            "ws://127.0.0.1:29872"
        );
        assert_eq!(
            split_ws_authority_host_path("1.2.3.4:50069"),
            ("1.2.3.4:50069", None, None)
        );
        assert_eq!(
            split_ws_authority_host_path("1.2.3.4:50069/custom?host=alt.example.com"),
            (
                "1.2.3.4:50069",
                Some("alt.example.com".to_string()),
                Some("/custom".to_string())
            )
        );
        assert_eq!(
            split_ws_authority_host_path("[2001:db8::1]:50069?host=alt.example.com"),
            (
                "[2001:db8::1]:50069",
                Some("alt.example.com".to_string()),
                None
            )
        );
    }
}
