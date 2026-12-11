use anyhow::anyhow;
use dns_parser::{Builder, Packet, QueryClass, QueryType, RData, ResponseCode};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;
use tokio::net::UdpSocket;

use rustp2p_core::socket::LocalInterface;

pub(crate) async fn resolve_transport_address(
    address: &str,
    interface: &Option<LocalInterface>,
) -> anyhow::Result<Vec<SocketAddr>> {
    let (host, port) = super::addr::split_host_port(address)?;
    Ok(dns_query_all(host, &vec![], interface)
        .await?
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

pub async fn dns_query_txt(
    domain: &str,
    mut name_servers: Vec<String>,
    default_interface: &Option<LocalInterface>,
) -> io::Result<Vec<String>> {
    let mut err: Option<io::Error> = None;
    if name_servers.is_empty() {
        name_servers.push("223.5.5.5:53".into());
        name_servers.push("114.114.114.114:53".into());
    }
    for name_server in name_servers {
        match txt_dns(domain, name_server, default_interface).await {
            Ok(addr) => {
                if !addr.is_empty() {
                    return Ok(addr);
                }
            }
            Err(e) => {
                err.replace(e);
            }
        }
        continue;
    }
    if let Some(e) = err {
        Err(e)
    } else {
        Err(io::Error::other(format!("DNS query failed {domain:?}")))
    }
}
pub async fn dns_query_all(
    domain: &str,
    name_servers: &Vec<String>,
    default_interface: &Option<LocalInterface>,
) -> anyhow::Result<Vec<IpAddr>> {
    #[cfg(any(target_os = "linux", windows))]
    let protected_name_servers;
    #[cfg(any(target_os = "linux", windows))]
    let name_servers = if let Some(interface) = default_interface
        && needs_protected_resolution(interface)
        && name_servers.is_empty()
        && domain.parse::<IpAddr>().is_err()
    {
        let hosts = hosts_addresses(&system_hosts(), domain);
        if !hosts.is_empty() {
            return Ok(hosts);
        }
        #[cfg(target_os = "linux")]
        {
            protected_name_servers = transport_name_servers()?;
        }
        #[cfg(windows)]
        {
            protected_name_servers =
                crate::system_subnet_routes::windows_default::name_servers(interface)?;
        }
        &protected_name_servers
    } else {
        name_servers
    };

    match IpAddr::from_str(domain) {
        Ok(addr) => Ok(vec![addr]),
        Err(_) => {
            if name_servers.is_empty() {
                let addrs: Vec<IpAddr> = tokio::net::lookup_host((domain, 0))
                    .await
                    .map_err(|e| io::Error::other(format!("DNS query failed: {domain:?},{e:?}")))?
                    .map(|addr| addr.ip())
                    .collect();
                return Ok(addrs);
            }

            let mut err: Option<io::Error> = None;
            for name_server in name_servers {
                let th1 = {
                    let host = domain.to_string();
                    let name_server = name_server.clone();
                    let default_interface = default_interface.clone();
                    tokio::spawn(a_dns(host, name_server, default_interface.clone()))
                };
                let th2 = {
                    let host = domain.to_string();
                    let name_server = name_server.clone();
                    let default_interface = default_interface.clone();
                    tokio::spawn(aaaa_dns(host, name_server, default_interface.clone()))
                };
                let mut addr = Vec::new();
                match th1.await? {
                    Ok(rs) => {
                        for ip in rs {
                            addr.push(IpAddr::V4(ip));
                        }
                    }
                    Err(e) => {
                        err.replace(e);
                    }
                }
                match th2.await? {
                    Ok(rs) => {
                        for ip in rs {
                            addr.push(IpAddr::V6(ip));
                        }
                    }
                    Err(e) => {
                        if addr.is_empty() {
                            err.replace(e);
                            continue;
                        }
                    }
                }
                if addr.is_empty() {
                    continue;
                }
                return Ok(addr);
            }
            if let Some(e) = err {
                Err(e.into())
            } else {
                Err(anyhow!("DNS query failed {domain:?}"))
            }
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
fn needs_protected_resolution(interface: &LocalInterface) -> bool {
    interface
        .default_route_active
        .as_ref()
        .is_some_and(|active| active.load(std::sync::atomic::Ordering::Acquire))
}

#[cfg(target_os = "linux")]
fn system_hosts() -> String {
    std::fs::read_to_string("/etc/hosts").unwrap_or_default()
}

#[cfg(windows)]
fn system_hosts() -> String {
    std::env::var_os("SystemRoot")
        .and_then(|root| {
            std::fs::read_to_string(std::path::Path::new(&root).join("System32/drivers/etc/hosts"))
                .ok()
        })
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn transport_name_servers() -> io::Result<Vec<String>> {
    // Prefer the physical upstream DNS snapshotted before VNT installed tunnel DNS
    // so bootstrap/reconnect queries never loop back into the tunnel.
    if let Some(snapshot) = crate::tun::dns::physical_dns_snapshot()
        && !snapshot.is_empty()
    {
        return Ok(snapshot);
    }
    // The local systemd-resolved stub opens its own sockets without our mark.
    // Prefer its upstream resolver list when resolv.conf points at that stub.
    let config = std::fs::read_to_string("/etc/resolv.conf")?;
    let mut servers = nameservers(&config);
    if servers.iter().any(|address| address.is_loopback())
        && let Ok(upstream) = std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
    {
        let upstream = nameservers(&upstream);
        if !upstream.is_empty() {
            servers = upstream;
        }
    }
    if servers.is_empty() {
        return Err(io::Error::other("no DNS servers for the VNT transport"));
    }
    Ok(servers
        .into_iter()
        .map(|address| SocketAddr::from((address, 53)).to_string())
        .collect())
}

#[cfg(target_os = "linux")]
fn nameservers(config: &str) -> Vec<IpAddr> {
    config
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == "nameserver").then_some(())?;
            fields.next()?.parse().ok()
        })
        .collect()
}

#[cfg(any(target_os = "linux", windows))]
fn hosts_addresses(config: &str, name: &str) -> Vec<IpAddr> {
    let name = name.trim_end_matches('.');
    config
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('#').next()?.split_whitespace();
            let address = fields.next()?.parse().ok()?;
            fields
                .any(|alias| alias.eq_ignore_ascii_case(name))
                .then_some(address)
        })
        .collect()
}

/// 校验域名格式：label 非空且不超过 63 字节，全长不超过 253 字节。
/// dns-parser 的 add_question 对非法 label 直接 assert panic，
/// 必须在调用前拦截
fn is_valid_domain(domain: &str) -> bool {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    !domain.is_empty()
        && domain.len() <= 253
        && domain
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
}

async fn query<'a>(
    udp: &UdpSocket,
    domain: &str,
    name_server: SocketAddr,
    record_type: QueryType,
    buf: &'a mut [u8],
) -> io::Result<Packet<'a>> {
    if !is_valid_domain(domain) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid domain {domain:?}"),
        ));
    }
    let query_id = rand::random();
    let mut builder = Builder::new_query(query_id, true);
    builder.add_question(domain, false, record_type, QueryClass::IN);
    // 非法域名（如 label 超长）build 会失败，不能 unwrap panic
    let packet = builder.build().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid domain {domain:?}: {e:?}"),
        )
    })?;

    udp.connect(name_server).await?;
    let mut count = 0;
    let len = loop {
        udp.send(&packet).await?;

        match tokio::time::timeout(Duration::from_secs(3), udp.recv(buf)).await {
            Ok(len) => {
                break len?;
            }
            Err(_) => {
                count += 1;
                if count < 3 {
                    continue;
                }
                Err(io::Error::other(format!("DNS {name_server:?} recv error ")))?
            }
        };
    };

    let pkt = Packet::parse(&buf[..len]).map_err(|e| {
        io::Error::other(format!(
            "domain {domain:?} DNS {name_server:?} data error: {e}"
        ))
    })?;
    if pkt.header.id != query_id || pkt.header.query {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched DNS response",
        ));
    }
    if pkt.header.response_code != ResponseCode::NoError {
        return Err(io::Error::other(format!(
            "response_code {} DNS {:?} domain {:?}",
            pkt.header.response_code, name_server, domain
        )));
    }
    if pkt.answers.is_empty() {
        return Err(io::Error::other(format!(
            "No records received DNS {name_server:?} domain {domain:?}"
        )));
    }

    Ok(pkt)
}

pub async fn txt_dns(
    domain: &str,
    name_server: String,
    default_interface: &Option<LocalInterface>,
) -> io::Result<Vec<String>> {
    let name_server: SocketAddr = name_server
        .parse()
        .map_err(|e| io::Error::other(format!("dns {name_server} is error :{e:?}")))?;
    let udp = bind_udp(name_server, default_interface)?;
    let mut buf = vec![0u8; 65536];
    let message = query(&udp, domain, name_server, QueryType::TXT, &mut buf).await?;
    let mut rs = Vec::new();
    for record in message.answers {
        if let RData::TXT(txt) = record.data {
            for x in txt.iter() {
                let txt = std::str::from_utf8(x)
                    .map_err(|_| io::Error::other("record type txt is not string"))?;
                rs.push(txt.to_string());
            }
        }
    }
    Ok(rs)
}

fn bind_udp(
    name_server: SocketAddr,
    default_interface: &Option<LocalInterface>,
) -> io::Result<UdpSocket> {
    let addr: SocketAddr = if name_server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0; 8], 0))
    };
    crate::utils::socket::bind_udp_for_peer(addr, name_server, default_interface.as_ref())
}

pub async fn a_dns(
    domain: String,
    name_server: String,
    default_interface: Option<LocalInterface>,
) -> io::Result<Vec<Ipv4Addr>> {
    let name_server: SocketAddr = name_server
        .parse()
        .map_err(|e| io::Error::other(format!("dns {name_server} is error :{e:?}")))?;
    let udp = bind_udp(name_server, &default_interface)?;
    let mut buf = vec![0u8; 65536];
    let message = query(&udp, &domain, name_server, QueryType::A, &mut buf).await?;
    let mut rs = Vec::new();
    for record in message.answers {
        if let RData::A(a) = record.data {
            rs.push(a.0);
        }
    }
    Ok(rs)
}

pub async fn aaaa_dns(
    domain: String,
    name_server: String,
    default_interface: Option<LocalInterface>,
) -> io::Result<Vec<Ipv6Addr>> {
    let name_server: SocketAddr = name_server
        .parse()
        .map_err(|e| io::Error::other(format!("dns {name_server} is error :{e:?}")))?;
    let udp = bind_udp(name_server, &default_interface)?;
    let mut buf = vec![0u8; 65536];
    let message = query(&udp, &domain, name_server, QueryType::AAAA, &mut buf).await?;
    let mut rs = Vec::new();
    for record in message.answers {
        if let RData::AAAA(a) = record.data {
            rs.push(a.0);
        }
    }
    Ok(rs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 非法域名（label 超过 63 字节）必须返回错误而不是 panic
    #[tokio::test]
    async fn test_query_invalid_domain_no_panic() {
        let udp = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let mut buf = vec![0u8; 512];
        let bad_domain = format!("{}.com", "a".repeat(64));
        let rs = query(
            &udp,
            &bad_domain,
            "127.0.0.1:53".parse().unwrap(),
            QueryType::A,
            &mut buf,
        )
        .await;
        let err = rs.expect_err("invalid domain must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn protected_resolution_keeps_static_hosts_aliases() {
        let config = "192.0.2.4 first alias # ignored\n2001:db8::4 Alias\n";
        let addresses = hosts_addresses(config, "ALIAS.");
        assert_eq!(
            addresses,
            [
                "192.0.2.4".parse::<IpAddr>().unwrap(),
                "2001:db8::4".parse().unwrap(),
            ]
        );
        assert!(hosts_addresses(config, "ignored").is_empty());
    }

    #[test]
    fn test_is_valid_domain() {
        assert!(is_valid_domain("example.com"));
        assert!(is_valid_domain("a-b_1.example.com"));
        assert!(is_valid_domain("example.com.")); // FQDN 尾点合法
        assert!(is_valid_domain(&format!("{}.com", "a".repeat(63))));

        assert!(!is_valid_domain(""));
        assert!(!is_valid_domain(&format!("{}.com", "a".repeat(64))));
        assert!(!is_valid_domain("a..b"));
        assert!(!is_valid_domain(&"a".repeat(254)));
    }
}
