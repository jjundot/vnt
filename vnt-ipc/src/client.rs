use crate::message::ipc_request::IpcCmd;
use crate::message::ipc_response::ResponsePayload;
use crate::message::{
    AppInfo, ClientInfoList, ClientIpList, ClientRouteList, IpcRequest, IpcResponse, RouteStatus,
};
use crate::{DEFAULT_PORT, get_port_file_path};
use anyhow::Context;
use cli_table::{Cell, Style, Table, print_stdout};
use console::style;
use futures::{SinkExt, StreamExt};
use prost::Message;
use std::fs;
use std::net::Ipv4Addr;
use std::time::Duration;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};
use tokio::net::TcpStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

pub async fn run_client(cmd: IpcCmd, port: Option<u16>) -> anyhow::Result<()> {
    let stop_requested = matches!(cmd, IpcCmd::Stop(_));
    let payload = request(cmd, port).await?;
    if stop_requested != matches!(payload, ResponsePayload::Stop(_)) {
        anyhow::bail!("Unexpected response to the control command");
    }
    match payload {
        ResponsePayload::AppInfo(info) => {
            print_app_info(info);
        }
        ResponsePayload::ClientIps(list) => print_client_ip_list(list)?,
        ResponsePayload::ClientList(list) => {
            print_client_list(list)?;
        }
        ResponsePayload::AllRoute(route_list) => {
            print_route_list(route_list)?;
        }
        ResponsePayload::Stop(result) if result.accepted => {
            println!("Stop requested.");
        }
        ResponsePayload::Stop(_) => {
            anyhow::bail!("Stop denied: the instance has no stop token or the token is invalid");
        }
        ResponsePayload::RouteStatus(status) => {
            print_route_status(status);
        }
        ResponsePayload::Reload(result) => {
            if result.ok {
                let badge = match result.mode.as_str() {
                    "no_change" => style("[NO CHANGE]").dim().to_string(),
                    "hot_reloaded" => style("[HOT RELOAD]").green().bright().bold().to_string(),
                    "device_restarted" => {
                        style("[DEVICE RESTART]").yellow().bright().bold().to_string()
                    }
                    "instance_rebuilt" => style("[RECONNECT]").yellow().bright().bold().to_string(),
                    other => style(format!("[{other}]")).cyan().to_string(),
                };
                println!("{badge} {}", result.message);
                if result.mode != "no_change" {
                    println!("  当前生效入站路由数: {}", result.route_count);
                }
            } else {
                anyhow::bail!("重载失败: {}", result.message);
            }
        }
    }
    Ok(())
}

pub async fn run_app_info(port: Option<u16>) -> anyhow::Result<()> {
    let cmd = IpcCmd::AppInfo(Default::default());
    let ResponsePayload::AppInfo(info) = request(cmd, port).await? else {
        anyhow::bail!("Unexpected response to the info command");
    };
    print_app_info(info);
    Ok(())
}

async fn request(cmd: IpcCmd, port: Option<u16>) -> anyhow::Result<ResponsePayload> {
    let path = get_port_file_path();
    let port = if let Some(port) = port {
        port
    } else {
        match fs::read_to_string(&path) {
            Ok(port_string) => port_string.trim().parse().context("parse port error")?,
            Err(_) => DEFAULT_PORT,
        }
    };

    let addr = format!("127.0.0.1:{}", port);

    let stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&addr))
        .await
        .context("Connection timed out")??;

    let mut framed = Framed::new(stream, LengthDelimitedCodec::new());

    let timeout = match cmd {
        IpcCmd::Reload(_) => Duration::from_secs(65),
        IpcCmd::GeoipUpdate(_) | IpcCmd::RouteControl(_) => Duration::from_secs(30),
        _ => Duration::from_secs(5),
    };

    framed
        .send(prost::bytes::Bytes::from(
            IpcRequest { ipc_cmd: Some(cmd) }.encode_to_vec(),
        ))
        .await?;
    // 读响应加超时：GeoIP 更新/路由清理可能需要更长时间，普通命令 5s，控制命令 30s
    let response = tokio::time::timeout(timeout, framed.next())
        .await
        .context("Response timed out")?
        .context("Unexpected end of stream")??;
    let response = IpcResponse::decode(response).context("decode response error")?;
    response
        .response_payload
        .context("response payload is empty")
}

fn key_style(s: &str) -> console::StyledObject<&str> {
    style(s).cyan().bright().bold()
}
pub fn print_app_info(info: AppInfo) {
    println!(
        "\n{}",
        style("--- Application Information ---").italic().dim()
    );

    for server_info in info.server_info {
        let status_colored = if server_info.connected {
            if let Some(rtt) = server_info.server_rtt {
                style(format!("Online {rtt}ms"))
                    .green()
                    .bright()
                    .to_string()
            } else {
                style("Online").green().bright().to_string()
            }
        } else {
            style("Offline").red().bright().to_string()
        };

        println!(
            "{:24}{} ({})",
            key_style("Server:"),
            style(&server_info.server).white(),
            status_colored
        );

        let time_str = server_info
            .last_connected_time
            .map(|v| style(ts_to_string(v / 1000)).white().to_string())
            .unwrap_or_else(|| "Never".to_string());

        println!("{:24}{}", key_style("Last Connected Time:"), time_str);
    }

    println!("{:24}{}", key_style("Name:"), style(&info.name).white());
    println!("{:24}{}", key_style("Id:"), style(&info.device_id).white());
    println!(
        "{:24}{}",
        key_style("Version:"),
        style(&info.version).white()
    );

    let ip_str = info
        .ip
        .map(|v| {
            style(Ipv4Addr::from(v).to_string())
                .yellow()
                .bright()
                .to_string()
        })
        .unwrap_or_else(|| style("N/A").red().bright().to_string());

    println!("{:24}{}", key_style("IP:"), ip_str);

    let total_clients = info.online_client_num + info.offline_client_num;

    println!(
        "{:24}{}",
        key_style("Total Clients:"),
        style(total_clients).color256(213)
    );

    println!(
        "{:24}{}",
        key_style("Online Clients:"),
        style(info.online_client_num).color256(82)
    );

    println!(
        "{:24}{}",
        key_style("P2P Clients:"),
        style(info.direct_client_num).color256(117)
    );
    println!(
        "{:24}{}",
        key_style("Nat Type:"),
        style(info.nat_type.unwrap_or_else(|| "Unknown".to_string())).color256(117)
    );
    println!(
        "{:24}{}",
        key_style("Ipv6:"),
        style(info.public_ipv6.unwrap_or_default()).color256(117)
    );
    println!(
        "{:24}{}",
        key_style("Public Ipv4:"),
        style(info.public_ipv4s.join(",")).color256(117)
    );
    println!(
        "{}",
        style("-------------------------------").italic().dim()
    );
}

fn print_client_ip_list(list: ClientIpList) -> anyhow::Result<()> {
    println!("\n--- Client List ({}) ---", list.items.len());

    let table = list
        .items
        .iter()
        .map(|item| {
            vec![
                Ipv4Addr::from(item.ip).to_string().cell(),
                item.online.to_string().cell(),
                item.is_direct.to_string().cell(),
                item.rtt.map(|v| v.to_string()).unwrap_or_default().cell(),
            ]
        })
        .table()
        .title(vec![
            "IP".cell().bold(true),
            "Online".cell().bold(true),
            "P2P".cell().bold(true),
            "RTT".cell().bold(true),
        ]);

    print_stdout(table)?;
    println!("\n");
    Ok(())
}

fn print_client_list(list: ClientInfoList) -> anyhow::Result<()> {
    println!("\n--- Client List ({}) ---", list.items.len());

    let show_ikev2_warning = has_unreachable_ikev2_client(&list);
    let show_wireguard_warning = has_unreachable_wireguard_client(&list);

    let table = list
        .items
        .iter()
        .map(|item| {
            let key_equal: bool = item.key_equal;
            let mut ip_str = Ipv4Addr::from(item.ip).to_string();
            if item.client_type == "VNT" && !key_equal {
                ip_str.push_str("(Key Mismatch)");
            }
            let loss_str = item
                .packet_loss
                .as_ref()
                .map(|v| format!("{:.1}%", v.loss_rate))
                .unwrap_or_default();

            vec![
                ip_str.cell(),
                item.name.clone().cell(),
                item.client_type.clone().cell(),
                item.version.clone().cell(),
                item.online.to_string().cell(),
                item.is_direct.to_string().cell(),
                item.rtt.map(|v| v.to_string()).unwrap_or_default().cell(),
                loss_str.cell(),
                ts_to_string(item.last_connected_time).cell(),
            ]
        })
        .table()
        .title(vec![
            "IP".cell().bold(true),
            "Name".cell().bold(true),
            "Type".cell().bold(true),
            "Version".cell().bold(true),
            "Online".cell().bold(true),
            "P2P".cell().bold(true),
            "RTT".cell().bold(true),
            "Loss".cell().bold(true),
            "Last Connected Time".cell().bold(true),
        ]);

    print_stdout(table)?;
    if show_ikev2_warning {
        println!(
            "\n{}",
            style(
                "WARNING: Online IKEv2 clients detected, but allow_ikev2 / --allow-ikev2 is not enabled. These clients are unreachable."
            )
            .yellow()
            .bright()
            .bold()
        );
    }
    if show_wireguard_warning {
        println!(
            "\n{}",
            style(
                "WARNING: Online WireGuard clients detected, but allow_wireguard / --allow-wireguard is not enabled. These clients are unreachable."
            )
            .yellow()
            .bright()
            .bold()
        );
    }
    println!("\n");
    Ok(())
}

fn has_unreachable_ikev2_client(list: &ClientInfoList) -> bool {
    !list.allow_ikev2
        && list
            .items
            .iter()
            .any(|item| item.online && item.client_type == "IKEV2")
}

fn has_unreachable_wireguard_client(list: &ClientInfoList) -> bool {
    !list.allow_wireguard
        && list
            .items
            .iter()
            .any(|item| item.online && item.client_type == "WIREGUARD")
}

pub fn print_route_list(route_list: ClientRouteList) -> anyhow::Result<()> {
    let total_routes: usize = route_list
        .items
        .iter()
        .map(|item| item.route_list.len())
        .sum();

    println!("\n--- All Routes List (Total: {}) ---", total_routes);

    let mut rows = Vec::new();
    for client_route in route_list.items {
        let client_ip_str = Ipv4Addr::from(client_route.ip).to_string();

        for route in client_route.route_list {
            rows.push(vec![
                client_ip_str.clone().cell(),
                route.metric.to_string().cell(),
                route.rtt.to_string().cell(),
                route.addr.clone().cell(),
            ]);
        }
    }

    let table = rows.table().title(vec![
        "Destination IP".cell().bold(true),
        "Metric".cell().bold(true),
        "RTT (ms)".cell().bold(true),
        "Remote Address".cell().bold(true),
    ]);

    print_stdout(table)?;
    println!("\n");
    Ok(())
}

pub fn print_route_status(status: RouteStatus) {
    println!(
        "\n{}",
        style("--- Split Routing & DNS Status ---").italic().dim()
    );
    if let Some(msg) = &status.message {
        println!("{}", style(msg).green().bright());
    }
    println!(
        "{:24}{}",
        key_style("Enabled:"),
        if status.enabled {
            style("Yes").green().bright().to_string()
        } else {
            style("No (Paused)").yellow().bright().to_string()
        }
    );
    println!("{:24}{}", key_style("Mode:"), style(&status.mode).white());
    if !status.policy_mode.is_empty() {
        println!(
            "{:24}{}",
            key_style("Policy Mode:"),
            style(&status.policy_mode).cyan()
        );
    }
    if let Some(sd) = status.split_dns
        && sd.running
    {
        println!(
            "{:24}{} ({})",
            key_style("Split DNS:"),
            sd.listen_addr.unwrap_or_default(),
            sd.mode
        );
        println!(
            "{:24}total={}, cache={}, direct={}, overseas={}, ipv6_blocked={}",
            key_style("DNS Stats:"),
            sd.total_queries,
            sd.cache_hits,
            sd.direct_queries,
            sd.overseas_queries,
            sd.ipv6_blocked
        );
        if !sd.geosite_source.is_empty() {
            println!(
                "{:24}{} (direct={}, overseas={})",
                key_style("GeoSite:"),
                sd.geosite_source,
                sd.geosite_direct_count,
                sd.geosite_overseas_count
            );
        }
    }
    println!(
        "{:24}{}",
        key_style("Tunnel Routes:"),
        status.tunnel_route_count
    );
    println!(
        "{:24}{} rules ({} CIDRs)",
        key_style("Direct Bypass:"),
        status.direct_rule_count,
        status.direct_cidr_count
    );
    println!(
        "{:24}{}",
        key_style("System Routes:"),
        status.installed_system_route_count
    );
    let dns_text = if status.dns_servers.is_empty() {
        "System DNS".to_string()
    } else {
        status.dns_servers.join(", ")
    };
    println!("{:24}{}", key_style("Tunnel DNS:"), dns_text);
    if !status.tunnel_dns_routed.is_empty() {
        println!(
            "{:24}{}",
            key_style("DNS Routed via TUN:"),
            status.tunnel_dns_routed.join(", ")
        );
    }
    if !status.lan_proxy_ifaces.is_empty() {
        println!(
            "{:24}{}",
            key_style("LAN Proxy Ifaces:"),
            status.lan_proxy_ifaces.join(", ")
        );
    }
    if !status.geoip_enabled {
        println!("{:24}{}", key_style("GeoIP (cn):"), style("Disabled").dim());
    } else if let Some(geoip) = status.geoip {
        println!(
            "{:24}{} ({} CIDRs)",
            key_style("GeoIP (cn):"),
            geoip.source,
            geoip.cidr_count
        );
        if let Some(ts) = geoip.updated_at {
            println!("{:24}{}", key_style("GeoIP Updated:"), ts_to_string(ts));
        } else if let Some(date) = geoip.builtin_date {
            println!("{:24}builtin ({})", key_style("GeoIP Updated:"), date);
        }
        if !geoip.url.is_empty() {
            println!("{:24}{}", key_style("GeoIP URL:"), geoip.url);
        }
        if let Some(err) = geoip.last_error {
            println!(
                "{:24}{}",
                key_style("GeoIP Last Error:"),
                style(err).yellow()
            );
        }
    }
    println!(
        "{}",
        style("----------------------------------").italic().dim()
    );
}

pub fn ts_to_string(ts_secs: i64) -> String {
    let dt = match OffsetDateTime::from_unix_timestamp(ts_secs) {
        Ok(dt) => dt,
        Err(_) => {
            return String::new();
        }
    };
    let local_offset = match UtcOffset::local_offset_at(dt) {
        Ok(offset) => offset,
        Err(_e) => match UtcOffset::from_hms(8, 0, 0) {
            Ok(offset) => offset,
            Err(_) => return String::new(),
        },
    };
    let dt_local = dt.to_offset(local_offset);
    let format = format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    dt_local.format(&format).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::ClientInfoItem;

    fn ikev2_client(online: bool) -> ClientInfoItem {
        ClientInfoItem {
            online,
            client_type: "IKEV2".to_string(),
            ..Default::default()
        }
    }

    fn wireguard_client(online: bool) -> ClientInfoItem {
        ClientInfoItem {
            online,
            client_type: "WIREGUARD".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn warns_for_online_ikev2_client_when_disabled() {
        let list = ClientInfoList {
            items: vec![ikev2_client(true)],
            allow_ikev2: false,
            allow_wireguard: false,
        };
        assert!(has_unreachable_ikev2_client(&list));
    }

    #[test]
    fn does_not_warn_when_ikev2_is_allowed_or_offline() {
        let allowed = ClientInfoList {
            items: vec![ikev2_client(true)],
            allow_ikev2: true,
            allow_wireguard: false,
        };
        let offline = ClientInfoList {
            items: vec![ikev2_client(false)],
            allow_ikev2: false,
            allow_wireguard: false,
        };
        assert!(!has_unreachable_ikev2_client(&allowed));
        assert!(!has_unreachable_ikev2_client(&offline));
    }

    #[test]
    fn warns_for_online_wireguard_client_only_when_disabled() {
        let disabled = ClientInfoList {
            items: vec![wireguard_client(true)],
            allow_ikev2: false,
            allow_wireguard: false,
        };
        let allowed = ClientInfoList {
            items: vec![wireguard_client(true)],
            allow_ikev2: false,
            allow_wireguard: true,
        };
        let offline = ClientInfoList {
            items: vec![wireguard_client(false)],
            allow_ikev2: false,
            allow_wireguard: false,
        };
        assert!(has_unreachable_wireguard_client(&disabled));
        assert!(!has_unreachable_wireguard_client(&allowed));
        assert!(!has_unreachable_wireguard_client(&offline));
    }
}
