use crate::{DEFAULT_PORT, get_port_file_path};

use crate::message::ipc_request::IpcCmd;
use crate::message::ipc_response::ResponsePayload;
use crate::message::{
    AppInfo, ClientInfoItem, ClientInfoList, ClientIpItem, ClientIpList, ClientRouteItem,
    ClientRouteList, GeoIpStatusInfo, IpcRequest, IpcResponse, PacketLoss, ReloadResult, Route,
    RouteStatus, ServerInfo, StopResult,
};
use anyhow::bail;
use futures::{SinkExt, StreamExt};
use prost::Message;
use std::fs;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{self};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;
use vnt_core::api::VntApi;

type ShutdownControl = (String, CancellationToken);
pub type IpcReloadSender = tokio::sync::mpsc::Sender<
    tokio::sync::oneshot::Sender<anyhow::Result<vnt_core::network_info::ReloadReport>>,
>;

async fn handle_connection(
    stream: TcpStream,
    vnt_api: Option<VntApi>,
    shutdown: Option<&ShutdownControl>,
    reload: Option<&IpcReloadSender>,
) -> anyhow::Result<()> {
    let mut framed = Framed::new(stream, LengthDelimitedCodec::new());

    // 读请求加超时：空闲连接不能永久占用任务
    let message = match tokio::time::timeout(Duration::from_secs(10), framed.next()).await {
        Ok(Some(Ok(message))) => message,
        Ok(Some(Err(e))) => return Err(e.into()),
        Ok(None) => bail!("connection closed without request"),
        Err(_) => bail!("read request timed out"),
    };
    {
        let request = IpcRequest::decode(message.as_ref())?;
        let Some(cmd) = request.ipc_cmd else {
            bail!("Received an IpcRequest but it was None");
        };
        let require_api = || -> anyhow::Result<&VntApi> {
            vnt_api
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("组网实例当前未运行，请修复配置后执行 reload 或重启"))
        };
        let mut stop = None;
        let rs = match cmd {
            IpcCmd::AppInfo(_) => {
                let info = app_info(require_api()?);
                ResponsePayload::AppInfo(info)
            }
            IpcCmd::ClientIps(_) => {
                let vnt_api = require_api()?;
                let items = vnt_api
                    .client_ips()
                    .into_iter()
                    .map(|v| {
                        let rtt = if let Some(v) = vnt_api.find_route(&v.ip) {
                            Some(v.rtt())
                        } else {
                            vnt_api.server_node_rtt(&v.ip).map(|v| v * 2)
                        };
                        ClientIpItem {
                            ip: v.ip.into(),
                            online: v.online,
                            is_direct: vnt_api.is_direct(&v.ip),
                            rtt,
                        }
                    })
                    .collect();
                ResponsePayload::ClientIps(ClientIpList { items })
            }
            IpcCmd::ClientList(_) => {
                let vnt_api = require_api()?;
                let client_list = vnt_api.server_rpc().client_list().await?;
                let config = vnt_api.get_config();
                let key_sign = config.as_ref().and_then(|config| config.key_sign());
                let allow_ikev2 = config.as_ref().is_some_and(|config| config.allow_ikev2);
                let allow_wireguard = config.as_ref().is_some_and(|config| config.allow_wireguard);
                let items = client_list
                    .list
                    .into_iter()
                    .map(|v| {
                        let ip = Ipv4Addr::from(v.ip);
                        let rtt = if let Some(v) = vnt_api.find_route(&ip) {
                            Some(v.rtt())
                        } else {
                            vnt_api.server_node_rtt(&ip).map(|v| v * 2)
                        };
                        let packet_loss = vnt_api.packet_loss_info(&ip).map(|info| PacketLoss {
                            sent: info.sent,
                            received: info.received,
                            loss_rate: info.loss_rate,
                        });
                        ClientInfoItem {
                            ip: v.ip,
                            name: v.name,
                            version: v.version,
                            online: v.online,
                            is_direct: vnt_api.is_direct(&Ipv4Addr::from(v.ip)),
                            last_connected_time: v.last_connected_time,
                            rtt,
                            key_equal: v.client_type != 0 || key_sign == v.key_sign,
                            packet_loss,
                            client_type: match v.client_type {
                                1 => "IKEV2",
                                2 => "WIREGUARD",
                                _ => "VNT",
                            }
                            .to_string(),
                        }
                    })
                    .collect();
                ResponsePayload::ClientList(ClientInfoList {
                    items,
                    allow_ikev2,
                    allow_wireguard,
                })
            }
            IpcCmd::AllRoute(_) => {
                let route_list = all_route(require_api()?);
                ResponsePayload::AllRoute(route_list)
            }
            IpcCmd::Stop(request) => {
                stop = shutdown
                    .filter(|(token, _)| {
                        bool::from(token.as_bytes().ct_eq(request.token.as_bytes()))
                    })
                    .map(|(_, cancellation)| cancellation);
                ResponsePayload::Stop(StopResult {
                    accepted: stop.is_some(),
                })
            }
            IpcCmd::RouteStatus(_) => {
                let status = require_api()?.route_control_status();
                ResponsePayload::RouteStatus(to_ipc_route_status(status, None))
            }
            IpcCmd::RouteControl(request) => {
                let vnt_api = require_api()?;
                match request.action.to_ascii_lowercase().as_str() {
                    "enable" | "on" => {
                        let status = vnt_api.set_routes_enabled(true).await?;
                        ResponsePayload::RouteStatus(to_ipc_route_status(
                            status,
                            Some("已开启分流路由与隧道 DNS".to_string()),
                        ))
                    }
                    "disable" | "off" => {
                        let status = vnt_api.set_routes_enabled(false).await?;
                        ResponsePayload::RouteStatus(to_ipc_route_status(
                            status,
                            Some("已关闭分流路由与隧道 DNS".to_string()),
                        ))
                    }
                    "direct" | "mode:direct" => {
                        let status = vnt_api
                            .set_route_policy_mode(vnt_core::dns_router::RoutePolicyMode::Direct)
                            .await?;
                        ResponsePayload::RouteStatus(to_ipc_route_status(
                            status,
                            Some("已切换为默认直连模式".to_string()),
                        ))
                    }
                    "smart" | "mode:smart" => {
                        let status = vnt_api
                            .set_route_policy_mode(vnt_core::dns_router::RoutePolicyMode::Smart)
                            .await?;
                        ResponsePayload::RouteStatus(to_ipc_route_status(
                            status,
                            Some("已切换为智能分流模式（CN直连 + 分流DNS）".to_string()),
                        ))
                    }
                    "full" | "mode:full" => {
                        let status = vnt_api
                            .set_route_policy_mode(vnt_core::dns_router::RoutePolicyMode::Full)
                            .await?;
                        ResponsePayload::RouteStatus(to_ipc_route_status(
                            status,
                            Some("已切换为全隧道模式（海外DNS屏蔽IPv6）".to_string()),
                        ))
                    }
                    "lan" | "mode:lan" => {
                        let status = vnt_api
                            .set_route_policy_mode(vnt_core::dns_router::RoutePolicyMode::Lan)
                            .await?;
                        ResponsePayload::RouteStatus(to_ipc_route_status(
                            status,
                            Some("已切换为仅内网组网模式".to_string()),
                        ))
                    }
                    "clean" => {
                        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
                        let msg = {
                            let report = vnt_api.clean_system_routes().await?;
                            format!(
                                "已清理系统路由（清理条目: {}，DNS 恢复: {}）",
                                report.routes_removed, report.dns_restored
                            )
                        };
                        #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
                        let msg = "当前平台无需清理系统路由".to_string();
                        let status = vnt_api.route_control_status();
                        ResponsePayload::RouteStatus(to_ipc_route_status(status, Some(msg)))
                    }
                    other => bail!("不支持的路由控制指令: {other}"),
                }
            }
            IpcCmd::GeoipUpdate(_) => {
                let vnt_api = require_api()?;
                let msg = match vnt_api.update_geoip_now().await {
                    Ok(geoip) => format!(
                        "GeoIP 更新成功（来源: {}, 条目: {}）",
                        geoip.source, geoip.cidr_count
                    ),
                    Err(error) => format!("GeoIP 动态更新失败（已保留/回退当前库）: {error:#}"),
                };
                let status = vnt_api.route_control_status();
                ResponsePayload::RouteStatus(to_ipc_route_status(status, Some(msg)))
            }
            IpcCmd::Reload(_) => {
                let result = match reload {
                    Some(tx) => {
                        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                        if tx.send(reply_tx).await.is_err() {
                            ReloadResult {
                                ok: false,
                                mode: "error".to_string(),
                                message: "主进程已退出，无法执行重载".to_string(),
                                reconnect_fields: Vec::new(),
                                route_count: 0,
                            }
                        } else {
                            match tokio::time::timeout(Duration::from_secs(60), reply_rx).await {
                                Ok(Ok(Ok(report))) => ReloadResult {
                                    ok: true,
                                    mode: reload_mode_str(report.mode).to_string(),
                                    message: report.message,
                                    reconnect_fields: report.reconnect_fields,
                                    route_count: report.route_count as u32,
                                },
                                Ok(Ok(Err(err))) => ReloadResult {
                                    ok: false,
                                    mode: "error".to_string(),
                                    message: format!("{err:#}"),
                                    reconnect_fields: Vec::new(),
                                    route_count: 0,
                                },
                                Ok(Err(_)) => ReloadResult {
                                    ok: false,
                                    mode: "error".to_string(),
                                    message: "重载请求被取消".to_string(),
                                    reconnect_fields: Vec::new(),
                                    route_count: 0,
                                },
                                Err(_) => ReloadResult {
                                    ok: false,
                                    mode: "error".to_string(),
                                    message: "重载配置超时（60s）".to_string(),
                                    reconnect_fields: Vec::new(),
                                    route_count: 0,
                                },
                            }
                        }
                    }
                    None => ReloadResult {
                        ok: false,
                        mode: "error".to_string(),
                        message: "当前实例不支持热重载".to_string(),
                        reconnect_fields: Vec::new(),
                        route_count: 0,
                    },
                };
                ResponsePayload::Reload(result)
            }
        };
        let rs = IpcResponse {
            response_payload: Some(rs),
        };
        let response = framed
            .send(prost::bytes::Bytes::from(rs.encode_to_vec()))
            .await;
        if let Some(cancellation) = stop {
            cancellation.cancel();
        }
        response?;
    }

    Ok(())
}
fn to_ipc_route_status(
    status: vnt_core::core::RouteControlStatus,
    message: Option<String>,
) -> RouteStatus {
    RouteStatus {
        enabled: status.enabled,
        mode: status.mode,
        policy_mode: status.policy_mode,
        geoip_enabled: status.geoip_enabled,
        tunnel_route_count: status.tunnel_route_count as u32,
        direct_rule_count: status.direct_rule_count as u32,
        direct_cidr_count: status.direct_cidr_count as u32,
        installed_system_route_count: status.installed_system_route_count as u32,
        dns_servers: status
            .dns_servers
            .into_iter()
            .map(|ip| ip.to_string())
            .collect(),
        tunnel_dns_routed: status
            .tunnel_dns_routed
            .into_iter()
            .map(|ip| ip.to_string())
            .collect(),
        lan_proxy_ifaces: status.lan_proxy_ifaces,
        geoip: Some(GeoIpStatusInfo {
            source: status.geoip.source.to_string(),
            cidr_count: status.geoip.cidr_count as u32,
            updated_at: status.geoip.updated_at,
            builtin_date: status.geoip.builtin_date,
            url: status.geoip.url,
            last_error: status.geoip.last_error,
            updating: status.geoip.updating,
        }),
        split_dns: Some(crate::message::SplitDnsStatusInfo {
            running: status.split_dns.running,
            listen_addr: status.split_dns.listen_addr,
            mode: status.split_dns.mode,
            domestic_dns: status
                .split_dns
                .domestic_dns
                .into_iter()
                .map(|ip| ip.to_string())
                .collect(),
            overseas_dns: status
                .split_dns
                .overseas_dns
                .into_iter()
                .map(|ip| ip.to_string())
                .collect(),
            cache_entries: status.split_dns.cache_entries as u32,
            total_queries: status.split_dns.total_queries,
            cache_hits: status.split_dns.cache_hits,
            direct_queries: status.split_dns.direct_queries,
            overseas_queries: status.split_dns.overseas_queries,
            ipv6_blocked: status.split_dns.ipv6_blocked,
            geosite_source: status.split_dns.geosite_source,
            geosite_direct_count: status.split_dns.geosite_direct_count as u32,
            geosite_overseas_count: status.split_dns.geosite_overseas_count as u32,
        }),
        message,
    }
}

fn app_info(vnt_api: &VntApi) -> AppInfo {
    let config = vnt_api.get_config();
    let ips = vnt_api.client_ips();
    let online_client_num = ips.iter().filter(|v| v.online).count() as _;
    let offline_client_num = ips.iter().filter(|v| !v.online).count() as _;
    let direct_client_num = ips.iter().filter(|ip| vnt_api.is_direct(&ip.ip)).count() as _;
    let server_node_list = vnt_api.server_node_list();
    let nat_info = vnt_api.nat_info();
    AppInfo {
        server_info: server_node_list
            .into_iter()
            .map(|v| ServerInfo {
                server: v.server_addr.to_string(),
                connected: v.connected,
                server_rtt: v.rtt,
                last_connected_time: v.last_connected_time,
            })
            .collect(),
        name: config
            .as_ref()
            .map(|v| v.device_name.clone())
            .unwrap_or_default(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        ip: vnt_api.network().map(|v| v.ip.into()),
        online_client_num,
        offline_client_num,
        direct_client_num,
        device_id: config.map(|v| v.device_id.clone()).unwrap_or_default(),
        nat_type: nat_info.as_ref().map(|v| format!("{:?}", v.nat_type)),
        public_ipv4s: nat_info
            .as_ref()
            .map(|v| {
                v.public_ips
                    .iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default(),
        public_ipv6: nat_info
            .as_ref()
            .and_then(|v| v.ipv6.map(|v| v.to_string())),
    }
}
fn all_route(vnt_api: &VntApi) -> ClientRouteList {
    let vec = vnt_api.route_table();
    let mut items = Vec::with_capacity(vec.len());
    for (ip, route_list) in vec {
        items.push(ClientRouteItem {
            ip: ip.into(),
            route_list: route_list
                .into_iter()
                .map(|v| Route {
                    addr: v.route_key().to_string(),
                    metric: v.metric() as _,
                    rtt: v.rtt(),
                })
                .collect(),
        })
    }
    ClientRouteList { items }
}

fn reload_mode_str(mode: vnt_core::network_info::ReloadMode) -> &'static str {
    match mode {
        vnt_core::network_info::ReloadMode::NoChange => "no_change",
        vnt_core::network_info::ReloadMode::HotReloaded => "hot_reloaded",
        vnt_core::network_info::ReloadMode::DeviceRestarted => "device_restarted",
        vnt_core::network_info::ReloadMode::InstanceRebuilt => "instance_rebuilt",
    }
}

pub async fn run_server(bind_port: Option<u16>, vnt_api: VntApi) -> anyhow::Result<()> {
    let (_sender, receiver) = tokio::sync::watch::channel(vnt_api);
    run_server_dynamic(bind_port, receiver).await
}

/// Run the control service against the currently active in-process network
/// instance. The CLI supervisor updates the watch value after a managed
/// configuration restart, so the listening port does not need to be rebound.
pub async fn run_server_dynamic(
    bind_port: Option<u16>,
    vnt_api: tokio::sync::watch::Receiver<VntApi>,
) -> anyhow::Result<()> {
    run_server_with_shutdown(bind_port, vnt_api, None).await
}

pub async fn run_server_with_shutdown(
    bind_port: Option<u16>,
    mut vnt_api: tokio::sync::watch::Receiver<VntApi>,
    shutdown: Option<(String, CancellationToken)>,
) -> anyhow::Result<()> {
    let (tx, rx) = tokio::sync::watch::channel(Some(vnt_api.borrow().clone()));
    tokio::spawn(async move {
        while vnt_api.changed().await.is_ok() {
            let api = vnt_api.borrow().clone();
            if tx.send(Some(api)).is_err() {
                break;
            }
        }
    });
    run_server_with_controls(bind_port, rx, shutdown, None).await
}

pub async fn run_server_with_controls(
    bind_port: Option<u16>,
    vnt_api: tokio::sync::watch::Receiver<Option<VntApi>>,
    shutdown: Option<(String, CancellationToken)>,
    reload: Option<IpcReloadSender>,
) -> anyhow::Result<()> {
    let shutdown = shutdown.map(Arc::new);
    let reload = reload.map(Arc::new);
    let mut port = bind_port.unwrap_or(DEFAULT_PORT);
    let listener;

    loop {
        match TcpListener::bind(format!("127.0.0.1:{}", port)).await {
            Ok(l) => {
                listener = l;
                break;
            }
            Err(e) if bind_port.is_none() && e.kind() == io::ErrorKind::AddrInUse => {
                port = 0;
            }
            Err(e) => bail!("bind :{e:?}"),
        }
    }

    let bound_addr = listener.local_addr()?;
    log::info!("IPC Listening on {}", bound_addr);
    let actual_port = bound_addr.port();

    // 只有默认端口的实例才写 PORT 文件：显式指定端口的实例、以及端口
    // 冲突退避到随机端口的实例都不写，避免多实例互相覆盖导致客户端
    // 连错实例；写入失败不影响服务本身
    if bind_port.is_none() && actual_port == DEFAULT_PORT {
        let path = get_port_file_path();
        if let Err(e) = fs::write(&path, actual_port.to_string()) {
            log::warn!("write PORT file failed: {e:?}");
        }
    }

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        log::info!("IPC Connection from {}", peer_addr);
        let vnt_api = vnt_api.borrow().clone();
        let shutdown = shutdown.clone();
        let reload = reload.clone();
        tokio::spawn(async move {
            if let Err(e) =
                handle_connection(stream, vnt_api, shutdown.as_deref(), reload.as_deref()).await
            {
                log::warn!("IPC Error handling client: {:?},peer_addr={peer_addr}", e);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::StopCmd;
    use vnt_core::context::config::{Config, DeviceMode};
    use vnt_core::log_manager::InstanceLog;
    use vnt_core::network_info::RuntimeChangeManager;

    #[tokio::test]
    async fn stop_requires_an_enabled_matching_token() {
        let config = Config {
            network_code: "ipc-shutdown-test".into(),
            device_id: "ipc-shutdown-test".into(),
            ip: Some("10.26.0.2/24".parse().unwrap()),
            device_mode: DeviceMode::No,
            no_punch: true,
            tunnel_addr: vec!["127.0.0.1:0".parse().unwrap()],
            ..Default::default()
        };
        let mut manager = RuntimeChangeManager::new(
            config,
            None,
            Arc::new(InstanceLog::new("ipc-shutdown-test")),
        )
        .await
        .unwrap();
        let api = manager.api().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancellation = CancellationToken::new();
        let valid = "valid-shutdown-token";
        let shutdown = (valid.into(), cancellation.clone());

        for (control, token, should_stop) in [
            (None, valid, false),
            (Some(&shutdown), "fake-shutdown-token", false),
            (Some(&shutdown), valid, true),
        ] {
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                handle_connection(stream, Some(api.clone()), control, None).await
            };
            let request = IpcCmd::Stop(StopCmd {
                token: token.into(),
            });
            let (server, client) =
                tokio::join!(server, crate::client::run_client(request, Some(port)));
            server.unwrap();
            assert_eq!(client.is_ok(), should_stop);
            assert_eq!(cancellation.is_cancelled(), should_stop);
        }
        drop(api);
        manager.stop().await;
    }

    #[tokio::test]
    async fn route_status_and_toggle_ipc_round_trip() {
        let config = Config {
            network_code: "ipc-route-ctrl-test".into(),
            device_id: "ipc-route-ctrl-test".into(),
            ip: Some("10.26.0.2/24".parse().unwrap()),
            device_mode: DeviceMode::No,
            no_punch: true,
            direct_route: vec!["geoip:cn".parse().unwrap()],
            tunnel_addr: vec!["127.0.0.1:0".parse().unwrap()],
            ..Default::default()
        };
        let mut manager = RuntimeChangeManager::new(
            config,
            None,
            Arc::new(InstanceLog::new("ipc-route-ctrl-test")),
        )
        .await
        .unwrap();
        let api = manager.api().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        for cmd in [
            IpcCmd::RouteStatus(crate::message::RouteStatusCmd {}),
            IpcCmd::RouteControl(crate::message::RouteControlCmd {
                action: "disable".into(),
            }),
            IpcCmd::RouteControl(crate::message::RouteControlCmd {
                action: "enable".into(),
            }),
        ] {
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                handle_connection(stream, Some(api.clone()), None, None).await
            };
            let (server, client) = tokio::join!(server, crate::client::run_client(cmd, Some(port)));
            server.unwrap();
            client.unwrap();
        }
        assert!(api.route_control_status().enabled);
        drop(api);
        manager.stop().await;
    }

    #[tokio::test]
    async fn reload_ipc_round_trip_and_unavailable_api_handling() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel::<
            tokio::sync::oneshot::Sender<anyhow::Result<vnt_core::network_info::ReloadReport>>,
        >(4);

        // 即使实例暂时停止（vnt_api = None），reload 仍必须可用以便恢复
        let responder = tokio::spawn(async move {
            let reply = reload_rx.recv().await.unwrap();
            let _ = reply.send(Ok(vnt_core::network_info::ReloadReport {
                mode: vnt_core::network_info::ReloadMode::HotReloaded,
                reconnect_fields: Vec::new(),
                changed_categories: vec!["routes".to_string()],
                route_count: 2,
                message: "热重载成功（未中断连接）：已更新 路由策略".to_string(),
            }));
            let reply = reload_rx.recv().await.unwrap();
            let _ = reply.send(Err(anyhow::anyhow!("配置文件语法错误")));
        });

        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, None, None, Some(&reload_tx)).await
        };
        let (server_res, client_res) = tokio::join!(
            server,
            crate::client::run_client(IpcCmd::Reload(crate::message::ReloadCmd {}), Some(port))
        );
        server_res.unwrap();
        client_res.unwrap();

        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, None, None, Some(&reload_tx)).await
        };
        let (server_res, client_res) = tokio::join!(
            server,
            crate::client::run_client(IpcCmd::Reload(crate::message::ReloadCmd {}), Some(port))
        );
        server_res.unwrap();
        assert!(format!("{:#}", client_res.unwrap_err()).contains("配置文件语法错误"));
        responder.await.unwrap();
    }
}
