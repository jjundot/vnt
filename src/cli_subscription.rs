use super::{Args, FileConfig, resolve_configuration};
use anyhow::Context;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use vnt_core::api::VntApi;
use vnt_core::log_manager::InstanceLog;
use vnt_core::managed_config::Subscription;
use vnt_core::network_info::{ChangeOutcome, ReloadReport, RuntimeChangeManager, RuntimeEvent};
use vnt_ipc as vnt_core;

pub(crate) async fn run(
    args: Args,
    local_file: Option<FileConfig>,
    subscription: Option<Subscription>,
    log: Arc<InstanceLog>,
    ctrl_port: Option<u16>,
) -> anyhow::Result<()> {
    let shutdown = CancellationToken::new();
    let ipc_shutdown = vnt_ipc::stop_token()?.map(|token| (token, shutdown.clone()));
    let initial_subscription_raw = args.subscription.clone().or_else(|| {
        local_file
            .as_ref()
            .and_then(|file| file.subscription.clone())
    });
    // 配置管理器：持有订阅连接与组网实例；托管模式在此等待服务端首份配置
    // （本地配置的身份字段已剥离，resolved 时 network_code 仅为占位符，
    // 首份信封到达后由 merge_present_config 以信封身份覆盖）
    let (local_config, _, _) =
        resolve_configuration(&args, local_file.as_ref(), subscription.is_some())?;
    let mut manager = RuntimeChangeManager::new(local_config, subscription, log.clone()).await?;
    let network = manager.start_device().await?;
    log::info!(
        "启动网络：{}/{} (设备模式 {})",
        network.ip,
        network.prefix_len,
        manager.device_mode()
    );
    let (ipc_reload_tx, mut ipc_reload_rx) = tokio::sync::mpsc::channel(8);
    let mut ipc = IpcPublisher::new(ctrl_port, ipc_shutdown, Some(ipc_reload_tx));
    ipc.publish(manager.api());
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .context("install SIGTERM handler")?;
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("install SIGHUP handler")?;
    loop {
        #[cfg(unix)]
        let terminate = sigterm.recv();
        #[cfg(not(unix))]
        let terminate = std::future::pending::<Option<()>>();
        #[cfg(unix)]
        let reload_signal = sighup.recv();
        #[cfg(not(unix))]
        let reload_signal = std::future::pending::<Option<()>>();
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = terminate => {
                log::info!("SIGTERM received!");
                break;
            }
            result = tokio::signal::ctrl_c() => {
                result.context("install Ctrl+C handler")?;
                log::info!("Ctrl+c received!");
                break;
            }
            _ = reload_signal => {
                log::info!("SIGHUP received, reloading configuration...");
                match reload_from_disk(
                    &args,
                    ctrl_port,
                    initial_subscription_raw.as_deref(),
                    &mut manager,
                ).await {
                    Ok(report) => {
                        log::info!("SIGHUP 重载完成: {}", report.message);
                    }
                    Err(error) => {
                        log::warn!("SIGHUP 重载失败: {error:#}");
                    }
                }
                ipc.publish(manager.api());
            }
            Some(reply) = ipc_reload_rx.recv() => {
                let result = reload_from_disk(
                    &args,
                    ctrl_port,
                    initial_subscription_raw.as_deref(),
                    &mut manager,
                ).await;
                ipc.publish(manager.api());
                match &result {
                    Ok(report) => log::info!("IPC 重载完成: {}", report.message),
                    Err(error) => log::warn!("IPC 重载失败: {error:#}"),
                }
                let _ = reply.send(result);
            }
            event = manager.next_event() => {
                match event {
                    Ok(RuntimeEvent::InstanceStopped) => break,
                    Ok(RuntimeEvent::Reload(request)) => {
                        let (cfg, responder) = request.into_parts();
                        let res = manager.apply_reload(cfg).await;
                        ipc.publish(manager.api());
                        responder.respond(res);
                    }
                    Ok(RuntimeEvent::Changed(change)) => {
                        match manager.apply_change(&change).await {
                            Ok(ChangeOutcome::Applied) => {
                                log::info!("已应用运行期变化（完整入栈路由 {} 条）", change.routes.len());
                                // 实例可能被内部重建，刷新 IPC 对外 API
                                ipc.publish(manager.api());
                            }
                            Ok(outcome @ (ChangeOutcome::Rebuild | ChangeOutcome::NeedFd(_))) => {
                                log::warn!("运行期变化未应用: {outcome:?}");
                            }
                            Err(error) => {
                                log::warn!("应用运行期变化失败: {error:#}");
                            }
                        }
                    }
                    Err(error) => {
                        log::warn!("运行期变化监听结束: {error:#}");
                        break;
                    }
                }
            }
        }
    }
    manager.stop().await;
    log::info!("stop network");
    Ok(())
}

async fn reload_from_disk(
    args: &Args,
    initial_ctrl_port: Option<u16>,
    initial_subscription_raw: Option<&str>,
    manager: &mut RuntimeChangeManager,
) -> anyhow::Result<ReloadReport> {
    let Some(conf_path) = args.conf.as_deref() else {
        anyhow::bail!("当前实例未使用 --conf 配置文件启动，无法 reload");
    };
    let new_file = FileConfig::load(conf_path)
        .with_context(|| format!("读取配置文件失败: {}", conf_path.display()))?;
    let new_sub = args
        .subscription
        .as_deref()
        .or(new_file.subscription.as_deref());
    if new_sub != initial_subscription_raw {
        anyhow::bail!("subscription 订阅链接已变更，请重启 vnt2_cli 进程使新订阅生效");
    }
    let (new_config, new_ctrl, _) =
        resolve_configuration(args, Some(&new_file), initial_subscription_raw.is_some())?;
    let mut report = manager.apply_reload(new_config).await?;
    if new_ctrl.ctrl_port != initial_ctrl_port {
        log::warn!("ctrl_port 变更需要重启 vnt2_cli 进程后生效，已保持原控制端口");
        report
            .message
            .push_str("（注：ctrl_port 变更需重启进程后生效）");
    }
    Ok(report)
}

struct IpcPublisher {
    ctrl_port: Option<u16>,
    sender: Option<tokio::sync::watch::Sender<Option<VntApi>>>,
    shutdown: Option<(String, CancellationToken)>,
    reload: Option<vnt_ipc::server::IpcReloadSender>,
}

impl IpcPublisher {
    fn new(
        ctrl_port: Option<u16>,
        shutdown: Option<(String, CancellationToken)>,
        reload: Option<vnt_ipc::server::IpcReloadSender>,
    ) -> Self {
        Self {
            ctrl_port,
            sender: None,
            shutdown,
            reload,
        }
    }

    fn publish(&mut self, api: Option<VntApi>) {
        if let Some(sender) = &self.sender {
            let _ = sender.send(api);
            return;
        }
        if self.ctrl_port == Some(0) {
            return;
        }
        let (sender, receiver) = tokio::sync::watch::channel(api);
        self.sender = Some(sender);
        let ctrl_port = self.ctrl_port;
        let shutdown = self.shutdown.take();
        let reload = self.reload.take();
        tokio::spawn(async move {
            if let Err(error) =
                vnt_ipc::server::run_server_with_controls(ctrl_port, receiver, shutdown, reload)
                    .await
            {
                log::error!("ipc:{error:?}");
            }
        });
    }
}
