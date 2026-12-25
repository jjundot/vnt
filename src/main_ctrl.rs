use clap::{Parser, Subcommand};
use vnt_ipc::message::ipc_request::IpcCmd;
use vnt_ipc::message::{GeoIpUpdateCmd, ReloadCmd, RouteControlCmd, RouteStatusCmd, StopCmd};

/// 操作vnt进程
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Commands,
    /// 核心进程控制端口
    #[clap(short, long)]
    port: Option<u16>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 输出当前程序信息
    Info,
    /// 输出客户端ip列表
    Ips,
    /// 输出客户端信息列表
    #[command(alias = "list")]
    Clients,
    /// 输出IP路由信息
    Route,
    /// 查看分流路由、GeoIP 与隧道 DNS 状态
    RouteStatus,
    /// 快速开启分流路由与隧道 DNS
    RouteOn,
    /// 快速关闭分流路由与隧道 DNS（不断开组网）
    RouteOff,
    /// 一键切换路由策略模式：direct（默认直连）、smart（智能分流）、full（全隧道）、lan（仅内网组网）
    RouteMode {
        mode: String,
    },
    /// 清理 VNT 系统路由与残留 DNS（即使主进程未运行也可执行）
    RouteClean,
    /// 立即更新 geoip:cn 动态数据库并热刷新分流路由
    GeoipUpdate,
    /// 热重载配置文件（路由/策略等原地生效不断连，底层参数变更自动重建连接）
    Reload,
    /// 正常停止 CLI 实例，需要在两端设置 VNT_IPC_STOP_TOKEN
    Stop,
}

#[tokio::main]
pub async fn main() {
    let args = Args::parse();
    let port = args.port;
    let exit_on_error = matches!(args.command, Commands::Stop | Commands::Reload);
    let cmd = match args.command {
        Commands::Info => IpcCmd::AppInfo(Default::default()),

        Commands::Ips => IpcCmd::ClientIps(Default::default()),
        Commands::Clients => IpcCmd::ClientList(Default::default()),
        Commands::Route => IpcCmd::AllRoute(Default::default()),
        Commands::RouteStatus => IpcCmd::RouteStatus(RouteStatusCmd {}),
        Commands::RouteOn => IpcCmd::RouteControl(RouteControlCmd {
            action: "enable".to_string(),
        }),
        Commands::RouteOff => IpcCmd::RouteControl(RouteControlCmd {
            action: "disable".to_string(),
        }),
        Commands::RouteMode { mode } => IpcCmd::RouteControl(RouteControlCmd {
            action: format!("mode:{}", mode.trim()),
        }),
        Commands::RouteClean => {
            let cmd = IpcCmd::RouteControl(RouteControlCmd {
                action: "clean".to_string(),
            });
            if let Err(ipc_err) = vnt_ipc::client::run_client(cmd, port).await {
                #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
                match vnt_ipc::cleanup_stale_system_routes() {
                    Ok(report) => {
                        println!(
                            "未连接到运行中实例，已直接清理残留系统路由（清理条目: {}，DNS 恢复: {}）",
                            report.routes_removed, report.dns_restored
                        );
                        return;
                    }
                    Err(clean_err) => {
                        eprintln!("IPC failed: {ipc_err:?}; standalone cleanup failed: {clean_err:?}");
                        std::process::exit(1);
                    }
                }
                #[cfg(any(target_os = "android", target_os = "ios", target_os = "tvos"))]
                {
                    eprintln!("{ipc_err:?}");
                    std::process::exit(1);
                }
            }
            return;
        }
        Commands::GeoipUpdate => IpcCmd::GeoipUpdate(GeoIpUpdateCmd {}),
        Commands::Reload => IpcCmd::Reload(ReloadCmd {}),
        Commands::Stop => {
            let token = match vnt_ipc::stop_token() {
                Ok(Some(token)) => token,
                Ok(None) => {
                    eprintln!("Set {} before requesting a stop.", vnt_ipc::STOP_TOKEN_ENV);
                    std::process::exit(1);
                }
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            };
            IpcCmd::Stop(StopCmd { token })
        }
    };
    if let Err(e) = vnt_ipc::client::run_client(cmd, port).await {
        eprintln!("{:?}", e);
        if exit_on_error {
            std::process::exit(1);
        }
    }
}
