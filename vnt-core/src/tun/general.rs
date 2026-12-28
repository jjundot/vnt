use crate::context::config::DeviceMode;
use crate::enhanced_tunnel::outbound::EnhancedOutbound;
use crate::protocol::ip_packet_protocol::HEAD_LENGTH;
use crate::protocol::transmission::TransmissionBytes;
use crate::utils::task_control::{SubTask, TaskGroup};
use anyhow::{Context, bail};
use bytes::BytesMut;
use futures::{SinkExt, StreamExt};
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use tokio::sync::mpsc::{Receiver, Sender};
use tun_rs::AsyncDevice;
use tun_rs::async_framed::{Decoder, DeviceFramedRead, DeviceFramedWrite, Encoder};
#[cfg(not(target_os = "android"))]
use tun_rs::{DeviceBuilder, Layer};

#[derive(Clone)]
pub struct DeviceIOManager {
    task_group: TaskGroup,
    device: DeviceMutex,
    #[cfg(any(target_os = "linux", windows))]
    transport_interface: Option<rustp2p_core::socket::LocalInterface>,
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    dns_update_pending: Arc<AtomicBool>,
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    applied_system_routes:
        Arc<tokio::sync::Mutex<Option<crate::system_subnet_routes::SystemRouteReconciler>>>,
}
type DeviceMutex = Arc<tokio::sync::Mutex<DeviceState>>;
#[derive(Default)]
struct DeviceState {
    runtime: Option<DeviceRuntime>,
    /// 设备当前虚拟地址（ip, prefix_len）。虚拟网关是协议层概念，
    /// 不设置到网卡，因此不进入设备状态
    network: Option<(Ipv4Addr, u8)>,
    mtu: Option<u16>,
    tun_name: Option<String>,
    /// 当前已应用到网卡接口的隧道 DNS 服务器（主备顺序）。
    dns: Option<Vec<Ipv4Addr>>,
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    dns_alias: Option<String>,
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    ipv6_routes: Option<crate::system_subnet_routes::VirtualIpv6Routes>,
    /// 虚拟 IPv6 配置失败后跳过后续尝试，网卡重建后重新检测。
    #[cfg_attr(target_os = "android", allow(dead_code))]
    ipv6_unavailable: bool,
}

/// 任务替换成功后提交到 [`DeviceState`] 的字段。
struct DeviceStateUpdate {
    network: Option<(Ipv4Addr, u8)>,
    mtu: Option<u16>,
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct DeviceRuntime {
    task: Option<DeviceTask>,
    receiver: Arc<tokio::sync::Mutex<Receiver<TransmissionBytes>>>,
    enhanced_outbound: Arc<EnhancedOutbound>,
    device_mode: DeviceMode,
}
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct DeviceTask {
    #[cfg_attr(
        any(target_os = "android", target_os = "ios", target_os = "tvos"),
        allow(dead_code)
    )]
    codec: BytesCodec,
    #[cfg_attr(target_os = "android", allow(dead_code))]
    device: Arc<AsyncDevice>,
    inbound_task: SubTask,
    outbound_task: SubTask,
    intentional_stop: Arc<AtomicBool>,
}
#[derive(Debug, Default)]
pub struct DeviceConfig {
    pub device_mode: DeviceMode,
    pub tun_name: Option<String>,
    #[cfg(unix)]
    pub tun_fd: Option<std::os::fd::OwnedFd>,
    pub mtu: Option<u16>,
    pub mac_addr: Option<[u8; 6]>,
    /// 建卡时需应用到本网卡接口的隧道 DNS 服务器（已过滤为合法 IPv4）。
    /// 为空表示不设置接口 DNS，沿用物理网卡/系统 DNS。
    pub dns: Vec<Ipv4Addr>,
}

impl DeviceConfig {
    pub fn set_tun_name(mut self, tun_name: String) -> Self {
        self.tun_name = Some(tun_name);
        self
    }
    #[cfg(unix)]
    pub fn set_tun_fd(mut self, tun_fd: std::os::fd::OwnedFd) -> Self {
        self.tun_fd = Some(tun_fd);
        self
    }
    pub fn set_mtu(mut self, mtu: u16) -> Self {
        self.mtu = Some(mtu);
        self
    }
    pub fn set_device_mode(mut self, device_mode: DeviceMode) -> Self {
        self.device_mode = device_mode;
        self
    }
    pub fn set_mac_addr(mut self, mac_addr: [u8; 6]) -> Self {
        self.mac_addr = Some(mac_addr);
        self
    }
    /// 设置建卡时应用的隧道 DNS 服务器列表（主备顺序）。
    pub fn set_dns(mut self, dns: Vec<Ipv4Addr>) -> Self {
        self.dns = dns;
        self
    }
}

#[derive(Clone)]
pub struct TunInbound {
    pub(crate) sender: Sender<TransmissionBytes>,
}

pub struct TunReceiver {
    pub(crate) receiver: Receiver<TransmissionBytes>,
}
pub fn tun_channel() -> (TunInbound, TunReceiver) {
    let (sender, receiver) = tokio::sync::mpsc::channel(1024);
    (TunInbound { sender }, TunReceiver { receiver })
}

impl DeviceIOManager {
    pub fn new(task_group: TaskGroup) -> DeviceIOManager {
        Self {
            #[cfg(any(target_os = "linux", windows))]
            transport_interface: None,
            task_group,
            device: Arc::new(Default::default()),
            #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
            dns_update_pending: Arc::new(AtomicBool::new(false)),
            #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
            applied_system_routes: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    pub async fn start_task(
        &self,
        device_config: DeviceConfig,
        receiver: &mut Option<TunReceiver>,
        enhanced_outbound: &mut Option<EnhancedOutbound>,
    ) -> anyhow::Result<()> {
        if receiver.is_none()
            || enhanced_outbound.is_none()
            || self.device.lock().await.runtime.is_some()
        {
            bail!("device task already started");
        }
        // 先执行可能失败的 TUN/TAP 设备创建，成功后才消费 receiver/outbound，
        // 保证失败时调用方状态完整、可以重试
        let device_mode = device_config.device_mode;
        let mtu = device_config.mtu;
        let tun_name = device_config.tun_name.clone();
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let dns = device_config.dns.clone();
        let device = Arc::new(create_device(device_config)?);
        let Some(receiver_value) = receiver.take() else {
            bail!("device task already started");
        };
        let Some(enhanced_outbound) = enhanced_outbound.take() else {
            *receiver = Some(receiver_value);
            bail!("device task already started");
        };
        let receiver = Arc::new(tokio::sync::Mutex::new(receiver_value.receiver));
        let enhanced_outbound = Arc::new(enhanced_outbound);
        let task = create(
            &self.task_group,
            device,
            receiver.clone(),
            enhanced_outbound.clone(),
            device_mode,
            mtu,
        );
        let mut state = self.device.lock().await;
        state.runtime = Some(DeviceRuntime {
            task: Some(task),
            receiver,
            enhanced_outbound,
            device_mode,
        });
        state.mtu = mtu;
        state.tun_name = tun_name;
        state.dns = None;
        drop(state);
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        if let Err(error) = self.set_dns(&dns).await {
            log::warn!("应用隧道 DNS 失败，将在网络状态应用时重试: {error:#}");
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn with_transport_interface(
        mut self,
        interface: Option<rustp2p_core::socket::LocalInterface>,
    ) -> Self {
        self.transport_interface = interface;
        self
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub(crate) async fn apply_system_route_plan(
        &self,
        plan: crate::system_subnet_routes::SystemRoutePlan,
    ) -> crate::system_subnet_routes::SystemRouteSummary {
        let mut binding = self.applied_system_routes.lock().await;
        if binding.is_none() {
            let if_index = match self.device_if_index().await {
                Ok(if_index) => if_index,
                Err(error) => {
                    log::warn!("skip system routes, query device if_index failed: {error:#}");
                    return crate::system_subnet_routes::SystemRouteSummary {
                        enabled: plan.enabled,
                        mode: if plan.enabled { "none" } else { "disabled" }.to_string(),
                        ..Default::default()
                    };
                }
            };
            #[cfg(windows)]
            if let Some(interface) = &self.transport_interface
                && let Some(tunnel_index) = &interface.tunnel_index
            {
                tunnel_index.store(if_index, Ordering::Release);
            }
            match crate::system_subnet_routes::prepare(
                if_index,
                #[cfg(any(target_os = "linux", windows))]
                self.transport_interface.as_ref().and_then(|interface| {
                    #[cfg(windows)]
                    if interface.interface_index() == if_index {
                        return None;
                    }
                    interface.default_route_active.clone()
                }),
            ) {
                Ok(reconciler) => *binding = Some(reconciler),
                Err(error) => {
                    log::warn!("skip system routes, create route manager failed: {error:#}");
                    return crate::system_subnet_routes::SystemRouteSummary {
                        enabled: plan.enabled,
                        mode: if plan.enabled { "none" } else { "disabled" }.to_string(),
                        ..Default::default()
                    };
                }
            }
        }
        let routes = binding.as_mut().expect("route reconciler initialized");
        #[cfg(windows)]
        return crate::system_subnet_routes::windows_default::blocking_network_change(|| {
            routes.apply_plan(plan)
        });
        #[cfg(not(windows))]
        routes.apply_plan(plan)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn device_if_index(&self) -> anyhow::Result<u32> {
        let guard = self.device.lock().await;
        if let Some(task) = guard
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.task.as_ref())
        {
            Ok(task.device.if_index()?)
        } else {
            bail!("device doesn't exist")
        }
    }
    #[cfg(not(target_os = "android"))]
    pub async fn set_network(&self, ip: Ipv4Addr, prefix_len: u8) -> anyhow::Result<()> {
        let mut guard = self.device.lock().await;
        let Some(device) = guard
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.task.as_ref())
            .map(|task| task.device.clone())
        else {
            bail!("虚拟网卡尚未启动")
        };
        // 虚拟网关（服务端下发的 10.26.x.1）是协议层概念，不设置到网卡
        if guard.network != Some((ip, prefix_len)) {
            device
                .set_network_address(ip, prefix_len, None)
                .context("设置IP失败")?;
        }
        // Encapsulated packets use the deterministic node MAC. Keep a reused TAP
        // consistent when its node ID changes without rebuilding the interface.
        #[cfg(any(
            windows,
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        if guard
            .runtime
            .as_ref()
            .is_some_and(|runtime| runtime.device_mode == DeviceMode::Tap)
            && guard.network.is_some_and(|(previous, _)| previous != ip)
        {
            device
                .set_mac_address(crate::ethernet::mac_from_ip(ip).octets())
                .context("更新TAP MAC失败")?;
        }
        // 虚拟 IPv6 是可选能力，配置失败只记录日志，不影响 IPv4 组网。
        if !guard.ipv6_unavailable {
            let result = (|| -> anyhow::Result<()> {
                let ipv6 = crate::virtual_ipv6::address(ip);
                if !device.addresses()?.contains(&std::net::IpAddr::V6(ipv6)) {
                    device
                        .add_address_v6(ipv6, crate::virtual_ipv6::PREFIX_LEN)
                        .context("设置虚拟IPv6失败")?;
                }
                if let Some((old_ip, _)) = guard.network
                    && old_ip != ip
                {
                    let old_ipv6 = crate::virtual_ipv6::address(old_ip);
                    if device
                        .addresses()?
                        .contains(&std::net::IpAddr::V6(old_ipv6))
                    {
                        device
                            .remove_address(old_ipv6.into())
                            .context("清理旧虚拟IPv6失败")?;
                    }
                }
                #[cfg(not(any(target_os = "ios", target_os = "tvos")))]
                {
                    if guard.ipv6_routes.is_none() {
                        guard.ipv6_routes =
                            Some(crate::system_subnet_routes::VirtualIpv6Routes::new(
                                device.if_index()?,
                            )?);
                    }
                    guard
                        .ipv6_routes
                        .as_mut()
                        .unwrap()
                        .apply()
                        .context("设置虚拟IPv6路由失败")?;
                }
                Ok(())
            })();
            if let Err(error) = result {
                guard.ipv6_unavailable = true;
                log::warn!("虚拟 IPv6 配置失败，继续使用 IPv4: {error:#}");
            }
        }
        guard.network = Some((ip, prefix_len));
        Ok(())
    }

    /// 动态修改运行中设备的网卡名。Windows/Linux/FreeBSD 由 tun-rs 支持
    /// （无需重建任务）；macOS 等平台不支持，只能重建虚拟网卡任务。
    #[cfg(any(windows, target_os = "linux", target_os = "freebsd"))]
    pub async fn set_tun_name(&self, tun_name: &str) -> anyhow::Result<()> {
        let mut guard = self.device.lock().await;
        let Some(task) = guard
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.task.as_ref())
        else {
            bail!("虚拟网卡尚未启动")
        };
        if guard.tun_name.as_deref() == Some(tun_name) {
            return Ok(());
        }
        task.device
            .set_name(tun_name)
            .map_err(|error| anyhow::anyhow!("设置网卡名失败: {error}"))?;
        guard.tun_name = Some(tun_name.to_string());
        Ok(())
    }

    /// 动态修改运行中设备的 MTU。桌面平台由 tun-rs 支持（无需重建任务）；
    /// 移动平台的 MTU 由宿主的 VPN 接口决定，不提供本方法。
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub async fn set_mtu(&self, mtu: u16) -> anyhow::Result<()> {
        let mut guard = self.device.lock().await;
        let Some(task) = guard
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.task.as_ref())
        else {
            bail!("虚拟网卡尚未启动")
        };
        if guard.mtu == Some(mtu) {
            return Ok(());
        }
        task.device
            .set_mtu(mtu)
            .map_err(|error| anyhow::anyhow!("设置MTU失败: {error}"))?;
        task.codec.set_mtu(mtu);
        guard.mtu = Some(mtu);
        Ok(())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub(crate) fn dns_update_pending(&self) -> bool {
        self.dns_update_pending.load(Ordering::Acquire)
    }

    /// 仅在 DNS 完整应用成功后更新缓存，失败时保留待重试状态。
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub async fn set_dns(&self, servers: &[Ipv4Addr]) -> anyhow::Result<()> {
        let mut guard = self.device.lock().await;
        self.dns_update_pending.store(true, Ordering::Release);
        let Some(task) = guard
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.task.as_ref())
        else {
            bail!("虚拟网卡尚未启动")
        };
        let alias = task.device.name()?;
        // A multi-command update may fail after setting the first server.
        // Retain ownership until a successful reset, even with no cached list.
        if !servers.is_empty() {
            guard.dns_alias = Some(alias.clone());
        }
        let managed = guard.dns_alias.is_some();
        apply_dns_update(&mut guard.dns, servers, managed, || {
            crate::tun::dns::apply_interface_dns(&alias, servers)
        })?;
        if servers.is_empty() {
            guard.dns_alias = None;
        }
        self.dns_update_pending.store(false, Ordering::Release);
        Ok(())
    }

    /// 专用：tun-rs 在该平台不支持 set_network_address，因此地址不通过
    /// set_network 应用，而是随新任务一并写入 [`DeviceState`]。
    #[cfg(target_os = "android")]
    pub async fn replace_task_fd(
        &self,
        tun_fd: std::os::fd::OwnedFd,
        ip: Ipv4Addr,
        prefix_len: u8,
        mtu: u16,
    ) -> anyhow::Result<()> {
        use std::os::fd::IntoRawFd;

        let raw_fd = tun_fd.into_raw_fd();
        // SAFETY: the caller transferred exclusive ownership of a valid TUN
        // fd. AsyncDevice owns it after this point.
        let replacement_device = Arc::new(unsafe { AsyncDevice::from_fd(raw_fd) }?);
        self.swap_running_device(
            replacement_device,
            DeviceStateUpdate {
                network: Some((ip, prefix_len)),
                mtu: Some(mtu),
            },
        )
        .await
    }

    /// 先停止当前虚拟网卡任务，再用 `device_config` 创建的新设备启动新任务。
    /// unix 平台可通过 `DeviceConfig::set_tun_fd` 携带宿主新建的 fd。新设备
    /// 尚未配置虚拟地址，地址与路由由调用方随后应用。
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub async fn restart_task(&self, device_config: DeviceConfig) -> anyhow::Result<()> {
        if device_config.device_mode == DeviceMode::No {
            bail!("无虚拟网卡模式没有可重启的任务");
        }
        let mtu = device_config.mtu;
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        let dns = device_config.dns.clone();
        // 先创建新设备：创建失败时不影响当前任务
        let replacement_device = Arc::new(create_device(device_config)?);
        self.swap_running_device(replacement_device, DeviceStateUpdate { network: None, mtu })
            .await?;
        // 旧接口已随旧任务关闭：丢弃按旧接口建立的路由对账器（其 Drop 会
        // 清理旧接口路由），下次应用路由时按新接口重建。
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        self.clear_applied_system_routes().await;
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
        if let Err(error) = self.set_dns(&dns).await {
            log::warn!("重建网卡后应用隧道 DNS 失败，保留待重试状态: {error:#}");
        }
        Ok(())
    }

    /// 丢弃当前系统路由对账器。仅在设备被整体重建后调用：旧对账器绑定的
    /// 接口已不存在，其 Drop 会尝试清理旧接口上的路由。
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    pub async fn clear_applied_system_routes(&self) {
        let mut binding = self.applied_system_routes.lock().await;
        #[cfg(windows)]
        crate::system_subnet_routes::windows_default::blocking_network_change(|| {
            *binding = None;
        });
        #[cfg(not(windows))]
        { *binding = None; }
    }

    /// 通用任务替换：停止当前任务并用 `replacement_device` 启动新任务；
    /// 新任务启动失败时不回滚，虚拟网卡任务保持停止状态，错误上抛由
    /// 调用方记录。替换成功后在锁内提交 `update` 中的状态。
    async fn swap_running_device(
        &self,
        replacement_device: Arc<AsyncDevice>,
        update: DeviceStateUpdate,
    ) -> anyhow::Result<()> {
        if self.task_group.is_stopped() {
            bail!("网络任务已经停止");
        }
        let (mut old_task, receiver, enhanced_outbound, device_mode) = {
            let mut state = self.device.lock().await;
            let runtime = state.runtime.as_mut().context("虚拟网卡尚未启动")?;
            (
                runtime.task.take().context("虚拟网卡已经暂停")?,
                runtime.receiver.clone(),
                runtime.enhanced_outbound.clone(),
                runtime.device_mode,
            )
        };
        old_task.stop_intentionally().await;

        let replacement = create(
            &self.task_group,
            replacement_device,
            receiver.clone(),
            enhanced_outbound.clone(),
            device_mode,
            update.mtu,
        );
        if replacement.inbound_task.is_running() && replacement.outbound_task.is_running() {
            let already_replaced = {
                let state = self.device.lock().await;
                state
                    .runtime
                    .as_ref()
                    .context("虚拟网卡尚未启动")?
                    .task
                    .is_some()
            };
            if already_replaced {
                // Do not await while holding DeviceState: a concurrent stop
                // needs the same mutex to finish its cleanup.
                replacement.inbound_task.stop().await;
                replacement.outbound_task.stop().await;
                return Err(anyhow::anyhow!("虚拟网卡任务已被并发替换"));
            }
            let mut state = self.device.lock().await;
            let runtime = state.runtime.as_mut().context("虚拟网卡尚未启动")?;
            // The state can only change while the lock was released above.
            if runtime.task.is_some() {
                drop(state);
                replacement.inbound_task.stop().await;
                replacement.outbound_task.stop().await;
                return Err(anyhow::anyhow!("虚拟网卡任务已被并发替换"));
            }
            runtime.task = Some(replacement);
            state.network = update.network;
            state.ipv6_unavailable = false;
            #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
            {
                state.ipv6_routes = None;
            }
            state.mtu = update.mtu;
            state.dns = None;
            #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
            self.dns_update_pending.store(true, Ordering::Release);
            // Dropping the old task after the new one is live closes its fd.
            drop(old_task);
            return Ok(());
        }

        replacement.inbound_task.stop().await;
        replacement.outbound_task.stop().await;
        log::error!("新的虚拟网卡任务启动失败，虚拟网卡任务保持停止状态");
        bail!("无法启动新的虚拟网卡任务")
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
impl DeviceTask {
    async fn stop_intentionally(&mut self) {
        self.intentional_stop.store(true, Ordering::Release);
        tokio::join!(self.inbound_task.stop(), self.outbound_task.stop());
    }
}

fn create_device(config: DeviceConfig) -> anyhow::Result<AsyncDevice> {
    #[cfg(unix)]
    use std::os::fd::IntoRawFd;
    #[cfg(target_os = "android")]
    {
        let fd = config
            .tun_fd
            .context("Android requires a VpnService TUN fd")?;
        // SAFETY: The fd comes directly from ParcelFileDescriptor returned by
        // VpnService.Builder.establish and remains open for the network lifetime.
        return unsafe { Ok(AsyncDevice::from_fd(fd.into_raw_fd())?) };
    }
    #[cfg(not(target_os = "android"))]
    {
        #[cfg(unix)]
        if let Some(fd) = config.tun_fd {
            // SAFETY: Caller must ensure fd is a valid, open file descriptor for a TUN device.
            // Using an invalid fd may cause undefined behavior.
            unsafe { return Ok(AsyncDevice::from_fd(fd.into_raw_fd())?) }
        }
        let mut builder = DeviceBuilder::new();
        builder = builder.layer(match config.device_mode {
            DeviceMode::Tap => Layer::L2,
            DeviceMode::Tun => Layer::L3,
            DeviceMode::No => bail!("cannot create a device in no mode"),
        });
        if let Some(tun_name) = config.tun_name {
            builder = builder.name(tun_name);
        }
        #[cfg(any(
            target_os = "windows",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "macos",
            target_os = "netbsd"
        ))]
        if let Some(mac_addr) = config.mac_addr {
            builder = builder.mac_addr(mac_addr);
        }
        // 路由跃点不随 builder 设置：tun-rs 的 builder.metric 会在 build 阶段
        // 依次读取 IPv4、IPv6 的 IP 接口行，任一失败即整次建网卡失败。IPv6 被
        // 策略关闭的机器（Tcpip6\Parameters\DisabledComponents）上不存在 IPv6
        // 接口行，GetIpInterfaceEntry 返回 ERROR_NOT_FOUND(1168)，表现为
        // “创建 TUN 失败: 找不到元素”。改为建网后尽力设置，见下方 set_metric。
        #[cfg(target_os = "linux")]
        if config.device_mode == DeviceMode::Tun {
            builder = builder.offload(true);
        }
        let dev = builder.build_async().map_err(|error| {
            let context = device_creation_error_context(config.device_mode, &error);
            anyhow::Error::new(error).context(context)
        })?;
        // MTU 不随 builder 设置：tun-rs 2.8.1 在 Windows 上经 builder.mtu
        // 建网必然以 ERROR_INVALID_PARAMETER 失败（建网后立即执行 netsh 的
        // 时序问题，具名/匿名建网均复现）。建网后走与热更新相同的 set_mtu
        // 路径，时序与运行期改 MTU 一致。
        if let Some(mtu) = config.mtu {
            dev.set_mtu(mtu)
                .map_err(|error| anyhow::anyhow!("设置MTU失败: {error}"))?;
        }
        // 跃点只影响路由优先级，失败不应拖垮组网：tun-rs 的 set_metric 先写
        // IPv4 再写 IPv6，IPv6 接口行缺失（系统禁用 IPv6）时最后会返回
        // ERROR_NOT_FOUND，此时 IPv4 跃点已经生效，忽略该错误即可。
        #[cfg(windows)]
        if let Err(error) = dev.set_metric(1) {
            log::debug!("设置虚拟网卡跃点失败（忽略）: {error}");
        }
        #[cfg(target_os = "linux")]
        {
            _ = dev.set_tx_queue_len(1000);
        }
        Ok(dev)
    }
}

#[cfg_attr(target_os = "android", allow(dead_code))]
fn device_creation_error_context(mode: DeviceMode, error: &io::Error) -> &'static str {
    let permission_denied = error.kind() == io::ErrorKind::PermissionDenied || {
        #[cfg(windows)]
        {
            error.raw_os_error() == Some(5)
        }
        #[cfg(not(windows))]
        {
            false
        }
    };

    if permission_denied {
        return match mode {
            DeviceMode::Tap => "创建 TAP 失败：权限不足，请尝试以管理员身份运行程序",
            DeviceMode::Tun => "创建 TUN 失败：权限不足，请尝试以管理员身份运行程序",
            DeviceMode::No => "创建虚拟网卡失败：权限不足，请尝试以管理员身份运行程序",
        };
    }

    match mode {
        DeviceMode::Tap if cfg!(windows) => {
            "创建 TAP 失败；Windows TAP 模式需要预先安装 tap-windows (tap0901) 驱动"
        }
        DeviceMode::Tap => "创建 TAP 失败",
        DeviceMode::Tun | DeviceMode::No => "创建 TUN 失败",
    }
}
/// 仅缓存完整成功的 DNS 更新；失败可能已部分修改网卡，必须使旧缓存失效。
/// 首次启动且配置为空时直接标记为空，不主动改动系统默认 DNS。
#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
fn apply_dns_update(
    applied: &mut Option<Vec<Ipv4Addr>>,
    servers: &[Ipv4Addr],
    managed: bool,
    apply: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    if applied.as_deref() == Some(servers) {
        return Ok(());
    }
    if !managed && applied.is_none() && servers.is_empty() {
        *applied = Some(Vec::new());
        return Ok(());
    }
    *applied = None;
    apply()?;
    *applied = Some(servers.to_vec());
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
impl Drop for DeviceState {
    fn drop(&mut self) {
        if let Some(alias) = self.dns_alias.take()
            && let Err(error) = crate::tun::dns::apply_interface_dns(&alias, &[])
        {
            log::warn!("退出时恢复虚拟网卡 {alias} DNS 失败: {error:#}");
        }
    }
}

fn create(
    task_group: &TaskGroup,
    device: Arc<AsyncDevice>,
    receiver: Arc<tokio::sync::Mutex<Receiver<TransmissionBytes>>>,
    enhanced_outbound: Arc<EnhancedOutbound>,
    device_mode: DeviceMode,
    mtu: Option<u16>,
) -> DeviceTask {
    let codec = BytesCodec::new(device_mode, mtu.unwrap_or(crate::core::DEFAULT_MTU));
    let mut device_framed_read = DeviceFramedRead::new(device.clone(), codec.clone());
    device_framed_read.set_read_buffer_size(2048);
    let device_framed_write = DeviceFramedWrite::new(device.clone(), codec.clone());
    let outbound_device = device.clone();
    #[cfg(target_os = "android")]
    let tcp_nat = Arc::new(std::sync::Mutex::new(
        super::android_tcp_nat::AndroidTcpNat::default(),
    ));
    #[cfg(target_os = "android")]
    let inbound_tcp_nat = tcp_nat.clone();

    // 读写两个方向独立运行；任一方向结束（出错或设备关闭）都会停止整个任务组，
    // 避免虚拟网卡失效后其他任务继续运行。
    let intentional_stop = Arc::new(AtomicBool::new(false));
    let inbound_stop = intentional_stop.clone();
    let inbound_group = task_group.clone();
    let inbound_task = task_group.spawn_restartable(async move {
        if let Err(e) = in_device_loop(
            receiver,
            device_framed_write,
            #[cfg(target_os = "android")]
            inbound_tcp_nat,
        )
        .await
        {
            log::error!("in_device_loop error, stopping all tasks: {e:?}");
        } else {
            log::warn!("in_device_loop exited, stopping all tasks");
        }
        if !inbound_stop.load(Ordering::Acquire) {
            inbound_group.stop();
        }
    });
    let outbound_stop = intentional_stop.clone();
    let outbound_group = task_group.clone();
    let outbound_task = task_group.spawn_restartable(async move {
        if let Err(e) = out_device_loop(
            device_framed_read,
            outbound_device,
            enhanced_outbound,
            device_mode,
            #[cfg(target_os = "android")]
            tcp_nat,
        )
        .await
        {
            log::error!("out_device_loop error, stopping all tasks: {e:?}");
        } else {
            log::warn!("out_device_loop exited, stopping all tasks");
        }
        if !outbound_stop.load(Ordering::Acquire) {
            outbound_group.stop();
        }
    });

    DeviceTask {
        codec,
        device,
        inbound_task,
        outbound_task,
        intentional_stop,
    }
}

async fn in_device_loop(
    receiver: Arc<tokio::sync::Mutex<Receiver<TransmissionBytes>>>,
    mut device_framed_write: DeviceFramedWrite<BytesCodec, Arc<AsyncDevice>>,
    #[cfg(target_os = "android")] tcp_nat: Arc<
        std::sync::Mutex<super::android_tcp_nat::AndroidTcpNat>,
    >,
) -> anyhow::Result<()> {
    loop {
        let data = {
            let mut receiver = receiver.lock().await;
            receiver.recv().await
        };
        let Some(data) = data else {
            break;
        };
        #[cfg(target_os = "android")]
        let data = {
            let mut data = data;
            tcp_nat.lock().unwrap().inbound(data.as_mut());
            data
        };
        match device_framed_write.send(data).await {
            Ok(_) => {}
            Err(e) if is_recoverable_tun_io_error(&e) => {
                log::debug!("recoverable send to virtual device error, dropping packet: {e:?}");
            }
            Err(e) => {
                log::error!("send to virtual device error: {:?}", e);
                return Err(anyhow::anyhow!(e));
            }
        }
    }
    Ok(())
}

async fn out_device_loop(
    mut device_framed_read: DeviceFramedRead<BytesCodec, Arc<AsyncDevice>>,
    device: Arc<AsyncDevice>,
    enhanced_outbound: Arc<EnhancedOutbound>,
    device_mode: DeviceMode,
    #[cfg(target_os = "android")] tcp_nat: Arc<
        std::sync::Mutex<super::android_tcp_nat::AndroidTcpNat>,
    >,
) -> anyhow::Result<()> {
    #[cfg(target_os = "android")]
    let mut interface_addresses = super::android_tcp_nat::InterfaceAddresses::default();
    while let Some(rs) = device_framed_read.next().await {
        let bytes_mut = match rs {
            Ok(bytes) => bytes,
            Err(e) if is_recoverable_tun_io_error(&e) => {
                log::debug!("recoverable read from virtual device error, skipping packet: {e:?}");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if device_mode == DeviceMode::Tap {
            if let Some(reply) = enhanced_outbound.ethernet_outbound(bytes_mut).await {
                device.send(reply.as_ref()).await?;
            }
        } else {
            #[cfg(target_os = "android")]
            if enhanced_outbound.try_handle_android_tun_outbound(bytes_mut.as_ref()).await {
                continue;
            }
            #[cfg(target_os = "android")]
            let bytes_mut = {
                let mut bytes_mut = bytes_mut;
                if !tcp_nat.lock().unwrap().outbound(
                    bytes_mut.as_mut(),
                    |destination| enhanced_outbound.overlay_for_remote(destination),
                    |source| interface_addresses.contains(source),
                ) {
                    continue;
                }
                bytes_mut
            };
            enhanced_outbound.ip_outbound(bytes_mut).await;
        }
    }
    Ok(())
}

fn is_recoverable_tun_io_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::InvalidInput
    ) {
        return true;
    }

    #[cfg(unix)]
    if let Some(code) = error.raw_os_error() {
        return matches!(
            code,
            libc::EINTR | libc::EAGAIN | libc::ENOBUFS | libc::EMSGSIZE | libc::EINVAL
        );
    }

    #[cfg(windows)]
    if let Some(code) = error.raw_os_error() {
        return is_recoverable_windows_tun_error_code(code);
    }

    false
}

#[cfg(any(windows, test))]
fn is_recoverable_windows_tun_error_code(code: i32) -> bool {
    // Transient Win32 / Wintun ring-buffer exhaustion or per-packet errors
    // must drop the single packet rather than tearing down the whole instance.
    const ERROR_NOT_ENOUGH_MEMORY: i32 = 8;
    const ERROR_BUFFER_OVERFLOW: i32 = 111;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const ERROR_IO_PENDING: i32 = 997;
    const ERROR_NO_SYSTEM_RESOURCES: i32 = 1450;

    matches!(
        code,
        ERROR_NOT_ENOUGH_MEMORY
            | ERROR_BUFFER_OVERFLOW
            | ERROR_INSUFFICIENT_BUFFER
            | ERROR_IO_PENDING
            | ERROR_NO_SYSTEM_RESOURCES
    )
}

#[derive(Clone)]
struct BytesCodec {
    // Both directions share the live MTU. TAP carries Ethernet, not raw IP.
    mtu: Option<Arc<AtomicU16>>,
}

impl BytesCodec {
    fn new(mode: DeviceMode, mtu: u16) -> Self {
        Self {
            mtu: (mode == DeviceMode::Tun).then(|| Arc::new(AtomicU16::new(mtu))),
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    fn set_mtu(&self, mtu: u16) {
        if let Some(current) = &self.mtu {
            current.store(mtu, Ordering::Relaxed);
        }
    }

    fn clamp(&self, packet: &mut [u8]) {
        if let Some(mtu) = &self.mtu {
            super::mss::clamp(packet, mtu.load(Ordering::Relaxed));
        }
    }
}

impl Decoder for BytesCodec {
    type Item = TransmissionBytes;
    type Error = io::Error;

    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<TransmissionBytes>, io::Error> {
        if !buf.is_empty() {
            let needed = HEAD_LENGTH + buf.len();
            let mut bytes = if needed <= 2048 {
                TransmissionBytes::new_offset(HEAD_LENGTH)
            } else {
                TransmissionBytes::with_capacity(HEAD_LENGTH, needed)
            };
            bytes.put(buf)?;
            self.clamp(bytes.as_mut());
            buf.clear();
            Ok(Some(bytes))
        } else {
            Ok(None)
        }
    }
}

impl Encoder<TransmissionBytes> for BytesCodec {
    type Error = io::Error;

    fn encode(&mut self, mut data: TransmissionBytes, buf: &mut BytesMut) -> Result<(), io::Error> {
        self.clamp(data.as_mut());
        buf.reserve(data.len());
        buf.extend_from_slice(&data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    #[tokio::test]
    async fn dns_failure_remains_pending_for_a_later_network_snapshot() {
        let owner = crate::utils::task_control::TaskGroupManager::new();
        let (group, _guard) = owner.create_task().unwrap();
        let manager = DeviceIOManager::new(group);
        assert!(!manager.dns_update_pending());
        assert!(
            manager
                .set_dns(&[Ipv4Addr::new(10, 26, 0, 3)])
                .await
                .is_err()
        );
        assert!(manager.dns_update_pending());
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    #[test]
    fn partial_dns_change_requires_reset_even_without_cached_servers() {
        let mut applied = None;
        apply_dns_update(&mut applied, &[], false, || panic!("untouched adapter")).unwrap();
        let server = [Ipv4Addr::LOCALHOST];
        assert!(apply_dns_update(&mut applied, &server, true, || anyhow::bail!("partial")).is_err());
        assert!(apply_dns_update(&mut applied, &[], true, || anyhow::bail!("reset failed")).is_err());
        let mut reset = false;
        apply_dns_update(&mut applied, &[], true, || {
            reset = true;
            Ok(())
        }).unwrap();
        assert!(reset);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    #[test]
    fn failed_dns_update_can_retry_or_restore_previous_servers() {
        let first = vec![Ipv4Addr::new(10, 26, 0, 3)];
        let second = vec![Ipv4Addr::new(10, 26, 0, 4)];
        let mut applied = None;
        // A failed startup attempt must not suppress an identical retry.
        assert!(apply_dns_update(&mut applied, &first, true, || anyhow::bail!("netsh failed")).is_err());
        assert!(applied.is_none());
        apply_dns_update(&mut applied, &first, true, || Ok(())).unwrap();
        apply_dns_update(&mut applied, &first, true, || panic!("already applied")).unwrap();
        // A partial update can invalidate even the previously successful list.
        assert!(
            apply_dns_update(&mut applied, &second, true, || anyhow::bail!("partial update")).is_err()
        );
        assert!(applied.is_none());
        let mut restored = false;
        apply_dns_update(&mut applied, &first, true, || {
            restored = true;
            Ok(())
        })
        .unwrap();
        assert!(restored);
        apply_dns_update(&mut applied, &[], true, || Ok(())).unwrap();
        assert_eq!(applied, Some(Vec::new()));
    }

    #[test]
    fn permission_denied_suggests_running_as_administrator() {
        let error = io::Error::new(io::ErrorKind::PermissionDenied, "access denied");

        assert_eq!(
            device_creation_error_context(DeviceMode::Tun, &error),
            "创建 TUN 失败：权限不足，请尝试以管理员身份运行程序"
        );
    }

    #[test]
    fn unrelated_error_keeps_the_original_hint() {
        let error = io::Error::new(io::ErrorKind::NotFound, "driver not found");

        assert_eq!(
            device_creation_error_context(DeviceMode::Tun, &error),
            "创建 TUN 失败"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_access_denied_code_suggests_running_as_administrator() {
        let error = io::Error::from_raw_os_error(5);

        assert_eq!(
            device_creation_error_context(DeviceMode::Tap, &error),
            "创建 TAP 失败：权限不足，请尝试以管理员身份运行程序"
        );
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "tvos")))]
    #[test]
    fn tun_clamps_both_directions_after_mtu_change_and_skips_tap() {
        let mut ip = [0u8; 44];
        ip[0] = 0x45;
        ip[3] = 44;
        ip[9] = 6;
        ip[32] = 0x60;
        ip[33] = 2;
        ip[40..].copy_from_slice(&[2, 4, 5, 180]);
        let codec = BytesCodec::new(DeviceMode::Tun, 1380);
        let mut read = codec.clone();
        let mut write = codec.clone();
        let packet = read.decode(&mut BytesMut::from(&ip[..])).unwrap().unwrap();
        assert_eq!(&packet[42..], &1340u16.to_be_bytes());
        codec.set_mtu(1280);
        let mut out = BytesMut::new();
        write.encode(packet, &mut out).unwrap();
        assert_eq!(&out[42..], &1240u16.to_be_bytes());
        let packet = read.decode(&mut BytesMut::from(&ip[..])).unwrap().unwrap();
        assert_eq!(&packet[42..], &1240u16.to_be_bytes());
        let mut tap = BytesCodec::new(DeviceMode::Tap, 1280);
        let packet = tap.decode(&mut BytesMut::from(&ip[..])).unwrap().unwrap();
        assert_eq!(packet.as_ref(), &ip[..]);
    }

    #[test]
    fn bytes_codec_decodes_packets_larger_than_default_buffer() {
        let mut codec = BytesCodec::new(DeviceMode::Tun, 1380);
        let mut buf = BytesMut::from(&vec![0x5a; 2048][..]);
        let packet = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(packet.len(), 2048);
        assert!(buf.is_empty());
    }

    #[test]
    fn tun_error_classifier_keeps_transient_windows_errors_recoverable() {
        for code in [8, 111, 122, 997, 1450] {
            assert!(is_recoverable_windows_tun_error_code(code));
        }
        assert!(!is_recoverable_windows_tun_error_code(6));
        assert!(!is_recoverable_windows_tun_error_code(38));
        assert!(is_recoverable_tun_io_error(&io::Error::from(
            io::ErrorKind::WouldBlock
        )));
        assert!(is_recoverable_tun_io_error(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
        assert!(!is_recoverable_tun_io_error(&io::Error::from(
            io::ErrorKind::BrokenPipe
        )));
    }
}
