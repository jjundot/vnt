# VNT Desktop

基于 Tauri 2 + Vue 3 的 VNT PC 客户端。安装包内置独立的 `vnt2_web` 内核程序，桌面壳通过带访问令牌的本机 HTTP 接口管理内核。

桌面端与 Web 端共用 `vnt-web/ui/src/` 下的同一套 Vue 应用、路由、状态、组件和样式。`vnt-desktop/src/main.js` 只负责注册 Tauri 命令桥接，不维护第二套界面代码。

## 功能

- 桌面工作台：总览、实例、在线设备、路由和配置管理
- 多实例启动、停止、重启及启动日志
- 表单 / TOML 双模式配置编辑
- 原生窗口、系统托盘、单实例运行
- 关闭主窗口时隐藏到托盘，托盘菜单可彻底退出
- 深浅主题与 `Ctrl/Cmd + 1~5` 页面快捷键
- 响应式布局：桌面侧栏、移动端顶部栏和抽屉导航
- 桌面工作台默认启动内置 `vnt2_web`，通过 HTTP API 访问独立内核
- 设置页可修改监听地址、端口和访问令牌，并保存配置后重启内核
- Windows 可由桌面程序将安装目录内的 `vnt2_web` 注册为系统服务，由服务接管内核运行；卸载服务后自动切回桌面进程托管
- 安装服务后可启用开机启动；服务安装、配置、启停、卸载及更新均由桌面程序统一管理，并按需请求管理员权限
- Web API 强制使用 Bearer 令牌鉴权，令牌可在桌面端重新生成
- 关于页可手动检查新版本，并从 GitHub Releases 下载安装包。

桌面数据存放在系统应用数据目录的 `com.vnt.desktop` 下，包括 `vnt_config`、组网自启动记录、`web_access.toml`、日志及 Windows 下的 `wintun.dll`。未安装服务时内核随桌面程序启动和退出；安装服务后由 Windows 服务保持运行。

Windows 安装包卸载时会先通过桌面程序删除 `VntWeb` 服务：NSIS 使用卸载前钩子，MSI 使用提升后的 WiX 自定义操作，避免服务残留并指向已删除的 sidecar。

## 开发

要求：Rust、Node.js、pnpm，以及 Tauri 2 对应的系统依赖。

依赖由仓库根目录的 pnpm workspace 统一管理：

```powershell
pnpm install
pnpm dev:desktop
```

只验证前端：

```powershell
pnpm build:desktop-ui
```

验证 Rust 桌面模块：

```powershell
cargo check -p vnt-desktop
```

## 打包

```powershell
pnpm build:desktop
```

Windows 使用虚拟网卡模式时，可能需要以管理员身份运行；TAP（二层）模式还需要预先安装 `tap-windows`（`tap0901`）驱动，内置的 `wintun.dll` 只用于 TUN（三层）模式。

### 发布桌面安装包

推送版本标签后，Release 流水线会构建 Windows EXE 和 MSI 安装包，并在发布说明中列出下载链接。用户可从 GitHub Releases 下载并手动安装新版本。

## 应用图标

图标母版保存在 `vnt-desktop/assets/vnt-icon-master.png`。需要重新生成各平台图标时，在仓库根目录执行：

```powershell
pnpm --filter vnt-desktop tauri icon assets/vnt-icon-master.png --ios-color '#4F46E5'
```
