# OpenWrt 为指定设备启用仅走 VNT

给专用 VLAN 或 SSID 建一个独立三层接口，例如 `br-vntonly`，再将要保护的设备接入这个接口。以下例子使用固定 IPv4 地址，VNT 接口名为 `vnt-tun`。按实际设备更换接口名，并在 VNT 配置中固定 `tun_name`。

1. 在 VNT Web 的「源地址策略」中为专用网段选择「Global」并开启「仅走 VNT」，填入可提供公网出口的远端 VNT 网关，例如 `lan_policies = ["192.168.60.0/24 tunnel 10.26.0.9"]`。配置了入接口限制时，将专用接口纳入限制列表。
2. 在 LuCI 给专用网络及 VNT 接口分别建独立防火墙区域。专用区域的输入和转发策略设为拒绝，仅添加「专用区域 → VNT 区域」转发。保持默认转发策略为拒绝，并检查通配放行规则。关闭软件和硬件流量分载。
3. 安装下方对应的出口检查。区域转发策略之外再做一次检查，这样已经建立的连接在路由变化时也无法改走 WAN。
4. 给客户端设置固定 IPv4、掩码和专用接口的网关地址，DNS 使用经 VNT 可达的 IPv4 服务器。示例会禁止设备访问路由器自身的服务，包括本地 DNS、DHCP、LuCI 和 SSH。请从日常管理网络操作。

## firewall4

在 `/etc/nftables.d/20-vnt-only.nft` 写入以下规则。该目录中的片段位于 `inet fw4` 表内。

```nft
chain vnt_only_forward {
    type filter hook forward priority -5; policy accept;
    meta nfproto ipv4 iifname "br-vntonly" oifname != "vnt-tun" counter drop
}

chain vnt_only_input {
    type filter hook input priority -5; policy accept;
    meta nfproto ipv4 iifname "br-vntonly" counter drop
}
```

用 `fw4 check` 检查语法，再重载防火墙。用 `nft list chain inet fw4 vnt_only_forward` 确认链已加载。

## firewall3

将以下片段保存为 `/etc/vnt-only.firewall`。在 `/etc/config/firewall` 中注册脚本后重载防火墙。

```sh
#!/bin/sh
set -e

iptables -t mangle -C FORWARD -i br-vntonly ! -o vnt-tun -j DROP 2>/dev/null ||
    iptables -t mangle -I FORWARD 1 -i br-vntonly ! -o vnt-tun -j DROP
iptables -t mangle -C INPUT -i br-vntonly -j DROP 2>/dev/null ||
    iptables -t mangle -I INPUT 1 -i br-vntonly -j DROP
```

```uci
config include 'vnt_only'
    option type 'script'
    option path '/etc/vnt-only.firewall'
    option reload '1'
```

用 `iptables -t mangle -S` 检查两条 DROP 规则已加载。OpenWrt 默认从 22.03 起使用 firewall4，以路由器实际启用的防火墙为准。

## 上线前验证

保持设备离线，先完成防火墙配置。启动 VNT 后验证设备的公网出口和 DNS，再保持连接并停止 VNT、移除隧道路由和重启路由器，确认设备在隧道不可用时无法上网。可在 WAN 上抓包确认测试流量没有走物理出口。检查 VLAN 内没有其他可用网关。示例只覆盖 IPv4。关闭或清空路由器防火墙会移除这层保护。
