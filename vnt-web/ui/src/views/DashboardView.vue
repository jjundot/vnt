<script setup>
import { computed, ref } from "vue";
import { useAppStore } from "../stores/app";
import { useUiStore } from "../stores/ui";
import { cleanRoutes, setRoutePolicyMode, toggleRoutes, updateGeoip } from "../api";
import StartPanel from "../components/StartPanel.vue";
import InstanceCard from "../components/InstanceCard.vue";
import EmptyState from "../components/EmptyState.vue";

const app = useAppStore();
const ui = useUiStore();
const routeActionBusy = ref(false);
const geoipUpdating = ref(false);

// 在线设备数:汇总各 running 实例 info 的在线数
const onlineDevices = computed(() =>
  Object.values(app.instances).reduce(
    (sum, info) => sum + (info?.online_client_num || 0),
    0,
  ),
);

// 服务器连接:已连接的 running 实例数 / running 总数
const serverConnected = computed(() => {
  const running = app.instanceList.filter((i) => i.status === "running");
  const connected = running.filter((i) => {
    const info = app.instances[i.file_name];
    return info?.server_info?.some((s) => s.connected);
  });
  return { connected: connected.length, total: running.length };
});

const tunnelListenAddresses = computed(() => {
  const addrs = app.selectedInfo?.tunnel_listen_addrs || [];
  return [...new Set(addrs.map(({ protocol, address }) => [protocol, address].filter(Boolean).join(" ")))];
});

// 按顺序列出网卡 DNS；空列表显示系统 DNS。
const dnsSummary = computed(() => {
  const info = app.selectedInfo;
  const values = (info?.dns || []).map((s) => String(s).trim()).filter(Boolean);
  if (values.length === 0) return "系统 DNS";
  return values.map((v, i) => v + (i === 0 ? "（主）" : "（备）")).join("\n");
});

const routeControl = computed(() => app.selectedInfo?.route_control || null);

const udpStunLabels = {
  success: "成功",
  waiting: "等待响应",
  dns_failed: "失败 · 无法解析服务器",
  send_failed: "失败 · UDP 无法发送",
  timeout: "失败 · 响应超时",
  symmetric: "未探测 · 对称 NAT",
  disabled: "未探测 · P2P 已关闭",
};

const localNetworkDetails = computed(() => {
  const info = app.selectedInfo;
  const stun = info?.udp_stun_state;
  return [
    { label: "局域网 IP / 前缀", value: info?.local_access_subnet },
    { label: "本机局域网 UDP 候选", value: info?.local_lan_udp_candidate },
    {
      label: "UDP STUN（IPv4）",
      value: udpStunLabels[stun] || "尚未探测",
      color: stun === "success"
        ? "text-green-700 dark:text-green-400"
        : ["dns_failed", "send_failed", "timeout"].includes(stun)
          ? "text-red-700 dark:text-red-400"
          : "",
    },
    { label: "UDP 公网映射", value: info?.udp_stun_mapping },
    { label: "VNT 分流 DNS", value: routeControl.value?.split_dns?.listen_addr },
  ];
});

const extractDefaultExit = (list) => {
  for (const item of list || []) {
    const [cidr, target] = String(item || "").split(",").map((s) => s.trim());
    if (cidr === "0.0.0.0/0" && target) return target;
  }
  return "";
};

const activeExitGateway = computed(() => {
  const manual = extractDefaultExit(app.selectedInfo?.input);
  if (manual) return { ip: manual, auto: false };
  const auto = extractDefaultExit(app.selectedInfo?.automatic_input);
  if (auto) return { ip: auto, auto: true };
  return null;
});

const geoipSourceLabel = computed(() => {
  const src = routeControl.value?.geoip?.source;
  if (src === "dynamic") return "动态库";
  if (src === "builtin") return "预置回退库";
  return "未加载";
});

const policyModes = [
  { value: "smart", label: "智能分流" },
  { value: "full", label: "全隧道" },
  { value: "lan", label: "仅内网" },
];

const handleSwitchPolicyMode = async (mode) => {
  if (!app.selectedInstance || routeActionBusy.value) return;
  routeActionBusy.value = true;
  try {
    await setRoutePolicyMode(app.selectedInstance, mode);
    const label = policyModes.find((m) => m.value === mode)?.label || mode;
    ui.toast.success(`已切换为「${label}」模式`);
    await app.fetchInstanceInfo(app.selectedInstance);
  } catch (e) {
    ui.toast.error(e.message);
  } finally {
    routeActionBusy.value = false;
  }
};

const handleToggleRoutes = async () => {
  if (!app.selectedInstance || routeActionBusy.value) return;
  const next = !(routeControl.value?.enabled ?? true);
  routeActionBusy.value = true;
  try {
    await toggleRoutes(app.selectedInstance, next);
    ui.toast.success(next ? "已开启分流路由与隧道 DNS" : "已暂停分流路由与隧道 DNS");
    await app.fetchInstanceInfo(app.selectedInstance);
  } catch (e) {
    ui.toast.error(e.message);
  } finally {
    routeActionBusy.value = false;
  }
};

const handleCleanRoutes = async () => {
  if (routeActionBusy.value) return;
  routeActionBusy.value = true;
  try {
    const report = await cleanRoutes(app.selectedInstance || null);
    ui.toast.success(`已清理系统路由（清理条目: ${report.routes_removed}，DNS 恢复: ${report.dns_restored ? "是" : "否"}）`);
    await app.fetchInstanceInfo(app.selectedInstance);
  } catch (e) {
    ui.toast.error(e.message);
  } finally {
    routeActionBusy.value = false;
  }
};

const handleUpdateGeoip = async () => {
  if (!app.selectedInstance || geoipUpdating.value) return;
  geoipUpdating.value = true;
  try {
    const res = await updateGeoip(app.selectedInstance);
    ui.toast.success(`GeoIP 更新成功（${res.source}，${res.cidr_count} 条 CIDR）`);
    await app.fetchInstanceInfo(app.selectedInstance);
  } catch (e) {
    ui.toast.error(e.message);
  } finally {
    geoipUpdating.value = false;
  }
};

</script>

<template>
  <div class="page-stack">
    <!-- 统计卡片 -->
    <div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
      <div class="card">
        <div class="text-xs font-medium muted">运行实例</div>
        <div class="mt-2 text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
          {{ app.runningCount
          }}<span class="ml-1 text-sm font-normal muted">/ {{ app.instanceList.length }}</span>
        </div>
      </div>
      <div class="card">
        <div class="text-xs font-medium muted">配置总数</div>
        <div class="mt-2 text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
          {{ app.configList.length }}
        </div>
      </div>
      <div class="card">
        <div class="text-xs font-medium muted">在线设备</div>
        <div
          class="mt-2 text-2xl font-bold tabular-nums"
          :class="onlineDevices > 0 ? 'text-green-600 dark:text-green-400' : 'text-slate-900 dark:text-white'"
        >
          {{ onlineDevices }}
        </div>
      </div>
      <div class="card">
        <div class="text-xs font-medium muted">服务器连接</div>
        <div class="mt-2 text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
          <template v-if="serverConnected.total > 0">
            <span :class="serverConnected.connected > 0 ? 'text-green-600 dark:text-green-400' : 'text-red-500'">{{
              serverConnected.connected
            }}</span>
            <span class="text-sm font-normal muted">/ {{ serverConnected.total }} 已连接</span>
          </template>
          <span v-else class="muted">-</span>
        </div>
      </div>
    </div>

    <!-- 启动组网 -->
    <StartPanel />

    <!-- 实例列表 -->
    <div>
      <div class="mb-3 flex items-center justify-between">
        <h2 class="text-base font-bold text-slate-900 dark:text-white">组网实例</h2>
        <span v-if="app.instanceList.length > 0" class="text-xs muted">点击卡片查看详情</span>
      </div>
      <EmptyState
        v-if="app.instanceList.length === 0"
        :text="app.configList.length === 0 ? '暂无配置，请先新建配置' : '暂无运行中的组网，请在上方选择配置启动'"
      />
      <TransitionGroup v-else name="card-list" tag="div" class="grid grid-cols-1 gap-4 md:grid-cols-2">
        <InstanceCard v-for="inst in app.instanceList" :key="inst.file_name" :inst="inst" selectable />
      </TransitionGroup>
    </div>

    <!-- 选中实例详情 -->
    <template v-if="app.selectedInstance && app.selectedInfo">
      <div class="card">
        <h2 class="mb-4 text-lg font-bold text-slate-900 dark:text-white">
          网络详情
          <span class="ml-2 text-sm font-medium text-indigo-600 dark:text-indigo-400">{{
            app.selectedConfigName
          }}</span>
        </h2>
        <div class="grid grid-cols-1 gap-4 text-sm md:grid-cols-2">
          <div class="flex justify-between border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">虚拟 IP / 掩码</span>
            <span class="font-mono tabular-nums text-slate-900 dark:text-white"
              >{{ app.selectedInfo.ip || "-" }} / {{ app.selectedInfo.prefix_len ?? "-" }}</span
            >
          </div>
          <div class="flex justify-between border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">网关</span>
            <span class="font-mono text-slate-900 dark:text-white">{{ app.selectedInfo.gateway || "-" }}</span>
          </div>
          <div class="flex justify-between border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">网络编号</span>
            <span class="font-mono text-slate-900 dark:text-white">{{ app.selectedInfo.network_code || "-" }}</span>
          </div>
          <div class="flex justify-between border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">MTU</span>
            <span class="font-mono tabular-nums text-slate-900 dark:text-white">{{ app.selectedInfo.mtu || "" }}</span>
          </div>
          <div class="flex justify-between gap-4 border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">网卡 DNS</span>
            <span
              class="min-w-0 flex-1 whitespace-pre-line break-all text-right font-mono text-slate-900 dark:text-white"
              >{{ dnsSummary }}</span
            >
          </div>
          <div class="flex justify-between border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">NAT 类型</span>
            <span class="font-mono text-indigo-600 dark:text-indigo-400">{{
              app.selectedInfo.nat_type || "-"
            }}</span>
          </div>
          <div
            v-for="detail in localNetworkDetails"
            :key="detail.label"
            class="flex justify-between gap-4 border-b border-slate-100 pb-2 dark:border-slate-700"
          >
            <span class="muted">{{ detail.label }}</span>
            <span
              class="min-w-0 flex-1 break-all text-right font-mono"
              :class="detail.color || 'text-slate-900 dark:text-white'"
            >{{ detail.value || "-" }}</span>
          </div>
          <div class="flex gap-4 border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">公网 IPv6</span>
            <span
              class="min-w-0 flex-1 break-all text-right font-mono text-slate-900 dark:text-white"
              :title="app.selectedInfo.public_ipv6"
              >{{ app.selectedInfo.public_ipv6 || "-" }}</span
            >
          </div>
          <div class="flex gap-4 border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">隧道监听地址</span>
            <span
              class="min-w-0 flex-1 whitespace-pre-line break-all text-right font-mono text-slate-900 dark:text-white"
              :title="tunnelListenAddresses.join('\n')"
              >{{ tunnelListenAddresses.join('\n') || "-" }}</span
            >
          </div>
          <div class="flex justify-between border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">设备名称</span>
            <span class="text-slate-900 dark:text-white">{{ app.selectedInfo.name || "-" }}</span>
          </div>
          <div class="flex gap-4 border-b border-slate-100 pb-2 dark:border-slate-700">
            <span class="muted">设备 ID</span>
            <span
              class="min-w-0 flex-1 break-all text-right font-mono text-xs text-slate-500 dark:text-slate-400"
              :title="app.selectedInfo.device_id"
              >{{ app.selectedInfo.device_id || "-" }}</span
            >
          </div>
        </div>
        <div class="mt-4 grid grid-cols-2 gap-3 md:grid-cols-4">
          <div
            v-for="feat in [
              { key: 'encrypt', label: '加密' },
              { key: 'compress', label: '压缩' },
              { key: 'fec', label: 'FEC纠错' },
              { key: 'rtx', label: 'QUIC传输' },
            ]"
            :key="feat.key"
            class="flex items-center gap-2 rounded-lg bg-slate-50 px-3 py-2 dark:bg-slate-800/50"
          >
            <span
              class="h-2 w-2 rounded-full"
              :class="app.selectedInfo[feat.key] ? 'bg-green-500' : 'bg-slate-300 dark:bg-slate-600'"
            ></span>
            <span class="text-sm text-slate-600 dark:text-slate-300">{{ feat.label }}</span>
          </div>
        </div>
        <div class="mt-4">
          <span class="mb-2 block text-sm muted">公网 IPv4</span>
          <div class="flex flex-wrap gap-2">
            <span
              v-for="pip in app.selectedInfo.public_ipv4s"
              :key="pip"
              class="rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-xs tabular-nums text-green-700 dark:border-slate-600 dark:bg-slate-800 dark:text-green-300"
              >{{ pip }}</span
            >
            <span
              v-if="!app.selectedInfo.public_ipv4s || app.selectedInfo.public_ipv4s.length === 0"
              class="text-xs text-slate-400"
              >无</span
            >
          </div>
        </div>
        <div class="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-4">
          <div class="rounded-lg bg-slate-50 p-3 dark:bg-slate-800/50">
            <div class="mb-2 flex items-center justify-between gap-2">
              <span class="text-sm font-medium text-slate-700 dark:text-slate-200">入口路由</span>
              <span class="font-mono text-xs text-slate-400">-i</span>
            </div>
            <div class="flex flex-col gap-1.5">
              <span
                v-for="route in app.selectedInfo.input"
                :key="route"
                class="break-all rounded border border-slate-200 bg-white px-2 py-1 font-mono text-xs text-slate-700 dark:border-slate-600 dark:bg-slate-900/60 dark:text-slate-200"
                >{{ route }}</span
              >
              <span v-if="!app.selectedInfo.input?.length" class="text-xs text-slate-400">无</span>
            </div>
          </div>
          <div class="rounded-lg bg-slate-50 p-3 dark:bg-slate-800/50">
            <div class="mb-2 flex items-center justify-between gap-2">
              <span class="text-sm font-medium text-slate-700 dark:text-slate-200">直连分流</span>
              <span class="font-mono text-xs text-slate-400">direct</span>
            </div>
            <div class="flex flex-col gap-1.5">
              <span
                v-for="rule in app.selectedInfo.direct_route"
                :key="rule"
                class="break-all rounded border border-emerald-200 bg-white px-2 py-1 font-mono text-xs text-emerald-700 dark:border-emerald-900 dark:bg-slate-900/60 dark:text-emerald-300"
                >{{ rule }}</span
              >
              <span v-if="!app.selectedInfo.direct_route?.length" class="text-xs text-slate-400">无</span>
            </div>
          </div>
          <div class="rounded-lg bg-slate-50 p-3 dark:bg-slate-800/50">
            <div class="mb-2 flex items-center justify-between gap-2">
              <span class="text-sm font-medium text-slate-700 dark:text-slate-200">自动同步路由</span>
              <span class="text-xs text-slate-400">实时</span>
            </div>
            <div class="flex flex-col gap-1.5">
              <span
                v-for="route in app.selectedInfo.automatic_input"
                :key="route"
                class="break-all rounded border border-indigo-100 bg-white px-2 py-1 font-mono text-xs text-indigo-700 dark:border-indigo-900 dark:bg-slate-900/60 dark:text-indigo-300"
                >{{ route }}</span
              >
              <span v-if="!app.selectedInfo.automatic_input?.length" class="text-xs text-slate-400">无</span>
            </div>
          </div>
          <div class="rounded-lg bg-slate-50 p-3 dark:bg-slate-800/50">
            <div class="mb-2 flex items-center justify-between gap-2">
              <span class="text-sm font-medium text-slate-700 dark:text-slate-200">出口子网</span>
              <span class="font-mono text-xs text-slate-400">-o</span>
            </div>
            <div class="flex flex-col gap-1.5">
              <span
                v-for="subnet in app.selectedInfo.output"
                :key="subnet"
                class="break-all rounded border border-slate-200 bg-white px-2 py-1 font-mono text-xs text-slate-700 dark:border-slate-600 dark:bg-slate-900/60 dark:text-slate-200"
                >{{ subnet }}</span
              >
              <span v-if="!app.selectedInfo.output?.length" class="text-xs text-slate-400">无</span>
            </div>
          </div>
        </div>

        <!-- 系统分流路由 & 一键策略模式快捷控制 -->
        <div
          v-if="routeControl"
          class="mt-4 space-y-2.5 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-700 dark:bg-slate-800/50"
        >
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex flex-wrap items-center gap-2.5 text-xs">
              <span
                class="rounded-full px-2.5 py-1 font-medium"
                :class="
                  routeControl.enabled
                    ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300'
                    : 'bg-amber-100 text-amber-700 dark:bg-amber-900/40 dark:text-amber-300'
                "
              >
                分流路由：{{ routeControl.enabled ? "运行中" : "已暂停" }} ({{ routeControl.mode }})
              </span>
              <span class="text-slate-600 dark:text-slate-300">
                系统路由 <strong class="font-mono">{{ routeControl.installed_system_route_count }}</strong> 条
              </span>
              <span v-if="activeExitGateway" class="text-slate-600 dark:text-slate-300">
                远端出口 <strong class="font-mono text-indigo-600 dark:text-indigo-400">{{ activeExitGateway.ip }}</strong><span v-if="activeExitGateway.auto" class="ml-0.5 text-[10px] text-slate-400">(自动)</span>
              </span>
              <span
                v-else-if="routeControl.policy_mode === 'smart' || routeControl.policy_mode === 'full'"
                class="text-amber-600 dark:text-amber-400"
              >
                未配置远端出口 (0.0.0.0/0)
              </span>
              <span v-if="routeControl.geoip_enabled && routeControl.geoip?.cidr_count" class="text-slate-600 dark:text-slate-300">
                GeoIP(cn): <strong>{{ geoipSourceLabel }}</strong> ({{ routeControl.geoip.cidr_count }} CIDR)
              </span>
              <span v-if="routeControl.geoip_enabled && routeControl.geoip?.last_error" class="text-amber-600 dark:text-amber-400" :title="routeControl.geoip.last_error">
                上次更新回退
              </span>
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <div class="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 dark:border-slate-600 dark:bg-slate-900">
                <button
                  v-for="m in policyModes"
                  :key="m.value"
                  type="button"
                  :disabled="routeActionBusy"
                  @click="handleSwitchPolicyMode(m.value)"
                  :class="
                    routeControl.enabled && routeControl.policy_mode === m.value
                      ? 'bg-indigo-600 text-white shadow-sm'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
                  "
                  class="rounded-md px-2.5 py-1 text-xs font-medium transition-colors"
                >
                  {{ m.label }}
                </button>
              </div>
              <button
                type="button"
                class="btn-secondary px-3 py-1.5 text-xs"
                :disabled="routeActionBusy"
                @click="handleToggleRoutes"
              >
                {{ routeControl.enabled ? "快速关闭" : "恢复路由" }}
              </button>
              <button
                type="button"
                class="btn-secondary px-3 py-1.5 text-xs"
                :disabled="routeActionBusy"
                @click="handleCleanRoutes"
              >
                一键清理
              </button>
              <button
                v-if="routeControl.geoip_enabled"
                type="button"
                class="btn-secondary px-3 py-1.5 text-xs"
                :disabled="geoipUpdating"
                @click="handleUpdateGeoip"
              >
                {{ geoipUpdating ? "更新中…" : "更新 GeoIP" }}
              </button>
            </div>
          </div>
          <div
            v-if="routeControl.split_dns?.running"
            class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-slate-200/80 pt-2 text-[11px] text-slate-600 dark:border-slate-700 dark:text-slate-300"
          >
            <span>分流 DNS: <strong class="font-mono">{{ routeControl.split_dns.listen_addr }}</strong></span>
            <span>直连 <strong class="font-mono">{{ routeControl.split_dns.direct_queries }}</strong></span>
            <span>海外 <strong class="font-mono">{{ routeControl.split_dns.overseas_queries }}</strong></span>
            <span>缓存命中 <strong class="font-mono">{{ routeControl.split_dns.cache_hits }}</strong> ({{ routeControl.split_dns.cache_entries }} 条)</span>
            <span>屏蔽 IPv6 <strong class="font-mono">{{ routeControl.split_dns.ipv6_blocked }}</strong></span>
          </div>
          <div
            v-if="routeControl.lan_direct_src?.length || routeControl.lan_proxy_src?.length || routeControl.lan_proxy_ifaces?.length"
            class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-slate-200/80 pt-2 text-[11px] text-slate-600 dark:border-slate-700 dark:text-slate-300"
          >
            <span v-if="routeControl.lan_direct_src?.length">LAN 直连排除: <strong class="font-mono">{{ routeControl.lan_direct_src.join(", ") }}</strong></span>
            <span v-if="routeControl.lan_proxy_src?.length">LAN 仅代理: <strong class="font-mono">{{ routeControl.lan_proxy_src.join(", ") }}</strong></span>
            <span v-if="routeControl.lan_proxy_ifaces?.length">入接口白名单: <strong class="font-mono">{{ routeControl.lan_proxy_ifaces.join(", ") }}</strong></span>
          </div>
        </div>
      </div>

      <div class="card p-0 overflow-hidden">
        <div class="border-b border-slate-200 px-6 py-4 dark:border-slate-700">
          <h2 class="text-lg font-bold text-slate-900 dark:text-white">服务器连接列表</h2>
        </div>
        <div class="custom-scrollbar max-h-[400px] overflow-x-auto">
          <table class="table">
            <thead>
              <tr>
                <th>地址</th>
                <th>状态</th>
                <th>延迟</th>
                <th>版本</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(server, idx) in app.selectedInfo.server_info" :key="idx">
                <td class="font-mono">{{ server.server }}</td>
                <td>
                  <span :class="server.connected ? 'badge-green' : 'badge-red'">
                    {{ server.connected ? "已连接" : "未连接" }}
                  </span>
                </td>
                <td class="tabular-nums">{{ server.server_rtt ? server.server_rtt + " ms" : "-" }}</td>
                <td>{{ server.server_version || "-" }}</td>
              </tr>
              <tr v-if="!app.selectedInfo.server_info || app.selectedInfo.server_info.length === 0">
                <td colspan="4" class="text-center text-slate-400">暂无数据</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>
  </div>
</template>
