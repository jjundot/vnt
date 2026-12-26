<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { useAppStore } from "../stores/app";
import { useStartLogStore } from "../stores/startLog";
import { useUiStore } from "../stores/ui";
import { cleanRoutes, getPeers, setRoutePolicyMode, toggleRoutes, updateGeoip } from "../api";
import { formatSpeed } from "../utils/format";
import InstanceSidebar from "../components/InstanceSidebar.vue";
import StartPanel from "../components/StartPanel.vue";
import StatusDot from "../components/StatusDot.vue";

const app = useAppStore();
const startLog = useStartLogStore();
const ui = useUiStore();
const router = useRouter();

const routeActionBusy = ref(false);
const geoipUpdating = ref(false);
const peers = ref([]);
let peerTimer = null;
let lastTrafficMap = {};
let lastFetchTime = 0;

const selectedInst = computed(
  () => app.instanceList.find((i) => i.file_name === app.selectedInstance) || null,
);
const loading = computed(() =>
  selectedInst.value ? !!app.loadingMap[selectedInst.value.file_name] : false,
);
const stopping = computed(() =>
  selectedInst.value ? !!app.stoppingMap[selectedInst.value.file_name] : false,
);

const fetchPeersSnapshot = async () => {
  if (!app.selectedInstance || selectedInst.value?.status !== "running") {
    peers.value = [];
    lastTrafficMap = {};
    lastFetchTime = 0;
    return;
  }
  try {
    const list = (await getPeers(app.selectedInstance)) || [];
    const now = Date.now();
    const elapsed = lastFetchTime > 0 ? (now - lastFetchTime) / 1000 : 0;
    const nextTraffic = {};
    for (const peer of list) {
      if (peer.traffic) {
        const prev = lastTrafficMap[peer.ip];
        if (prev && elapsed > 0) {
          peer.traffic.tx_speed = Math.round(Math.max(0, peer.traffic.tx_bytes - prev.tx_bytes) / elapsed);
          peer.traffic.rx_speed = Math.round(Math.max(0, peer.traffic.rx_bytes - prev.rx_bytes) / elapsed);
        } else {
          peer.traffic.tx_speed = 0;
          peer.traffic.rx_speed = 0;
        }
        nextTraffic[peer.ip] = { tx_bytes: peer.traffic.tx_bytes, rx_bytes: peer.traffic.rx_bytes };
      }
    }
    lastTrafficMap = nextTraffic;
    lastFetchTime = now;
    peers.value = list;
  } catch {
    // 轮询失败保持静默
  }
};

onMounted(() => {
  fetchPeersSnapshot();
  peerTimer = setInterval(() => {
    if (app.isPageVisible) fetchPeersSnapshot();
  }, 3000);
});
onUnmounted(() => {
  if (peerTimer) clearInterval(peerTimer);
});
watch(
  () => [app.selectedInstance, selectedInst.value?.status],
  () => {
    lastTrafficMap = {};
    lastFetchTime = 0;
    fetchPeersSnapshot();
  },
);

const totalSpeed = computed(() => {
  let tx = 0;
  let rx = 0;
  for (const p of peers.value) {
    if (p.traffic) {
      tx += p.traffic.tx_speed || 0;
      rx += p.traffic.rx_speed || 0;
    }
  }
  return { tx, rx };
});

const sortedPreviewPeers = computed(() => {
  const rank = (p) => {
    if (!p.online) return 3;
    if (p.route?.metric === 1) return 0;
    if (p.route) return 1;
    return 2;
  };
  const list = [...peers.value];
  list.sort((a, b) => {
    const diff = rank(a) - rank(b);
    if (diff !== 0) return diff;
    const ra = a.route?.rtt ?? 9999;
    const rb = b.route?.rtt ?? 9999;
    return ra - rb;
  });
  return list.slice(0, 8);
});

const serverSummary = computed(() => {
  const list = app.selectedInfo?.server_info || [];
  const connected = list.filter((s) => s.connected);
  const rtts = connected.map((s) => s.server_rtt).filter((r) => typeof r === "number" && r > 0);
  return {
    connected: connected.length,
    total: list.length,
    minRtt: rtts.length ? Math.min(...rtts) : null,
  };
});

const tunnelListenAddresses = computed(() => {
  const addrs = app.selectedInfo?.tunnel_listen_addrs || [];
  return [...new Set(addrs.map(({ protocol, address }) => [protocol, address].filter(Boolean).join(" ")))];
});

const dnsSummary = computed(() => {
  const values = (app.selectedInfo?.dns || []).map((s) => String(s).trim()).filter(Boolean);
  if (values.length === 0) return "系统 DNS";
  return values.map((v, i) => v + (i === 0 ? " (主)" : " (备)")).join(", ");
});

const routeControl = computed(() => app.selectedInfo?.route_control || null);

const udpStunLabels = {
  success: "成功",
  waiting: "等待响应",
  dns_failed: "DNS 失败",
  send_failed: "UDP 发送失败",
  timeout: "响应超时",
  symmetric: "对称 NAT",
  disabled: "P2P 已关闭",
};

const stunClass = computed(() => {
  const stun = app.selectedInfo?.udp_stun_state;
  if (stun === "success") return "text-nord-sage";
  if (["dns_failed", "send_failed", "timeout"].includes(stun)) return "text-nord-rose";
  return "text-[var(--n-ink)]";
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
  if (src === "builtin") return "预置库";
  return "未加载";
});

const policyModes = [
  { value: "direct", label: "直连" },
  { value: "smart", label: "智能分流" },
  { value: "full", label: "全隧道" },
  { value: "lan", label: "仅内网" },
];

const reloadBadgeText = computed(() => {
  if (!app.selectedInfo?.config_changed) return "";
  if (app.selectedInfo.reload_impact === "reconnect") return "配置变更 · 需重连";
  if (app.selectedInfo.reload_impact === "device_restart") return "配置变更 · 重建网卡";
  return "配置变更 · 可热重载";
});

const reloadBadgeTitle = computed(() => {
  if (!app.selectedInfo?.config_changed) return "";
  if (app.selectedInfo.reload_impact === "reconnect") {
    const fields = (app.selectedInfo.reconnect_fields || []).join("、");
    return fields
      ? `修改了底层参数（${fields}），点击重载将自动重建连接`
      : "修改了底层参数，点击重载将自动重建连接";
  }
  if (app.selectedInfo.reload_impact === "device_restart") {
    return "点击重载将重启虚拟网卡，不会断开服务端连接";
  }
  return "配置文件已修改，点击重载即可原地热生效，无需断开连接";
});

const editConfig = () => {
  if (!selectedInst.value) return;
  router.push({ path: "/config", query: { edit: selectedInst.value.file_name } });
};

const handleReload = async () => {
  if (!selectedInst.value) return;
  const fileName = selectedInst.value.file_name;
  if (app.selectedInfo?.reload_impact === "reconnect") {
    const fields = (app.selectedInfo.reconnect_fields || []).join("、");
    const ok = await ui.confirm({
      title: "重载并重建连接",
      message: fields
        ? `检测到修改了 ${fields}，重载将自动在进程内重建 ${app.selectedConfigName} 的连接。确定继续吗？`
        : `检测到底层参数变化，重载将自动重建 ${app.selectedConfigName} 的连接。确定继续吗？`,
      confirmText: "继续重载",
    });
    if (!ok) return;
  }
  app.reloadVnt(fileName);
};

const confirmRestart = async () => {
  if (!selectedInst.value) return;
  const ok = await ui.confirm({
    title: "强制重启组网",
    message: `确定要断开并重新启动 ${app.selectedConfigName} 吗？（若只需应用配置变更，建议优先使用“重载”）`,
  });
  if (ok) app.restartVnt(selectedInst.value.file_name);
};

const confirmStop = async () => {
  if (!selectedInst.value) return;
  const ok = await ui.confirm({
    title: "停止组网",
    message: `确定要停止 ${app.selectedConfigName} 吗?`,
    danger: true,
    confirmText: "停止",
  });
  if (ok) app.stopVnt(selectedInst.value.file_name);
};

const confirmDismiss = async () => {
  if (!selectedInst.value) return;
  const ok = await ui.confirm({
    title: "移除实例",
    message: `确定要移除已停止的实例 ${app.selectedConfigName} 吗?`,
    danger: true,
    confirmText: "移除",
  });
  if (ok) app.dismissInstance(selectedInst.value.file_name);
};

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

const peerModeText = (peer) => {
  if (!peer.online) return "离线";
  const r = peer.route;
  if (!r) return "服务器中继";
  const proto = r.protocol ? r.protocol.toUpperCase() : "";
  if (r.metric !== 1) return r.relay_next_hop ? `中继 (${r.relay_next_hop})` : "客户端中继";
  const ep = (r.addr || "").replace(/^[a-z]+:\/\//i, "").toLowerCase();
  const family = ep.startsWith("[") && !ep.startsWith("[::ffff:") ? "P2P6" : "P2P";
  return proto ? `${family} · ${proto}` : family;
};

const peerModeBadgeClass = (peer) => {
  if (!peer.online) return "badge-gray";
  if (!peer.route) return "badge-yellow";
  if (peer.route.metric !== 1) return "badge-blue";
  return peer.route.protocol?.toLowerCase() === "tcp" ? "badge-blue" : "badge-green";
};

const rttClass = (rtt) => {
  if (rtt == null || rtt === 9999) return "text-[var(--n-dim)]";
  if (rtt <= 50) return "text-nord-sage";
  if (rtt <= 150) return "text-nord-ochre";
  return "text-nord-rose";
};
</script>

<template>
  <div class="flex flex-col gap-5 lg:flex-row lg:items-start">
    <!-- 左侧主从实例列表 -->
    <InstanceSidebar :show-unstarted="true" />

    <!-- 右侧仪表盘主区 -->
    <div class="min-w-0 flex-1 space-y-4">
      <!-- 无选中实例：显示启动引导 -->
      <StartPanel v-if="!selectedInst" />

      <template v-else>
        <!-- 顶部实例 Hero 卡片 -->
        <section class="nord-panel relative">
          <div
            class="h-1 w-full"
            :class="
              stopping
                ? 'bg-[var(--n-ochre)]'
                : selectedInst.status === 'running'
                  ? 'bg-gradient-to-r from-[var(--n-frost)] via-[var(--n-sage)] to-[var(--n-frost)]'
                  : selectedInst.status === 'starting'
                    ? 'animate-pulse bg-[var(--n-ochre)]'
                    : 'bg-[var(--n-border)]'
            "
          ></div>
          <div class="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div class="min-w-0 space-y-2">
              <div class="flex flex-wrap items-center gap-2.5">
                <StatusDot :status="stopping ? 'starting' : selectedInst.status" size="w-2.5 h-2.5" />
                <h1 class="font-mono text-xl font-bold tracking-tight tabular-nums text-[var(--n-ink)] sm:text-2xl">
                  {{ app.selectedInfo?.ip ? `${app.selectedInfo.ip}/${app.selectedInfo.prefix_len ?? 24}` : app.selectedConfigName }}
                </h1>
                <span
                  v-if="app.selectedInfo?.ip"
                  class="rounded-md bg-[var(--n-surface-2)] px-2.5 py-0.5 text-xs font-semibold text-[var(--n-sub)]"
                  :title="selectedInst.file_name"
                >
                  {{ app.selectedConfigName }}
                </span>
                <span
                  v-if="app.selectedInfo?.config_changed"
                  :class="app.selectedInfo.reload_impact === 'reconnect' ? 'badge-yellow' : 'badge-blue'"
                  :title="reloadBadgeTitle"
                >
                  {{ reloadBadgeText }}
                </span>
              </div>

              <div class="flex flex-wrap items-center gap-1.5">
                <span v-if="app.selectedInfo?.nat_type" class="badge-gray font-mono">
                  NAT {{ app.selectedInfo.nat_type }}
                </span>
                <span v-if="app.selectedInfo?.encrypt" class="badge-green">加密传输</span>
                <span v-if="app.selectedInfo?.rtx" class="badge-blue font-mono">QUIC</span>
                <span v-if="app.selectedInfo?.compress" class="badge-gray">压缩</span>
                <span v-if="app.selectedInfo?.fec" class="badge-gray font-mono">FEC</span>
                <span v-if="app.selectedInfo?.mtu" class="badge-gray font-mono">MTU {{ app.selectedInfo.mtu }}</span>
              </div>
            </div>

            <div class="flex shrink-0 flex-wrap items-center gap-2">
              <span v-if="stopping" class="flex items-center gap-1.5 text-xs font-medium text-nord-ochre">
                <span class="inline-block animate-spin">⟳</span> 停止中…
              </span>
              <template v-else>
                <button class="btn-ghost btn-sm" type="button" @click="editConfig">编辑配置</button>
                <button
                  v-if="selectedInst.status !== 'starting'"
                  class="btn-ghost btn-sm"
                  type="button"
                  @click="startLog.openInstanceLog(selectedInst.file_name)"
                >
                  日志
                </button>
                <button
                  v-if="selectedInst.status === 'running'"
                  :class="app.selectedInfo?.config_changed ? 'btn-solid btn-sm' : 'btn-ghost btn-sm'"
                  :disabled="loading"
                  :title="reloadBadgeTitle || '从磁盘热加载最新配置'"
                  type="button"
                  @click="handleReload"
                >
                  {{ app.selectedInfo?.config_changed && app.selectedInfo?.reload_impact === "reconnect" ? "应用重连" : "热重载" }}
                </button>
                <button
                  v-if="selectedInst.status === 'running' || selectedInst.status === 'stopped'"
                  class="btn-ghost btn-sm"
                  :disabled="loading"
                  type="button"
                  @click="confirmRestart"
                >
                  {{ selectedInst.status === "stopped" ? "重新启动" : "重启" }}
                </button>
                <button
                  v-if="selectedInst.status !== 'stopped'"
                  class="btn-danger btn-sm"
                  :disabled="loading"
                  type="button"
                  @click="confirmStop"
                >
                  停止
                </button>
                <button
                  v-if="selectedInst.status === 'stopped'"
                  class="btn-ghost btn-sm"
                  :disabled="loading"
                  type="button"
                  @click="confirmDismiss"
                >
                  移除
                </button>
              </template>
            </div>
          </div>
        </section>

        <!-- 启动中/已停止提示 -->
        <div
          v-if="!app.selectedInfo"
          class="nord-panel flex flex-col items-center justify-center gap-3 px-6 py-14 text-sm text-[var(--n-sub)]"
        >
          <p v-if="selectedInst.status === 'starting'">实例正在启动连接中…</p>
          <p v-else>该实例当前已停止，可点击右上角「重新启动」或查看日志。</p>
          <button
            class="btn-ghost btn-sm"
            type="button"
            @click="startLog.openInstanceLog(selectedInst.file_name)"
          >
            查看启动日志
          </button>
        </div>

        <template v-else>
          <!-- 4 列大视野 KPI 遥测卡片 -->
          <section class="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
            <div class="kpi-card">
              <div class="flex items-center justify-between">
                <span class="text-xs font-medium text-[var(--n-sub)]">在线设备 / 直连</span>
                <span class="grid h-8 w-8 place-items-center rounded-lg bg-[var(--n-sage-bg)] text-nord-sage">
                  <svg class="h-4 w-4 fill-none stroke-current" viewBox="0 0 24 24">
                    <path d="M16 19a5 5 0 0 0-10 0m15 0a4 4 0 0 0-4-4m-6-3a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Zm7 0a2.5 2.5 0 1 0 0-5" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" />
                  </svg>
                </span>
              </div>
              <div class="mt-2.5 flex items-baseline gap-2">
                <span class="font-mono text-2xl font-bold tabular-nums text-[var(--n-ink)]">
                  {{ app.selectedInfo.online_client_num || 0 }}
                </span>
                <span class="badge-green font-mono">{{ app.selectedInfo.direct_client_num || 0 }} P2P 直连</span>
              </div>
              <div class="mt-2 text-xs text-[var(--n-dim)]">
                离线设备 <span class="font-mono font-medium text-[var(--n-sub)]">{{ app.selectedInfo.offline_client_num || 0 }}</span> 台
              </div>
            </div>

            <div class="kpi-card">
              <div class="flex items-center justify-between">
                <span class="text-xs font-medium text-[var(--n-sub)]">服务端连接</span>
                <span class="grid h-8 w-8 place-items-center rounded-lg bg-[var(--n-frost-bg)] text-nord-frost">
                  <svg class="h-4 w-4 fill-none stroke-current" viewBox="0 0 24 24">
                    <path d="M4 6h16v4H4V6Zm0 8h16v4H4v-4Zm4-6h.01M8 16h.01" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" />
                  </svg>
                </span>
              </div>
              <div class="mt-2.5 flex items-baseline gap-2">
                <template v-if="serverSummary.total > 0">
                  <span
                    class="font-mono text-2xl font-bold tabular-nums"
                    :class="serverSummary.connected > 0 ? 'text-nord-sage' : 'text-nord-rose'"
                  >
                    {{ serverSummary.connected }}/{{ serverSummary.total }}
                  </span>
                  <span v-if="serverSummary.minRtt" class="badge-gray font-mono">
                    {{ serverSummary.minRtt }} ms
                  </span>
                </template>
                <span v-else class="text-xl font-bold text-[var(--n-ink)]">去中心化</span>
              </div>
              <div class="mt-2 text-xs text-[var(--n-dim)]">
                {{ serverSummary.total > 0 ? "最低服务器往返延迟" : "直连组网，无需中继服" }}
              </div>
            </div>

            <div class="kpi-card">
              <div class="flex items-center justify-between">
                <span class="text-xs font-medium text-[var(--n-sub)]">实时聚合吞吐</span>
                <span class="grid h-8 w-8 place-items-center rounded-lg bg-[var(--n-frost-bg)] text-nord-frost">
                  <svg class="h-4 w-4 fill-none stroke-current" viewBox="0 0 24 24">
                    <path d="M3 12h4l3-7 4 14 3-7h4" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" />
                  </svg>
                </span>
              </div>
              <div class="mt-2.5 flex items-baseline gap-2 font-mono">
                <span class="text-2xl font-bold tabular-nums text-[var(--n-ink)]">
                  {{ formatSpeed(totalSpeed.rx) }}
                </span>
                <span class="text-xs font-medium text-nord-frost">↓ 下载</span>
              </div>
              <div class="mt-2 flex items-center gap-1.5 font-mono text-xs text-[var(--n-sub)]">
                <span class="text-nord-sage">↑</span>
                <span>上传 {{ formatSpeed(totalSpeed.tx) }}</span>
              </div>
            </div>

            <div class="kpi-card">
              <div class="flex items-center justify-between">
                <span class="text-xs font-medium text-[var(--n-sub)]">
                  {{ routeControl ? "系统路由与 NAT" : "NAT 探测状态" }}
                </span>
                <span class="grid h-8 w-8 place-items-center rounded-lg bg-[var(--n-ochre-bg)] text-nord-ochre">
                  <svg class="h-4 w-4 fill-none stroke-current" viewBox="0 0 24 24">
                    <path d="M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.6" />
                  </svg>
                </span>
              </div>
              <div class="mt-2.5 flex items-baseline gap-2">
                <template v-if="routeControl">
                  <span class="font-mono text-2xl font-bold tabular-nums text-[var(--n-ink)]">
                    {{ routeControl.installed_system_route_count }}
                  </span>
                  <span class="text-xs text-[var(--n-sub)]">条系统路由</span>
                </template>
                <template v-else>
                  <span class="text-xl font-bold" :class="stunClass">
                    {{ udpStunLabels[app.selectedInfo.udp_stun_state] || "未探测" }}
                  </span>
                </template>
              </div>
              <div class="mt-2 text-xs text-[var(--n-dim)]">
                UDP STUN：
                <span class="font-medium" :class="stunClass">
                  {{ udpStunLabels[app.selectedInfo.udp_stun_state] || "未探测" }}
                </span>
              </div>
            </div>
          </section>

          <!-- 分流策略控制卡片 -->
          <section
            v-if="routeControl"
            class="nord-panel flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-xs"
          >
            <div class="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[var(--n-sub)]">
              <span class="inline-flex items-center gap-2 text-[13px] font-semibold text-[var(--n-ink)]">
                <span class="h-2 w-2 rounded-full" :class="routeControl.enabled ? 'dot-sage' : 'dot-ochre'"></span>
                分流{{ routeControl.enabled ? "运行中" : "已暂停" }}
                <span class="font-mono text-xs font-normal text-[var(--n-dim)]">({{ routeControl.mode }})</span>
              </span>
              <span v-if="activeExitGateway" class="inline-flex items-center gap-1.5">
                出口
                <strong class="rounded-md bg-[var(--n-frost-bg)] px-2 py-0.5 font-mono text-nord-frost">
                  {{ activeExitGateway.ip }}
                </strong>
                <span v-if="activeExitGateway.auto" class="text-[11px] text-[var(--n-dim)]">(自动)</span>
              </span>
              <span
                v-else-if="routeControl.policy_mode === 'smart' || routeControl.policy_mode === 'full'"
                class="text-nord-ochre"
              >
                未配置远端出口 (0.0.0.0/0)
              </span>
              <span v-if="routeControl.geoip_enabled && routeControl.geoip?.cidr_count" class="badge-gray font-mono">
                GeoIP {{ geoipSourceLabel }} · {{ routeControl.geoip.cidr_count }}
              </span>
              <span
                v-if="routeControl.geoip_enabled && routeControl.geoip?.last_error"
                class="text-nord-ochre"
                :title="routeControl.geoip.last_error"
              >
                更新回退
              </span>
            </div>

            <div class="flex flex-wrap items-center gap-2">
              <div class="nord-seg">
                <button
                  v-for="m in policyModes"
                  :key="m.value"
                  type="button"
                  class="nord-seg-btn"
                  :class="routeControl.enabled && routeControl.policy_mode === m.value ? 'is-active' : ''"
                  :disabled="routeActionBusy"
                  @click="handleSwitchPolicyMode(m.value)"
                >
                  {{ m.label }}
                </button>
              </div>
              <button type="button" class="btn-ghost btn-xs" :disabled="routeActionBusy" @click="handleToggleRoutes">
                {{ routeControl.enabled ? "暂停" : "恢复" }}
              </button>
              <button type="button" class="btn-ghost btn-xs" :disabled="routeActionBusy" @click="handleCleanRoutes">
                清理路由
              </button>
              <button
                v-if="routeControl.geoip_enabled"
                type="button"
                class="btn-ghost btn-xs"
                :disabled="geoipUpdating"
                @click="handleUpdateGeoip"
              >
                {{ geoipUpdating ? "更新中…" : "更新 GeoIP" }}
              </button>
            </div>
          </section>

          <!-- 活跃对端节点快览 -->
          <section class="nord-panel">
            <div class="nord-section-bar">
              <span>对端节点快览</span>
              <router-link to="/peers" class="text-xs font-medium text-nord-frost hover:underline">
                查看全部设备 ({{ peers.length }}) →
              </router-link>
            </div>
            <div class="custom-scrollbar overflow-x-auto">
              <table class="table">
                <thead>
                  <tr>
                    <th>虚拟 IP</th>
                    <th>设备名称</th>
                    <th>传输路径</th>
                    <th>延迟</th>
                    <th>实时速率</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="peer in sortedPreviewPeers" :key="peer.ip">
                    <td class="font-mono font-semibold tabular-nums text-nord-frost">{{ peer.ip }}</td>
                    <td>
                      <span class="font-medium text-[var(--n-ink)]">{{ peer.name || "-" }}</span>
                      <span
                        v-if="peer.client_type && peer.client_type !== 'VNT'"
                        class="ml-2 rounded-md border border-[var(--n-border)] bg-[var(--n-surface-2)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--n-sub)]"
                      >
                        {{ peer.client_type }}
                      </span>
                    </td>
                    <td>
                      <span :class="peerModeBadgeClass(peer)" class="font-mono">
                        {{ peerModeText(peer) }}
                      </span>
                    </td>
                    <td class="font-mono font-medium tabular-nums" :class="rttClass(peer.online ? peer.route?.rtt : null)">
                      {{ !peer.online || peer.route?.rtt == null || peer.route.rtt === 9999 ? "-" : `${peer.route.rtt} ms` }}
                    </td>
                    <td class="font-mono text-xs tabular-nums text-[var(--n-sub)]">
                      {{
                        peer.online && peer.traffic
                          ? `↓ ${formatSpeed(peer.traffic.rx_speed)}  ·  ↑ ${formatSpeed(peer.traffic.tx_speed)}`
                          : "-"
                      }}
                    </td>
                  </tr>
                  <tr v-if="sortedPreviewPeers.length === 0">
                    <td colspan="5" class="py-8 text-center text-xs text-[var(--n-dim)]">暂无对端设备</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <!-- 下半区双栏：左网络参数卡片 + 右服务器与子网规则卡片 -->
          <div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <!-- 网络参数 -->
            <section class="nord-panel">
              <div class="nord-section-bar">
                <span>网络与端点参数</span>
                <span class="font-mono text-xs font-normal text-[var(--n-dim)]">
                  MTU {{ app.selectedInfo.mtu || "-" }}
                </span>
              </div>
              <div class="divide-y divide-[var(--n-border-soft)] px-5 py-1.5 text-[13px]">
                <div class="flex items-center justify-between gap-4 py-2.5">
                  <span class="text-[var(--n-sub)]">网关 / 网络编号</span>
                  <span class="font-mono tabular-nums text-[var(--n-ink)]">
                    {{ app.selectedInfo.gateway || "-" }} · {{ app.selectedInfo.network_code || "-" }}
                  </span>
                </div>
                <div class="flex items-start justify-between gap-4 py-2.5">
                  <span class="shrink-0 text-[var(--n-sub)]">网卡 DNS</span>
                  <span class="break-all text-right font-mono text-xs text-[var(--n-ink)]">{{ dnsSummary }}</span>
                </div>
                <div class="flex items-center justify-between gap-4 py-2.5">
                  <span class="text-[var(--n-sub)]">局域网 IP / 前缀</span>
                  <span class="font-mono text-xs text-[var(--n-ink)]">{{ app.selectedInfo.local_access_subnet || "-" }}</span>
                </div>
                <div class="flex items-center justify-between gap-4 py-2.5">
                  <span class="text-[var(--n-sub)]">本机局域网 UDP 候选</span>
                  <span class="font-mono text-xs text-[var(--n-ink)]">{{ app.selectedInfo.local_lan_udp_candidate || "-" }}</span>
                </div>
                <div class="flex items-center justify-between gap-4 py-2.5">
                  <span class="text-[var(--n-sub)]">UDP 公网映射</span>
                  <span class="font-mono text-xs text-[var(--n-ink)]">{{ app.selectedInfo.udp_stun_mapping || "-" }}</span>
                </div>
                <div class="flex items-start justify-between gap-4 py-2.5">
                  <span class="shrink-0 text-[var(--n-sub)]">公网 IPv4</span>
                  <div class="flex flex-wrap justify-end gap-1.5">
                    <span
                      v-for="pip in app.selectedInfo.public_ipv4s"
                      :key="pip"
                      class="rounded-md border border-[var(--n-border)] bg-[var(--n-surface-2)] px-2 py-0.5 font-mono text-xs tabular-nums text-[var(--n-ink)]"
                      >{{ pip }}</span
                    >
                    <span v-if="!app.selectedInfo.public_ipv4s?.length" class="font-mono text-xs text-[var(--n-dim)]">-</span>
                  </div>
                </div>
                <div class="flex items-start justify-between gap-4 py-2.5">
                  <span class="shrink-0 text-[var(--n-sub)]">公网 IPv6</span>
                  <span class="break-all text-right font-mono text-xs text-[var(--n-ink)]">
                    {{ app.selectedInfo.public_ipv6 || "-" }}
                  </span>
                </div>
                <div class="flex items-start justify-between gap-4 py-2.5">
                  <span class="shrink-0 text-[var(--n-sub)]">隧道监听地址</span>
                  <span class="whitespace-pre-line break-all text-right font-mono text-xs leading-5 text-[var(--n-ink)]">
                    {{ tunnelListenAddresses.join("\n") || "-" }}
                  </span>
                </div>
                <div class="flex items-center justify-between gap-4 py-2.5">
                  <span class="text-[var(--n-sub)]">设备名称 / ID</span>
                  <span class="min-w-0 truncate text-right font-mono text-xs text-[var(--n-sub)]" :title="app.selectedInfo.device_id">
                    <strong class="font-sans font-semibold text-[var(--n-ink)]">{{ app.selectedInfo.name || "-" }}</strong>
                    · {{ app.selectedInfo.device_id || "-" }}
                  </span>
                </div>
                <div
                  v-if="routeControl?.split_dns?.running"
                  class="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs text-[var(--n-sub)]"
                >
                  <span>分流 DNS <strong class="font-mono text-[var(--n-ink)]">{{ routeControl.split_dns.listen_addr }}</strong></span>
                  <span class="font-mono tabular-nums">
                    直连 {{ routeControl.split_dns.direct_queries }} · 海外 {{ routeControl.split_dns.overseas_queries }} · 缓存 {{ routeControl.split_dns.cache_hits }}
                  </span>
                </div>
                <div
                  v-if="routeControl?.lan_proxy_ifaces?.length"
                  class="flex items-center justify-between gap-4 py-2.5 text-xs"
                >
                  <span class="text-[var(--n-sub)]">入接口白名单</span>
                  <span class="font-mono text-[var(--n-ink)]">{{ routeControl.lan_proxy_ifaces.join(", ") }}</span>
                </div>
              </div>
            </section>

            <!-- 右栏：服务端连接 + 路由规则 -->
            <div class="space-y-4">
              <section class="nord-panel">
                <div class="nord-section-bar">
                  <span>服务器连接</span>
                  <span class="font-mono text-xs font-normal text-[var(--n-dim)]">
                    {{ serverSummary.connected }}/{{ serverSummary.total }} 在线
                  </span>
                </div>
                <div class="custom-scrollbar max-h-[220px] overflow-x-auto">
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
                        <td class="font-mono text-xs">{{ server.server }}</td>
                        <td>
                          <span :class="server.connected ? 'badge-green' : 'badge-red'">
                            {{ server.connected ? "已连接" : "未连接" }}
                          </span>
                        </td>
                        <td class="font-mono tabular-nums" :class="rttClass(server.server_rtt)">
                          {{ server.server_rtt ? `${server.server_rtt} ms` : "-" }}
                        </td>
                        <td class="font-mono text-xs text-[var(--n-dim)]">{{ server.server_version || "-" }}</td>
                      </tr>
                      <tr v-if="!app.selectedInfo.server_info?.length">
                        <td colspan="4" class="py-6 text-center text-xs text-[var(--n-dim)]">暂无服务器</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </section>

              <section class="nord-panel">
                <div class="nord-section-bar">
                  <span>子网与分流规则</span>
                  <router-link to="/routes" class="text-xs font-medium text-nord-frost hover:underline">
                    查看路由表 →
                  </router-link>
                </div>
                <div class="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2">
                  <div class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-list)] p-3">
                    <div class="mb-2 flex items-center justify-between text-xs text-[var(--n-sub)]">
                      <span class="font-semibold text-[var(--n-ink)]">入口路由</span>
                      <span class="font-mono text-[11px] text-[var(--n-dim)]">-i</span>
                    </div>
                    <div class="flex flex-wrap gap-1.5">
                      <span
                        v-for="r in app.selectedInfo.input"
                        :key="r"
                        class="break-all rounded-md border border-[var(--n-border)] bg-[var(--n-surface)] px-2 py-0.5 font-mono text-[11px] text-[var(--n-ink)]"
                        >{{ r }}</span
                      >
                      <span v-if="!app.selectedInfo.input?.length" class="text-xs text-[var(--n-dim)]">无</span>
                    </div>
                  </div>
                  <div class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-list)] p-3">
                    <div class="mb-2 flex items-center justify-between text-xs text-[var(--n-sub)]">
                      <span class="font-semibold text-[var(--n-ink)]">直连分流</span>
                      <span class="font-mono text-[11px] text-[var(--n-dim)]">direct</span>
                    </div>
                    <div class="flex flex-wrap gap-1.5">
                      <span
                        v-for="r in app.selectedInfo.direct_route"
                        :key="r"
                        class="break-all rounded-md border border-[var(--n-sage-border)] bg-[var(--n-sage-bg)] px-2 py-0.5 font-mono text-[11px] text-nord-sage"
                        >{{ r }}</span
                      >
                      <span v-if="!app.selectedInfo.direct_route?.length" class="text-xs text-[var(--n-dim)]">无</span>
                    </div>
                  </div>
                  <div class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-list)] p-3">
                    <div class="mb-2 flex items-center justify-between text-xs text-[var(--n-sub)]">
                      <span class="font-semibold text-[var(--n-ink)]">自动同步</span>
                      <span class="text-[11px] text-[var(--n-dim)]">实时</span>
                    </div>
                    <div class="flex flex-wrap gap-1.5">
                      <span
                        v-for="r in app.selectedInfo.automatic_input"
                        :key="r"
                        class="break-all rounded-md border border-[var(--n-frost-border)] bg-[var(--n-frost-bg)] px-2 py-0.5 font-mono text-[11px] text-nord-frost"
                        >{{ r }}</span
                      >
                      <span v-if="!app.selectedInfo.automatic_input?.length" class="text-xs text-[var(--n-dim)]">无</span>
                    </div>
                  </div>
                  <div class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-list)] p-3">
                    <div class="mb-2 flex items-center justify-between text-xs text-[var(--n-sub)]">
                      <span class="font-semibold text-[var(--n-ink)]">出口子网</span>
                      <span class="font-mono text-[11px] text-[var(--n-dim)]">-o</span>
                    </div>
                    <div class="flex flex-wrap gap-1.5">
                      <span
                        v-for="s in app.selectedInfo.output"
                        :key="s"
                        class="break-all rounded-md border border-[var(--n-border)] bg-[var(--n-surface)] px-2 py-0.5 font-mono text-[11px] text-[var(--n-ink)]"
                        >{{ s }}</span
                      >
                      <span v-if="!app.selectedInfo.output?.length" class="text-xs text-[var(--n-dim)]">无</span>
                    </div>
                  </div>
                </div>
              </section>
            </div>
          </div>
        </template>
      </template>
    </div>
  </div>
</template>
