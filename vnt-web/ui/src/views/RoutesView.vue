<script setup>
import { computed, ref, onMounted, onUnmounted, watch } from "vue";
import { useAppStore } from "../stores/app";
import { useUiStore } from "../stores/ui";
import {
  cleanRoutes,
  getDnsLogs,
  getRoutes,
  setRoutePolicyMode,
  toggleRoutes,
  updateGeoip,
  updateGeosite,
} from "../api";
import StatusDot from "../components/StatusDot.vue";
import EmptyState from "../components/EmptyState.vue";

const app = useAppStore();
const ui = useUiStore();
const routes = ref([]);
const dnsLogs = ref([]);
const dnsLogFilter = ref("");
const routeActionBusy = ref(false);
const geoipUpdating = ref(false);
const geositeUpdating = ref(false);
let timer = null;

const routeControl = computed(() => app.selectedInfo?.route_control || null);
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
    if (app.selectedInstance) await app.fetchInstanceInfo(app.selectedInstance);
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

const handleUpdateGeosite = async () => {
  if (!app.selectedInstance || geositeUpdating.value) return;
  geositeUpdating.value = true;
  try {
    const res = await updateGeosite(app.selectedInstance);
    ui.toast.success(`GeoSite 更新成功（直连 ${res.direct_count} / 海外 ${res.overseas_count}）`);
    await app.fetchInstanceInfo(app.selectedInstance);
  } catch (e) {
    ui.toast.error(e.message);
  } finally {
    geositeUpdating.value = false;
  }
};

const fetchDnsLogs = async () => {
  if (!app.selectedInstance || currentStatus() !== "running" || !routeControl.value?.split_dns?.running) {
    dnsLogs.value = [];
    return;
  }
  try {
    dnsLogs.value = (await getDnsLogs(app.selectedInstance)) || [];
  } catch (e) {
    console.error(e);
  }
};

const filteredDnsLogs = computed(() => {
  const kw = dnsLogFilter.value.trim().toLowerCase();
  if (!kw) return dnsLogs.value;
  return dnsLogs.value.filter(
    (item) =>
      item.domain.toLowerCase().includes(kw) ||
      item.action.toLowerCase().includes(kw) ||
      (item.ips || []).some((ip) => ip.includes(kw)),
  );
});

const dnsActionMeta = (action) => {
  const map = {
    direct_rule: { label: "直连规则", cls: "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300" },
    probe_cn: { label: "探测直连", cls: "bg-teal-100 text-teal-700 dark:bg-teal-900/40 dark:text-teal-300" },
    direct_client: { label: "直连设备", cls: "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300" },
    overseas_rule: { label: "海外规则", cls: "bg-indigo-100 text-indigo-700 dark:bg-indigo-900/40 dark:text-indigo-300" },
    probe_overseas: { label: "探测海外", cls: "bg-amber-100 text-amber-700 dark:bg-amber-900/40 dark:text-amber-300" },
    full_overseas: { label: "全隧道海外", cls: "bg-indigo-100 text-indigo-700 dark:bg-indigo-900/40 dark:text-indigo-300" },
    ipv6_blocked: { label: "屏蔽IPv6", cls: "bg-slate-200 text-slate-600 dark:bg-slate-700 dark:text-slate-300" },
    cache: { label: "缓存命中", cls: "bg-sky-100 text-sky-700 dark:bg-sky-900/40 dark:text-sky-300" },
  };
  return map[action] || { label: action, cls: "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300" };
};

const formatLogTime = (ts) => {
  if (!ts) return "-";
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString([], { hour12: false });
};

const currentStatus = () => {
  const inst = app.instanceList.find((i) => i.file_name === app.selectedInstance);
  return inst ? inst.status : null;
};

const fetchRoutes = async () => {
  if (!app.selectedInstance || currentStatus() !== "running") {
    routes.value = [];
    dnsLogs.value = [];
    return;
  }
  try {
    routes.value = (await getRoutes(app.selectedInstance)) || [];
  } catch (e) {
    console.error(e);
  }
  await fetchDnsLogs();
};

onMounted(() => {
  fetchRoutes();
  timer = setInterval(() => {
    if (app.isPageVisible) fetchRoutes();
  }, 3000);
});

onUnmounted(() => {
  if (timer) clearInterval(timer);
});

// 切换实例时重新拉取
watch(
  () => app.selectedInstance,
  () => {
    fetchRoutes();
  },
);

// 监听选中实例状态变化,当变为 running 时立即获取数据
watch(currentStatus, (newStatus) => {
  if (newStatus === "running") {
    fetchRoutes();
  }
});

const switcherClass = (fileName) =>
  app.selectedInstance === fileName
    ? "border-indigo-600 bg-indigo-600 text-white dark:border-indigo-500 dark:bg-indigo-500"
    : "border-slate-300 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700";
</script>

<template>
  <div class="page-stack">
    <!-- 实例切换器 -->
    <div v-if="app.instanceList.length > 0" class="scrollbar-hide flex items-center gap-2 overflow-x-auto">
      <button
        v-for="inst in app.instanceList"
        :key="inst.file_name"
        @click="app.selectedInstance = inst.file_name"
        :class="switcherClass(inst.file_name)"
        class="flex shrink-0 items-center rounded-lg border px-4 py-2 text-sm font-medium transition-colors"
      >
        <StatusDot :status="inst.status" size="w-2 h-2" class="mr-2" />
        {{ inst.config_name || inst.file_name }}
      </button>
    </div>

    <EmptyState v-if="!app.selectedInstance" text="暂无运行中的组网实例" />

    <div v-else class="space-y-4">
      <div v-if="routeControl" class="card space-y-2.5">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="flex flex-wrap items-center gap-3 text-sm">
            <span
              class="rounded-full px-3 py-1 text-xs font-medium"
              :class="
                routeControl.enabled
                  ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300'
                  : 'bg-amber-100 text-amber-700 dark:bg-amber-900/40 dark:text-amber-300'
              "
            >
              系统分流路由：{{ routeControl.enabled ? "运行中" : "已暂停" }} ({{ routeControl.mode }})
            </span>
            <span class="text-xs text-slate-600 dark:text-slate-300">
              已安装系统路由 <strong class="font-mono">{{ routeControl.installed_system_route_count }}</strong> 条 ·
              直连 CIDR <strong class="font-mono">{{ routeControl.direct_cidr_count }}</strong> 条
            </span>
            <span v-if="activeExitGateway" class="text-xs text-slate-600 dark:text-slate-300">
              远端出口 <strong class="font-mono text-indigo-600 dark:text-indigo-400">{{ activeExitGateway.ip }}</strong><span v-if="activeExitGateway.auto" class="ml-0.5 text-[10px] text-slate-400">(自动)</span>
            </span>
            <span
              v-else-if="routeControl.policy_mode === 'smart' || routeControl.policy_mode === 'full'"
              class="text-xs text-amber-600 dark:text-amber-400"
            >
              未配置远端出口 (0.0.0.0/0)
            </span>
            <span v-if="routeControl.geoip_enabled && routeControl.geoip?.cidr_count" class="text-xs text-slate-600 dark:text-slate-300">
              GeoIP(cn): <strong>{{ geoipSourceLabel }}</strong> ({{ routeControl.geoip.cidr_count }} CIDR)
            </span>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <div class="inline-flex rounded-lg border border-slate-300 bg-slate-50 p-0.5 dark:border-slate-600 dark:bg-slate-900">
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
              {{ routeControl.enabled ? "快速关闭路由" : "恢复分流路由" }}
            </button>
            <button
              type="button"
              class="btn-secondary px-3 py-1.5 text-xs"
              :disabled="routeActionBusy"
              @click="handleCleanRoutes"
            >
              一键清理路由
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
            <button
              v-if="routeControl.split_dns?.running"
              type="button"
              class="btn-secondary px-3 py-1.5 text-xs"
              :disabled="geositeUpdating"
              @click="handleUpdateGeosite"
            >
              {{ geositeUpdating ? "更新中…" : "更新 GeoSite" }}
            </button>
          </div>
        </div>
        <div
          v-if="routeControl.split_dns?.running"
          class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-slate-200 pt-2 text-xs text-slate-600 dark:border-slate-700 dark:text-slate-300"
        >
          <span>分流 DNS: <strong class="font-mono">{{ routeControl.split_dns.listen_addr }}</strong></span>
          <span>直连 <strong class="font-mono">{{ routeControl.split_dns.direct_queries }}</strong></span>
          <span>海外 <strong class="font-mono">{{ routeControl.split_dns.overseas_queries }}</strong></span>
          <span>缓存命中 <strong class="font-mono">{{ routeControl.split_dns.cache_hits }}</strong> ({{ routeControl.split_dns.cache_entries }} 条)</span>
          <span>屏蔽 IPv6 <strong class="font-mono">{{ routeControl.split_dns.ipv6_blocked }}</strong></span>
          <span v-if="routeControl.split_dns.geosite_source">
            GeoSite: <strong>{{ routeControl.split_dns.geosite_source === "dynamic" ? "完整动态库" : "内置精简库" }}</strong>
            (直连 {{ routeControl.split_dns.geosite_direct_count }} / 海外 {{ routeControl.split_dns.geosite_overseas_count }})
          </span>
        </div>
        <div
          v-if="routeControl.lan_direct_src?.length || routeControl.lan_proxy_src?.length || routeControl.lan_proxy_ifaces?.length"
          class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-slate-200 pt-2 text-xs text-slate-600 dark:border-slate-700 dark:text-slate-300"
        >
          <span v-if="routeControl.lan_direct_src?.length">LAN 直连排除: <strong class="font-mono">{{ routeControl.lan_direct_src.join(", ") }}</strong></span>
          <span v-if="routeControl.lan_proxy_src?.length">LAN 仅代理: <strong class="font-mono">{{ routeControl.lan_proxy_src.join(", ") }}</strong></span>
          <span v-if="routeControl.lan_proxy_ifaces?.length">入接口白名单: <strong class="font-mono">{{ routeControl.lan_proxy_ifaces.join(", ") }}</strong></span>
        </div>
      </div>

      <div v-if="routeControl?.split_dns?.running" class="card overflow-hidden p-0">
        <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-6 py-4 dark:border-slate-700">
          <div class="flex items-center gap-2">
            <h2 class="text-base font-bold text-slate-900 dark:text-white">最近 DNS 分流日志</h2>
            <span class="text-xs text-slate-400">最近 {{ dnsLogs.length }} 条（定位慢站点 / 境外解析）</span>
          </div>
          <div class="flex items-center gap-2">
            <input
              v-model="dnsLogFilter"
              type="text"
              placeholder="筛选域名 / IP / 策略…"
              class="input w-48 py-1 text-xs font-mono"
            />
            <button type="button" class="btn-secondary px-2.5 py-1 text-xs" @click="fetchDnsLogs">刷新</button>
          </div>
        </div>
        <div class="custom-scrollbar max-h-[360px] overflow-x-auto">
          <table class="table text-xs">
            <thead>
              <tr>
                <th>时间</th>
                <th>域名</th>
                <th>类型</th>
                <th>分流动作</th>
                <th>返回 IP / GeoIP(cn)</th>
                <th>耗时</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(item, idx) in filteredDnsLogs" :key="idx" class="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                <td class="font-mono tabular-nums text-slate-500">{{ formatLogTime(item.timestamp) }}</td>
                <td class="font-mono text-slate-900 dark:text-slate-100">{{ item.domain }}</td>
                <td class="font-mono text-slate-500">{{ item.qtype }}</td>
                <td>
                  <span class="rounded-full px-2 py-0.5 text-[11px] font-medium" :class="dnsActionMeta(item.action).cls">
                    {{ dnsActionMeta(item.action).label }}
                  </span>
                </td>
                <td class="font-mono">
                  <template v-if="item.ips?.length">
                    <span>{{ item.ips.join(", ") }}</span>
                    <span
                      class="ml-1.5 rounded px-1 py-0.5 text-[10px]"
                      :class="
                        item.cn_matched
                          ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300'
                          : 'bg-amber-50 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300'
                      "
                    >
                      {{ item.cn_matched ? "CN直连路由" : "非CN→隧道" }}
                    </span>
                  </template>
                  <span v-else class="text-slate-400">-</span>
                </td>
                <td class="tabular-nums text-slate-500">{{ item.latency_ms }} ms</td>
              </tr>
              <tr v-if="filteredDnsLogs.length === 0">
                <td colspan="6" class="text-center text-slate-400">暂无匹配记录</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card overflow-hidden p-0">
      <div class="border-b border-slate-200 px-6 py-4 dark:border-slate-700">
        <h2 class="text-base font-bold text-slate-900 dark:text-white">节点路由表</h2>
      </div>
      <div class="custom-scrollbar max-h-[600px] overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>目标节点IP</th>
              <th>目标网络</th>
              <th>跳数</th>
              <th>延迟</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="item in routes" :key="item.ip">
              <tr
                v-for="(route, rIdx) in item.routes"
                :key="rIdx"
                class="hover:bg-slate-50 dark:hover:bg-slate-800/50"
              >
                <td
                  v-if="rIdx === 0"
                  :rowspan="item.routes.length"
                  class="font-mono tabular-nums text-indigo-600 dark:text-indigo-400"
                >
                  {{ item.ip }}
                </td>
                <td class="font-mono tabular-nums text-yellow-700 dark:text-yellow-300">{{ route.addr }}</td>
                <td class="tabular-nums">{{ route.metric }}</td>
                <td class="tabular-nums">{{ route.rtt }} ms</td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
      </div>
    </div>
  </div>
</template>
