<script setup>
import { computed, ref, onMounted, onUnmounted, watch } from "vue";
import { useAppStore } from "../stores/app";
import { useUiStore } from "../stores/ui";
import { cleanRoutes, getRoutes, setRoutePolicyMode, toggleRoutes, updateGeoip } from "../api";
import StatusDot from "../components/StatusDot.vue";
import EmptyState from "../components/EmptyState.vue";

const app = useAppStore();
const ui = useUiStore();
const routes = ref([]);
const routeActionBusy = ref(false);
const geoipUpdating = ref(false);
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

const currentStatus = () => {
  const inst = app.instanceList.find((i) => i.file_name === app.selectedInstance);
  return inst ? inst.status : null;
};

const fetchRoutes = async () => {
  if (!app.selectedInstance || currentStatus() !== "running") {
    routes.value = [];
    return;
  }
  try {
    routes.value = (await getRoutes(app.selectedInstance)) || [];
  } catch (e) {
    console.error(e);
  }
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
