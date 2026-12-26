<script setup>
import { computed, ref, onMounted, onUnmounted, watch } from "vue";
import { useAppStore } from "../stores/app";
import { useUiStore } from "../stores/ui";
import {
  cleanRoutes,
  getDnsLogs,
  getPeers,
  getRoutes,
  setRoutePolicyMode,
  toggleRoutes,
  updateGeoip,
  updateGeosite,
} from "../api";
import InstanceSidebar from "../components/InstanceSidebar.vue";

const app = useAppStore();
const ui = useUiStore();
const routes = ref([]);
const peerNameMap = ref({});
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
  if (src === "builtin") return "预置库";
  return "未加载";
});

const policyModes = [
  { value: "direct", label: "直连" },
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
    direct_rule: { label: "直连规则", cls: "badge-green" },
    probe_cn: { label: "探测直连", cls: "badge-green" },
    direct_client: { label: "直连设备", cls: "badge-green" },
    overseas_rule: { label: "海外规则", cls: "badge-blue" },
    probe_overseas: { label: "探测海外", cls: "badge-yellow" },
    full_overseas: { label: "全隧道海外", cls: "badge-blue" },
    ipv6_blocked: { label: "屏蔽IPv6", cls: "badge-gray" },
    cache: { label: "缓存命中", cls: "badge-gray" },
  };
  return map[action] || { label: action, cls: "badge-gray" };
};

const formatLogTime = (ts) => {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
};

const currentStatus = () => {
  const inst = app.instanceList.find((i) => i.file_name === app.selectedInstance);
  return inst ? inst.status : null;
};

const peerName = (ip) => {
  if (!ip) return "";
  const hit = peerNameMap.value[ip];
  if (hit) return hit;
  if (app.selectedInfo?.ip === ip && app.selectedInfo?.name) {
    return String(app.selectedInfo.name).trim();
  }
  return "";
};

const formatNodeLabel = (ip) => {
  const name = peerName(ip);
  return name ? `${name} (${ip})` : ip;
};

const fetchRoutes = async () => {
  if (!app.selectedInstance || currentStatus() !== "running") {
    routes.value = [];
    peerNameMap.value = {};
    dnsLogs.value = [];
    return;
  }
  const targetInstance = app.selectedInstance;
  const [routesRes, peersRes] = await Promise.allSettled([
    getRoutes(targetInstance),
    getPeers(targetInstance),
  ]);
  if (app.selectedInstance !== targetInstance) return;
  if (routesRes.status === "fulfilled") {
    routes.value = routesRes.value || [];
  } else {
    console.error(routesRes.reason);
  }
  if (peersRes.status === "fulfilled") {
    const nextMap = {};
    for (const peer of peersRes.value || []) {
      const name = String(peer?.name || "").trim();
      if (peer?.ip && name) nextMap[peer.ip] = name;
    }
    peerNameMap.value = nextMap;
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

watch(
  () => app.selectedInstance,
  () => {
    peerNameMap.value = {};
    fetchRoutes();
  },
);

watch(currentStatus, (newStatus) => {
  if (newStatus === "running") {
    fetchRoutes();
  }
});
</script>

<template>
  <div class="nord-panel flex min-h-[calc(100dvh-4.5rem)] flex-col lg:flex-row">
    <InstanceSidebar :show-unstarted="false" />

    <div class="flex min-w-0 flex-1 flex-col">
      <div
        v-if="!app.selectedInstance"
        class="flex flex-1 items-center justify-center p-8 text-xs text-[var(--n-dim)]"
      >
        暂无运行中的组网实例
      </div>

      <template v-else>
        <!-- 分流策略与系统路由控制条 -->
        <div
          v-if="routeControl"
          class="space-y-1.5 border-b border-[var(--n-border)] bg-[var(--n-list)] px-3 py-2 text-xs"
        >
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[var(--n-sub)]">
              <span class="inline-flex items-center gap-1.5 font-semibold text-[var(--n-ink)]">
                <span class="h-1.5 w-1.5 rounded-full" :class="routeControl.enabled ? 'dot-sage' : 'dot-ochre'"></span>
                系统分流{{ routeControl.enabled ? "运行中" : "已暂停" }}
                <span class="font-mono text-[10.5px] font-normal text-[var(--n-dim)]">({{ routeControl.mode }})</span>
              </span>
              <span class="font-mono text-[11px]">
                系统路由 <strong class="text-[var(--n-ink)]">{{ routeControl.installed_system_route_count }}</strong> ·
                直连 CIDR <strong class="text-[var(--n-ink)]">{{ routeControl.direct_cidr_count }}</strong>
              </span>
              <span v-if="activeExitGateway" class="text-[11px]">
                出口
                <strong v-if="peerName(activeExitGateway.ip)" class="font-semibold text-[var(--n-ink)]">{{ peerName(activeExitGateway.ip) }}</strong>
                <strong class="font-mono text-nord-frost" :class="peerName(activeExitGateway.ip) ? 'ml-1 font-normal' : ''">
                  {{ peerName(activeExitGateway.ip) ? `(${activeExitGateway.ip})` : activeExitGateway.ip }}
                </strong>
                <span v-if="activeExitGateway.auto" class="ml-0.5 text-[10px] text-[var(--n-dim)]">(自动)</span>
              </span>
              <span
                v-else-if="routeControl.policy_mode === 'smart' || routeControl.policy_mode === 'full'"
                class="text-[11px] text-nord-ochre"
              >
                未配置远端出口 (0.0.0.0/0)
              </span>
              <span v-if="routeControl.geoip_enabled && routeControl.geoip?.cidr_count" class="font-mono text-[11px]">
                GeoIP {{ geoipSourceLabel }}({{ routeControl.geoip.cidr_count }})
              </span>
            </div>

            <div class="flex flex-wrap items-center gap-1.5">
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
              <button
                v-if="routeControl.split_dns?.running"
                type="button"
                class="btn-ghost btn-xs"
                :disabled="geositeUpdating"
                @click="handleUpdateGeosite"
              >
                {{ geositeUpdating ? "更新中…" : "更新 GeoSite" }}
              </button>
            </div>
          </div>

          <div
            v-if="routeControl.split_dns?.running"
            class="flex flex-wrap items-center gap-x-3.5 gap-y-1 border-t border-[var(--n-border-soft)] pt-1.5 font-mono text-[11px] text-[var(--n-sub)]"
          >
            <span>DNS <strong class="text-[var(--n-ink)]">{{ routeControl.split_dns.listen_addr }}</strong></span>
            <span>直连 <strong class="text-[var(--n-ink)]">{{ routeControl.split_dns.direct_queries }}</strong></span>
            <span>海外 <strong class="text-[var(--n-ink)]">{{ routeControl.split_dns.overseas_queries }}</strong></span>
            <span>缓存 <strong class="text-[var(--n-ink)]">{{ routeControl.split_dns.cache_hits }}</strong> ({{ routeControl.split_dns.cache_entries }})</span>
            <span>屏蔽IPv6 <strong class="text-[var(--n-ink)]">{{ routeControl.split_dns.ipv6_blocked }}</strong></span>
            <span v-if="routeControl.split_dns.geosite_source" class="font-sans">
              GeoSite: {{ routeControl.split_dns.geosite_source === "dynamic" ? "完整动态库" : "内置精简库" }}
              ({{ routeControl.split_dns.geosite_direct_count }}/{{ routeControl.split_dns.geosite_overseas_count }})
            </span>
          </div>
          <div
            v-if="routeControl.lan_proxy_ifaces?.length"
            class="border-t border-[var(--n-border-soft)] pt-1.5 text-[11px] text-[var(--n-sub)]"
          >
            入接口白名单：<strong class="font-mono text-[var(--n-ink)]">{{ routeControl.lan_proxy_ifaces.join(", ") }}</strong>
          </div>
        </div>

        <!-- 最近 DNS 分流日志 -->
        <div v-if="routeControl?.split_dns?.running" class="border-b border-[var(--n-border)]">
          <div class="nord-section-bar">
            <span>最近 DNS 分流日志 ({{ dnsLogs.length }})</span>
            <div class="flex items-center gap-1.5">
              <input
                v-model="dnsLogFilter"
                type="text"
                placeholder="筛选域名 / IP / 策略…"
                class="input w-44 py-0.5 font-mono text-[11px]"
              />
              <button type="button" class="btn-ghost btn-xs" @click="fetchDnsLogs">刷新</button>
            </div>
          </div>
          <div class="custom-scrollbar max-h-[280px] overflow-x-auto">
            <table class="table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>域名</th>
                  <th>类型</th>
                  <th>分流动作</th>
                  <th>返回 IP / 归属</th>
                  <th>耗时</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(item, idx) in filteredDnsLogs" :key="idx">
                  <td class="font-mono tabular-nums text-[var(--n-dim)]">{{ formatLogTime(item.timestamp) }}</td>
                  <td class="font-mono text-[var(--n-ink)]">{{ item.domain }}</td>
                  <td class="font-mono text-[var(--n-dim)]">{{ item.qtype }}</td>
                  <td>
                    <span :class="dnsActionMeta(item.action).cls">
                      {{ dnsActionMeta(item.action).label }}
                    </span>
                  </td>
                  <td class="font-mono">
                    <template v-if="item.ips?.length">
                      <span>{{ item.ips.join(", ") }}</span>
                      <span class="ml-1.5" :class="item.cn_matched ? 'badge-green' : 'badge-yellow'">
                        {{ item.cn_matched ? "CN直连" : "非CN→隧道" }}
                      </span>
                    </template>
                    <span v-else class="text-[var(--n-dim)]">-</span>
                  </td>
                  <td class="font-mono tabular-nums text-[var(--n-sub)]">{{ item.latency_ms }} ms</td>
                </tr>
                <tr v-if="filteredDnsLogs.length === 0">
                  <td colspan="6" class="py-6 text-center text-xs text-[var(--n-dim)]">暂无匹配记录</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <!-- 节点路由表 -->
        <div class="flex flex-1 flex-col">
          <div class="nord-section-bar">
            <span>节点路由表</span>
            <span class="font-mono text-[10.5px] font-normal text-[var(--n-dim)]">{{ routes.length }} 个目标</span>
          </div>
          <div class="custom-scrollbar flex-1 overflow-x-auto">
            <table class="table">
              <thead>
                <tr>
                  <th>目标节点</th>
                  <th>下一跳 / 端点</th>
                  <th>跳数</th>
                  <th>延迟</th>
                </tr>
              </thead>
              <tbody>
                <template v-for="item in routes" :key="item.ip">
                  <tr v-for="(route, rIdx) in item.routes" :key="rIdx">
                    <td v-if="rIdx === 0" :rowspan="item.routes.length" class="align-middle">
                      <template v-if="peerName(item.ip)">
                        <span class="font-semibold text-[var(--n-ink)]">{{ peerName(item.ip) }}</span>
                        <span class="ml-1 font-mono text-[11.5px] tabular-nums text-nord-frost">({{ item.ip }})</span>
                      </template>
                      <span v-else class="font-mono font-semibold tabular-nums text-nord-frost">{{ item.ip }}</span>
                    </td>
                    <td class="font-mono tabular-nums text-[var(--n-ink)]">
                      <span>{{ route.addr }}</span>
                      <span
                        v-if="route.relay_next_hop"
                        class="ml-1.5 font-sans text-[11px] text-[var(--n-sub)]"
                      >
                        经 {{ formatNodeLabel(route.relay_next_hop) }}
                      </span>
                    </td>
                    <td class="font-mono tabular-nums text-[var(--n-sub)]">{{ route.metric }}</td>
                    <td class="font-mono tabular-nums text-[var(--n-sub)]">{{ route.rtt }} ms</td>
                  </tr>
                </template>
                <tr v-if="routes.length === 0">
                  <td colspan="4" class="py-8 text-center text-xs text-[var(--n-dim)]">暂无节点路由</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>
