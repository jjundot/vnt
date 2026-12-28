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

const routeProto = (route) => {
  const raw = route?.protocol || (route?.addr || "").split("://")[0] || "";
  return raw.toUpperCase();
};

const rttClass = (rtt) => {
  if (rtt == null || rtt === 9999) return "text-[var(--n-dim)]";
  if (rtt <= 50) return "text-nord-sage";
  if (rtt <= 150) return "text-nord-ochre";
  return "text-nord-rose";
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
  <div class="flex flex-col gap-5 lg:flex-row lg:items-start">
    <InstanceSidebar :show-unstarted="false" />

    <div class="min-w-0 flex-1 space-y-4">
      <div
        v-if="!app.selectedInstance"
        class="nord-panel flex items-center justify-center px-6 py-16 text-sm text-[var(--n-dim)]"
      >
        暂无运行中的组网实例
      </div>

      <template v-else>
        <!-- 分流策略与系统路由控制卡片 -->
        <section v-if="routeControl" class="nord-panel space-y-3 p-5 text-xs">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[var(--n-sub)]">
              <span class="inline-flex items-center gap-2 text-sm font-bold text-[var(--n-ink)]">
                <span class="h-2.5 w-2.5 rounded-full" :class="routeControl.enabled ? 'dot-sage' : 'dot-ochre'"></span>
                系统分流{{ routeControl.enabled ? "运行中" : "已暂停" }}
                <span class="font-mono text-xs font-normal text-[var(--n-dim)]">({{ routeControl.mode }})</span>
              </span>
              <span class="badge-gray font-mono">
                系统路由 {{ routeControl.installed_system_route_count }} · 直连 CIDR {{ routeControl.direct_cidr_count }}
              </span>
              <span v-if="activeExitGateway" class="inline-flex items-center gap-1.5">
                出口
                <strong v-if="peerName(activeExitGateway.ip)" class="font-semibold text-[var(--n-ink)]">{{ peerName(activeExitGateway.ip) }}</strong>
                <strong class="rounded-md bg-[var(--n-frost-bg)] px-2 py-0.5 font-mono text-nord-frost">
                  {{ peerName(activeExitGateway.ip) ? `(${activeExitGateway.ip})` : activeExitGateway.ip }}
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
                GeoIP {{ geoipSourceLabel }}({{ routeControl.geoip.cidr_count }})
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
            class="flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-[var(--n-border-soft)] pt-3 font-mono text-xs text-[var(--n-sub)]"
          >
            <span>DNS <strong class="text-[var(--n-ink)]">{{ routeControl.split_dns.listen_addr }}</strong></span>
            <span>直连 <strong class="text-nord-sage">{{ routeControl.split_dns.direct_queries }}</strong></span>
            <span>海外 <strong class="text-nord-frost">{{ routeControl.split_dns.overseas_queries }}</strong></span>
            <span>缓存 <strong class="text-[var(--n-ink)]">{{ routeControl.split_dns.cache_hits }}</strong> ({{ routeControl.split_dns.cache_entries }})</span>
            <span>屏蔽IPv6 <strong class="text-[var(--n-ink)]">{{ routeControl.split_dns.ipv6_blocked }}</strong></span>
            <span v-if="routeControl.split_dns.geosite_source" class="font-sans">
              GeoSite：{{ routeControl.split_dns.geosite_source === "dynamic" ? "完整动态库" : "内置精简库" }}
              ({{ routeControl.split_dns.geosite_direct_count }}/{{ routeControl.split_dns.geosite_overseas_count }})
            </span>
          </div>
          <div
            v-if="routeControl.lan_proxy_ifaces?.length"
            class="border-t border-[var(--n-border-soft)] pt-2.5 text-xs text-[var(--n-sub)]"
          >
            入接口白名单：<strong class="font-mono text-[var(--n-ink)]">{{ routeControl.lan_proxy_ifaces.join(", ") }}</strong>
          </div>
        </section>

        <!-- 最近 DNS 分流日志 -->
        <section v-if="routeControl?.split_dns?.running" class="nord-panel">
          <div class="nord-section-bar">
            <span>最近 DNS 分流日志 ({{ dnsLogs.length }})</span>
            <div class="flex items-center gap-2">
              <input
                v-model="dnsLogFilter"
                type="text"
                placeholder="筛选域名 / IP / 策略…"
                class="input w-48 py-1 font-mono text-xs"
              />
              <button type="button" class="btn-ghost btn-xs" @click="fetchDnsLogs">刷新</button>
            </div>
          </div>
          <div class="custom-scrollbar max-h-[300px] overflow-x-auto">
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
                  <td class="font-mono text-xs tabular-nums text-[var(--n-dim)]">{{ formatLogTime(item.timestamp) }}</td>
                  <td class="font-mono text-xs text-[var(--n-ink)]">{{ item.domain }}</td>
                  <td class="font-mono text-xs text-[var(--n-dim)]">{{ item.qtype }}</td>
                  <td>
                    <span :class="dnsActionMeta(item.action).cls">
                      {{ dnsActionMeta(item.action).label }}
                    </span>
                  </td>
                  <td class="font-mono text-xs">
                    <template v-if="item.ips?.length">
                      <span>{{ item.ips.join(", ") }}</span>
                      <span class="ml-2" :class="item.cn_matched ? 'badge-green' : 'badge-yellow'">
                        {{ item.cn_matched ? "CN直连" : "非CN→隧道" }}
                      </span>
                    </template>
                    <span v-else class="text-[var(--n-dim)]">-</span>
                  </td>
                  <td class="font-mono text-xs tabular-nums text-[var(--n-sub)]">{{ item.latency_ms }} ms</td>
                </tr>
                <tr v-if="filteredDnsLogs.length === 0">
                  <td colspan="6" class="py-8 text-center text-xs text-[var(--n-dim)]">暂无匹配记录</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <!-- 节点路由表 -->
        <section class="nord-panel">
          <div class="nord-section-bar">
            <span>节点路由表</span>
            <span class="font-mono text-xs font-normal text-[var(--n-dim)]">{{ routes.length }} 个目标节点</span>
          </div>
          <div class="custom-scrollbar overflow-x-auto">
            <table class="table">
              <thead>
                <tr>
                  <th>目标节点</th>
                  <th>协议与状态</th>
                  <th>下一跳 / 端点</th>
                  <th>跳数</th>
                  <th>延迟</th>
                </tr>
              </thead>
              <tbody>
                <template v-for="item in routes" :key="item.ip">
                  <tr v-for="(route, rIdx) in item.routes" :key="rIdx">
                    <td v-if="rIdx === 0" :rowspan="item.routes.length" class="border-r border-[var(--n-border-soft)] align-middle">
                      <div v-if="peerName(item.ip)" class="flex flex-col">
                        <span class="font-semibold text-[var(--n-ink)]">{{ peerName(item.ip) }}</span>
                        <span class="font-mono text-xs tabular-nums text-nord-frost">{{ item.ip }}</span>
                      </div>
                      <span v-else class="font-mono font-semibold tabular-nums text-nord-frost">{{ item.ip }}</span>
                    </td>
                    <td>
                      <div class="flex items-center gap-1.5">
                        <span :class="routeProto(route) === 'TCP' ? 'badge-blue' : 'badge-gray'" class="font-mono">
                          {{ routeProto(route) || "-" }}
                        </span>
                        <span v-if="route.active" class="badge-green">当前使用</span>
                      </div>
                    </td>
                    <td class="font-mono text-xs tabular-nums text-[var(--n-ink)]">
                      <span>{{ route.addr }}</span>
                      <span
                        v-if="route.relay_next_hop"
                        class="ml-2 rounded-md bg-[var(--n-surface-2)] px-1.5 py-0.5 font-sans text-[11px] text-[var(--n-sub)]"
                      >
                        经 {{ formatNodeLabel(route.relay_next_hop) }}
                      </span>
                    </td>
                    <td>
                      <span :class="route.metric === 1 ? 'badge-green' : 'badge-gray'" class="font-mono">
                        {{ route.metric === 1 ? "直连 · 1" : `中继 · ${route.metric}` }}
                      </span>
                    </td>
                    <td class="font-mono font-medium tabular-nums" :class="rttClass(route.rtt)">
                      {{ route.rtt === 9999 ? "-" : `${route.rtt} ms` }}
                    </td>
                  </tr>
                </template>
                <tr v-if="routes.length === 0">
                  <td colspan="5" class="py-12 text-center text-sm text-[var(--n-dim)]">暂无节点路由</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>
    </div>
  </div>
</template>
