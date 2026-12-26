<script setup>
import { computed, ref, reactive, onMounted, onUnmounted, watch, inject } from "vue";
import { useAppStore } from "../stores/app";
import { getPeers } from "../api";
import { formatTime, formatBytes, formatSpeed } from "../utils/format";
import InstanceSidebar from "../components/InstanceSidebar.vue";
import SpeedChart from "../components/SpeedChart.vue";

const app = useAppStore();
const tooltipRef = inject("peerTooltip");
const showPeerTooltip = (e, peer) => tooltipRef.value?.showPeerTooltip(e, peer);
const hidePeerTooltip = () => tooltipRef.value?.hidePeerTooltip();

const peers = ref([]);
const keyword = ref("");
let timer = null;
let lastTrafficMap = {};
let lastFetchTime = 0;
const expandedPeers = reactive({});
const speedHistoryMap = reactive({});
const HISTORY_SIZE = 60;

const filteredPeers = computed(() => {
  const kw = keyword.value.trim().toLowerCase();
  if (!kw) return peers.value;
  return peers.value.filter(
    (p) =>
      String(p.ip || "").toLowerCase().includes(kw) ||
      String(p.name || "").toLowerCase().includes(kw) ||
      String(p.client_type || "").toLowerCase().includes(kw),
  );
});

const peerSummary = computed(() => {
  let online = 0;
  let direct = 0;
  let relay = 0;
  for (const p of peers.value) {
    if (!p.online) continue;
    online += 1;
    if (p.route?.metric === 1) direct += 1;
    else relay += 1;
  }
  return { total: peers.value.length, online, direct, relay };
});

const showIkev2Warning = computed(
  () =>
    app.selectedInfo?.allow_ikev2 === false &&
    peers.value.some((peer) => peer.online && peer.client_type === "IKEV2"),
);

const showWireGuardWarning = computed(
  () =>
    app.selectedInfo?.allow_wireguard === false &&
    peers.value.some((peer) => peer.online && peer.client_type === "WIREGUARD"),
);

const toggleExpand = (ip) => {
  expandedPeers[ip] = !expandedPeers[ip];
};

const currentStatus = () => {
  const inst = app.instanceList.find((i) => i.file_name === app.selectedInstance);
  return inst ? inst.status : null;
};

const resetPeerState = () => {
  peers.value = [];
  lastTrafficMap = {};
  lastFetchTime = 0;
  for (const key in speedHistoryMap) delete speedHistoryMap[key];
  for (const key in expandedPeers) delete expandedPeers[key];
};

const fetchPeers = async () => {
  if (!app.selectedInstance || currentStatus() !== "running") {
    resetPeerState();
    return;
  }
  try {
    const list = (await getPeers(app.selectedInstance)) || [];
    const now = Date.now();
    const elapsed = lastFetchTime > 0 ? (now - lastFetchTime) / 1000 : 0;
    const newTrafficMap = {};
    for (const peer of list) {
      if (peer.traffic) {
        const key = peer.ip;
        const prev = lastTrafficMap[key];
        if (prev && elapsed > 0) {
          const txDiff = Math.max(0, peer.traffic.tx_bytes - prev.tx_bytes);
          const rxDiff = Math.max(0, peer.traffic.rx_bytes - prev.rx_bytes);
          peer.traffic.tx_speed = Math.round(txDiff / elapsed);
          peer.traffic.rx_speed = Math.round(rxDiff / elapsed);
        } else {
          peer.traffic.tx_speed = 0;
          peer.traffic.rx_speed = 0;
        }
        newTrafficMap[key] = { tx_bytes: peer.traffic.tx_bytes, rx_bytes: peer.traffic.rx_bytes };
        if (!speedHistoryMap[key]) speedHistoryMap[key] = { tx: [], rx: [] };
        speedHistoryMap[key].tx.push(peer.traffic.tx_speed);
        speedHistoryMap[key].rx.push(peer.traffic.rx_speed);
        if (speedHistoryMap[key].tx.length > HISTORY_SIZE) {
          speedHistoryMap[key].tx.shift();
          speedHistoryMap[key].rx.shift();
        }
      }
    }
    lastTrafficMap = newTrafficMap;
    lastFetchTime = now;
    peers.value = list;
  } catch (e) {
    console.error(e);
  }
};

onMounted(() => {
  fetchPeers();
  timer = setInterval(() => {
    if (app.isPageVisible) fetchPeers();
  }, 3000);
});

onUnmounted(() => {
  if (timer) clearInterval(timer);
});

watch(
  () => app.selectedInstance,
  () => {
    resetPeerState();
    fetchPeers();
  },
);

watch(currentStatus, (newStatus) => {
  if (newStatus === "running") {
    fetchPeers();
  }
});

const routeEndpoint = (route) => route?.addr?.replace(/^[a-z]+:\/\//i, "") || "";

const connectionBadgeClass = (peer) => {
  if (!peer.online) return "badge-gray";
  if (!peer.route) return "badge-yellow";
  if (peer.route.metric !== 1) return "badge-blue";
  return peer.route.protocol?.toLowerCase() === "tcp" ? "badge-blue" : "badge-green";
};

const connectionModeText = (peer) => {
  if (!peer.online) return "离线";
  const route = peer.route;
  if (!route) return "服务器中继";
  if (route.metric !== 1) {
    return route.relay_next_hop ? `中继 (${route.relay_next_hop})` : "客户端中继";
  }
  const endpoint = routeEndpoint(route).toLowerCase();
  const family = endpoint.startsWith("[") && !endpoint.startsWith("[::ffff:") ? "P2P6" : "P2P";
  const proto = route.protocol ? route.protocol.toUpperCase() : "";
  return proto ? `${family} · ${proto}` : `${family} 直连`;
};

const rttClass = (rtt) => {
  if (rtt == null || rtt === 9999) return "text-[var(--n-dim)]";
  if (rtt <= 50) return "text-nord-sage";
  if (rtt <= 150) return "text-nord-ochre";
  return "text-nord-rose";
};

const keyEqualText = (keyEqual) =>
  keyEqual === 3
    ? "己方加密对方未加密"
    : keyEqual === 4
      ? "己方未加密对方加密"
      : keyEqual === 5
        ? "密钥不一致"
        : "未知错误";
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
        <!-- 顶部筛选与概览栏 -->
        <section class="nord-panel flex flex-wrap items-center justify-between gap-3 px-5 py-4">
          <div class="flex flex-wrap items-center gap-3">
            <div>
              <h1 class="text-base font-bold text-[var(--n-ink)]">{{ app.selectedConfigName }} · 对端设备</h1>
              <div class="mt-1 flex flex-wrap items-center gap-2 text-xs">
                <span class="badge-green font-mono">在线 {{ peerSummary.online }}/{{ peerSummary.total }}</span>
                <span class="badge-blue font-mono">P2P 直连 {{ peerSummary.direct }}</span>
                <span v-if="peerSummary.relay > 0" class="badge-yellow font-mono">中继 {{ peerSummary.relay }}</span>
              </div>
            </div>
          </div>

          <div class="relative w-full sm:w-64">
            <svg
              class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--n-dim)]"
              fill="none"
              stroke="currentColor"
              viewBox="0 0 24 24"
            >
              <path d="M21 21l-4.35-4.35M11 18a7 7 0 1 1 0-14 7 7 0 0 1 0 14Z" stroke-linecap="round" stroke-width="1.8" />
            </svg>
            <input
              v-model="keyword"
              type="text"
              placeholder="筛选 IP / 设备名 / 类型…"
              class="input pl-9 font-mono text-xs"
            />
          </div>
        </section>

        <!-- 协议告警条 -->
        <div
          v-if="showIkev2Warning"
          role="alert"
          class="flex items-start gap-2.5 rounded-xl border border-[var(--n-ochre-border)] bg-[var(--n-ochre-bg)] px-4 py-3 text-xs text-nord-ochre"
        >
          <span>检测到在线 IKEv2 客户端，但当前未开启 <strong>allow_ikev2</strong>，无法互访。请开启并重启实例。</span>
        </div>
        <div
          v-if="showWireGuardWarning"
          role="alert"
          class="flex items-start gap-2.5 rounded-xl border border-[var(--n-ochre-border)] bg-[var(--n-ochre-bg)] px-4 py-3 text-xs text-nord-ochre"
        >
          <span>检测到在线 WireGuard 客户端，但当前未开启 <strong>allow_wireguard</strong>，无法互访。请开启并重启实例。</span>
        </div>

        <!-- 设备列表卡片 -->
        <section class="nord-panel">
          <div class="custom-scrollbar overflow-x-auto">
            <table class="table">
              <thead>
                <tr>
                  <th>虚拟 IP</th>
                  <th>设备名称</th>
                  <th class="hidden md:table-cell">版本</th>
                  <th>状态与安全</th>
                  <th>传输路径</th>
                  <th>延迟</th>
                  <th class="hidden md:table-cell">最后在线</th>
                  <th class="w-20 text-right">详情</th>
                </tr>
              </thead>
              <tbody>
                <template v-for="peer in filteredPeers" :key="peer.ip">
                  <tr class="cursor-pointer" @click="toggleExpand(peer.ip)">
                    <td class="font-mono font-semibold tabular-nums text-nord-frost">
                      <span
                        class="cursor-help border-b border-dotted border-[var(--n-frost-border)] pb-0.5"
                        @mouseenter="showPeerTooltip($event, peer)"
                        @mouseleave="hidePeerTooltip"
                      >
                        {{ peer.ip }}
                      </span>
                    </td>
                    <td>
                      <span class="font-medium text-[var(--n-ink)]">{{ peer.name || "-" }}</span>
                      <span class="ml-2 rounded-md border border-[var(--n-border)] bg-[var(--n-surface-2)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--n-sub)]">
                        {{ peer.client_type || "VNT" }}
                      </span>
                    </td>
                    <td class="hidden font-mono text-xs text-[var(--n-dim)] md:table-cell">
                      {{ peer.version || "-" }}
                    </td>
                    <td>
                      <div class="flex items-center gap-2">
                        <span :class="peer.online ? 'badge-green' : 'badge-gray'">
                          {{ peer.online ? "在线" : "离线" }}
                        </span>
                        <div v-if="peer.online && peer.key_equal === 1" class="tooltip" @click.stop>
                          <svg class="h-4 w-4 text-nord-sage" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path
                              stroke-linecap="round"
                              stroke-linejoin="round"
                              stroke-width="2"
                              d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"
                            />
                          </svg>
                          <span class="tooltip-text">双方加密传输</span>
                        </div>
                        <div v-else-if="peer.online && peer.key_equal === 2" class="tooltip" @click.stop>
                          <svg class="h-4 w-4 text-nord-ochre" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path
                              stroke-linecap="round"
                              stroke-linejoin="round"
                              stroke-width="2"
                              d="M8 11V7a4 4 0 118 0m-4 8v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2z"
                            />
                          </svg>
                          <span class="tooltip-text">双方未加密</span>
                        </div>
                        <div v-else-if="peer.online && [3, 4, 5].includes(peer.key_equal)" class="tooltip cursor-help" @click.stop>
                          <svg class="h-4 w-4 text-nord-rose" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path
                              stroke-linecap="round"
                              stroke-linejoin="round"
                              stroke-width="2"
                              d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"
                            />
                          </svg>
                          <span class="tooltip-text">{{ keyEqualText(peer.key_equal) }}</span>
                        </div>
                      </div>
                    </td>
                    <td>
                      <span :class="connectionBadgeClass(peer)" class="font-mono">
                        {{ connectionModeText(peer) }}
                      </span>
                    </td>
                    <td class="font-mono font-medium tabular-nums" :class="rttClass(peer.online ? peer.route?.rtt : null)">
                      {{ !peer.online || peer.route?.rtt == null || peer.route.rtt === 9999 ? "-" : `${peer.route.rtt} ms` }}
                    </td>
                    <td class="hidden font-mono text-xs text-[var(--n-dim)] md:table-cell">
                      {{ formatTime(peer.last_connected_time) }}
                    </td>
                    <td class="text-right">
                      <button
                        type="button"
                        class="btn-ghost btn-xs"
                        :aria-expanded="Boolean(expandedPeers[peer.ip])"
                        @click.stop="toggleExpand(peer.ip)"
                      >
                        {{ expandedPeers[peer.ip] ? "收起" : "详情" }}
                      </button>
                    </td>
                  </tr>

                  <tr v-if="expandedPeers[peer.ip]">
                    <td colspan="8" class="!bg-[var(--n-list)] !p-0">
                      <div class="space-y-4 border-t border-[var(--n-border-soft)] px-5 py-4">
                        <dl class="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3 lg:grid-cols-6">
                          <div class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-surface)] p-3">
                            <dt class="text-[11px] text-[var(--n-dim)]">连接模式</dt>
                            <dd class="mt-1 font-mono font-semibold text-[var(--n-ink)]">{{ connectionModeText(peer) }}</dd>
                          </div>
                          <div
                            v-if="peer.online && peer.route && routeEndpoint(peer.route)"
                            class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-surface)] p-3 sm:col-span-2"
                          >
                            <dt class="text-[11px] text-[var(--n-dim)]">
                              {{ peer.route.metric === 1 ? "当前直连端点" : "当前中继端点" }}
                            </dt>
                            <dd class="mt-1 break-all font-mono text-xs font-medium text-[var(--n-ink)]">
                              {{ peer.route.protocol?.toUpperCase() }} {{ routeEndpoint(peer.route) }}
                            </dd>
                          </div>
                          <div class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-surface)] p-3">
                            <dt class="text-[11px] text-[var(--n-dim)]">延迟 / 丢包</dt>
                            <dd class="mt-1 font-mono font-semibold tabular-nums text-[var(--n-ink)]">
                              {{ peer.route?.rtt == null || peer.route.rtt === 9999 ? "-" : `${peer.route.rtt} ms` }}
                              · {{ peer.packet_loss ? `${peer.packet_loss.loss_rate.toFixed(1)}%` : "-" }}
                            </dd>
                          </div>
                          <div class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-surface)] p-3">
                            <dt class="text-[11px] text-[var(--n-dim)]">累计上传 / 速率</dt>
                            <dd class="mt-1 font-mono font-semibold tabular-nums text-nord-sage">
                              {{ peer.traffic ? `${formatBytes(peer.traffic.tx_bytes)} · ${formatSpeed(peer.traffic.tx_speed)}` : "-" }}
                            </dd>
                          </div>
                          <div class="rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-surface)] p-3">
                            <dt class="text-[11px] text-[var(--n-dim)]">累计下载 / 速率</dt>
                            <dd class="mt-1 font-mono font-semibold tabular-nums text-nord-frost">
                              {{ peer.traffic ? `${formatBytes(peer.traffic.rx_bytes)} · ${formatSpeed(peer.traffic.rx_speed)}` : "-" }}
                            </dd>
                          </div>
                        </dl>
                        <SpeedChart v-if="peer.traffic" :history="speedHistoryMap[peer.ip] || { tx: [], rx: [] }" :size="60" />
                      </div>
                    </td>
                  </tr>
                </template>
                <tr v-if="filteredPeers.length === 0">
                  <td colspan="8" class="py-12 text-center text-sm text-[var(--n-dim)]">
                    {{ keyword ? "未找到匹配的设备" : "暂无对端设备" }}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>
    </div>
  </div>
</template>
