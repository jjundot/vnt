<script setup>
import { nextTick, ref, useId } from "vue";
import GatewayPicker from "./GatewayPicker.vue";
import Ipv4Picker from "./Ipv4Picker.vue";
import { newPolicy, newSource } from "../utils/lanPolicies";

const rows = defineModel({ type: Array, required: true });
defineProps({ devices: Array, nodes: Array, errors: Array, submitted: Boolean });
const root = ref(null);
const deviceListId = useId();
const modes = [
  ["direct", "直连"], ["smart", "智能分流"], ["lan", "仅内网"], ["full", "Global"],
];
function addRule() {
  rows.value.push(newPolicy());
  nextTick(() => root.value.lastElementChild?.scrollIntoView({ block: "nearest" }));
}
function addSource(row) {
  const previous = row.sources.at(-1);
  const parts = previous.address.split(".");
  const base = parts.length === 4 ? parts.slice(0, 3).join(".") + "." : "";
  row.sources.push(newSource("ip", base));
}
function setMode(row, mode) {
  row.mode = mode;
  if (mode === "direct") row.gateway = "";
}
</script>

<template>
  <section ref="root" class="mt-5 space-y-3 border-t border-slate-200 pt-4 dark:border-slate-700">
    <header class="flex flex-wrap items-center justify-between gap-2">
      <h4 class="text-sm font-semibold">源地址策略 <span class="ml-1 text-xs font-normal text-slate-500">Linux / OpenWrt</span></h4>
      <button type="button" class="btn-primary btn-xs" @click="addRule">＋ 添加规则</button>
    </header>
    <p class="text-xs leading-5 text-slate-500 dark:text-slate-400">一条规则可添加多个地址。范围包含首尾，拆为网段后按最长前缀匹配。未匹配的设备沿用默认策略。</p>
    <datalist v-if="devices.length" :id="deviceListId">
      <option v-for="device in devices" :key="device.ip + ':' + device.iface" :value="device.ip" :label="device.iface" />
    </datalist>
    <article v-for="(row, i) in rows" :key="row.id" class="space-y-2.5 rounded-[5px] border border-[var(--n-border)] bg-[var(--n-list)] p-3">
      <div class="flex items-center justify-between">
        <h5 class="text-xs font-semibold text-[var(--n-ink)]">规则 {{ i + 1 }}</h5>
        <button type="button" class="text-xs text-nord-rose hover:underline" @click="rows.splice(i, 1)">删除规则</button>
      </div>
      <div v-for="(source, j) in row.sources" :key="j" class="space-y-1">
        <div class="flex flex-wrap items-end gap-2">
          <label class="w-28 text-xs">地址类型
            <select v-model="source.kind" class="input mt-1" aria-label="地址类型">
              <option value="ip">单个 IP</option><option value="range">连续范围</option><option value="network">网段</option>
            </select>
          </label>
          <div class="min-w-40 flex-1 space-y-1 text-xs">
            <span>{{ source.kind === "range" ? "起始地址" : source.kind === "network" ? "网段地址" : "设备 IP" }}</span>
            <Ipv4Picker v-model="source.address" label="源地址"
              :list="devices.length && source.kind !== 'network' ? deviceListId : undefined" :invalid="!!errors[i].sources[j] && (submitted || !!source.address)" />
          </div>
          <div v-if="source.kind === 'range'" class="min-w-40 flex-1 space-y-1 text-xs">
            <span>结束地址</span>
            <Ipv4Picker v-model="source.end" label="结束地址"
              :list="devices.length ? deviceListId : undefined" :invalid="!!errors[i].sources[j] && (submitted || !!source.end)" />
          </div>
          <label v-else-if="source.kind === 'network'" class="text-xs">前缀长度
            <select v-model="source.prefix" aria-label="前缀长度" class="input mt-1">
              <option v-for="n in 32" :key="n" :value="String(n)">/{{ n }}</option>
            </select>
          </label>
          <button v-if="row.sources.length > 1" type="button" class="px-1 py-1.5 text-xs text-nord-rose" aria-label="删除地址" @click="row.sources.splice(j, 1)">✕</button>
        </div>
        <p v-if="errors[i].sources[j] && (submitted || source.address || source.end)" role="alert" class="text-xs text-nord-rose">{{ errors[i].sources[j] }}</p>
      </div>
      <button type="button" class="text-xs font-medium text-nord-frost hover:underline" @click="addSource(row)">＋ 添加地址</button>
      <div class="grid gap-3 border-t border-[var(--n-border-soft)] pt-2.5 sm:grid-cols-2">
        <div class="space-y-1 text-xs">
          <span>转发策略</span>
          <div class="nord-seg w-full">
            <button v-for="[value, label] in modes" :key="value" type="button" :aria-pressed="row.mode === value"
              class="nord-seg-btn flex-1 py-1.5"
              :class="row.mode === value ? 'is-active' : ''"
              @click="setMode(row, value)">{{ label }}</button>
          </div>
        </div>
        <div v-if="row.mode !== 'direct'" class="min-w-0 space-y-1 text-xs">
          <span>远端网关</span>
          <GatewayPicker v-model="row.gateway" :nodes="nodes" :error="submitted || row.gateway ? errors[i].gateway : ''" />
        </div>
        <p v-else class="self-center text-xs text-[var(--n-sub)]">使用本地出口，无需选择网关。</p>
        <label v-if="row.mode === 'full'" class="flex items-center gap-2 text-xs font-medium sm:col-span-2">
          <input v-model="row.tunnelOnly" type="checkbox" class="h-4 w-4 accent-[var(--n-frost)]" />
          仅走 VNT
        </label>
        <p v-if="row.mode === 'full' && row.tunnelOnly" class="text-xs text-nord-ochre sm:col-span-2">
          此设备的 IPv4 转发一律走 VNT。要在服务停止后继续拦截直连，请为设备配置 OpenWrt 独立防火墙区域，仅允许转发到 VNT。
        </p>
      </div>
    </article>
  </section>
</template>
