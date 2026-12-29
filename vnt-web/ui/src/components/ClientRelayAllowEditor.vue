<script setup>
import { nextTick, ref, useId } from "vue";
import ConfigHelp from "./ConfigHelp.vue";
import { configHelp } from "../utils/configHelp";
import { newClientRelayAllowRule } from "../utils/clientRelayAllow";

const rows = defineModel({ type: Array, required: true });
defineProps({
  nodes: { type: Array, default: () => [] },
  errors: { type: Array, default: () => [] },
  submitted: { type: Boolean, default: false },
});

const root = ref(null);
const peerListId = useId();

function addRule() {
  rows.value.push(newClientRelayAllowRule());
  nextTick(() => root.value?.lastElementChild?.scrollIntoView({ block: "nearest" }));
}

function onKindChange(row, side, kind) {
  if (kind === "any") {
    row[`${side}Address`] = "0.0.0.0";
    row[`${side}Prefix`] = "0";
  } else {
    if (row[`${side}Address`] === "0.0.0.0") row[`${side}Address`] = "";
    if (kind === "network" && (!row[`${side}Prefix`] || row[`${side}Prefix`] === "0")) {
      row[`${side}Prefix`] = "24";
    }
  }
}
</script>

<template>
  <div ref="root" class="space-y-2.5 rounded-[5px] border border-[var(--n-border)] bg-[var(--n-list)] p-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex flex-wrap items-center text-xs font-semibold text-[var(--n-ink)]">
        允许中继的客户端范围
        <ConfigHelp :help="configHelp.client_relay_allow" />
      </div>
      <button type="button" class="btn-primary btn-xs" @click="addRule">＋ 添加允许范围</button>
    </div>

    <p class="text-xs leading-5 text-slate-500 dark:text-slate-400">
      留空表示允许同网络内所有客户端经本机中继；添加白名单后，仅放行命中规则的源/目标虚拟 IP 或网段。默认双向放行以保证去程和回程互通。
    </p>

    <datalist v-if="nodes.length" :id="peerListId">
      <option v-for="node in nodes" :key="node.ip" :value="node.ip" :label="node.name || node.ip" />
    </datalist>

    <div
      v-if="rows.length === 0"
      class="rounded border border-dashed border-[var(--n-border)] bg-[var(--n-surface)] px-3 py-2 text-xs text-[var(--n-sub)]"
    >
      当前不限制范围（允许所有同网客户端经本机转发）。
    </div>

    <article
      v-for="(row, i) in rows"
      :key="row.id"
      class="space-y-2.5 rounded-[5px] border border-[var(--n-border)] bg-[var(--n-surface)] p-3"
    >
      <div class="flex items-center justify-between gap-2">
        <span class="text-xs font-semibold text-[var(--n-ink)]">白名单 {{ i + 1 }}</span>
        <div class="flex items-center gap-3">
          <div class="nord-seg">
            <button
              type="button"
              class="nord-seg-btn px-2 py-0.5 text-[11px]"
              :class="row.bidirectional ? 'is-active' : ''"
              :aria-pressed="row.bidirectional"
              @click="row.bidirectional = true"
            >
              双向 ⇄
            </button>
            <button
              type="button"
              class="nord-seg-btn px-2 py-0.5 text-[11px]"
              :class="!row.bidirectional ? 'is-active' : ''"
              :aria-pressed="!row.bidirectional"
              @click="row.bidirectional = false"
            >
              单向 →
            </button>
          </div>
          <button type="button" class="text-xs text-nord-rose hover:underline" @click="rows.splice(i, 1)">
            删除
          </button>
        </div>
      </div>

      <div class="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <!-- 源虚拟范围 -->
        <div class="space-y-1">
          <div class="text-[11px] font-medium text-slate-500 dark:text-slate-400">源虚拟客户端范围</div>
          <div class="flex flex-wrap items-center gap-2">
            <select
              v-model="row.srcKind"
              class="input w-32 text-xs"
              aria-label="源范围类型"
              @change="onKindChange(row, 'src', row.srcKind)"
            >
              <option value="network">网段 (CIDR)</option>
              <option value="ip">单个 IP</option>
              <option value="any">任意 (0.0.0.0/0)</option>
            </select>
            <input
              v-if="row.srcKind !== 'any'"
              v-model="row.srcAddress"
              type="text"
              :list="nodes.length && row.srcKind === 'ip' ? peerListId : undefined"
              :placeholder="row.srcKind === 'network' ? '例如: 10.26.1.0' : '例如: 10.26.0.5'"
              :aria-invalid="Boolean(errors[i]?.src && (submitted || row.srcAddress))"
              class="input min-w-32 flex-1 font-mono text-xs"
            />
            <select
              v-if="row.srcKind === 'network'"
              v-model="row.srcPrefix"
              class="input w-20 font-mono text-xs"
              aria-label="源掩码前缀"
            >
              <option v-for="n in 33" :key="n - 1" :value="String(n - 1)">/{{ n - 1 }}</option>
            </select>
            <span v-if="row.srcKind === 'any'" class="text-xs text-[var(--n-sub)]">匹配任意源虚拟 IP</span>
          </div>
          <p v-if="errors[i]?.src && (submitted || row.srcAddress)" role="alert" class="text-xs text-nord-rose">
            {{ errors[i].src }}
          </p>
        </div>

        <!-- 目标虚拟范围 -->
        <div class="space-y-1">
          <div class="text-[11px] font-medium text-slate-500 dark:text-slate-400">目标虚拟客户端范围</div>
          <div class="flex flex-wrap items-center gap-2">
            <select
              v-model="row.destKind"
              class="input w-32 text-xs"
              aria-label="目标范围类型"
              @change="onKindChange(row, 'dest', row.destKind)"
            >
              <option value="any">任意 (0.0.0.0/0)</option>
              <option value="network">网段 (CIDR)</option>
              <option value="ip">单个 IP</option>
            </select>
            <input
              v-if="row.destKind !== 'any'"
              v-model="row.destAddress"
              type="text"
              :list="nodes.length && row.destKind === 'ip' ? peerListId : undefined"
              :placeholder="row.destKind === 'network' ? '例如: 10.26.2.0' : '例如: 10.26.0.8'"
              :aria-invalid="Boolean(errors[i]?.dest && (submitted || row.destAddress))"
              class="input min-w-32 flex-1 font-mono text-xs"
            />
            <select
              v-if="row.destKind === 'network'"
              v-model="row.destPrefix"
              class="input w-20 font-mono text-xs"
              aria-label="目标掩码前缀"
            >
              <option v-for="n in 33" :key="n - 1" :value="String(n - 1)">/{{ n - 1 }}</option>
            </select>
            <span v-if="row.destKind === 'any'" class="text-xs text-[var(--n-sub)]">匹配任意目标虚拟 IP</span>
          </div>
          <p v-if="errors[i]?.dest && (submitted || row.destAddress)" role="alert" class="text-xs text-nord-rose">
            {{ errors[i].dest }}
          </p>
        </div>
      </div>
    </article>
  </div>
</template>
