<script setup>
import { nextTick, ref, useId } from "vue";
import ConfigHelp from "./ConfigHelp.vue";
import { configHelp } from "../utils/configHelp";
import { newTurnRule } from "../utils/turnRules";

const rows = defineModel({ type: Array, required: true });
defineProps({
  nodes: { type: Array, default: () => [] },
  errors: { type: Array, default: () => [] },
  submitted: { type: Boolean, default: false },
});

const root = ref(null);
const peerListId = useId();

function addRule() {
  rows.value.push(newTurnRule());
  nextTick(() => root.value?.lastElementChild?.scrollIntoView({ block: "nearest" }));
}

function addRelay(row) {
  row.relays.push("");
}

function removeRelay(row, index) {
  if (row.relays.length <= 1) {
    row.relays[0] = "";
  } else {
    row.relays.splice(index, 1);
  }
}

function moveRelay(row, index, delta) {
  const next = index + delta;
  if (next < 0 || next >= row.relays.length) return;
  const item = row.relays[index];
  row.relays[index] = row.relays[next];
  row.relays[next] = item;
}
</script>

<template>
  <div ref="root" class="space-y-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <label class="flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
        指定中转规则
        <ConfigHelp :help="configHelp.turn" />
        <span class="ml-2 text-xs font-normal text-slate-500">支持多行掩码匹配、多中继优先级与禁止回退</span>
      </label>
      <button type="button" class="btn-primary btn-xs" @click="addRule">＋ 添加中转规则</button>
    </div>

    <p class="text-xs leading-5 text-slate-500 dark:text-slate-400">
      多条规则按 CIDR 最长前缀匹配，命中目标不参与 P2P 打洞。每条规则按顺序优先尝试列表中的中继节点（填虚拟网关 IP 表示服务端中继）；勾选「禁止回退」后全部不可用时直接丢弃。
    </p>

    <datalist v-if="nodes.length" :id="peerListId">
      <option v-for="node in nodes" :key="node.ip" :value="node.ip" :label="node.name || node.ip" />
    </datalist>

    <div
      v-if="rows.length === 0"
      class="rounded-[5px] border border-dashed border-[var(--n-border)] bg-[var(--n-list)] px-3 py-2.5 text-xs text-[var(--n-sub)]"
    >
      未配置指定中转规则（默认优先 P2P 直连，自动选择中继）。
    </div>

    <article
      v-for="(row, i) in rows"
      :key="row.id"
      class="space-y-3 rounded-[5px] border border-[var(--n-border)] bg-[var(--n-list)] p-3"
    >
      <div class="flex items-center justify-between gap-2">
        <div class="flex items-center gap-2">
          <h5 class="text-xs font-semibold text-[var(--n-ink)]">规则 {{ i + 1 }}</h5>
          <span
            v-if="row.strict"
            class="rounded border border-[var(--n-ochre-border)] bg-[var(--n-ochre-bg)] px-1.5 py-0.5 text-[10px] font-medium text-nord-ochre"
          >
            严格禁止回退
          </span>
        </div>
        <button type="button" class="text-xs text-nord-rose hover:underline" @click="rows.splice(i, 1)">
          删除规则
        </button>
      </div>

      <!-- 目标地址 / 掩码 -->
      <div class="space-y-1">
        <div class="flex flex-wrap items-end gap-2">
          <label class="w-32 text-xs text-slate-600 dark:text-slate-300">
            目标类型
            <select v-model="row.targetKind" class="input mt-1" aria-label="目标类型">
              <option value="network">网段 (CIDR)</option>
              <option value="ip">单个 IP</option>
            </select>
          </label>
          <label class="min-w-44 flex-1 text-xs text-slate-600 dark:text-slate-300">
            {{ row.targetKind === "network" ? "目标虚拟网段" : "目标虚拟 IP" }}
            <input
              v-model="row.targetAddress"
              type="text"
              :list="nodes.length && row.targetKind === 'ip' ? peerListId : undefined"
              :placeholder="row.targetKind === 'network' ? '例如: 10.26.0.0' : '例如: 10.26.1.9'"
              :aria-invalid="Boolean(errors[i]?.target && (submitted || row.targetAddress))"
              class="input mt-1 font-mono"
            />
          </label>
          <label v-if="row.targetKind === 'network'" class="w-24 text-xs text-slate-600 dark:text-slate-300">
            掩码前缀
            <select v-model="row.targetPrefix" class="input mt-1 font-mono" aria-label="目标掩码前缀">
              <option v-for="n in 33" :key="n - 1" :value="String(n - 1)">/{{ n - 1 }}</option>
            </select>
          </label>
        </div>
        <p
          v-if="errors[i]?.target && (submitted || row.targetAddress)"
          role="alert"
          class="text-xs text-nord-rose"
        >
          {{ errors[i].target }}
        </p>
      </div>

      <!-- 中继节点优先级列表 -->
      <div class="space-y-2 border-t border-[var(--n-border-soft)] pt-2.5">
        <div class="flex items-center justify-between">
          <span class="text-xs font-medium text-slate-600 dark:text-slate-300">中继节点优先级（从高到低）</span>
          <button type="button" class="text-xs font-medium text-nord-frost hover:underline" @click="addRelay(row)">
            ＋ 添加备选中继
          </button>
        </div>

        <div v-for="(_, j) in row.relays" :key="j" class="space-y-1">
          <div class="flex items-center gap-2">
            <span
              class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded border border-[var(--n-border)] bg-[var(--n-surface)] font-mono text-[11px] font-semibold text-[var(--n-sub)]"
              :title="`优先级 ${j + 1}`"
            >
              #{{ j + 1 }}
            </span>
            <input
              v-model="row.relays[j]"
              type="text"
              :list="nodes.length ? peerListId : undefined"
              :placeholder="j === 0 ? '主中继虚拟 IP，例如: 10.26.0.2' : '备选中继虚拟 IP（或网关 IP 走服务端）'"
              :aria-invalid="Boolean(errors[i]?.relays?.[j] && (submitted || row.relays[j]))"
              class="input flex-1 font-mono"
            />
            <div class="flex shrink-0 items-center gap-1">
              <button
                type="button"
                class="rounded border border-[var(--n-border)] bg-[var(--n-surface)] px-2 py-1 text-xs text-[var(--n-sub)] hover:text-[var(--n-ink)] disabled:opacity-35"
                :disabled="j === 0"
                title="提高优先级"
                aria-label="提高优先级"
                @click="moveRelay(row, j, -1)"
              >
                ↑
              </button>
              <button
                type="button"
                class="rounded border border-[var(--n-border)] bg-[var(--n-surface)] px-2 py-1 text-xs text-[var(--n-sub)] hover:text-[var(--n-ink)] disabled:opacity-35"
                :disabled="j === row.relays.length - 1"
                title="降低优先级"
                aria-label="降低优先级"
                @click="moveRelay(row, j, 1)"
              >
                ↓
              </button>
              <button
                type="button"
                class="rounded border border-[var(--n-rose-border)] bg-[var(--n-rose-bg)] px-2 py-1 text-xs text-nord-rose hover:bg-[var(--n-rose)] hover:text-white"
                title="移除中继"
                aria-label="移除中继"
                @click="removeRelay(row, j)"
              >
                ✕
              </button>
            </div>
          </div>
          <p
            v-if="errors[i]?.relays?.[j] && (submitted || row.relays[j])"
            role="alert"
            class="pl-9 text-xs text-nord-rose"
          >
            {{ errors[i].relays[j] }}
          </p>
        </div>
      </div>

      <!-- 严格禁止回退 -->
      <label class="flex cursor-pointer items-start gap-2 border-t border-[var(--n-border-soft)] pt-2.5 text-xs">
        <input v-model="row.strict" type="checkbox" class="mt-0.5 h-4 w-4 accent-[var(--n-frost)]" />
        <span class="leading-5 text-slate-600 dark:text-slate-300">
          <span class="font-medium text-slate-800 dark:text-white">禁止回退（严格模式 strict）</span>
          <span class="block text-[11px] text-slate-400">
            仅允许通过以上优先级列表中的中继转发；全部不可用时不回退到服务端或其他直连节点。
          </span>
        </span>
      </label>
    </article>
  </div>
</template>
