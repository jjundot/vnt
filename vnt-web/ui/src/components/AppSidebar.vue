<script setup>
import { useRoute } from "vue-router";
import { useAppStore } from "../stores/app";
import { visibleNavItems } from "../navigation";
import vntIcon from "../assets/vnt-icon.png";

defineEmits(["navigate"]);
const route = useRoute();
const app = useAppStore();
const items = visibleNavItems();
</script>

<template>
  <div class="flex h-full min-h-0 flex-col bg-[var(--n-surface)] text-[var(--n-ink)]">
    <div class="flex h-14 shrink-0 items-center gap-2.5 border-b border-[var(--n-border)] bg-[var(--n-list)] px-4">
      <img :src="vntIcon" alt="" class="h-7 w-7 shrink-0 rounded-lg shadow-sm" />
      <div class="flex items-baseline gap-1.5">
        <span class="font-mono text-[15px] font-bold tracking-wider text-[var(--n-ink)]">VNT</span>
        <span class="rounded bg-[var(--n-frost-bg)] px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-[var(--n-frost)]">
          CONSOLE
        </span>
      </div>
    </div>

    <nav class="flex min-h-0 flex-1 flex-col gap-1 overflow-y-auto p-3" aria-label="主导航">
      <router-link
        v-for="item in items"
        :key="item.to"
        :to="item.to"
        class="flex items-center gap-3 rounded-lg border px-3 py-2.5 text-[13.5px] font-medium transition-colors"
        :class="
          route.path === item.to
            ? 'border-[var(--n-frost-border)] bg-[var(--n-frost-bg)] font-semibold text-[var(--n-frost)]'
            : 'border-transparent text-[var(--n-sub)] hover:bg-[var(--n-surface-2)] hover:text-[var(--n-ink)]'
        "
        @click="$emit('navigate')"
      >
        <svg class="h-4 w-4 shrink-0 fill-none stroke-current" viewBox="0 0 24 24">
          <path :d="item.icon" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" />
        </svg>
        <span>{{ item.label }}</span>
      </router-link>
    </nav>

    <div class="shrink-0 border-t border-[var(--n-border)] bg-[var(--n-list)] px-4 py-3">
      <div class="flex items-center gap-2 font-mono text-xs text-[var(--n-sub)]">
        <span class="h-2 w-2 rounded-full" :class="app.version ? 'dot-sage' : 'dot-ochre'"></span>
        <span>{{ app.version ? "服务运行正常" : "连接中…" }}</span>
        <span class="ml-auto text-[var(--n-dim)]">v{{ app.version || "2.0" }}</span>
      </div>
    </div>
  </div>
</template>
