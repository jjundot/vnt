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
  <div class="flex h-full min-h-0 flex-col bg-[var(--n-list)] text-[var(--n-ink)]">
    <div class="flex h-11 shrink-0 items-center gap-2 border-b border-[var(--n-border)] bg-[var(--n-header)] px-3">
      <img :src="vntIcon" alt="" class="h-5 w-5 shrink-0 rounded-[4px]" />
      <span class="font-mono text-xs font-bold tracking-wider text-[var(--n-frost)]">VNT // CONSOLE</span>
    </div>

    <nav class="flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto p-2" aria-label="主导航">
      <router-link
        v-for="item in items"
        :key="item.to"
        :to="item.to"
        class="flex items-center gap-2.5 rounded-[5px] border px-2.5 py-2 text-xs font-medium transition-colors"
        :class="
          route.path === item.to
            ? 'border-[var(--n-border)] bg-[var(--n-surface)] font-semibold text-[var(--n-ink)]'
            : 'border-transparent text-[var(--n-sub)] hover:bg-[var(--n-surface-2)] hover:text-[var(--n-ink)]'
        "
        @click="$emit('navigate')"
      >
        <svg class="h-4 w-4 shrink-0 fill-none stroke-current" viewBox="0 0 24 24">
          <path :d="item.icon" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7" />
        </svg>
        <span>{{ item.label }}</span>
      </router-link>
    </nav>

    <div class="shrink-0 border-t border-[var(--n-border)] px-3 py-2.5">
      <div class="flex items-center gap-1.5 font-mono text-[11px] text-[var(--n-dim)]">
        <span class="h-1.5 w-1.5 rounded-full" :class="app.version ? 'dot-sage' : 'dot-ochre'"></span>
        <span>{{ app.version ? "服务正常" : "连接中…" }}</span>
        <span class="ml-auto">v{{ app.version || "2.0" }}</span>
      </div>
    </div>
  </div>
</template>
