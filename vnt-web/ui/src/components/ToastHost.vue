<script setup>
import { useUiStore } from "../stores/ui";

const ui = useUiStore();

const barClass = (type) =>
  type === "success" ? "dot-sage" : type === "error" ? "dot-rose" : "dot-frost";

const iconClass = (type) =>
  type === "success"
    ? "text-nord-sage"
    : type === "error"
      ? "text-nord-rose"
      : "text-nord-frost";

const iconPath = (type) =>
  type === "success"
    ? "M5 13l4 4L19 7"
    : type === "error"
      ? "M6 18L18 6M6 6l12 12"
      : "M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z";
</script>

<template>
  <teleport to="body">
    <div class="pointer-events-none fixed right-4 top-16 z-[100] flex flex-col items-end gap-2">
      <transition-group name="toast">
        <div
          v-for="t in ui.toasts"
          :key="t.id"
          class="pointer-events-auto flex max-w-sm items-stretch overflow-hidden rounded-xl border border-[var(--n-border)] bg-[var(--n-surface)] shadow-[var(--n-shadow-elevated)]"
        >
          <span class="w-1 shrink-0" :class="barClass(t.type)"></span>
          <div class="flex items-center gap-2.5 px-3.5 py-2.5">
            <svg class="h-4 w-4 shrink-0" :class="iconClass(t.type)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" :d="iconPath(t.type)" />
            </svg>
            <span class="break-all text-[13px] font-medium text-[var(--n-ink)]">{{ t.message }}</span>
          </div>
        </div>
      </transition-group>
    </div>
  </teleport>
</template>
