<script setup>
defineProps({
  text: { type: String, default: "暂无数据" },
});
</script>

<template>
  <div class="nord-panel px-6 py-14 text-center text-sm text-[var(--n-sub)]">
    <div class="mx-auto mb-3.5 grid h-12 w-12 place-items-center rounded-2xl border border-[var(--n-border)] bg-[var(--n-surface-2)] text-[var(--n-dim)]">
      <svg class="h-6 w-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path
          stroke-linecap="round"
          stroke-linejoin="round"
          stroke-width="1.6"
          d="M20 13V6a2 2 0 00-2-2H6a2 2 0 00-2 2v7m16 0v5a2 2 0 01-2 2H6a2 2 0 01-2-2v-5m16 0h-2.586a1 1 0 00-.707.293l-2.414 2.414a1 1 0 01-.707.293h-3.172a1 1 0 01-.707-.293l-2.414-2.414A1 1 0 006.586 13H4"
        />
      </svg>
    </div>
    <p>{{ text }}</p>
  </div>
</template>
