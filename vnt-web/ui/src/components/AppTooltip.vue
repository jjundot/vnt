<script setup>
import { ref } from "vue";

const tooltipState = ref({ show: false, x: 0, y: 0, info: null });
let tooltipHideTimer = null;

const showPeerTooltip = (event, peer) => {
  if (!peer.nat_info) return;
  if (tooltipHideTimer) {
    clearTimeout(tooltipHideTimer);
    tooltipHideTimer = null;
  }
  const rect = event.currentTarget.getBoundingClientRect();
  tooltipState.value = {
    show: true,
    x: rect.left + rect.width / 2,
    y: rect.bottom + 8,
    info: peer.nat_info,
  };
};

const hidePeerTooltip = () => {
  tooltipHideTimer = setTimeout(() => {
    tooltipState.value.show = false;
  }, 100);
};

const onTooltipEnter = () => {
  if (tooltipHideTimer) {
    clearTimeout(tooltipHideTimer);
    tooltipHideTimer = null;
  }
};

const onTooltipLeave = () => {
  tooltipState.value.show = false;
};

defineExpose({ showPeerTooltip, hidePeerTooltip });
</script>

<template>
  <teleport to="body">
    <div
      v-if="tooltipState.show"
      :style="{ top: tooltipState.y + 'px', left: tooltipState.x + 'px' }"
      class="fixed z-[9999] mt-1 -translate-x-1/2 transform"
      @mouseenter="onTooltipEnter"
      @mouseleave="onTooltipLeave"
    >
      <div class="w-auto min-w-[230px] max-w-[300px] rounded-[6px] border border-[var(--n-border)] bg-[var(--n-surface)] p-3 text-left text-xs text-[var(--n-sub)] shadow-xl">
        <div class="absolute -top-1.5 left-1/2 h-3 w-3 -translate-x-1/2 rotate-45 border-l border-t border-[var(--n-border)] bg-[var(--n-surface)]"></div>
        <div class="relative z-10 mb-2 flex items-center justify-between border-b border-[var(--n-border-soft)] pb-1.5">
          <span class="text-[10px] font-semibold uppercase tracking-wider text-[var(--n-dim)]">NAT Type</span>
          <span class="badge-green">{{ tooltipState.info.nat_type }}</span>
        </div>
        <div v-if="tooltipState.info.public_ips && tooltipState.info.public_ips.length > 0" class="relative z-10 mb-2">
          <span class="mb-1 block text-[10px] text-[var(--n-dim)]">Public IPv4</span>
          <div class="flex flex-wrap gap-1">
            <span
              v-for="pip in tooltipState.info.public_ips"
              :key="pip"
              class="rounded border border-[var(--n-border)] bg-[var(--n-surface-2)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--n-ink)]"
              >{{ pip }}</span
            >
          </div>
        </div>
        <div v-if="tooltipState.info.ipv6" class="relative z-10">
          <span class="mb-1 block text-[10px] text-[var(--n-dim)]">IPv6</span>
          <div class="whitespace-normal break-all rounded border border-[var(--n-border)] bg-[var(--n-list)] p-1.5 font-mono text-[11px] text-[var(--n-ink)]">
            {{ tooltipState.info.ipv6 }}
          </div>
        </div>
      </div>
    </div>
  </teleport>
</template>
