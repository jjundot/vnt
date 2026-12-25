<script setup>
import { computed, nextTick, onBeforeUnmount, ref } from "vue";

const props = defineProps({
  help: { type: Object, required: true },
});

const trigger = ref(null);
const panel = ref(null);
const open = ref(false);
const pinned = ref(false);
const position = ref({ top: 0, left: 0, width: 340, side: "bottom", arrow: 20 });
const tooltipId = `config-help-${Math.random().toString(36).slice(2, 10)}`;
let closeTimer = null;

const ariaExpanded = computed(() => (open.value ? "true" : "false"));

const clearCloseTimer = () => {
  if (closeTimer) {
    clearTimeout(closeTimer);
    closeTimer = null;
  }
};

const updatePosition = () => {
  if (!trigger.value) return;
  const rect = trigger.value.getBoundingClientRect();
  const viewportWidth = document.documentElement.clientWidth;
  const viewportHeight = document.documentElement.clientHeight;
  const width = Math.min(340, viewportWidth - 24);
  const panelHeight = Math.min(panel.value?.offsetHeight || 240, viewportHeight - 24);
  const gap = 8;
  const left = Math.min(Math.max(rect.left + rect.width / 2 - width / 2, 12), viewportWidth - width - 12);
  const roomBelow = viewportHeight - rect.bottom;
  const side =
    roomBelow >= panelHeight + gap
      ? "bottom"
      : rect.top >= panelHeight + gap
        ? "top"
        : roomBelow >= rect.top
          ? "bottom"
          : "top";
  const desiredTop = side === "bottom" ? rect.bottom + gap : rect.top - panelHeight - gap;
  const top = Math.min(Math.max(12, desiredTop), viewportHeight - panelHeight - 12);
  const arrow = Math.min(Math.max(rect.left + rect.width / 2 - left, 18), width - 18);
  position.value = { top, left, width, side, arrow };
};

const addViewportListeners = () => {
  window.addEventListener("resize", updatePosition);
  window.addEventListener("scroll", updatePosition, true);
  document.addEventListener("pointerdown", onDocumentPointerDown);
  document.addEventListener("keydown", onDocumentKeydown);
};

const removeViewportListeners = () => {
  window.removeEventListener("resize", updatePosition);
  window.removeEventListener("scroll", updatePosition, true);
  document.removeEventListener("pointerdown", onDocumentPointerDown);
  document.removeEventListener("keydown", onDocumentKeydown);
};

const show = async () => {
  clearCloseTimer();
  if (!open.value) {
    open.value = true;
    addViewportListeners();
  }
  await nextTick();
  updatePosition();
  requestAnimationFrame(updatePosition);
};

const close = () => {
  clearCloseTimer();
  open.value = false;
  pinned.value = false;
  removeViewportListeners();
};

const scheduleClose = () => {
  clearCloseTimer();
  if (pinned.value) return;
  closeTimer = setTimeout(close, 120);
};

const togglePinned = async () => {
  if (open.value && pinned.value) {
    close();
    return;
  }
  pinned.value = true;
  await show();
};

function onDocumentPointerDown(event) {
  if (!pinned.value) return;
  if (trigger.value?.contains(event.target) || panel.value?.contains(event.target)) return;
  close();
}

function onDocumentKeydown(event) {
  if (event.key === "Escape") {
    event.stopPropagation();
    close();
  }
}

onBeforeUnmount(() => {
  clearCloseTimer();
  removeViewportListeners();
});
</script>

<template>
  <span class="inline-flex align-middle" @mouseenter="show" @mouseleave="scheduleClose">
    <button
      ref="trigger"
      type="button"
      class="ml-1 inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-full text-[var(--n-dim)] transition hover:bg-[var(--n-frost-bg)] hover:text-[var(--n-frost)] focus-visible:outline-none"
      :aria-label="`查看 ${help.param} 参数说明`"
      :aria-controls="tooltipId"
      :aria-expanded="ariaExpanded"
      aria-haspopup="dialog"
      @click.stop.prevent="togglePinned"
      @focus="show"
      @blur="scheduleClose"
      @keydown.esc.stop.prevent="close"
    >
      <svg class="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" aria-hidden="true">
        <circle cx="10" cy="10" r="7.25" stroke="currentColor" stroke-width="1.5" />
        <path d="M10 9.25v4.25" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
        <circle cx="10" cy="6.5" r=".85" fill="currentColor" />
      </svg>
    </button>
  </span>

  <teleport to="body">
    <transition
      enter-active-class="transition duration-150 ease-out"
      enter-from-class="translate-y-1 opacity-0"
      enter-to-class="translate-y-0 opacity-100"
      leave-active-class="transition duration-100 ease-in"
      leave-from-class="opacity-100"
      leave-to-class="opacity-0"
    >
      <section
        v-if="open"
        :id="tooltipId"
        ref="panel"
        role="dialog"
        :aria-label="`${help.param} 参数说明`"
        class="custom-scrollbar fixed z-[10000] max-h-[calc(100vh-1.5rem)] overflow-y-auto rounded-[6px] border border-[var(--n-border)] bg-[var(--n-surface)] p-3 text-left shadow-xl"
        :style="{ top: `${position.top}px`, left: `${position.left}px`, width: `${position.width}px` }"
        @mouseenter="clearCloseTimer"
        @mouseleave="scheduleClose"
        @pointerdown.stop
      >
        <span
          class="absolute h-2.5 w-2.5 rotate-45 border-[var(--n-border)] bg-[var(--n-surface)]"
          :class="position.side === 'bottom' ? '-top-1.5 border-l border-t' : '-bottom-1.5 border-b border-r'"
          :style="{ left: `${position.arrow - 5}px` }"
          aria-hidden="true"
        ></span>
        <div class="relative">
          <div class="mb-2 flex items-start justify-between gap-2">
            <div>
              <span class="badge-blue mb-1 font-mono text-[10.5px]">{{ help.param }}</span>
              <p class="text-xs font-semibold leading-4 text-[var(--n-ink)]">{{ help.summary }}</p>
            </div>
            <span v-if="pinned" class="shrink-0 text-[10px] text-[var(--n-dim)]">已固定</span>
          </div>

          <dl class="space-y-2 text-[11.5px] leading-4">
            <div>
              <dt class="font-semibold text-[var(--n-sub)]">用法与用途</dt>
              <dd class="mt-0.5 text-[var(--n-ink)]">{{ help.usage }}</dd>
            </div>
            <div v-if="help.format">
              <dt class="font-semibold text-[var(--n-sub)]">填写格式</dt>
              <dd class="mt-0.5 text-[var(--n-ink)]">{{ help.format }}</dd>
            </div>
            <div v-if="help.example">
              <dt class="font-semibold text-[var(--n-sub)]">示例</dt>
              <dd class="mt-1 break-all rounded-[4px] border border-[var(--n-border)] bg-[var(--n-list)] px-2 py-1 font-mono text-[11px] text-[var(--n-ink)]">
                {{ help.example }}
              </dd>
            </div>
          </dl>

          <ul v-if="help.notes?.length" class="mt-2.5 space-y-1 border-t border-[var(--n-border-soft)] pt-2 text-[11px] leading-4 text-nord-ochre">
            <li v-for="note in help.notes" :key="note" class="flex gap-1.5">
              <span class="mt-1 h-1 w-1 shrink-0 rounded-full bg-current opacity-70"></span>
              <span>{{ note }}</span>
            </li>
          </ul>
        </div>
      </section>
    </transition>
  </teleport>
</template>
