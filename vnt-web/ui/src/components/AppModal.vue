<script setup>
import { watch, onUnmounted } from "vue";

const props = defineProps({
  show: { type: Boolean, default: false },
  maskClosable: { type: Boolean, default: true },
  escClosable: { type: Boolean, default: true },
  panelClass: { type: String, default: "w-full max-w-2xl" },
});

const emit = defineEmits(["close"]);

const onKeydown = (e) => {
  if (props.escClosable && e.key === "Escape") emit("close");
};

watch(
  () => props.show,
  (val) => {
    if (val) window.addEventListener("keydown", onKeydown);
    else window.removeEventListener("keydown", onKeydown);
  },
);

onUnmounted(() => window.removeEventListener("keydown", onKeydown));

const onMaskClick = () => {
  if (props.maskClosable) emit("close");
};
</script>

<template>
  <teleport to="body">
    <transition name="modal">
      <div
        v-if="show"
        class="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4 backdrop-blur-xs"
        @click.self="onMaskClick"
      >
        <div
          class="modal-panel flex max-h-[90vh] flex-col overflow-hidden rounded-2xl border border-[var(--n-border)] bg-[var(--n-surface)] text-[var(--n-ink)] shadow-[var(--n-shadow-elevated)]"
          :class="panelClass"
        >
          <div
            v-if="$slots.header"
            class="flex shrink-0 items-center justify-between gap-3 border-b border-[var(--n-border-soft)] bg-[var(--n-list)] px-5 py-3.5"
          >
            <slot name="header" />
          </div>
          <div class="custom-scrollbar min-h-0 flex-1 overflow-y-auto">
            <slot name="body" />
          </div>
          <div
            v-if="$slots.footer"
            class="flex shrink-0 items-center justify-end gap-2.5 border-t border-[var(--n-border-soft)] bg-[var(--n-list)] px-5 py-3.5"
          >
            <slot name="footer" />
          </div>
        </div>
      </div>
    </transition>
  </teleport>
</template>
