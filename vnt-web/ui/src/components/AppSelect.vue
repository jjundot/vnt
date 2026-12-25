<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref, useId, watch } from "vue";

defineOptions({ inheritAttrs: false });

const props = defineProps({
  modelValue: { default: null },
  options: { type: Array, default: () => [] },
  placeholder: { type: String, default: "请选择" },
  disabled: { type: Boolean, default: false },
});

const emit = defineEmits(["update:modelValue"]);
const root = ref(null);
const trigger = ref(null);
const open = ref(false);
const activeIndex = ref(-1);
const listboxId = `app-select-${useId().replaceAll(":", "")}`;

const selectedIndex = computed(() =>
  props.options.findIndex((option) => Object.is(option.value, props.modelValue)),
);
const selectedOption = computed(() => props.options[selectedIndex.value] || null);

const firstEnabledIndex = (from, direction) => {
  if (!props.options.length) return -1;
  let index = from;
  for (let count = 0; count < props.options.length; count += 1) {
    index = (index + direction + props.options.length) % props.options.length;
    if (!props.options[index]?.disabled) return index;
  }
  return -1;
};

const openMenu = async () => {
  if (props.disabled) return;
  open.value = true;
  activeIndex.value = selectedIndex.value >= 0 ? selectedIndex.value : firstEnabledIndex(-1, 1);
  await nextTick();
  root.value?.querySelector(`[data-option-index="${activeIndex.value}"]`)?.scrollIntoView({ block: "nearest" });
};

const closeMenu = (restoreFocus = false) => {
  open.value = false;
  if (restoreFocus) trigger.value?.focus();
};

const choose = (option) => {
  if (option.disabled) return;
  emit("update:modelValue", option.value);
  closeMenu(true);
};

const moveActive = (direction) => {
  activeIndex.value = firstEnabledIndex(activeIndex.value, direction);
  nextTick(() => {
    root.value?.querySelector(`[data-option-index="${activeIndex.value}"]`)?.scrollIntoView({ block: "nearest" });
  });
};

const onKeydown = (event) => {
  if (props.disabled) return;
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    if (!open.value) openMenu();
    else moveActive(event.key === "ArrowDown" ? 1 : -1);
    return;
  }
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    if (!open.value) openMenu();
    else if (activeIndex.value >= 0) choose(props.options[activeIndex.value]);
    return;
  }
  if (event.key === "Escape" && open.value) {
    event.preventDefault();
    closeMenu(true);
    return;
  }
  if (event.key === "Home" && open.value) {
    event.preventDefault();
    activeIndex.value = firstEnabledIndex(-1, 1);
  } else if (event.key === "End" && open.value) {
    event.preventDefault();
    activeIndex.value = firstEnabledIndex(0, -1);
  } else if (event.key === "Tab") {
    closeMenu();
  }
};

const onDocumentPointerDown = (event) => {
  if (open.value && !root.value?.contains(event.target)) closeMenu();
};

watch(
  () => props.disabled,
  (disabled) => {
    if (disabled) closeMenu();
  },
);
onMounted(() => document.addEventListener("pointerdown", onDocumentPointerDown));
onBeforeUnmount(() => document.removeEventListener("pointerdown", onDocumentPointerDown));
</script>

<template>
  <div ref="root" class="relative w-full">
    <button
      ref="trigger"
      v-bind="$attrs"
      type="button"
      role="combobox"
      :aria-expanded="open"
      :aria-controls="listboxId"
      aria-haspopup="listbox"
      :disabled="disabled"
      class="input flex min-h-8 items-center justify-between gap-2 text-left"
      :style="open ? 'border-color: var(--n-frost); box-shadow: 0 0 0 2px var(--n-frost-bg);' : ''"
      @click="open ? closeMenu() : openMenu()"
      @keydown="onKeydown"
    >
      <span class="min-w-0 flex-1 truncate" :class="selectedOption ? 'text-[var(--n-ink)]' : 'text-[var(--n-dim)]'">
        {{ selectedOption?.label || placeholder }}
      </span>
      <svg
        class="h-3.5 w-3.5 shrink-0 fill-none stroke-current text-[var(--n-dim)] transition-transform duration-150"
        :class="open ? 'rotate-180 text-[var(--n-frost)]' : ''"
        viewBox="0 0 24 24"
        aria-hidden="true"
      >
        <path d="m7 10 5 5 5-5" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" />
      </svg>
    </button>

    <transition name="select-menu">
      <div
        v-if="open"
        :id="listboxId"
        role="listbox"
        class="custom-scrollbar absolute z-40 mt-1 max-h-56 w-full overflow-y-auto rounded-[6px] border border-[var(--n-border)] bg-[var(--n-surface)] p-1 shadow-lg"
      >
        <button
          v-for="(option, index) in options"
          :key="`${String(option.value)}-${index}`"
          type="button"
          role="option"
          :aria-selected="Object.is(option.value, modelValue)"
          :disabled="option.disabled"
          :data-option-index="index"
          class="flex w-full items-center gap-2 rounded-[4px] px-2.5 py-1.5 text-left text-xs transition-colors disabled:cursor-not-allowed disabled:opacity-40"
          :class="[
            Object.is(option.value, modelValue)
              ? 'bg-[var(--n-frost-bg)] font-semibold text-[var(--n-frost)]'
              : 'text-[var(--n-ink)] hover:bg-[var(--n-surface-2)]',
            activeIndex === index && !Object.is(option.value, modelValue) ? 'bg-[var(--n-surface-2)]' : '',
          ]"
          @mouseenter="activeIndex = index"
          @click="choose(option)"
        >
          <span class="min-w-0 flex-1 truncate">{{ option.label }}</span>
          <svg v-if="Object.is(option.value, modelValue)" class="h-3.5 w-3.5 shrink-0 fill-none stroke-current" viewBox="0 0 24 24" aria-hidden="true">
            <path d="m5 12 4 4L19 6" stroke-linecap="round" stroke-linejoin="round" stroke-width="2" />
          </svg>
        </button>
        <div v-if="options.length === 0" class="px-2.5 py-3 text-center text-xs text-[var(--n-dim)]">暂无可选项</div>
      </div>
    </transition>
  </div>
</template>

<style scoped>
.select-menu-enter-active,
.select-menu-leave-active {
  transform-origin: top;
  transition: opacity 110ms ease, transform 110ms ease;
}
.select-menu-enter-from,
.select-menu-leave-to {
  opacity: 0;
  transform: translateY(-3px) scale(0.98);
}
</style>
