<script setup>
const model = defineModel({ type: String, required: true });
defineProps({
  label: String,
  invalid: Boolean,
  list: String,
  placeholder: { type: String, default: "输入 IPv4 地址" },
});
</script>

<template>
  <input v-model.trim="model" type="text" inputmode="decimal" autocomplete="off" spellcheck="false"
    class="input font-mono" :class="{ 'border-red-500 dark:border-red-500': invalid }"
    :list="list" :aria-label="label" :aria-invalid="invalid" :placeholder="placeholder" />
</template>
