<script setup>
defineProps({
  status: { type: String, default: "stopped" },
  size: { type: String, default: "w-1.5 h-1.5" },
});

const dotClass = (status) =>
  status === "running"
    ? "dot-sage"
    : status === "starting"
      ? "dot-ochre animate-pulse"
      : "dot-dim opacity-55";
</script>

<template>
  <span class="inline-block shrink-0 rounded-full" :class="[size, dotClass(status)]" />
</template>
