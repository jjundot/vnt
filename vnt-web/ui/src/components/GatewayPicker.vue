<script setup>
import { useId } from "vue";
import Ipv4Picker from "./Ipv4Picker.vue";

const model = defineModel({ type: String, required: true });
defineProps({ nodes: Array, error: String, optional: Boolean });
const listId = useId();
</script>

<template>
  <div class="min-w-0 space-y-1.5">
    <Ipv4Picker v-model="model" label="远端网关" :list="nodes.length ? listId : undefined"
      :placeholder="optional ? '输入虚拟 IP，可留空' : '输入网关虚拟 IP'" :invalid="!!error" />
    <datalist v-if="nodes.length" :id="listId">
      <option v-for="node in nodes" :key="node.ip" :value="node.ip" :label="node.name" />
    </datalist>
    <p v-if="error" role="alert" class="text-xs text-red-600 dark:text-red-400">{{ error }}</p>
  </div>
</template>
