<script setup>
import { P2P_TRANSPORTS, P2P_CONNECTION_MODES } from "../utils/toml";

const transports = defineModel("transports", { type: Array, required: true });
const modes = defineModel("modes", { type: Array, required: true });
const modeLabels = { direct: "直连", client_relay: "客户端中继", server_relay: "服务器中继" };
</script>

<template>
  <div class="my-4 space-y-3 text-sm text-slate-600 dark:text-slate-300">
    <fieldset>
      <legend class="mb-2 font-medium">允许的传输协议</legend>
      <div class="flex flex-wrap gap-x-4 gap-y-2">
        <label v-for="transport in P2P_TRANSPORTS" :key="transport" class="inline-flex items-center gap-2">
          <input v-model="transports" type="checkbox" :value="transport" />
          {{ transport.toUpperCase() }}
        </label>
      </div>
    </fieldset>
    <fieldset>
      <legend class="mb-2 font-medium">允许的连接方式</legend>
      <div class="flex flex-wrap gap-x-4 gap-y-2">
        <label v-for="mode in P2P_CONNECTION_MODES" :key="mode" class="inline-flex items-center gap-2">
          <input v-model="modes" type="checkbox" :value="mode" />
          {{ modeLabels[mode] }}
        </label>
      </div>
    </fieldset>
    <p class="text-xs text-slate-500 dark:text-slate-400">默认全选。取消某一组的全部选项会阻止组网数据传输。</p>
  </div>
</template>
