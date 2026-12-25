<script setup>
import { computed } from "vue";
import { useRouter } from "vue-router";
import { useAppStore } from "../stores/app";
import { useStartLogStore } from "../stores/startLog";
import { useUiStore } from "../stores/ui";

const props = defineProps({
  inst: { type: Object, required: true },
  selectable: { type: Boolean, default: false },
});

const app = useAppStore();
const startLog = useStartLogStore();
const ui = useUiStore();
const router = useRouter();

const info = computed(() => app.infoOf(props.inst.file_name));
const loading = computed(() => !!app.loadingMap[props.inst.file_name]);
const stopping = computed(() => !!app.stoppingMap[props.inst.file_name]);
const displayName = computed(() => props.inst.config_name || props.inst.file_name);

const statusBadgeClass = (status) =>
  stopping.value
    ? "badge-yellow"
    : status === "running"
      ? "badge-green"
      : status === "starting"
        ? "badge-blue"
        : "badge-gray";
const statusText = (status) =>
  stopping.value
    ? "停止中"
    : status === "running"
      ? "运行中"
      : status === "starting"
        ? "启动中"
        : "已停止";

const select = () => {
  if (props.selectable) app.selectedInstance = props.inst.file_name;
};

const editConfig = () => {
  router.push({ path: "/config", query: { edit: props.inst.file_name } });
};

const confirmStop = async () => {
  const ok = await ui.confirm({
    title: "停止组网",
    message: `确定要停止 ${displayName.value} 吗?`,
    danger: true,
    confirmText: "停止",
  });
  if (ok) app.stopVnt(props.inst.file_name);
};

const confirmRestart = async () => {
  const ok = await ui.confirm({
    title: "强制重启组网",
    message: `确定要断开并重新启动 ${displayName.value} 吗？（若只需应用配置变更，建议优先使用“重载”）`,
  });
  if (ok) app.restartVnt(props.inst.file_name);
};

const reloadBadgeText = computed(() => {
  if (!info.value.config_changed) return "";
  if (info.value.reload_impact === "reconnect") return "配置变更 · 需重连";
  if (info.value.reload_impact === "device_restart") return "配置变更 · 重建网卡";
  return "配置变更 · 可热重载";
});

const reloadBadgeTitle = computed(() => {
  if (!info.value.config_changed) return "";
  if (info.value.reload_impact === "reconnect") {
    const fields = (info.value.reconnect_fields || []).join("、");
    return fields
      ? `修改了底层参数（${fields}），点击重载将自动重建连接`
      : "修改了底层参数，点击重载将自动重建连接";
  }
  if (info.value.reload_impact === "device_restart") {
    return "点击重载将重启虚拟网卡，不会断开服务端连接";
  }
  return "配置文件已修改，点击重载即可原地热生效，无需断开连接";
});

const handleReload = async () => {
  if (info.value.reload_impact === "reconnect") {
    const fields = (info.value.reconnect_fields || []).join("、");
    const ok = await ui.confirm({
      title: "重载并重建连接",
      message: fields
        ? `检测到修改了 ${fields}，重载将自动在进程内重建 ${displayName.value} 的连接。确定继续吗？`
        : `检测到底层参数变化，重载将自动重建 ${displayName.value} 的连接。确定继续吗？`,
      confirmText: "继续重载",
    });
    if (!ok) return;
  }
  app.reloadVnt(props.inst.file_name);
};

const confirmDismiss = async () => {
  const ok = await ui.confirm({
    title: "移除实例",
    message: `确定要移除已停止的实例 ${displayName.value} 吗?`,
    danger: true,
    confirmText: "移除",
  });
  if (ok) app.dismissInstance(props.inst.file_name);
};
</script>

<template>
  <div
    class="card"
    :class="[
      selectable ? 'cursor-pointer' : '',
      selectable && app.selectedInstance === inst.file_name ? 'border-[var(--n-frost)]' : '',
    ]"
    @click="select"
  >
    <div class="flex items-center justify-between gap-2">
      <h3 class="truncate text-sm font-semibold text-[var(--n-ink)]" :title="inst.file_name">
        {{ displayName }}
      </h3>
      <div class="flex shrink-0 items-center gap-1.5">
        <span
          v-if="info.config_changed"
          :class="info.reload_impact === 'reconnect' ? 'badge-yellow' : 'badge-blue'"
          :title="reloadBadgeTitle"
        >
          {{ reloadBadgeText }}
        </span>
        <span :class="[statusBadgeClass(inst.status), stopping ? 'animate-pulse' : '']">{{
          statusText(inst.status)
        }}</span>
      </div>
    </div>

    <div class="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
      <span class="font-mono tabular-nums text-nord-frost">{{ info.ip || "-" }}</span>
      <span class="text-[var(--n-sub)]">在线 <strong class="font-mono text-[var(--n-ink)]">{{ info.online_client_num || 0 }}</strong></span>
      <span class="text-[var(--n-sub)]">直连 <strong class="font-mono text-nord-sage">{{ info.direct_client_num || 0 }}</strong></span>
      <span class="text-[var(--n-dim)]">离线 <strong class="font-mono">{{ info.offline_client_num || 0 }}</strong></span>
    </div>

    <div class="mt-3 flex flex-wrap justify-end gap-1.5">
      <template v-if="stopping">
        <span class="flex items-center gap-1.5 text-xs text-[var(--n-sub)]">
          <span class="inline-block animate-spin">⟳</span>
          正在停止…
        </span>
      </template>
      <template v-else>
        <button class="btn-ghost btn-xs" @click.stop="editConfig">编辑</button>
        <button
          v-if="inst.status !== 'starting'"
          class="btn-ghost btn-xs"
          @click.stop="startLog.openInstanceLog(inst.file_name)"
        >
          日志
        </button>
        <button
          v-if="inst.status === 'running'"
          :class="info.config_changed ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'"
          :disabled="loading"
          :title="reloadBadgeTitle || '热加载最新配置'"
          @click.stop="handleReload"
        >
          {{ info.config_changed && info.reload_impact === "reconnect" ? "应用重连" : "重载" }}
        </button>
        <button
          v-if="inst.status === 'running' || inst.status === 'stopped'"
          class="btn-ghost btn-xs"
          :disabled="loading"
          @click.stop="confirmRestart"
        >
          {{ inst.status === "stopped" ? "重启" : "强制重启" }}
        </button>
        <button
          v-if="inst.status !== 'stopped'"
          class="btn-danger btn-xs"
          :disabled="loading"
          @click.stop="confirmStop"
        >
          停止
        </button>
        <button
          v-if="inst.status === 'stopped'"
          class="btn-ghost btn-xs"
          :disabled="loading"
          @click.stop="confirmDismiss"
        >
          移除
        </button>
      </template>
    </div>
  </div>
</template>
