<script setup>
import { computed, ref } from "vue";
import { useAppStore } from "../stores/app";
import { useUiStore } from "../stores/ui";
import { getConfig } from "../api";
import StatusDot from "./StatusDot.vue";
import AppModal from "./AppModal.vue";

defineProps({
  showUnstarted: { type: Boolean, default: true },
});

const app = useAppStore();
const ui = useUiStore();

const showPreview = ref(false);
const previewText = ref("");
const previewName = ref("");
const previewLoading = ref(false);

const availableConfigs = computed(() =>
  app.configList.filter(
    (cfg) => !app.instanceList.some((inst) => inst.file_name === cfg.file_name),
  ),
);

const statusShortText = (inst) => {
  if (app.stoppingMap[inst.file_name]) return "停止中…";
  if (inst.status === "running") return app.infoOf(inst.file_name)?.ip || "运行中";
  if (inst.status === "starting") return "启动中…";
  return "已停止";
};

const openPreview = async (fileName) => {
  previewName.value = fileName;
  previewText.value = "";
  previewLoading.value = true;
  showPreview.value = true;
  try {
    previewText.value = await getConfig(fileName);
  } catch (e) {
    ui.toast.error(e.message);
    showPreview.value = false;
  } finally {
    previewLoading.value = false;
  }
};

const copyPreview = async () => {
  try {
    await navigator.clipboard.writeText(previewText.value);
    ui.toast.success("已复制");
  } catch {
    ui.toast.error("复制失败");
  }
};
</script>

<template>
  <aside class="nord-panel flex shrink-0 flex-col lg:sticky lg:top-0 lg:w-[256px]">
    <!-- 头部：实例计数 + 快捷新建 -->
    <div class="flex items-center justify-between gap-2 border-b border-[var(--n-border-soft)] bg-[var(--n-list)] px-4 py-3">
      <div class="flex items-center gap-2">
        <span class="text-[13px] font-semibold text-[var(--n-ink)]">组网实例</span>
        <span class="rounded-full bg-[var(--n-surface-2)] px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-[var(--n-sub)]">
          {{ app.runningCount }}/{{ app.configList.length }}
        </span>
      </div>
      <router-link
        to="/config"
        class="rounded-md border border-[var(--n-border)] bg-[var(--n-surface)] px-2 py-1 text-[11.5px] font-medium text-[var(--n-sub)] transition-colors hover:border-[var(--n-frost-border)] hover:text-[var(--n-frost)]"
      >
        + 配置
      </router-link>
    </div>

    <!-- 移动端：横向卡片滚动；桌面端：纵向舒展列表 -->
    <div class="custom-scrollbar flex flex-row gap-2 overflow-x-auto p-2.5 lg:max-h-[calc(100dvh-11rem)] lg:flex-col lg:overflow-x-hidden lg:overflow-y-auto">
      <!-- 运行/启动/已停止实例 -->
      <button
        v-for="inst in app.instanceList"
        :key="inst.file_name"
        type="button"
        class="group relative flex min-w-[180px] shrink-0 flex-col rounded-xl border px-3.5 py-3 text-left transition-all lg:min-w-0"
        :class="
          app.selectedInstance === inst.file_name
            ? 'border-[var(--n-frost-border)] bg-[var(--n-frost-bg)] shadow-[var(--n-shadow)]'
            : 'border-transparent bg-transparent hover:border-[var(--n-border-soft)] hover:bg-[var(--n-surface-2)]'
        "
        @click="app.selectedInstance = inst.file_name"
      >
        <div class="flex items-center justify-between gap-2">
          <span
            class="truncate text-[13.5px] font-semibold"
            :class="app.selectedInstance === inst.file_name ? 'text-[var(--n-frost)]' : 'text-[var(--n-ink)]'"
            :title="inst.config_name || inst.file_name"
          >
            {{ inst.config_name || inst.file_name }}
          </span>
          <div class="flex shrink-0 items-center gap-1.5">
            <span
              v-if="app.infoOf(inst.file_name)?.config_changed"
              class="h-2 w-2 rounded-full dot-ochre"
              title="配置已变更，可热重载"
            ></span>
            <StatusDot :status="app.stoppingMap[inst.file_name] ? 'starting' : inst.status" size="w-2 h-2" />
          </div>
        </div>
        <div class="mt-1.5 flex items-center justify-between gap-2 font-mono text-xs tabular-nums text-[var(--n-sub)]">
          <span class="truncate">{{ statusShortText(inst) }}</span>
          <span
            v-if="inst.status === 'running'"
            class="shrink-0 rounded-md bg-[var(--n-surface)] px-1.5 py-0.5 text-[10.5px] text-[var(--n-dim)]"
          >
            {{ app.infoOf(inst.file_name)?.online_client_num || 0 }} 设备
          </span>
        </div>
      </button>

      <!-- 未启动配置（可直接一键启动） -->
      <template v-if="showUnstarted && availableConfigs.length > 0">
        <div
          class="mt-1 hidden items-center justify-between px-2 pt-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--n-dim)] lg:flex"
        >
          <span>未启动配置</span>
          <span class="font-mono">{{ availableConfigs.length }}</span>
        </div>
        <div
          v-for="cfg in availableConfigs"
          :key="cfg.file_name"
          class="flex min-w-[180px] shrink-0 items-center justify-between gap-2 rounded-xl border border-[var(--n-border-soft)] bg-[var(--n-list)] px-3 py-2.5 transition-colors hover:border-[var(--n-border)] lg:min-w-0"
        >
          <div class="min-w-0 flex-1">
            <div class="flex items-center gap-1.5">
              <span class="h-1.5 w-1.5 shrink-0 rounded-full dot-dim opacity-60"></span>
              <span class="truncate text-xs font-medium text-[var(--n-sub)]" :title="cfg.config_name || cfg.file_name">
                {{ cfg.config_name || cfg.file_name }}
              </span>
            </div>
            <div class="mt-0.5 truncate pl-3 font-mono text-[10.5px] text-[var(--n-dim)]">
              {{ cfg.file_name }}
            </div>
          </div>
          <div class="flex shrink-0 items-center gap-1">
            <button
              type="button"
              class="rounded-md px-1.5 py-1 text-[11px] text-[var(--n-dim)] transition-colors hover:bg-[var(--n-surface)] hover:text-[var(--n-ink)]"
              title="预览配置"
              @click="openPreview(cfg.file_name)"
            >
              预览
            </button>
            <button
              type="button"
              class="btn-primary btn-xs"
              :disabled="!!app.loadingMap[cfg.file_name]"
              @click="app.startVnt(cfg.file_name)"
            >
              {{ app.loadingMap[cfg.file_name] ? "…" : "启动" }}
            </button>
          </div>
        </div>
      </template>

      <!-- 完全无配置 -->
      <div
        v-if="app.instanceList.length === 0 && availableConfigs.length === 0"
        class="flex w-full items-center justify-between gap-3 px-2 py-3 text-xs text-[var(--n-dim)] lg:flex-col lg:items-start lg:py-5"
      >
        <span>暂无组网配置</span>
        <router-link to="/config" class="btn-primary btn-sm">新建配置</router-link>
      </div>
    </div>

    <!-- 桌面底部核心信息 -->
    <div
      class="hidden shrink-0 items-center justify-between border-t border-[var(--n-border-soft)] bg-[var(--n-list)] px-4 py-2.5 font-mono text-[11px] text-[var(--n-dim)] lg:flex"
    >
      <span>Core v{{ app.version || "2.0" }}</span>
      <span :class="app.runningCount > 0 ? 'text-nord-sage' : ''">
        {{ app.runningCount > 0 ? "TUN Ready" : "Standby" }}
      </span>
    </div>
  </aside>

  <AppModal :show="showPreview" panel-class="w-full max-w-2xl" @close="showPreview = false">
    <template #header>
      <div>
        <h2 class="text-sm font-semibold text-[var(--n-ink)]">配置预览</h2>
        <p class="mt-0.5 font-mono text-xs text-[var(--n-dim)]">{{ previewName }}</p>
      </div>
      <div class="flex gap-2">
        <button class="btn-ghost btn-xs" type="button" :disabled="!previewText" @click="copyPreview">复制</button>
        <button class="btn-ghost btn-xs" type="button" @click="showPreview = false">关闭</button>
      </div>
    </template>
    <template #body>
      <div class="p-4">
        <div v-if="previewLoading" class="py-12 text-center text-xs text-[var(--n-dim)]">正在读取…</div>
        <pre
          v-else
          class="max-h-[60vh] overflow-auto rounded-xl border border-[var(--n-border)] bg-[var(--n-bg)] p-4 font-mono text-xs leading-5 text-[var(--n-ink)]"
        >{{ previewText }}</pre>
      </div>
    </template>
  </AppModal>
</template>
