<script setup>
import { ref, computed, watch } from "vue";
import { useAppStore } from "../stores/app";
import { useUiStore } from "../stores/ui";
import { getConfig } from "../api";
import AppSelect from "./AppSelect.vue";
import AppModal from "./AppModal.vue";

const app = useAppStore();
const ui = useUiStore();

const localSelectedConfig = ref("");
const showPreview = ref(false);
const previewText = ref("");
const previewName = ref("");
const previewLoading = ref(false);

const availableConfigs = computed(() =>
  app.configList.filter(
    (cfg) => !app.instanceList.some((inst) => inst.file_name === cfg.file_name),
  ),
);
const configOptions = computed(() =>
  availableConfigs.value.map((cfg) => ({
    value: cfg.file_name,
    label: cfg.config_name || cfg.file_name,
  })),
);

watch(
  availableConfigs,
  (list) => {
    if (!list.some((cfg) => cfg.file_name === localSelectedConfig.value)) {
      localSelectedConfig.value = list.length ? list[0].file_name : "";
    }
  },
  { immediate: true },
);

const handleStart = () => {
  if (!localSelectedConfig.value) {
    ui.toast.error("请先选择一个配置");
    return;
  }
  app.startVnt(localSelectedConfig.value);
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
  <div class="nord-panel p-6 sm:p-8">
    <div
      v-if="app.configList.length === 0"
      class="flex flex-wrap items-center justify-between gap-4"
    >
      <div>
        <div class="text-base font-semibold text-[var(--n-ink)]">尚未创建组网配置</div>
        <p class="mt-1 text-sm text-[var(--n-sub)]">先创建一个组网配置文件，即可一键启动虚拟局域网。</p>
      </div>
      <router-link to="/config" class="btn-solid">去新建配置</router-link>
    </div>

    <div v-else-if="availableConfigs.length === 0" class="py-4 text-center text-sm text-[var(--n-sub)]">
      所有配置均已启动，请在左侧选择组网实例查看详情。
    </div>

    <div v-else class="mx-auto max-w-xl space-y-4">
      <div>
        <div class="text-base font-semibold text-[var(--n-ink)]">快速启动组网</div>
        <p class="mt-0.5 text-xs text-[var(--n-sub)]">选择已有配置文件启动新的虚拟网络实例</p>
      </div>
      <div class="flex flex-col gap-2.5 sm:flex-row sm:items-center">
        <div class="flex-1">
          <AppSelect v-model="localSelectedConfig" :options="configOptions" placeholder="请选择配置…" aria-label="选择配置" />
        </div>
        <div class="flex items-center gap-2">
          <button
            class="btn-ghost"
            :disabled="!localSelectedConfig"
            @click="openPreview(localSelectedConfig)"
          >
            预览
          </button>
          <button
            class="btn-solid px-5"
            :disabled="!localSelectedConfig || !!app.loadingMap[localSelectedConfig]"
            @click="handleStart"
          >
            <span v-if="app.loadingMap[localSelectedConfig]" class="animate-spin">⟳</span>
            启动
          </button>
        </div>
      </div>
    </div>
  </div>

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
        <pre v-else class="max-h-[60vh] overflow-auto rounded-xl border border-[var(--n-border)] bg-[var(--n-bg)] p-4 font-mono text-xs leading-5 text-[var(--n-ink)]">{{ previewText }}</pre>
      </div>
    </template>
  </AppModal>
</template>
