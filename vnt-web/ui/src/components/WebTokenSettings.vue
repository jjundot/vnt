<script setup>
import { onMounted, ref } from "vue";
import { getWebTokenStatus, setWebTokenPinned } from "../api";

const status = ref(null);
const loading = ref(true);
const saving = ref(false);
const error = ref("");
const notice = ref("");

onMounted(async () => {
  try {
    status.value = await getWebTokenStatus();
  } catch (err) {
    error.value = err.message;
  } finally {
    loading.value = false;
  }
});

async function togglePin() {
  saving.value = true;
  error.value = "";
  notice.value = "";
  try {
    status.value = await setWebTokenPinned(!status.value.pinned);
    notice.value = status.value.pinned ? "已固定当前令牌" : "已取消固定";
  } catch (err) {
    error.value = err.message;
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <section class="card space-y-4">
    <div>
      <h3 class="text-sm font-semibold text-slate-900 dark:text-white">管理登录令牌</h3>
      <p class="mt-1 text-xs leading-5 text-slate-500 dark:text-slate-400">
        固定后，Web 服务重启仍使用当前令牌。取消固定后，下次启动会生成新令牌。
      </p>
    </div>
    <p v-if="loading" class="text-sm text-slate-500">正在读取令牌设置…</p>
    <div v-else-if="status" class="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
      <span class="text-sm text-slate-600 dark:text-slate-300">
        {{ !status.configurable ? "令牌由服务启动配置指定" : status.pinned ? "已固定" : "未固定" }}
      </span>
      <button v-if="status.configurable" type="button" class="btn-primary" :disabled="saving" @click="togglePin">
        {{ saving ? "正在保存…" : status.pinned ? "取消固定" : "固定当前令牌" }}
      </button>
    </div>
    <p v-if="error" role="alert" class="text-sm text-red-600 dark:text-red-400">{{ error }}</p>
    <p v-if="notice" role="status" class="text-sm text-green-700 dark:text-green-400">{{ notice }}</p>
  </section>
</template>
