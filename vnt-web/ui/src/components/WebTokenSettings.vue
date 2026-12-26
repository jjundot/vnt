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
  <section class="nord-panel">
    <div class="nord-section-bar">
      <span>管理登录令牌</span>
    </div>
    <div class="space-y-4 p-5">
      <p class="text-[13px] leading-6 text-[var(--n-sub)]">
        固定后，Web 服务重启仍使用当前令牌。取消固定后，下次启动会重新生成新令牌。
      </p>
      <p v-if="loading" class="text-xs text-[var(--n-dim)]">正在读取令牌设置…</p>
      <div
        v-else-if="status"
        class="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--n-border-soft)] pt-4"
      >
        <span class="text-[13px] font-medium text-[var(--n-ink)]">
          {{ !status.configurable ? "令牌由服务启动配置指定" : status.pinned ? "已固定当前令牌" : "未固定（重启后重新生成）" }}
        </span>
        <button v-if="status.configurable" type="button" class="btn-primary btn-sm" :disabled="saving" @click="togglePin">
          {{ saving ? "正在保存…" : status.pinned ? "取消固定" : "固定当前令牌" }}
        </button>
      </div>
      <p v-if="error" role="alert" class="text-xs text-nord-rose">{{ error }}</p>
      <p v-if="notice" role="status" class="text-xs text-nord-sage">{{ notice }}</p>
    </div>
  </section>
</template>
