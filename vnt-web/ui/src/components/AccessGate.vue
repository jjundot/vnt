<script setup>
import { ref } from "vue";
import { saveAccessToken } from "../auth";
import vntIcon from "../assets/vnt-icon.png";

const token = ref("");
const submit = () => {
  if (!token.value.trim()) return;
  saveAccessToken(token.value);
  window.location.reload();
};
</script>

<template>
  <main class="grid h-[100dvh] place-items-center overflow-y-auto bg-[var(--n-bg)] p-4 text-[var(--n-ink)]">
    <form class="w-full max-w-sm rounded-[6px] border border-[var(--n-border)] bg-[var(--n-surface)] p-5 shadow-sm" @submit.prevent="submit">
      <div class="mb-5 flex items-center gap-2.5 border-b border-[var(--n-border)] pb-3.5">
        <img :src="vntIcon" alt="" class="h-8 w-8 shrink-0 rounded-[5px]" />
        <div>
          <h1 class="text-sm font-bold text-[var(--n-ink)]">访问 VNT 控制台</h1>
          <p class="mt-0.5 text-[11px] text-[var(--n-sub)]">请输入服务启动时提供的访问令牌</p>
        </div>
      </div>
      <label class="mb-1.5 block text-xs font-medium text-[var(--n-sub)]" for="access-token">访问令牌</label>
      <input
        id="access-token"
        v-model="token"
        class="input font-mono"
        type="password"
        autocomplete="current-password"
        autofocus
        placeholder="粘贴访问令牌"
      />
      <button class="btn-solid mt-4 w-full" type="submit" :disabled="!token.trim()">进入控制台</button>
      <p class="mt-4 text-center text-[11px] leading-4 text-[var(--n-dim)]">
        令牌仅保存在当前浏览器，可随时在桌面端重新生成。
      </p>
    </form>
  </main>
</template>
