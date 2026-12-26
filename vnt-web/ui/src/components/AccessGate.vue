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
  <main class="grid h-[100dvh] place-items-center overflow-y-auto p-6 text-[var(--n-ink)]">
    <form
      class="w-full max-w-[420px] rounded-2xl border border-[var(--n-border)] bg-[var(--n-surface)] p-7 shadow-[var(--n-shadow-elevated)] sm:p-8"
      @submit.prevent="submit"
    >
      <div class="mb-6 flex items-center gap-3.5 border-b border-[var(--n-border-soft)] pb-5">
        <img :src="vntIcon" alt="" class="h-11 w-11 shrink-0 rounded-xl shadow-sm" />
        <div>
          <div class="flex items-center gap-2">
            <h1 class="text-base font-bold tracking-tight text-[var(--n-ink)]">VNT 控制台</h1>
            <span class="rounded bg-[var(--n-frost-bg)] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[var(--n-frost)]">
              MESH
            </span>
          </div>
          <p class="mt-0.5 text-xs text-[var(--n-sub)]">请输入服务启动时提供的访问令牌</p>
        </div>
      </div>
      <label class="mb-2 block text-xs font-semibold text-[var(--n-sub)]" for="access-token">访问令牌</label>
      <input
        id="access-token"
        v-model="token"
        class="input py-2.5 font-mono"
        type="password"
        autocomplete="current-password"
        autofocus
        placeholder="粘贴访问令牌"
      />
      <button class="btn-solid mt-5 w-full py-2.5 text-sm" type="submit" :disabled="!token.trim()">
        进入控制台
      </button>
      <p class="mt-5 text-center text-xs leading-5 text-[var(--n-dim)]">
        令牌仅保存在当前浏览器，可随时在服务端或桌面端重新生成。
      </p>
    </form>
  </main>
</template>
