<script setup>
import { computed, onMounted, ref } from "vue";
import { useAppStore } from "../stores/app";
import { getVersion } from "../api";
import vntIcon from "../assets/vnt-icon.png";

const PROJECT_URL = "https://github.com/jjundot/vnt";
const RELEASES_URL = `${PROJECT_URL}/releases`;
const RELEASES_API = "https://api.github.com/repos/jjundot/vnt/releases?per_page=20";

const app = useAppStore();
const checking = ref(false);
const updateInfo = ref(null);
const resultKind = ref("");
const message = ref("");
const currentVersion = computed(() => app.version || "2.0.10");

const versionParts = (value) => {
  const match = String(value || "").trim().match(/^v?(\d+)\.(\d+)\.(\d+)(?:[+-].*)?$/);
  return match ? match.slice(1).map(Number) : null;
};

const compareVersions = (left, right) => {
  const a = versionParts(left);
  const b = versionParts(right);
  if (!a || !b) return 0;
  for (let index = 0; index < 3; index += 1) {
    if (a[index] !== b[index]) return a[index] > b[index] ? 1 : -1;
  }
  return 0;
};

const openUrl = async (url) => {
  if (globalThis.__VNT_SETTINGS__?.openUrl) {
    await globalThis.__VNT_SETTINGS__.openUrl(url);
  } else {
    window.open(url, "_blank", "noopener,noreferrer");
  }
};

const checkGithubRelease = async () => {
  const response = await fetch(RELEASES_API, {
    headers: { Accept: "application/vnd.github+json" },
    cache: "no-store",
  });
  if (!response.ok) throw new Error(`GitHub 返回 ${response.status}`);
  const releases = (await response.json()).filter(
    (release) => !release.draft && !release.prerelease && versionParts(release.tag_name),
  );
  releases.sort((a, b) => compareVersions(b.tag_name, a.tag_name));
  const latest = releases[0];
  if (!latest) throw new Error("没有找到可用的发布版本");
  return {
    version: latest.tag_name.replace(/^v/, ""),
    body: latest.body || "",
    url: latest.html_url || RELEASES_URL,
  };
};

const checkUpdate = async () => {
  checking.value = true;
  resultKind.value = "";
  message.value = "";
  updateInfo.value = null;
  try {
    const latest = await checkGithubRelease();
    if (compareVersions(latest.version, currentVersion.value) <= 0) {
      resultKind.value = "latest";
      message.value = "当前已是最新版本";
      return;
    }
    updateInfo.value = latest;
    resultKind.value = "update";
    message.value = `发现新版本 v${latest.version}，请前往发布页下载并手动安装。`;
  } catch (error) {
    resultKind.value = "error";
    message.value = `检查更新失败：${error?.message || error}`;
  } finally {
    checking.value = false;
  }
};

onMounted(async () => {
  if (!app.version) {
    try {
      app.version = await getVersion();
    } catch {
      // 忽略
    }
  }
});
</script>

<template>
  <div class="mx-auto max-w-4xl space-y-4">
    <section class="nord-panel flex flex-wrap items-center justify-between gap-4 p-6">
      <div class="flex items-center gap-4">
        <img :src="vntIcon" alt="VNT" class="h-14 w-14 shrink-0 rounded-2xl shadow-sm" />
        <div class="min-w-0">
          <div class="flex items-center gap-2.5">
            <h2 class="text-lg font-bold tracking-tight text-[var(--n-ink)]">VNT Mesh Console</h2>
            <span class="badge-blue font-mono">v{{ currentVersion }}</span>
          </div>
          <p class="mt-1 text-sm text-[var(--n-sub)]">简单、高效的异地组网与内网穿透控制台</p>
        </div>
      </div>
      <button class="btn-ghost btn-sm" type="button" @click="openUrl(PROJECT_URL)">
        GitHub ↗
      </button>
    </section>

    <section class="nord-panel">
      <div class="nord-section-bar">
        <span>软件更新</span>
      </div>
      <div class="p-5">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <p class="text-[13px] text-[var(--n-sub)]">检查 GitHub 上发布的最新正式版本。</p>
          <button class="btn-primary btn-sm" type="button" :disabled="checking" @click="checkUpdate">
            {{ checking ? "正在检查…" : "检查更新" }}
          </button>
        </div>

        <div
          v-if="message"
          class="mt-4 rounded-xl border px-4 py-3 text-xs"
          :class="
            resultKind === 'error'
              ? 'border-[var(--n-rose-border)] bg-[var(--n-rose-bg)] text-nord-rose'
              : resultKind === 'update'
                ? 'border-[var(--n-frost-border)] bg-[var(--n-frost-bg)] text-nord-frost'
                : 'border-[var(--n-border)] bg-[var(--n-list)] text-[var(--n-sub)]'
          "
        >
          {{ message }}
        </div>

        <button
          v-if="resultKind === 'update'"
          class="btn-ghost btn-sm mt-3"
          type="button"
          @click="openUrl(updateInfo?.url || RELEASES_URL)"
        >
          查看发布版本 ↗
        </button>
      </div>
    </section>
  </div>
</template>
