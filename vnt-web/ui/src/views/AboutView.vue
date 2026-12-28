<script setup>
import { computed, onMounted, onUnmounted, ref } from "vue";
import { useAppStore } from "../stores/app";
import { getVersion, getUpdateStatus, checkCoreUpdate, getUpdateManifest, startCoreUpdate, restartCore } from "../api";
import { withMirrors, fetchAsset } from "../utils/release";
import vntIcon from "../assets/vnt-icon.png";

const PROJECT_URL = "https://github.com/jjundot/vnt";
const RELEASES_URL = `${PROJECT_URL}/releases`;

const MANIFEST_URL = `${RELEASES_URL}/latest/download/release-manifest.json`;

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

const compareRelease = (leftTag, leftBuild, rightTag, rightBuild) => {
  const diff = compareVersions(leftTag, rightTag);
  if (diff !== 0) return diff;
  const a = Number(leftBuild) || 0;
  const b = Number(rightBuild) || 0;
  return a === b ? 0 : a > b ? 1 : -1;
};

const formatTagBuild = (tag, build) => (Number(build) > 0 ? `${tag} (build ${build})` : tag);

const openUrl = async (url) => {
  if (globalThis.__VNT_SETTINGS__?.openUrl) {
    await globalThis.__VNT_SETTINGS__.openUrl(url);
  } else {
    window.open(url, "_blank", "noopener,noreferrer");
  }
};

const parseManifest = (latest, requireDownloads = false) => {
  if (!latest || !/^v[0-9]+[.][0-9]+[.][0-9]+$/.test(latest.tag_name) || !Array.isArray(latest.assets)) {
    throw new Error("发布清单格式无效");
  }
  const build = Number(latest.build) || 0;
  const suffix = build > 0 ? `?b=${build}` : "";
  const downloads = latest.assets
    .filter(({ name }) => /^(VNT[.]Desktop_[0-9.]+_windows_x64(-setup[.]exe|[.]msi)|vnt2-[a-zA-Z0-9_-]+-v[0-9.]+[.]zip)$/.test(name))
    .filter(({ size, digest }) => Number.isSafeInteger(size) && size > 0 && size <= 128 * 1024 * 1024 && /^sha256:[a-f0-9]{64}$/.test(digest))
    .map(({ name, size, digest }) => ({ name, size, digest, url: `${RELEASES_URL}/download/${latest.tag_name}/${name}${suffix}` }));
  if (!downloads.length && requireDownloads) throw new Error("镜像未提供完整的下载信息");
  return {
    version: latest.tag_name.slice(1),
    tag: latest.tag_name,
    build: Number(latest.build) || 0,
    downloads,
    url: `${RELEASES_URL}/tag/${encodeURIComponent(latest.tag_name)}`,
  };
};

const fetchRelease = async (endpoint) => {
  const sep = endpoint.includes("?") ? "&" : "?";
  const response = await fetch(`${endpoint}${sep}t=${Math.floor(Date.now() / 1000)}`, {
    signal: AbortSignal.timeout(8000),
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (!response.ok) throw new Error(`镜像返回 ${response.status}`);
  return parseManifest(await response.json(), endpoint !== MANIFEST_URL);
};

const downloading = ref(false);
const download = async (file) => {
  downloading.value = true;
  try {
    if (!globalThis.crypto?.subtle) throw new Error("请通过 HTTPS 或本机页面下载以校验文件");
    const blob = await withMirrors(prefix => fetchAsset(prefix, file), source => {
      message.value = `${source} · 正在下载 ${file.name}`;
    });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = file.name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
    message.value = "文件摘要校验通过，请保存后手动安装。";
  } catch (error) {
    message.value = `下载失败：${error.message}。可使用 GitHub 备用下载。`;
  } finally {
    downloading.value = false;
  }
};

const core = ref(null);
const installing = ref(false);
let timer;
let disposed = false;
let offlineSince = 0;
const running = ["verifying", "downloading", "switching", "trial"];

const poll = async () => {
  if (disposed) return;
  try {
    const state = await getUpdateStatus();
    core.value = state;
    offlineSince = 0;
    installing.value = running.includes(state.phase);
    if (!installing.value) {
      const outcomes = {
        restarted: "内核已重启，网络实例检查通过。",
        updated: "升级成功，请刷新页面加载新版控制台。",
        rollback: "启动检查失败，已恢复原内核。",
        failed: state.message,
      };
      if (outcomes[state.phase]) {
        message.value = outcomes[state.phase];
        resultKind.value = state.phase === "updated" ? "updated" : "error";
        updateInfo.value = null;
        app.version = state.current;
      }
      return;
    }
    message.value = state.phase === "trial" ? "正在验证内核及原有网络实例…" : state.message;
  } catch {
    if (!installing.value) return;
    offlineSince ||= Date.now();
    message.value = "等待内核恢复连接…";
    if (Date.now() - offlineSince > 120000) {
      installing.value = false;
      resultKind.value = "error";
      message.value = "暂时无法确认升级结果，请重新连接管理页面。";
      return;
    }
  }
  if (!disposed) timer = setTimeout(poll, 1500);
};
onUnmounted(() => { disposed = true; clearTimeout(timer); });
const reload = () => window.location.reload();

const install = async (restartOnly = false) => {
  const tag = restartOnly ? null : updateInfo.value.tag;
  const build = restartOnly ? 0 : Number(updateInfo.value.build) || 0;
  const action = restartOnly ? "重启当前 Web 内核" : `将运行 Web 服务的设备升级到 ${formatTagBuild(tag, build)}`;
  if (!window.confirm(`${action}？网络会短暂中断，启动检查失败时将恢复原内核。`)) return;
  installing.value = true;
  try {
    if (restartOnly) await restartCore();
    else await startCoreUpdate(tag, build);
    await poll();
  } catch (error) {
    installing.value = false;
    resultKind.value = "error";
    message.value = error.message;
  }
};

const checkUpdate = async () => {
  checking.value = true;
  resultKind.value = "";
  message.value = "";
  updateInfo.value = null;
  try {
    core.value = await getUpdateStatus();
    if (running.includes(core.value.phase)) return await poll();
    if (core.value.phase !== "unsupported") {
      message.value = "正在由内核检查更新…";
      let tag = "";
      let build = 0;
      try {
        const manifest = await getUpdateManifest();
        tag = manifest.tag_name;
        build = Number(manifest.build) || 0;
      } catch {
        tag = await checkCoreUpdate();
      }
      if (compareRelease(tag, build, core.value.current, core.value.build || 0) <= 0) {
        resultKind.value = "latest";
        message.value = "当前已是最新版本";
      } else {
        resultKind.value = "update";
        updateInfo.value = { tag, build };
        message.value = `发现 ${formatTagBuild(tag, build)} · ${core.value.target} · ${core.value.mini ? "Mini" : "完整版"}`;
      }
      return;
    }
    let latest;
    try {
      message.value = "正在通过代理检查更新…";
      latest = parseManifest(await getUpdateManifest());
    } catch {
      latest = await withMirrors(prefix => fetchRelease(prefix + MANIFEST_URL), source => { message.value = `${source} · 正在检查更新…`; });
    }
    if (compareRelease(latest.version, latest.build, currentVersion.value, core.value?.build || 0) <= 0) {
      resultKind.value = "latest";
      message.value = "当前已是最新版本";
      return;
    }
    updateInfo.value = latest;
    resultKind.value = "update";
    message.value = `发现新版本 ${formatTagBuild(`v${latest.version}`, latest.build)}，请选择安装包下载并手动安装。`;
  } catch (error) {
    resultKind.value = "error";
    message.value = `检查更新失败：${error?.message || error}`;
  } finally {
    checking.value = false;
  }
};

onMounted(async () => {
  await poll();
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
  <div class="w-full space-y-4">
    <section class="nord-panel flex flex-wrap items-center justify-between gap-4 p-6">
      <div class="flex items-center gap-4">
        <img :src="vntIcon" alt="VNT" class="h-14 w-14 shrink-0 rounded-2xl shadow-sm" />
        <div class="min-w-0">
          <div class="flex items-center gap-2.5">
            <h2 class="text-lg font-bold tracking-tight text-[var(--n-ink)]">VNT Mesh Console</h2>
            <span class="badge-blue font-mono">
              v{{ currentVersion }}<template v-if="core?.build"> #{{ core.build }}</template>
            </span>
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
        <span v-if="core && core.phase !== 'unsupported'" class="badge-gray font-mono text-[11px] font-normal">
          {{ core.target }} · {{ core.mini ? "Mini" : "完整版" }}
        </span>
      </div>
      <div class="p-5">
        <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p class="text-[13px] text-[var(--n-sub)]">依次通过代理镜像和 GitHub 检查最新正式版本。</p>
          <div class="flex shrink-0 flex-wrap items-center gap-2">
            <button
              v-if="core && core.phase !== 'unsupported'"
              class="btn-ghost btn-sm"
              type="button"
              :disabled="checking || downloading || installing"
              @click="install(true)"
            >
              重启内核
            </button>
            <button
              class="btn-primary btn-sm"
              type="button"
              :disabled="checking || downloading || installing"
              @click="checkUpdate"
            >
              {{ checking ? "正在检查…" : "检查更新" }}
            </button>
          </div>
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

        <div
          v-if="(updateInfo?.tag && !installing) || resultKind === 'updated' || updateInfo?.url"
          class="mt-3 flex flex-wrap items-center gap-2"
        >
          <button v-if="updateInfo?.tag && !installing" class="btn-primary btn-sm" type="button" @click="install()">
            立即升级内核
          </button>
          <button v-if="resultKind === 'updated'" class="btn-primary btn-sm" type="button" @click="reload">
            刷新控制台
          </button>
          <button
            v-if="updateInfo?.url"
            class="btn-ghost btn-sm"
            type="button"
            @click="openUrl(updateInfo?.url || RELEASES_URL)"
          >
            GitHub 备用下载 ↗
          </button>
        </div>
        <div v-if="updateInfo?.downloads?.length" class="mt-3 flex flex-wrap gap-2">
          <button
            v-for="file in updateInfo.downloads"
            :key="file.name"
            class="btn-ghost btn-sm break-all"
            type="button"
            :disabled="downloading"
            @click="download(file)"
          >
            {{ file.name }}
          </button>
        </div>
      </div>
    </section>
  </div>
</template>
