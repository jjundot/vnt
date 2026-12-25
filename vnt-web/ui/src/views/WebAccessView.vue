<script setup>
import { computed, onMounted, reactive, ref } from "vue";
import WebTokenSettings from "../components/WebTokenSettings.vue";
import { useUiStore } from "../stores/ui";

const bridge = globalThis.__VNT_SETTINGS__;
const ui = useUiStore();
const draft = reactive({
  listenAddress: "127.0.0.1",
  port: 19099,
  token: "",
  autoStart: false,
});
const status = ref(null);
const loading = ref(true);
const saving = ref(false);
const installing = ref(false);
const uninstalling = ref(false);
const notice = ref("");
const error = ref("");

const isServiceMode = computed(() => status.value?.serviceInstalled === true);

const sync = (value) => {
  status.value = value;
  Object.assign(draft, {
    listenAddress: value.listenAddress,
    port: value.port,
    token: value.token,
    autoStart: value.autoStart,
  });
};

const load = async () => {
  loading.value = true;
  error.value = "";
  try {
    sync(await bridge.status());
  } catch (err) {
    error.value = err.message || String(err);
  } finally {
    loading.value = false;
  }
};

const configPayload = () => ({
  listenAddress: draft.listenAddress.trim(),
  port: Number(draft.port),
  token: draft.token.trim(),
  autoStart: Boolean(draft.autoStart),
});

const saveAndRestart = async () => {
  saving.value = true;
  notice.value = "";
  error.value = "";
  try {
    sync(await bridge.saveAndRestart(configPayload()));
    notice.value = "设置已保存，VNT Web 内核已重启";
  } catch (err) {
    error.value = err.message || String(err);
    try {
      sync(await bridge.status());
    } catch {
      // 保留重启错误
    }
  } finally {
    saving.value = false;
  }
};

const regenerate = async () => {
  draft.token = await bridge.generateToken();
  notice.value = "已生成新令牌，点击“保存并重启内核”后生效";
  error.value = "";
};

const installService = async () => {
  installing.value = true;
  notice.value = "";
  error.value = "";
  try {
    draft.autoStart = false;
    sync(await bridge.saveAndRestart(configPayload()));
    sync(await bridge.installService());
    notice.value = "VNT Web 已安装为系统服务，后续由服务托管内核";
  } catch (err) {
    error.value = err.message || String(err);
    try {
      sync(await bridge.status());
    } catch {
      // 保留安装错误
    }
  } finally {
    installing.value = false;
  }
};

const uninstallService = async () => {
  const confirmed = await ui.confirm({
    title: "卸载系统服务",
    message: "将停止并删除 VNT Web 系统服务，随后改由桌面程序托管内核。开机启动也会同时关闭。",
    danger: true,
    confirmText: "卸载服务",
  });
  if (!confirmed) return;
  uninstalling.value = true;
  notice.value = "";
  error.value = "";
  try {
    sync(await bridge.uninstallService());
    notice.value = "系统服务已卸载，VNT Web 内核已切回桌面程序托管";
  } catch (err) {
    error.value = err.message || String(err);
    try {
      sync(await bridge.status());
    } catch {
      // 保留卸载错误
    }
  } finally {
    uninstalling.value = false;
  }
};

const copyUrl = async () => {
  await navigator.clipboard.writeText(status.value.url);
  notice.value = "访问地址已复制";
  error.value = "";
};

const openBrowser = async () => {
  await bridge.openUrl(status.value.url);
};

if (bridge) onMounted(load);
</script>

<template>
  <div class="mx-auto max-w-3xl space-y-3">
    <WebTokenSettings v-if="!bridge" />
    <div v-else-if="loading" class="card text-xs text-[var(--n-dim)]">正在读取内核设置…</div>
    <template v-else>
      <section class="nord-panel">
        <div class="nord-section-bar">
          <span>VNT Web 内核</span>
          <span :class="status?.running ? 'badge-green' : 'badge-red'">
            <span class="h-1.5 w-1.5 rounded-full" :class="status?.running ? 'dot-sage' : 'dot-rose'"></span>
            {{ status?.running ? "运行中" : "连接异常" }}
          </span>
        </div>

        <div class="space-y-3.5 p-3.5">
          <p class="text-xs text-[var(--n-sub)]">桌面端始终通过本机 HTTP 访问内置内核，Web 服务不可关闭。</p>

          <div class="grid gap-3 sm:grid-cols-2">
            <label class="block">
              <span class="mb-1 block text-xs font-medium text-[var(--n-sub)]">监听地址</span>
              <input v-model="draft.listenAddress" class="input font-mono" type="text" placeholder="127.0.0.1" :disabled="saving || installing || uninstalling" />
              <span class="mt-1 block text-[11px] text-[var(--n-dim)]">127.0.0.1 仅本机；0.0.0.0 允许局域网访问。</span>
            </label>
            <label class="block">
              <span class="mb-1 block text-xs font-medium text-[var(--n-sub)]">监听端口</span>
              <input v-model.number="draft.port" class="input font-mono" type="number" min="1" max="65535" :disabled="saving || installing || uninstalling" />
            </label>
          </div>

          <div>
            <div class="mb-1 flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-[var(--n-sub)]">访问令牌</span>
              <button class="text-xs font-medium text-nord-frost hover:underline disabled:opacity-50" type="button" :disabled="saving || installing || uninstalling" @click="regenerate">
                生成新令牌
              </button>
            </div>
            <input v-model="draft.token" class="input font-mono text-xs" type="text" autocomplete="off" spellcheck="false" :disabled="saving || installing || uninstalling" />
            <p class="mt-1 text-[11px] text-[var(--n-dim)]">令牌至少 16 个字符。修改后已登录浏览器需重新鉴权。</p>
          </div>

          <div class="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--n-border-soft)] pt-3">
            <div class="min-h-4 text-xs">
              <span v-if="notice" class="text-nord-sage">{{ notice }}</span>
              <span v-else-if="error" class="text-nord-rose">{{ error }}</span>
              <span v-else class="text-[var(--n-dim)]">配置与令牌在重启内核后生效。</span>
            </div>
            <button class="btn-solid btn-sm" type="button" :disabled="saving || installing || uninstalling" @click="saveAndRestart">
              {{ saving ? "正在重启…" : "保存并重启内核" }}
            </button>
          </div>
        </div>
      </section>

      <section class="nord-panel">
        <div class="nord-section-bar">
          <span>系统服务</span>
        </div>
        <div class="space-y-3 p-3.5">
          <div class="flex flex-wrap items-center justify-between gap-3 rounded-[5px] border border-[var(--n-border)] bg-[var(--n-list)] px-3 py-2.5">
            <div class="flex min-w-0 items-center gap-2.5">
              <span class="h-2 w-2 shrink-0 rounded-full" :class="isServiceMode ? 'dot-sage' : 'dot-dim opacity-55'"></span>
              <div>
                <div class="text-xs font-semibold text-[var(--n-ink)]">{{ isServiceMode ? "服务已安装" : "当前由桌面程序托管" }}</div>
                <div class="mt-0.5 text-[11px] text-[var(--n-sub)]">
                  {{ isServiceMode ? (status?.serviceRunning ? "VNT Web 服务正在运行" : "服务当前未运行") : "退出桌面程序时内核随之退出" }}
                </div>
              </div>
            </div>
            <button v-if="status?.serviceSupported && !isServiceMode" class="btn-ghost btn-xs" type="button" :disabled="installing || uninstalling || saving" @click="installService">
              {{ installing ? "正在安装…" : "安装为服务" }}
            </button>
            <div v-else-if="isServiceMode" class="flex items-center gap-2">
              <span class="badge-green">服务模式</span>
              <button class="btn-danger btn-xs" type="button" :disabled="uninstalling || saving" @click="uninstallService">
                {{ uninstalling ? "正在卸载…" : "卸载服务" }}
              </button>
            </div>
            <span v-else class="text-xs text-[var(--n-dim)]">当前系统暂不支持</span>
          </div>

          <div class="flex items-center justify-between gap-4">
            <div>
              <div class="text-xs font-medium text-[var(--n-ink)]">开机启动内核</div>
              <div class="mt-0.5 text-[11px] text-[var(--n-dim)]">仅在安装为系统服务后可用，修改后请保存并重启内核。</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-label="开机启动内核"
              :aria-checked="draft.autoStart"
              :disabled="!isServiceMode || saving || installing || uninstalling"
              class="settings-switch transition-colors disabled:cursor-not-allowed disabled:opacity-40"
              :style="{ backgroundColor: draft.autoStart ? 'var(--n-frost)' : 'var(--n-border)' }"
              @click="draft.autoStart = !draft.autoStart"
            >
              <span class="settings-switch-knob bg-white shadow-sm" :class="{ 'settings-switch-knob-on': draft.autoStart }"></span>
            </button>
          </div>
        </div>
      </section>

      <section class="nord-panel">
        <div class="nord-section-bar">
          <span>Web 访问</span>
          <span class="font-mono text-[11px] font-normal text-[var(--n-dim)]">{{ status?.listenEndpoint }}</span>
        </div>
        <div class="space-y-2.5 p-3.5">
          <div class="rounded-[5px] border border-[var(--n-border)] bg-[var(--n-list)] px-3 py-2 font-mono text-xs text-[var(--n-ink)]">
            <span class="block truncate">{{ status?.url }}</span>
          </div>
          <div class="flex flex-wrap gap-1.5">
            <button class="btn-primary btn-xs" type="button" :disabled="!status?.running" @click="openBrowser">打开浏览器</button>
            <button class="btn-ghost btn-xs" type="button" @click="copyUrl">复制访问地址</button>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.settings-switch {
  position: relative;
  display: inline-flex;
  flex: 0 0 38px;
  align-items: center;
  width: 38px;
  min-width: 38px;
  height: 20px;
  padding: 2px;
  border: 0;
  border-radius: 9999px;
  cursor: pointer;
}
.settings-switch-knob {
  display: block;
  width: 16px;
  height: 16px;
  border-radius: 9999px;
  transform: translateX(0);
  transition: transform 150ms ease;
}
.settings-switch-knob-on {
  transform: translateX(18px);
}
</style>
