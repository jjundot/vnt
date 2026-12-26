<script setup>
import { ref, watch, onMounted } from "vue";
import { useRoute, useRouter } from "vue-router";
import QRCode from "qrcode";
import { useAppStore } from "../stores/app";
import { useUiStore } from "../stores/ui";
import {
  clearSubscriptionOverrides,
  deleteConfig,
  detachSubscription,
  getConfig,
  getInstanceConfig,
  getSubscriptionStatus,
} from "../api";
import EmptyState from "../components/EmptyState.vue";
import AppModal from "../components/AppModal.vue";
import StatusDot from "../components/StatusDot.vue";
import ConfigEditor from "./ConfigEditor.vue";
import { parseTomlToForm } from "../utils/toml";
import { buildNetworkQrPayload, buildSubscriptionQrPayload } from "../utils/networkQr";

const app = useAppStore();
const ui = useUiStore();
const route = useRoute();
const router = useRouter();

const showEditor = ref(false);
const editorFileName = ref(null);
const showQr = ref(false);
const showConfigText = ref(false);
const configText = ref("");
const configTextName = ref("");
const configTextLoading = ref(false);
const qrLoading = ref(false);
const qrImage = ref("");
const qrConfig = ref(null);
const qrSubscription = ref("");
const qrError = ref("");
const managedStatuses = ref({});
const managedDetail = ref(null);

const refreshSubscriptionStatuses = async () => {
  const entries = await Promise.all(
    app.configList.map(async (cfg) => {
      try {
        return [cfg.file_name, await getSubscriptionStatus(cfg.file_name)];
      } catch {
        return [cfg.file_name, null];
      }
    }),
  );
  managedStatuses.value = Object.fromEntries(entries);
};

const openManagedDetail = async (fileName) => {
  try {
    managedDetail.value = await getSubscriptionStatus(fileName);
  } catch (e) {
    ui.toast.error(e.message);
  }
};

const managedAction = async (action) => {
  if (!managedDetail.value) return;
  try {
    const file = managedDetail.value.file_name;
    if (action === "clear") managedDetail.value = await clearSubscriptionOverrides(file);
    if (action === "detach") {
      await detachSubscription(file);
      managedDetail.value = null;
    }
    await refreshSubscriptionStatuses();
    ui.toast.success(
      action === "detach"
        ? "已解除服务端管理，当前 TOML 保留"
        : "已清除本地覆盖；网络信息会在下次服务端推送时更新，其他配置重启后生效",
    );
  } catch (e) {
    ui.toast.error(e.message);
  }
};

const instStatus = (fileName) => {
  const inst = app.instanceList.find((i) => i.file_name === fileName);
  return inst ? inst.status : null;
};

const openEditor = (fileName) => {
  editorFileName.value = fileName;
  showEditor.value = true;
};

watch(
  () => route.query.edit,
  (fileName) => {
    if (!fileName) return;
    openEditor(String(fileName));
    router.replace({ path: "/config" });
  },
  { immediate: true },
);

const onSaved = async () => {
  await app.fetchConfigList();
  await app.fetchInstances();
  await refreshSubscriptionStatuses();
};

const openQr = async (fileName) => {
  showQr.value = true;
  qrLoading.value = true;
  qrImage.value = "";
  qrConfig.value = null;
  qrSubscription.value = "";
  qrError.value = "";
  try {
    const form = parseTomlToForm(await getConfig(fileName));
    const subscription = buildSubscriptionQrPayload(form);
    const payload = subscription ? null : buildNetworkQrPayload(form);
    qrSubscription.value = subscription;
    qrConfig.value = payload;
    qrImage.value = await QRCode.toDataURL(subscription || JSON.stringify(payload), {
      errorCorrectionLevel: "M",
      width: 320,
      margin: 2,
      color: { dark: "#0f172a", light: "#ffffff" },
    });
  } catch (e) {
    qrError.value = e.message || "二维码生成失败";
  } finally {
    qrLoading.value = false;
  }
};

const handleDelete = async (fileName) => {
  const ok = await ui.confirm({
    title: "删除配置",
    message: `确定要删除配置 ${fileName} 吗?`,
    danger: true,
    confirmText: "删除",
  });
  if (!ok) return;
  try {
    await deleteConfig(fileName);
    ui.toast.success("配置已删除");
    app.fetchConfigList();
  } catch (e) {
    ui.toast.error(e.message);
  }
};

const openConfigText = async (fileName) => {
  configTextName.value = fileName;
  configText.value = "";
  configTextLoading.value = true;
  showConfigText.value = true;
  try {
    configText.value = await getInstanceConfig(fileName);
  } catch (e) {
    ui.toast.error(e.message);
    showConfigText.value = false;
  } finally {
    configTextLoading.value = false;
  }
};

const copyConfigText = async () => {
  try {
    await navigator.clipboard.writeText(configText.value);
    ui.toast.success("已复制");
  } catch {
    ui.toast.error("复制失败");
  }
};

const copySubscription = async () => {
  try {
    await navigator.clipboard.writeText(qrSubscription.value);
    ui.toast.success("已复制");
  } catch {
    ui.toast.error("复制失败");
  }
};

onMounted(async () => {
  await app.fetchConfigList();
  await refreshSubscriptionStatuses();
});
</script>

<template>
  <div class="mx-auto max-w-6xl space-y-4">
    <Teleport to="#page-actions">
      <button class="btn-solid btn-sm" type="button" @click="openEditor(null)">
        + 新建配置
      </button>
    </Teleport>

    <EmptyState v-if="app.configList.length === 0" text="暂无配置，点击右上角「+ 新建配置」开始" />

    <!-- 配置列表面板 -->
    <section v-else class="nord-panel">
      <div class="nord-section-bar">
        <div class="flex items-center gap-2.5">
          <span>组网配置文件</span>
          <span class="rounded-full bg-[var(--n-surface-2)] px-2 py-0.5 font-mono text-xs font-medium text-[var(--n-sub)]">
            {{ app.configList.length }}
          </span>
        </div>
        <span class="text-xs font-normal text-[var(--n-dim)]">点击任意行快速编辑配置</span>
      </div>
      <div class="custom-scrollbar overflow-x-auto">
        <table class="table">
          <thead>
            <tr>
              <th>配置名称</th>
              <th>配置文件</th>
              <th>运行状态</th>
              <th>来源</th>
              <th class="text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="cfg in app.configList"
              :key="cfg.file_name"
              class="cursor-pointer"
              @click="openEditor(cfg.file_name)"
            >
              <td class="font-semibold text-[var(--n-ink)]">
                {{ cfg.config_name || "Unnamed" }}
              </td>
              <td class="font-mono text-xs text-[var(--n-sub)]">
                {{ cfg.file_name }}
              </td>
              <td>
                <span v-if="instStatus(cfg.file_name) === 'running'" class="badge-green">
                  <StatusDot status="running" size="w-1.5 h-1.5" />
                  运行中
                </span>
                <span v-else-if="instStatus(cfg.file_name) === 'starting'" class="badge-yellow">
                  <StatusDot status="starting" size="w-1.5 h-1.5" />
                  启动中
                </span>
                <span v-else class="badge-gray">未运行</span>
              </td>
              <td>
                <button
                  v-if="managedStatuses[cfg.file_name]"
                  type="button"
                  class="badge-blue hover:opacity-80"
                  @click.stop="openManagedDetail(cfg.file_name)"
                >
                  订阅托管
                </button>
                <span v-else class="text-xs text-[var(--n-dim)]">本地配置</span>
              </td>
              <td class="text-right" @click.stop>
                <div class="inline-flex items-center justify-end gap-2">
                  <button
                    v-if="!instStatus(cfg.file_name)"
                    type="button"
                    class="btn-primary btn-xs"
                    :disabled="!!app.loadingMap[cfg.file_name]"
                    @click="app.startVnt(cfg.file_name)"
                  >
                    启动
                  </button>
                  <button
                    v-if="instStatus(cfg.file_name) === 'running'"
                    type="button"
                    class="btn-ghost btn-xs"
                    @click="openConfigText(cfg.file_name)"
                  >
                    生效配置
                  </button>
                  <button
                    type="button"
                    class="btn-ghost btn-xs"
                    title="显示加入网络二维码"
                    @click="openQr(cfg.file_name)"
                  >
                    二维码
                  </button>
                  <button type="button" class="btn-ghost btn-xs" @click="openEditor(cfg.file_name)">
                    编辑
                  </button>
                  <button type="button" class="btn-danger btn-xs" @click="handleDelete(cfg.file_name)">
                    删除
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <ConfigEditor
      :show="showEditor"
      :file-name="editorFileName"
      @close="showEditor = false"
      @saved="onSaved"
    />

    <AppModal :show="showQr" panel-class="w-full max-w-md" @close="showQr = false">
      <template #header>
        <div>
          <h2 class="text-sm font-semibold text-[var(--n-ink)]">{{ qrSubscription ? "扫码订阅配置" : "扫码加入网络" }}</h2>
          <p class="mt-0.5 text-xs text-[var(--n-dim)]">{{ qrSubscription ? "使用 VNT 安卓客户端扫描接入" : "使用 VNT 安卓客户端扫描" }}</p>
        </div>
        <button class="btn-ghost btn-xs" type="button" @click="showQr = false">关闭</button>
      </template>
      <template #body>
        <div class="p-5">
          <div v-if="qrLoading" class="py-14 text-center text-xs text-[var(--n-dim)]">正在生成二维码…</div>
          <div v-else-if="qrError" class="rounded-xl border border-[var(--n-rose-border)] bg-[var(--n-rose-bg)] p-3.5 text-xs text-nord-rose">
            {{ qrError }}
          </div>
          <div v-else-if="qrConfig" class="space-y-4">
            <div class="mx-auto w-fit rounded-xl border border-[var(--n-border)] bg-white p-3 shadow-sm">
              <img :src="qrImage" class="h-auto w-full max-w-[260px]" alt="VNT 加入网络二维码" />
            </div>
            <dl class="space-y-2 rounded-xl border border-[var(--n-border)] bg-[var(--n-list)] p-3.5 text-xs">
              <div class="flex gap-3"><dt class="w-16 shrink-0 text-[var(--n-dim)]">组网编号</dt><dd class="min-w-0 break-all font-mono text-[var(--n-ink)]">{{ qrConfig.network_code }}</dd></div>
              <div class="flex gap-3"><dt class="w-16 shrink-0 text-[var(--n-dim)]">服务器</dt><dd class="min-w-0 break-all font-mono text-[var(--n-ink)]">{{ qrConfig.server.join(", ") }}</dd></div>
              <div class="flex gap-3"><dt class="w-16 shrink-0 text-[var(--n-dim)]">MTU</dt><dd class="font-mono text-[var(--n-ink)]">{{ qrConfig.mtu }}</dd></div>
              <div class="flex gap-3"><dt class="w-16 shrink-0 text-[var(--n-dim)]">加密密码</dt><dd class="text-[var(--n-ink)]">{{ qrConfig.password ? "已包含" : "未设置" }}</dd></div>
            </dl>
            <p class="text-center text-xs text-nord-ochre">二维码包含组网凭据，请仅分享给可信设备。</p>
          </div>
          <div v-else-if="qrSubscription" class="space-y-4">
            <div class="mx-auto w-fit rounded-xl border border-[var(--n-border)] bg-white p-3 shadow-sm">
              <img :src="qrImage" class="h-auto w-full max-w-[260px]" alt="VNT 订阅配置二维码" />
            </div>
            <div class="rounded-xl border border-[var(--n-border)] bg-[var(--n-list)] p-3.5 text-xs">
              <p class="break-all font-mono text-[var(--n-ink)]">{{ qrSubscription }}</p>
            </div>
            <div class="flex justify-center">
              <button class="btn-primary btn-sm" type="button" @click="copySubscription">复制订阅链接</button>
            </div>
            <p class="text-center text-xs text-nord-ochre">二维码包含接入凭据，请仅分享给可信设备。</p>
          </div>
        </div>
      </template>
    </AppModal>

    <AppModal :show="showConfigText" panel-class="w-full max-w-2xl" @close="showConfigText = false">
      <template #header>
        <div>
          <h2 class="text-sm font-semibold text-[var(--n-ink)]">当前生效配置</h2>
          <p class="mt-0.5 font-mono text-xs text-[var(--n-dim)]">{{ configTextName }}</p>
        </div>
        <div class="flex gap-2">
          <button class="btn-ghost btn-xs" type="button" :disabled="!configText" @click="copyConfigText">复制</button>
          <button class="btn-ghost btn-xs" type="button" @click="showConfigText = false">关闭</button>
        </div>
      </template>
      <template #body>
        <div class="p-4">
          <div v-if="configTextLoading" class="py-12 text-center text-xs text-[var(--n-dim)]">正在读取…</div>
          <pre v-else class="max-h-[60vh] overflow-auto rounded-xl border border-[var(--n-border)] bg-[var(--n-bg)] p-4 font-mono text-xs leading-5 text-[var(--n-ink)]">{{ configText }}</pre>
        </div>
      </template>
    </AppModal>

    <AppModal :show="Boolean(managedDetail)" panel-class="w-full max-w-lg" @close="managedDetail = null">
      <template #header>
        <div>
          <h2 class="text-sm font-semibold text-[var(--n-ink)]">服务端管理</h2>
          <p class="mt-0.5 text-xs text-[var(--n-dim)]">字段来源与同步状态</p>
        </div>
        <button class="btn-ghost btn-xs" @click="managedDetail = null">关闭</button>
      </template>
      <template #body>
        <div v-if="managedDetail" class="space-y-4 p-5 text-xs">
          <dl class="grid grid-cols-[7.5rem_1fr] gap-2.5 rounded-xl border border-[var(--n-border)] bg-[var(--n-list)] p-4">
            <dt class="text-[var(--n-dim)]">设备</dt><dd class="font-mono text-[var(--n-ink)]">{{ managedDetail.device_id }}</dd>
            <dt class="text-[var(--n-dim)]">已接收版本</dt><dd class="font-mono">{{ managedDetail.acknowledged_revision }} / {{ managedDetail.target_revision }}</dd>
            <dt class="text-[var(--n-dim)]">最近处理版本</dt><dd class="font-mono">{{ managedDetail.applied_revision }}</dd>
            <dt class="text-[var(--n-dim)]">网络信息同步</dt><dd>{{ managedDetail.config_sync_verified ? "已验证同步服务器" : "暂无已验证同步服务器" }}</dd>
            <dt class="text-[var(--n-dim)]">本地覆盖</dt><dd>{{ managedDetail.local_overrides.length ? managedDetail.local_overrides.join(", ") : "无" }}</dd>
            <dt v-if="managedDetail.last_error" class="text-[var(--n-dim)]">错误</dt>
            <dd v-if="managedDetail.last_error" class="text-nord-rose">{{ managedDetail.last_error }}</dd>
          </dl>
          <div class="flex flex-wrap gap-2">
            <button class="btn-secondary btn-sm" @click="managedAction('clear')">清除本地覆盖</button>
            <button class="btn-danger btn-sm" @click="managedAction('detach')">解除服务端管理</button>
          </div>
        </div>
      </template>
    </AppModal>
  </div>
</template>
