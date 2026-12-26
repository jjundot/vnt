<script setup>
import { computed, onBeforeUnmount, onMounted, provide, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useAppStore } from "./stores/app";
import { useStartLogStore } from "./stores/startLog";
import { visibleNavItems } from "./navigation";
import AppSidebar from "./components/AppSidebar.vue";
import AppModal from "./components/AppModal.vue";
import AppTooltip from "./components/AppTooltip.vue";
import ConfirmHost from "./components/ConfirmHost.vue";
import ToastHost from "./components/ToastHost.vue";
import AccessGate from "./components/AccessGate.vue";
import { authorized, isDesktop } from "./auth";
import vntIcon from "./assets/vnt-icon.png";

const app = useAppStore();
const startLog = useStartLogStore();
const route = useRoute();
const router = useRouter();

const tooltipRef = ref(null);
provide("peerTooltip", tooltipRef);

const mobileNavOpen = ref(false);
const items = visibleNavItems();
const pageMeta = computed(() => items.find((item) => item.to === route.path) || items[0]);

const totalOnlinePeers = computed(() =>
  Object.values(app.instances).reduce((sum, info) => sum + (info?.online_client_num || 0), 0),
);

const savedTheme = localStorage.getItem("vnt-theme");
const isDark = ref(
  savedTheme ? savedTheme === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches,
);
const applyTheme = (animate = false) => {
  if (animate) {
    document.documentElement.classList.add("theme-transitioning");
    setTimeout(() => document.documentElement.classList.remove("theme-transitioning"), 180);
  }
  document.documentElement.classList.toggle("dark", isDark.value);
};
const toggleTheme = () => {
  isDark.value = !isDark.value;
  localStorage.setItem("vnt-theme", isDark.value ? "dark" : "light");
  applyTheme(true);
};
applyTheme(false);

watch(
  () => route.path,
  () => {
    mobileNavOpen.value = false;
  },
);

const handleKeydown = (event) => {
  if (!(event.ctrlKey || event.metaKey) || event.altKey) return;
  const index = Number(event.key) - 1;
  if (index >= 0 && index < items.length) {
    event.preventDefault();
    router.push(items[index].to);
  }
};

onMounted(() => window.addEventListener("keydown", handleKeydown));
onBeforeUnmount(() => window.removeEventListener("keydown", handleKeydown));
</script>

<template>
  <AccessGate v-if="!isDesktop && !authorized" />
  <div v-else class="flex h-[100dvh] min-h-0 flex-col overflow-hidden bg-[var(--n-bg)] text-[var(--n-ink)]">
    <!-- 紧凑单行 Nord 控制台顶栏 -->
    <header class="flex h-11 shrink-0 items-center gap-2 border-b border-[var(--n-border)] bg-[var(--n-header)] px-3">
      <button
        class="grid h-7 w-7 shrink-0 place-items-center rounded border border-transparent text-[var(--n-sub)] hover:border-[var(--n-border)] hover:bg-[var(--n-surface)] hover:text-[var(--n-ink)] md:hidden"
        aria-label="打开导航"
        @click="mobileNavOpen = true"
      >
        <svg class="h-4 w-4 fill-none stroke-current" viewBox="0 0 24 24">
          <path d="M4 7h16M4 12h16M4 17h16" stroke-linecap="round" stroke-width="2" />
        </svg>
      </button>

      <!-- Brand -->
      <router-link to="/" class="flex shrink-0 items-center gap-2 pr-1">
        <img :src="vntIcon" alt="" class="h-5 w-5 shrink-0 rounded-[4px]" />
        <span class="font-mono text-xs font-bold tracking-wider text-[var(--n-frost)]">VNT</span>
      </router-link>

      <span class="hidden h-4 w-px bg-[var(--n-border)] md:block" aria-hidden="true"></span>

      <!-- Desktop Inline Tabs -->
      <nav class="hidden items-center gap-0.5 md:flex" aria-label="主导航">
        <router-link
          v-for="item in items"
          :key="item.to"
          :to="item.to"
          class="flex items-center gap-1.5 rounded-[4px] border px-2.5 py-1 text-xs font-medium transition-colors"
          :class="
            route.path === item.to
              ? 'border-[var(--n-frost-border)] bg-[var(--n-surface)] font-semibold text-[var(--n-frost)] shadow-[var(--n-shadow)]'
              : 'border-transparent text-[var(--n-sub)] hover:bg-[var(--n-surface-2)] hover:text-[var(--n-ink)]'
          "
        >
          <span>{{ item.shortLabel || item.label }}</span>
          <span
            v-if="item.to === '/peers' && totalOnlinePeers > 0"
            class="rounded bg-[var(--n-surface-2)] px-1 font-mono text-[10px] tabular-nums text-[var(--n-sub)]"
          >
            {{ totalOnlinePeers }}
          </span>
        </router-link>
      </nav>

      <!-- Mobile current page title -->
      <span class="truncate text-xs font-semibold text-[var(--n-ink)] md:hidden">{{ pageMeta.label }}</span>

      <!-- Right status & actions -->
      <div class="ml-auto flex items-center gap-1.5">
        <div id="page-actions" class="flex items-center gap-1.5"></div>

        <div
          class="hidden h-7 items-center gap-1.5 rounded-[4px] border border-[var(--n-border)] bg-[var(--n-surface)] px-2 font-mono text-[11px] text-[var(--n-sub)] sm:flex"
          :title="app.version ? `VNT Core v${app.version}` : '连接服务中'"
        >
          <span
            class="h-1.5 w-1.5 rounded-full"
            :class="
              app.runningCount > 0
                ? 'dot-sage'
                : app.startingCount > 0
                  ? 'animate-pulse dot-ochre'
                  : 'dot-dim opacity-60'
            "
          ></span>
          <span>{{ app.headerStatusText }}</span>
          <span v-if="app.version" class="hidden border-l border-[var(--n-border)] pl-1.5 text-[10px] text-[var(--n-dim)] lg:inline">
            v{{ app.version }}
          </span>
        </div>

        <button
          class="grid h-7 w-7 place-items-center rounded-[4px] border border-[var(--n-border)] bg-[var(--n-surface)] text-[var(--n-sub)] transition-colors hover:border-[var(--n-frost-border)] hover:text-[var(--n-frost)]"
          :title="isDark ? '切换亮色模式' : '切换深色模式'"
          :aria-label="isDark ? '切换亮色模式' : '切换深色模式'"
          @click="toggleTheme"
        >
          <svg v-if="isDark" class="h-3.5 w-3.5 fill-none stroke-current" viewBox="0 0 24 24">
            <circle cx="12" cy="12" r="4" />
            <path
              d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"
              stroke-linecap="round"
              stroke-width="1.8"
            />
          </svg>
          <svg v-else class="h-3.5 w-3.5 fill-none stroke-current" viewBox="0 0 24 24">
            <path
              d="M20.5 15.2A8.5 8.5 0 0 1 8.8 3.5 8.5 8.5 0 1 0 20.5 15.2Z"
              stroke-linecap="round"
              stroke-linejoin="round"
              stroke-width="1.8"
            />
          </svg>
        </button>
      </div>
    </header>

    <!-- 移动端侧栏抽屉 -->
    <transition name="drawer">
      <div v-if="mobileNavOpen" class="fixed inset-0 z-40 md:hidden">
        <button
          class="absolute inset-0 bg-black/45 backdrop-blur-[1px]"
          aria-label="关闭导航"
          @click="mobileNavOpen = false"
        ></button>
        <aside class="drawer-panel relative h-full w-[min(78vw,256px)] border-r border-[var(--n-border)] shadow-xl">
          <AppSidebar @navigate="mobileNavOpen = false" />
        </aside>
      </div>
    </transition>

    <!-- 主内容区 -->
    <main class="custom-scrollbar min-h-0 flex-1 overflow-x-hidden overflow-y-auto">
      <div class="mx-auto w-full max-w-[1440px] p-2.5 sm:p-3">
        <router-view v-slot="{ Component }">
          <transition name="fade" mode="out-in"><component :is="Component" /></transition>
        </router-view>
      </div>
    </main>

    <!-- 启动日志弹窗 -->
    <AppModal
      :show="startLog.showStartLog"
      :mask-closable="startLog.startStatus !== 'starting'"
      :esc-closable="startLog.startStatus !== 'starting'"
      panel-class="w-full max-w-2xl"
      @close="startLog.close"
    >
      <template #header>
        <div class="flex min-w-0 items-center gap-2">
          <span
            class="h-2 w-2 shrink-0 rounded-full"
            :class="
              startLog.startStatus === 'starting'
                ? 'animate-pulse dot-ochre'
                : startLog.startStatus === 'running'
                  ? 'dot-sage'
                  : 'dot-rose'
            "
          ></span>
          <h3 class="truncate text-sm font-semibold text-[var(--n-ink)]">
            {{
              startLog.startStatus === "starting"
                ? "正在建立虚拟网络"
                : startLog.startStatus === "running"
                  ? "网络已连接"
                  : "连接未完成"
            }}
          </h3>
        </div>
        <span class="max-w-[45%] truncate font-mono text-xs text-[var(--n-frost)]">{{ startLog.logConfigName }}</span>
      </template>
      <template #body>
        <div
          :ref="(el) => (startLog.logContainer = el)"
          class="custom-scrollbar h-64 space-y-1.5 overflow-y-auto bg-[var(--n-bg)] p-3.5 font-mono text-xs text-[var(--n-sub)] sm:h-72"
        >
          <div v-for="(log, idx) in startLog.startLogs" :key="idx" class="flex gap-2.5">
            <span
              class="shrink-0 tabular-nums"
              :class="
                log.level === 'error'
                  ? 'text-nord-rose'
                  : log.level === 'warn'
                    ? 'text-nord-ochre'
                    : 'text-nord-frost'
              "
              >{{ log.time }}</span
            ><span
              class="break-all"
              :class="
                log.level === 'error'
                  ? 'text-nord-rose'
                  : log.level === 'warn'
                    ? 'text-nord-ochre'
                    : 'text-[var(--n-ink)]'
              "
              >{{ log.message }}</span
            >
          </div>
          <div v-if="startLog.startStatus === 'starting'" class="animate-pulse text-[var(--n-frost)]">等待下一阶段…</div>
        </div>
      </template>
      <template #footer>
        <button v-if="startLog.startStatus === 'starting'" class="btn-ghost btn-sm" @click="startLog.cancelStart">
          取消连接
        </button>
        <button v-else class="btn-primary btn-sm" @click="startLog.close">完成</button>
      </template>
    </AppModal>

    <ToastHost />
    <ConfirmHost />
    <AppTooltip ref="tooltipRef" />
  </div>
</template>
