<script setup>
import { computed, nextTick, ref, shallowRef, watch } from "vue";
import AppModal from "../components/AppModal.vue";
import AppSelect from "../components/AppSelect.vue";
import ConfigHelp from "../components/ConfigHelp.vue";
import P2pPathOptions from "../components/P2pPathOptions.vue";
import TurnRuleEditor from "../components/TurnRuleEditor.vue";
import ClientRelayAllowEditor from "../components/ClientRelayAllowEditor.vue";
import { useUiStore } from "../stores/ui";
import GatewayPicker from "../components/GatewayPicker.vue";
import LanPolicyEditor from "../components/LanPolicyEditor.vue";
import { formatPolicy, gatewayError, interfaceError, parsePolicy, policyErrors } from "../utils/lanPolicies";
import { formatTurnRule, parseTurnRule, turnRuleErrors } from "../utils/turnRules";
import {
  clientRelayAllowErrors,
  formatClientRelayAllowRule,
  parseClientRelayAllowRule,
} from "../utils/clientRelayAllow";
import { getConfig, getInstanceInfo, getLanOptions, getPeers, previewSubscription, reloadVntApi, saveConfig } from "../api";
import {
  DEFAULT_DOMESTIC_DNS,
  DEFAULT_OVERSEAS_DNS,
  emptyFormData,
  parseTomlToForm,
  formToToml,
  NEW_CONFIG_TEMPLATE,
} from "../utils/toml";
import { configHelp } from "../utils/configHelp";
import { isValidIpv4 } from "../utils/ipv4";

const props = defineProps({
  show: { type: Boolean, default: false },
  // null 表示新建
  fileName: { type: String, default: null },
});

const emit = defineEmits(["close", "saved"]);

const ui = useUiStore();

const editorContent = ref("");
const editorSession = shallowRef(null);
const editorReady = ref(false);
const saving = ref(false);
const editorFileName = computed(() => props.fileName || "");
const isCurrentSession = (session) =>
  session !== null && session === editorSession.value &&
  props.show && session.fileName === props.fileName;
const canEdit = computed(() => editorReady.value && isCurrentSession(editorSession.value));
const editMode = ref("form"); // 'form'、'subscription' 或 'toml'
const sourceToml = ref(""); // 表单编辑基于最近加载或手工编辑的 TOML
const formData = ref(emptyFormData());
const subscriptionPreview = ref(null);
const subscriptionTesting = ref(false);
const certificateModeOptions = [
  { value: "skip", label: "跳过验证(默认)" },
  { value: "standard", label: "系统证书验证" },
  { value: "finger", label: "证书指纹验证" },
];
const deviceModeOptions = [
  { value: "no", label: "无虚拟网卡" },
  { value: "tun", label: "TUN(三层)" },
  { value: "tap", label: "TAP(二层)" },
];
const routePolicyOptions = [
  { value: "direct", label: "默认直连" },
  { value: "smart", label: "智能分流 (CN直连+分流DNS)" },
  { value: "full", label: "全隧道 (海外DNS屏蔽IPv6)" },
  { value: "lan", label: "仅内网组网" },
  { value: "", label: "自定义 (按路由/DNS项生效)" },
];
const isWindows = /Windows/i.test(globalThis.navigator?.userAgent || "");

// 分区折叠状态：子网路由、端口映射、STUN 属于高级配置，默认折叠
const DEFAULT_SECTIONS = {
  basic: true,
  connect: true,
  network: true,
  transport: true,
  security: true,
  subnet: false,
  portmap: false,
  device: true,
  stun: false,
};
const sectionExpanded = ref({ ...DEFAULT_SECTIONS });
const toggleSection = (key) => {
  sectionExpanded.value[key] = !sectionExpanded.value[key];
};
const lanOptions = ref({ interfaces: [], devices: [] });
const policyRows = ref([]);
const turnRows = ref([]);
const clientRelayAllowRows = ref([]);
const defaultExitIp = ref("");
const submitted = ref(false);
const peerList = ref([]);
const runningIp = ref("");
const isInstanceRunning = ref(false);
const localIp = computed(() => formData.value.ip.trim() || runningIp.value);
const nodes = computed(() => peerList.value.filter((peer) => !gatewayError(peer.ip, localIp.value)));
const errors = computed(() => policyErrors(policyRows.value, localIp.value));
const turnErrors = computed(() => turnRuleErrors(turnRows.value));
const clientRelayAllowRuleErrors = computed(() => clientRelayAllowErrors(clientRelayAllowRows.value));
const defaultError = computed(() => defaultExitIp.value ? gatewayError(defaultExitIp.value, localIp.value) : "");
const ifaceErrors = computed(() => formData.value.lan_proxy_ifaces.map(
  (name, index, names) => interfaceError(name, names, index),
));
const targetDirectErrors = computed(() => formData.value.direct_route.map((rule) => {
  const value = rule.trim();
  if (!value || value.toLowerCase() === "geoip:cn") return "";
  const [address, prefix = "32", ...extra] = value.split("/");
  if (isValidIpv4(address) && /^(?:[1-9]|[12][0-9]|3[0-2])$/.test(prefix) && !extra.length) return "";
  return "请输入 IPv4 或前缀长度为 1–32 的 IPv4 网段";
}));
const connectPanel = ref(null);
const networkPanel = ref(null);
const advanced = ref(null);
const fallbackSettings = ref(null);

function preparePolicies() {
  submitted.value = true;
  const invalidTurn = turnErrors.value.findIndex((e) => e.target || e.relays.some(Boolean));
  const invalidRelayAllow = formData.value.allow_client_relay
    ? clientRelayAllowRuleErrors.value.findIndex((e) => e.src || e.dest)
    : -1;
  if (invalidTurn >= 0 || invalidRelayAllow >= 0) {
    const error = invalidTurn >= 0
      ? "中转规则 " + (invalidTurn + 1) + "：" + (turnErrors.value[invalidTurn].target || turnErrors.value[invalidTurn].relays.find(Boolean))
      : "中继白名单 " + (invalidRelayAllow + 1) + "：" + (clientRelayAllowRuleErrors.value[invalidRelayAllow].src || clientRelayAllowRuleErrors.value[invalidRelayAllow].dest);
    if (invalidTurn >= 0) {
      editMode.value = "form";
      sectionExpanded.value.connect = true;
    } else if (editMode.value === "form") {
      sectionExpanded.value.connect = true;
    }
    ui.toast.error(error);
    nextTick(() => {
      const field = connectPanel.value?.querySelector('[aria-invalid="true"]');
      field?.scrollIntoView({ block: "center" });
      field?.focus({ preventScroll: true });
    });
    return false;
  }
  const invalidRule = errors.value.findIndex((e) => e.gateway || e.sources.some(Boolean));
  const invalidIface = ifaceErrors.value.findIndex(Boolean);
  const invalidCustomDefault = (formData.value.input || []).some((item) => isDefaultInputEntry(item));
  const error = invalidRule >= 0
    ? "规则 " + (invalidRule + 1) + "：" + (errors.value[invalidRule].sources.find(Boolean) || errors.value[invalidRule].gateway)
    : invalidIface >= 0
      ? ifaceErrors.value[invalidIface]
      : defaultError.value
        || targetDirectErrors.value.find(Boolean)
        || (invalidCustomDefault ? "默认出口 (0.0.0.0/0) 请在「默认策略 → 默认出口网关」中设置，无需写入自定义入栈网段" : "");
  if (error) {
    editMode.value = "form";
    sectionExpanded.value.network = true;
    ui.toast.error(error);
    nextTick(() => {
      if (invalidIface >= 0 && advanced.value) advanced.value.open = true;
      if (defaultError.value && fallbackSettings.value) fallbackSettings.value.open = true;
      const field = networkPanel.value?.querySelector('[aria-invalid="true"]');
      field?.scrollIntoView({ block: "center" });
      field?.focus({ preventScroll: true });
    });
    return false;
  }
  formData.value.turn = turnRows.value.map(formatTurnRule);
  formData.value.client_relay_allow = clientRelayAllowRows.value.map(formatClientRelayAllowRule);
  formData.value.lan_policies = policyRows.value.map(formatPolicy);
  return true;
}

// 打开编辑器时重置折叠状态；已有数据的分区自动展开，避免配置被藏起来
const resetSections = (data) => {
  if (!Array.isArray(data.lan_policies)) data.lan_policies = [];
  if (!Array.isArray(data.input)) data.input = [];
  let extractedExit = "";
  const customInputs = [];
  for (const item of data.input) {
    if (isDefaultInputEntry(item)) {
      const entry = String(item || "");
      const separator = entry.indexOf(",");
      if (!extractedExit && separator >= 0) {
        extractedExit = entry.slice(separator + 1).trim();
      }
    } else {
      customInputs.push(item);
    }
  }
  defaultExitIp.value = extractedExit;
  data.input = customInputs;
  sectionExpanded.value = { ...DEFAULT_SECTIONS };
  if (!Array.isArray(data.turn)) data.turn = [];
  if (!Array.isArray(data.client_relay_allow)) data.client_relay_allow = [];
  turnRows.value = data.turn.map(parseTurnRule);
  clientRelayAllowRows.value = data.client_relay_allow.map(parseClientRelayAllowRule);
  policyRows.value = data.lan_policies.map(parsePolicy);
  submitted.value = false;
  if (data.lan_policies.length) sectionExpanded.value.network = true;
  // 隧道 DNS：至少保留一行可编辑地址（列表为空时补一行空地址）
  if (!Array.isArray(data.dns)) data.dns = [];
  if (data.dns.length === 0) data.dns = [""];
  if (!Array.isArray(data.domestic_dns) || data.domestic_dns.length === 0) {
    data.domestic_dns = [...DEFAULT_DOMESTIC_DNS];
  }
  if (!Array.isArray(data.overseas_dns) || data.overseas_dns.length === 0) {
    data.overseas_dns = [...DEFAULT_OVERSEAS_DNS];
  }
  if (!Array.isArray(data.lan_proxy_ifaces)) data.lan_proxy_ifaces = [];
  if (!Array.isArray(data.direct_domains)) data.direct_domains = [];
  if (!Array.isArray(data.overseas_domains)) data.overseas_domains = [];
  if (
    data.input.length ||
    data.direct_route.length ||
    data.lan_proxy_ifaces.length ||
    data.geoip_url ||
    data.output.length ||
    data.subnet_mapping.length ||
    data.auto_sync_subnet ||
    data.no_nat
  ) {
    sectionExpanded.value.subnet = true;
  }
  if (data.port_mapping.length || data.allow_mapping || data.allow_reverse_proxy) {
    sectionExpanded.value.portmap = true;
  }
  if (data.udp_stun.length || data.tcp_stun.length) {
    sectionExpanded.value.stun = true;
  }
};

// 文件或弹窗状态改变时开启新会话，旧请求不能写入新会话。
watch(
  [() => props.show, () => props.fileName],
  async ([show, fileName], _, onCleanup) => {
    if (!show) return;
    const session = { fileName };
    editorSession.value = session;
    lanOptions.value = { interfaces: [], devices: [] };
    getLanOptions().then((options) => {
      if (isCurrentSession(session) && Array.isArray(options?.interfaces) && Array.isArray(options?.devices))
        lanOptions.value = options;
    }).catch(() => {}); // Discovery is optional on older or non-Linux hosts.
    editorReady.value = false;
    saving.value = false;
    onCleanup(() => { editorSession.value = null; });

    editMode.value = "form";
    editorContent.value = "";
    sourceToml.value = "";
    peerList.value = [];
    runningIp.value = "";
    isInstanceRunning.value = false;
    defaultExitIp.value = "";
    formData.value = emptyFormData();
    resetSections(formData.value);
    subscriptionPreview.value = null;
    subscriptionTesting.value = false;

    if (fileName) {
      // Peers are optional. A stopped instance must still be editable.
      getInstanceInfo(fileName).then(async (info) => {
        if (!isCurrentSession(session)) return;
        isInstanceRunning.value = info?.status === "running";
        if (info?.ip && info.prefix_len != null) runningIp.value = info.ip + "/" + info.prefix_len;
        const list = await getPeers(fileName);
        if (isCurrentSession(session) && Array.isArray(list)) peerList.value = list;
      }).catch(() => {});
      let data;
      try {
        data = await getConfig(fileName);
      } catch (error) {
        if (isCurrentSession(session)) {
          ui.toast.error("获取配置失败: " + error.message);
          emit("close");
        }
        return;
      }
      if (!isCurrentSession(session)) return;
      editorContent.value = data;
      sourceToml.value = data;
      try {
        formData.value = parseTomlToForm(data);
        resetSections(formData.value);
      } catch (error) {
        // Invalid or unsupported input can still be corrected in the raw editor.
        editMode.value = "toml";
        ui.toast.error("配置无法用表单打开: " + error.message);
      }
    } else {
      editorContent.value = NEW_CONFIG_TEMPLATE;
    }
    editorReady.value = true;
  },
  { immediate: true },
);

// 表单和订阅页签共用同一份结构化配置。从 TOML 模式切回时先解析，
// 避免订阅页签修改的是旧数据。
const switchToStructuredMode = (mode) => {
  if (!canEdit.value) return;
  if (editMode.value === "toml") {
    try {
      formData.value = parseTomlToForm(editorContent.value);
      sourceToml.value = editorContent.value;
      resetSections(formData.value);
      editMode.value = mode;
    } catch (e) {
      ui.toast.error("配置解析失败: " + e.message);
    }
  } else {
    editMode.value = mode;
  }
};

const switchToFormMode = () => switchToStructuredMode("form");
const switchToSubscriptionMode = () => switchToStructuredMode("subscription");

const buildTomlPayload = () => {
  const trimmedExit = String(defaultExitIp.value || "").trim();
  const customInputs = (formData.value.input || []).filter((item) => !isDefaultInputEntry(item));
  return {
    ...formData.value,
    input: trimmedExit ? [`0.0.0.0/0,${trimmedExit}`, ...customInputs] : customInputs,
  };
};

const switchToTomlMode = () => {
  if (!canEdit.value || editMode.value === "toml") return;
  try {
    if (!preparePolicies()) return;
    const merged = formToToml(buildTomlPayload(), sourceToml.value);
    editorContent.value = merged || (!editorFileName.value ? NEW_CONFIG_TEMPLATE : "");
    editMode.value = "toml";
  } catch (error) {
    ui.toast.error("配置转换失败: " + error.message);
  }
};

watch(
  () => formData.value.subscription,
  (value, previous) => {
    if (value !== previous) subscriptionPreview.value = null;
  },
);

const testSubscription = async () => {
  if (!canEdit.value || subscriptionTesting.value) return;
  const session = editorSession.value;
  const subscription = formData.value.subscription.trim();
  if (!subscription) {
    ui.toast.error("请先填写订阅链接");
    return;
  }
  subscriptionTesting.value = true;
  subscriptionPreview.value = null;
  try {
    const preview = await previewSubscription(subscription);
    if (!isCurrentSession(session) || formData.value.subscription.trim() !== subscription) return;
    subscriptionPreview.value = preview;
    ui.toast.success("订阅链接测试成功");
  } catch (error) {
    if (isCurrentSession(session) && formData.value.subscription.trim() === subscription) {
      ui.toast.error("订阅链接测试失败: " + error.message);
    }
  } finally {
    if (isCurrentSession(session)) subscriptionTesting.value = false;
  }
};

const handleSave = async (andReload = false) => {
  const shouldReload = andReload === true && Boolean(editorFileName.value) && isInstanceRunning.value;
  if (!canEdit.value || saving.value) return;
  const session = editorSession.value;
  try {
    // 表单模式先转换为TOML
    let configContent = editorContent.value;
    if (editMode.value !== "toml") {
      // 验证必填项
      const hasSubscription = Boolean(formData.value.subscription.trim());
      if (!hasSubscription && !formData.value.network_code.trim()) {
        ui.toast.error("请填写网络编号");
        return;
      }
      const servers = formData.value.server.filter((s) => s.trim());
      if (!hasSubscription && servers.length === 0 && !formData.value.ip.trim()) {
        ui.toast.error("未配置服务器时必须填写虚拟 IP/CIDR");
        return;
      }
      if (!hasSubscription && servers.length > 1 && !formData.value.ip.trim()) {
        ui.toast.error("配置多个服务器时必须填写虚拟 IP");
        return;
      }
      // 与后端一致：保存的非空 DNS 地址都必须是严格 IPv4。
      const checkIpv4List = (list, label) => {
        const bad = (list || [])
          .map((s) => (s || "").trim())
          .filter((s) => s && !isValidIpv4(s));
        if (bad.length > 0) {
          ui.toast.error(`${label}地址无效（需为 IPv4）：` + bad.join(", "));
          return false;
        }
        return true;
      };
      if (
        !checkIpv4List(formData.value.dns, "DNS ") ||
        !checkIpv4List(formData.value.domestic_dns, "国内 DNS ") ||
        !checkIpv4List(formData.value.overseas_dns, "海外 DNS ")
      ) {
        return;
      }
      if (!preparePolicies()) return;
      configContent = formToToml(buildTomlPayload(), sourceToml.value);
    }

    saving.value = true;
    await saveConfig(session.fileName || null, configContent);
    if (shouldReload) {
      try {
        const report = await reloadVntApi(session.fileName);
        if (isCurrentSession(session)) {
          ui.toast.success(report?.message || "配置已保存并重载");
          emit("close");
        }
      } catch (reloadErr) {
        if (isCurrentSession(session)) {
          ui.toast.error("配置已保存，但重载失败: " + reloadErr.message);
        }
      }
      emit("saved");
      return;
    }
    if (isCurrentSession(session)) {
      ui.toast.success("配置已保存");
      emit("close");
    }
    emit("saved");
  } catch (e) {
    if (isCurrentSession(session)) ui.toast.error("保存失败: " + e.message);
  } finally {
    if (isCurrentSession(session)) saving.value = false;
  }
};

// 表单分组内的小型重复控件
const checkboxClass =
  "h-4 w-4 rounded border-[var(--n-border)] bg-[var(--n-surface)] accent-[var(--n-frost)]";
const toggleLabelClass =
  "flex cursor-pointer items-center justify-between gap-2 rounded-[5px] border border-[var(--n-border)] bg-[var(--n-list)] px-3 py-2 transition-colors hover:bg-[var(--n-surface-2)]";
const removeBtnClass =
  "shrink-0 rounded-[5px] border border-[var(--n-rose-border)] bg-[var(--n-rose-bg)] px-2.5 py-1.5 text-xs text-nord-rose transition-colors hover:bg-[var(--n-rose)] hover:text-white";
const addBtnClass =
  "flex w-full items-center justify-center gap-1 rounded-[5px] border border-[var(--n-border)] bg-[var(--n-list)] px-3 py-1.5 text-xs text-[var(--n-sub)] transition-colors hover:border-[var(--n-frost-border)] hover:text-[var(--n-ink)]";

// DNS 输入框引用，用于新增行后自动聚焦
const dnsInputRefs = ref([]);
const setDnsInputRef = (el, index) => {
  if (el) dnsInputRefs.value[index] = el;
};
const addDns = () => {
  if (!Array.isArray(formData.value.dns)) formData.value.dns = [];
  formData.value.dns_explicit = true;
  formData.value.dns.push("");
  nextTick(() => {
    const el = dnsInputRefs.value[formData.value.dns.length - 1];
    if (el && el.focus) el.focus();
  });
};
const removeDns = (index) => {
  formData.value.dns_explicit = true;
  if (formData.value.dns.length <= 1) {
    formData.value.dns = [""];
  } else {
    formData.value.dns.splice(index, 1);
  }
};
const addDomesticDns = () => {
  if (!Array.isArray(formData.value.domestic_dns)) formData.value.domestic_dns = [];
  formData.value.domestic_dns_explicit = true;
  formData.value.domestic_dns.push("");
};
const removeDomesticDns = (index) => {
  formData.value.domestic_dns_explicit = true;
  formData.value.domestic_dns.splice(index, 1);
};
const fillDefaultDomesticDns = () => {
  formData.value.domestic_dns_explicit = true;
  formData.value.domestic_dns = [...DEFAULT_DOMESTIC_DNS];
};
const addOverseasDns = () => {
  if (!Array.isArray(formData.value.overseas_dns)) formData.value.overseas_dns = [];
  formData.value.overseas_dns_explicit = true;
  formData.value.overseas_dns.push("");
};
const removeOverseasDns = (index) => {
  formData.value.overseas_dns_explicit = true;
  formData.value.overseas_dns.splice(index, 1);
};
const fillDefaultOverseasDns = () => {
  formData.value.overseas_dns_explicit = true;
  formData.value.overseas_dns = [...DEFAULT_OVERSEAS_DNS];
};
const addLanProxyIface = () => {
  if (!Array.isArray(formData.value.lan_proxy_ifaces)) formData.value.lan_proxy_ifaces = [];
  formData.value.lan_proxy_ifaces.push("");
};
const removeLanProxyIface = (index) => {
  formData.value.lan_proxy_ifaces.splice(index, 1);
};
const addDirectDomain = () => {
  if (!Array.isArray(formData.value.direct_domains)) formData.value.direct_domains = [];
  formData.value.direct_domains.push("");
};
const removeDirectDomain = (index) => {
  formData.value.direct_domains.splice(index, 1);
};
const addOverseasDomain = () => {
  if (!Array.isArray(formData.value.overseas_domains)) formData.value.overseas_domains = [];
  formData.value.overseas_domains.push("");
};
const removeOverseasDomain = (index) => {
  formData.value.overseas_domains.splice(index, 1);
};

// 判断是否为 0.0.0.0/0 默认出口规则（由「默认出口网关」独立管理，不展示在自定义入栈网段中）
const isDefaultInputEntry = (item) => {
  const [cidr] = String(item || "").split(",").map((s) => s.trim());
  return cidr === "0.0.0.0/0";
};

// geoip:cn 快捷开关：在 direct_route 中增删 "geoip:cn"
const geoipCnEnabled = computed({
  get: () =>
    (formData.value.direct_route || []).some(
      (item) => String(item || "").trim().toLowerCase() === "geoip:cn",
    ),
  set: (checked) => {
    const list = Array.isArray(formData.value.direct_route)
      ? formData.value.direct_route.filter(
          (item) => String(item || "").trim().toLowerCase() !== "geoip:cn",
        )
      : [];
    if (checked) list.unshift("geoip:cn");
    formData.value.direct_route = list;
  },
});
const sectionTitleClass = "flex items-center text-sm font-semibold text-[var(--n-ink)]";
const sectionChevronClass = (expanded) =>
  `h-4 w-4 shrink-0 text-[var(--n-dim)] transition-transform duration-200 ${expanded ? "rotate-180" : ""}`;
</script>

<template>
  <AppModal
    :show="show"
    :mask-closable="false"
    panel-class="w-full max-w-[96vw] h-[90dvh]"
    @close="emit('close')"
  >
    <template #header>
      <h3 class="text-sm font-semibold text-[var(--n-ink)]">
        {{ editorFileName ? "编辑配置" : "新建配置" }}
      </h3>
      <div class="flex items-center gap-3">
        <!-- 模式切换按钮 -->
        <div class="nord-seg">
          <button
            :disabled="!canEdit"
            @click="switchToFormMode"
            :class="editMode === 'form' ? 'is-active' : ''"
            class="nord-seg-btn flex items-center gap-1"
          >
            <svg class="h-3.5 w-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                stroke-width="2"
                d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
              />
            </svg>
            表单
          </button>
          <button
            :disabled="!canEdit"
            @click="switchToSubscriptionMode"
            :class="editMode === 'subscription' ? 'is-active' : ''"
            class="nord-seg-btn flex items-center gap-1"
          >
            <svg class="h-3.5 w-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                stroke-width="2"
                d="M13.828 10.172a4 4 0 010 5.656l-2 2a4 4 0 01-5.656-5.656l1.1-1.1m3.9 2.756a4 4 0 010-5.656l2-2a4 4 0 015.656 5.656l-1.1 1.1"
              />
            </svg>
            订阅
          </button>
          <button
            :disabled="!canEdit"
            @click="switchToTomlMode"
            :class="editMode === 'toml' ? 'is-active' : ''"
            class="nord-seg-btn flex items-center gap-1"
          >
            <svg class="h-3.5 w-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                stroke-width="2"
                d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4"
              />
            </svg>
            TOML
          </button>
        </div>
        <div class="hidden font-mono text-xs text-[var(--n-dim)] md:block" v-if="editorFileName">
          {{ editorFileName }}
        </div>
      </div>
    </template>

    <template #body>
      <div v-if="!canEdit" class="p-6 text-slate-500" role="status">正在加载配置…</div>
      <!-- 表单模式 -->
      <div v-if="canEdit" v-show="editMode === 'form'" class="h-full overflow-y-auto scrollbar-hide bg-[var(--n-bg)] p-4 sm:p-6">
        <div class="w-full space-y-3">
          <!-- 基础配置 -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('basic')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z" />
                </svg>
                基础配置
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.basic)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div v-show="sectionExpanded.basic" class="mt-4">
              <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    配置名称 <ConfigHelp :help="configHelp.config_name" />
                  </label>
                  <input v-model="formData.config_name" type="text" placeholder="例如: 我的VPN配置" class="input" />
                </div>
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    网络编号 <span class="text-nord-rose">*</span> <ConfigHelp :help="configHelp.network_code" />
                  </label>
                  <input v-model="formData.network_code" type="text" placeholder="例如: my_network" required class="input" />
                </div>
              </div>
              <div class="mt-4">
                <label class="mb-2 flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                  服务器地址
                  <ConfigHelp :help="configHelp.server" />
                  <span class="text-xs text-slate-500 ml-2">默认 tcp://；支持 quic://、wss://、ws://（默认 speedtest.cn/speed/doAnalsLoad.do）、dynamic://（DNS TXT 或 HTTP(S)）</span>
                </label>
                <div class="space-y-2">
                  <div v-for="(server, idx) in formData.server" :key="idx" class="flex gap-2">
                    <input v-model="formData.server[idx]" type="text" placeholder="例如: quic://1.2.3.4:29872" class="input flex-1" />
                    <button @click="formData.server.splice(idx, 1)" :class="removeBtnClass">
                      <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path
                          stroke-linecap="round"
                          stroke-linejoin="round"
                          stroke-width="2"
                          d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"
                        />
                      </svg>
                    </button>
                  </div>
                  <button
                    @click="formData.server.push('')"
                    :class="addBtnClass"
                  >
                    <svg class="w-4 h-4 mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4v16m8-8H4" />
                    </svg>
                    添加服务器
                  </button>
                </div>
              </div>
              <div class="mt-4">
                <label class="mb-2 flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                  可直连节点地址 <ConfigHelp :help="configHelp.peer_address" />
                  <span class="text-xs text-slate-500 ml-2">支持 ip:端口、tcp://、udp://、dynamic://</span>
                </label>
                <div class="space-y-2">
                  <div v-for="(peerAddress, idx) in formData.peer_address" :key="idx" class="flex gap-2">
                    <input
                      v-model="formData.peer_address[idx]"
                      type="text"
                      placeholder="例如: 192.168.1.10:29873"
                      class="input flex-1"
                    />
                    <button @click="formData.peer_address.splice(idx, 1)" :class="removeBtnClass">
                      <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path
                          stroke-linecap="round"
                          stroke-linejoin="round"
                          stroke-width="2"
                          d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"
                        />
                      </svg>
                    </button>
                  </div>
                  <button @click="formData.peer_address.push('')" :class="addBtnClass">
                    <svg class="w-4 h-4 mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4v16m8-8H4" />
                    </svg>
                    添加可直连节点
                  </button>
                </div>
                <p class="mt-2 text-xs text-slate-400">不带协议时会同时尝试 TCP 和 UDP；dynamic:// 支持 DNS TXT 或 HTTP(S) 地址列表；端口填写对端的隧道端口。</p>
              </div>
              <div class="mt-4">
                <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                  自定义虚拟IP
                  <ConfigHelp :help="configHelp.ip" />
                </label>
                <input v-model="formData.ip" type="text" placeholder="例如: 10.26.0.2/24" class="input" />
              </div>
            </div>
          </div>

          <!-- 连接与打洞 -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('connect')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M13.19 8.688a4.5 4.5 0 011.242 7.244l-4.5 4.5a4.5 4.5 0 01-6.364-6.364l1.757-1.757m13.35-.622l1.757-1.757a4.5 4.5 0 00-6.364-6.364l-4.5 4.5a4.5 4.5 0 001.242 7.244"
                  />
                </svg>
                连接与打洞
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.connect)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div ref="connectPanel" v-show="sectionExpanded.connect" class="mt-4">
              <TurnRuleEditor
                v-model="turnRows"
                :nodes="nodes"
                :errors="turnErrors"
                :submitted="submitted"
              />
              <P2pPathOptions
                v-model:transports="formData.p2p_transports"
                v-model:modes="formData.p2p_connection_modes"
              />
              <div class="mt-4">
                <label class="mb-2 flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                  打洞方式规则
                  <ConfigHelp :help="configHelp.punch_model" />
                  <span class="text-xs text-slate-500 ml-2">目标IP或CIDR,一种或多种模式</span>
                </label>
                <div class="space-y-2">
                  <div v-for="(rule, idx) in formData.punch_model" :key="idx" class="flex gap-2">
                    <input
                      v-model="formData.punch_model[idx]"
                      type="text"
                      placeholder="例如: 10.26.1.0/24,IPv4Tcp,IPv4Udp"
                      class="input flex-1"
                    />
                    <button @click="formData.punch_model.splice(idx, 1)" :class="removeBtnClass">
                      <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path
                          stroke-linecap="round"
                          stroke-linejoin="round"
                          stroke-width="2"
                          d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"
                        />
                      </svg>
                    </button>
                  </div>
                  <button @click="formData.punch_model.push('')" :class="addBtnClass">
                    <svg class="w-4 h-4 mr-1" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4v16m8-8H4" />
                    </svg>
                    添加打洞规则
                  </button>
                </div>
                <p class="mt-2 text-xs text-slate-400">可选 IPv4Tcp、IPv4Udp、IPv6Tcp、IPv6Udp；双方实际使用允许集合的交集。</p>
              </div>
              <div class="mt-4 grid grid-cols-1 md:grid-cols-2 gap-4 items-start">
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    隧道监听地址 <ConfigHelp :help="configHelp.tunnel_addr" />
                  </label>
                  <div v-for="(item, idx) in formData.tunnel_addr" :key="idx" class="mb-2 flex gap-2">
                    <input v-model="formData.tunnel_addr[idx]" type="text" placeholder="例如: 192.168.1.10:29873" class="input flex-1" />
                    <button @click="formData.tunnel_addr.splice(idx, 1)" :class="removeBtnClass">
                      删除
                    </button>
                  </div>
                  <button v-if="formData.tunnel_addr.length < 2" @click="formData.tunnel_addr.push('')" :class="addBtnClass">
                    添加监听地址
                  </button>
                  <p class="mt-1.5 text-xs text-slate-400">最多各一个 IPv4/IPv6 地址；双地址端口必须相同</p>
                </div>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      关闭P2P打洞 <ConfigHelp :help="configHelp.no_punch" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">关闭自动打洞；显式节点地址仍可直连</div>
                  </div>
                  <input v-model="formData.no_punch" type="checkbox" :class="checkboxClass" />
                </label>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      允许作为客户端中继 <ConfigHelp :help="configHelp.allow_client_relay" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">允许其他 VNT 设备经本机转发流量</div>
                  </div>
                  <input v-model="formData.allow_client_relay" type="checkbox" :class="checkboxClass" />
                </label>
              </div>
              <div v-if="formData.allow_client_relay" class="mt-3">
                <ClientRelayAllowEditor
                  v-model="clientRelayAllowRows"
                  :nodes="nodes"
                  :errors="clientRelayAllowRuleErrors"
                  :submitted="submitted"
                />
              </div>
            </div>
          </div>

          <!-- 网络设置 -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('network')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9"
                  />
                </svg>
                网络设置
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.network)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div ref="networkPanel" v-show="sectionExpanded.network" class="mt-4">
              <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    MTU <ConfigHelp :help="configHelp.mtu" />
                  </label>
                  <input v-model.number="formData.mtu" type="number" placeholder="1380" class="input" />
                </div>
                <div class="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-700 dark:bg-slate-800/50">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      虚拟网卡模式 <ConfigHelp :help="configHelp.device_mode" />
                    </div>
                    <div class="mt-0.5 text-xs text-slate-400">
                      <template v-if="formData.device_mode === 'no'">使用端口转发，无需管理员权限</template>
                      <template v-else-if="formData.device_mode === 'tap'">
                        构建虚拟以太网<template v-if="isWindows"
                          >；需要安装tap-windows驱动，建议指定<span class="font-medium text-slate-500 dark:text-slate-300">虚拟网卡名</span></template
                        >
                      </template>
                      <template v-else>构建虚拟IP网络</template>
                    </div>
                  </div>
                  <AppSelect v-model="formData.device_mode" :options="deviceModeOptions" class="mt-2" aria-label="虚拟网卡模式" @update:model-value="formData.device_mode_explicit = true" />
                </div>
              </div>

              <div class="mt-5 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                <LanPolicyEditor :devices="lanOptions.devices" v-model="policyRows" :nodes="nodes" :errors="errors" :submitted="submitted" />
                <details ref="fallbackSettings" class="mt-4 border-t border-slate-200 pt-3 dark:border-slate-700" :open="!!defaultError">
                  <summary class="cursor-pointer text-xs font-semibold">
                    高级设置 · 默认出口与 DNS
                    <span class="ml-1 font-normal text-slate-500">{{ routePolicyOptions.find((option) => option.value === formData.route_policy)?.label }}</span>
                  </summary>
                  <p class="my-3 text-xs text-slate-500 dark:text-slate-400">默认出口用于未匹配设备规则的流量，也影响网关本机的默认出口和 DNS。</p>
                <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div class="flex items-center gap-2">
                    <svg class="h-4 w-4 text-nord-frost" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 12a9 9 0 11-18 0 9 9 0 0118 0zM3.6 9h16.8M3.6 15h16.8M12 3a15 15 0 010 18 15 15 0 010-18z" />
                    </svg>
                    <span class="text-sm font-semibold text-slate-900 dark:text-white">默认策略</span>
                    <ConfigHelp :help="configHelp.route_policy" />
                  </div>
                </div>

                <!-- 策略模式按钮组 -->
                <div class="grid grid-cols-2 gap-2 md:grid-cols-5">
                  <button
                    v-for="opt in routePolicyOptions"
                    :key="opt.value"
                    type="button"
                    @click="formData.route_policy = opt.value"
                    :class="
                      formData.route_policy === opt.value
                        ? 'border-[var(--n-frost-border)] bg-[var(--n-frost-bg)] text-nord-frost'
                        : 'border-[var(--n-border)] bg-[var(--n-list)] text-[var(--n-sub)] hover:bg-[var(--n-surface-2)]'
                    "
                    class="rounded-lg border px-3 py-2 text-left text-xs font-medium transition-colors"
                  >
                    {{ opt.label }}
                  </button>
                </div>

                <p class="mt-2 text-xs text-slate-400">
                  <template v-if="formData.route_policy === 'direct'">
                    默认使用本地出口，保留 VNT 虚拟网、远端子网路由及本地 DNS 监听（默认走国内直连 DNS）。
                  </template>
                  <template v-else-if="formData.route_policy === 'smart'">
                    中国大陆流量 (<code class="rounded bg-slate-100 px-1 font-mono dark:bg-slate-800">geoip:cn</code>) 自动走本地直连，其余走远端；内置三段式分流 DNS（带 TTL 缓存，海外自动屏蔽 IPv6 AAAA）。
                  </template>
                  <template v-else-if="formData.route_policy === 'full'">
                    所有公网 IPv4 流量走远端隧道，DNS 全走海外上游并自动屏蔽 IPv6 (AAAA) 防止绕路。
                  </template>
                  <template v-else-if="formData.route_policy === 'lan'">
                    仅保留虚拟网与内网子网路由，不接管默认出口和系统 DNS，同时保持本地 DNS 监听（走国内直连 DNS）。
                  </template>
                  <template v-else>
                    未指定策略模式，沿用下方 <code class="rounded bg-slate-100 px-1 font-mono dark:bg-slate-800">dns</code> 与 <code class="rounded bg-slate-100 px-1 font-mono dark:bg-slate-800">direct_route</code> 配置。
                  </template>
                </p>

                <!-- 默认出口网关（独立于下方自定义入栈网段展示） -->
                <div
                  v-if="formData.route_policy === 'smart' || formData.route_policy === 'full' || defaultError"
                  class="mt-3 rounded-[5px] border border-[var(--n-frost-border)] bg-[var(--n-frost-bg)] p-3"
                >
                  <div class="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label class="flex items-center text-xs font-semibold text-slate-700 dark:text-slate-200">
                      默认出口网关（远端 VNT 节点 IP）
                    </label>
                    <span class="text-[11px] text-slate-400">独立管理，不会出现在自定义路由表</span>
                  </div>
                  <GatewayPicker v-model="defaultExitIp" :nodes="nodes" :error="defaultError" optional />
                  <p v-if="defaultExitIp && !defaultError" class="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                    已绑定默认出口网关 <code class="rounded bg-white px-1 font-mono dark:bg-slate-800">{{ defaultExitIp }}</code>（请确保远端节点配置了 <code class="rounded bg-white px-1 font-mono dark:bg-slate-800">output = ["0.0.0.0/0"]</code>）。
                  </p>
                  <p v-else-if="formData.auto_sync_subnet" class="mt-1.5 text-[11px] text-emerald-600 dark:text-emerald-400">
                    已开启「自动同步子网」，将自动使用远端节点上报的 0.0.0.0/0 出口；也可在此手动指定固定出口。
                  </p>
                  <p v-else class="mt-1.5 text-[11px] text-amber-600 dark:text-amber-400">
                    尚未指定远端出口节点：请选择上方远端节点，或在下方「子网路由」开启「自动同步子网」，否则不会接管公网出口。
                  </p>
                </div>

                <!-- 国内 DNS & 海外 DNS 配置（所有模式均展示并默认预填，支持修改保存） -->
                <div class="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                  <!-- 国内直连 DNS -->
                  <div class="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-700 dark:bg-slate-800/40">
                    <div class="mb-2 flex items-center justify-between gap-2">
                      <label class="flex items-center text-xs font-semibold text-slate-700 dark:text-slate-200">
                        国内直连 DNS <ConfigHelp :help="configHelp.domestic_dns" />
                      </label>
                      <button type="button" class="text-xs text-nord-frost hover:underline" @click="fillDefaultDomesticDns">
                        恢复默认
                      </button>
                    </div>
                    <p class="mb-2 text-[11px] text-slate-400">
                      默认：阿里 223.5.5.5 · 腾讯 119.29.29.29 · 114.114.114.114
                    </p>
                    <div class="space-y-1.5">
                      <div v-for="(entry, index) in formData.domestic_dns" :key="index" class="flex items-center gap-1.5">
                        <input
                          v-model="formData.domestic_dns[index]"
                          placeholder="例如：223.5.5.5"
                          class="input flex-1 font-mono text-xs"
                        />
                        <button type="button" :class="removeBtnClass" @click="removeDomesticDns(index)">✕</button>
                      </div>
                    </div>
                    <button type="button" :class="addBtnClass" class="mt-2 text-xs" @click="addDomesticDns">
                      ＋ 添加国内 DNS
                    </button>
                  </div>

                  <!-- 海外隧道 DNS -->
                  <div class="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-700 dark:bg-slate-800/40">
                    <div class="mb-2 flex items-center justify-between gap-2">
                      <label class="flex items-center text-xs font-semibold text-slate-700 dark:text-slate-200">
                        海外隧道 DNS <ConfigHelp :help="configHelp.overseas_dns" />
                      </label>
                      <button type="button" class="text-xs text-nord-frost hover:underline" @click="fillDefaultOverseasDns">
                        恢复默认
                      </button>
                    </div>
                    <p class="mb-2 text-[11px] text-slate-400">
                      默认：Cloudflare 1.1.1.1 · Google 8.8.8.8 · OpenDNS 208.67.222.222
                    </p>
                    <div class="space-y-1.5">
                      <div v-for="(entry, index) in formData.overseas_dns" :key="index" class="flex items-center gap-1.5">
                        <input
                          v-model="formData.overseas_dns[index]"
                          placeholder="例如：1.1.1.1 或远端虚拟 IP"
                          class="input flex-1 font-mono text-xs"
                        />
                        <button type="button" :class="removeBtnClass" @click="removeOverseasDns(index)">✕</button>
                      </div>
                    </div>
                    <button type="button" :class="addBtnClass" class="mt-2 text-xs" @click="addOverseasDns">
                      ＋ 添加海外 DNS
                    </button>
                  </div>
                </div>

                <!-- 可选本地 DNS 监听地址（所有模式均保持监听） -->
                <div class="mt-3">
                  <div class="mb-1.5 flex items-center justify-between gap-2">
                    <label class="flex items-center text-xs font-medium text-slate-600 dark:text-slate-300">
                      本地 DNS 监听地址（可选） <ConfigHelp :help="configHelp.dns_listen" />
                    </label>
                    <button
                      type="button"
                      class="text-xs text-nord-frost hover:underline"
                      @click="formData.dns_listen = '0.0.0.0:53'"
                    >
                      接管 0.0.0.0:53
                    </button>
                  </div>
                  <input
                    v-model="formData.dns_listen"
                    placeholder="留空自动绑定虚拟网卡 IP:53（填 0.0.0.0:53 可直接接管 53 端口，Linux/OpenWrt 自动处理 dnsmasq/systemd-resolved 冲突）"
                    class="input font-mono text-xs"
                  />
                </div>

                <!-- 自定义直连 / 海外域名规则（优先级高于 GeoSite） -->
                <div v-if="formData.route_policy === 'smart'" class="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                  <div class="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-700 dark:bg-slate-800/40">
                    <label class="mb-1.5 flex items-center text-xs font-semibold text-slate-700 dark:text-slate-200">
                      自定义直连域名（可选） <ConfigHelp :help="configHelp.direct_domains" />
                    </label>
                    <p class="mb-2 text-[11px] text-slate-400">
                      优先级高于 GeoSite，命中后强制走国内 DNS（如 cloud.tencent.com）
                    </p>
                    <div class="space-y-1.5">
                      <div v-for="(entry, index) in formData.direct_domains" :key="index" class="flex items-center gap-1.5">
                        <input
                          v-model="formData.direct_domains[index]"
                          placeholder="如 cloud.tencent.com 或 full:exact.cn"
                          class="input flex-1 font-mono text-xs"
                        />
                        <button type="button" :class="removeBtnClass" @click="removeDirectDomain(index)">✕</button>
                      </div>
                    </div>
                    <button type="button" :class="addBtnClass" class="mt-2 text-xs" @click="addDirectDomain">
                      ＋ 添加直连域名
                    </button>
                  </div>

                  <div class="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-700 dark:bg-slate-800/40">
                    <label class="mb-1.5 flex items-center text-xs font-semibold text-slate-700 dark:text-slate-200">
                      自定义海外域名（可选） <ConfigHelp :help="configHelp.overseas_domains" />
                    </label>
                    <p class="mb-2 text-[11px] text-slate-400">
                      优先级高于 GeoSite，命中后强制走海外 DNS 且屏蔽 IPv6
                    </p>
                    <div class="space-y-1.5">
                      <div v-for="(entry, index) in formData.overseas_domains" :key="index" class="flex items-center gap-1.5">
                        <input
                          v-model="formData.overseas_domains[index]"
                          placeholder="如 example-overseas.org"
                          class="input flex-1 font-mono text-xs"
                        />
                        <button type="button" :class="removeBtnClass" @click="removeOverseasDomain(index)">✕</button>
                      </div>
                    </div>
                    <button type="button" :class="addBtnClass" class="mt-2 text-xs" @click="addOverseasDomain">
                      ＋ 添加海外域名
                    </button>
                  </div>
                </div>

                </details>
                <details ref="advanced" class="mt-4 border-t border-slate-200 pt-4 dark:border-slate-700" :open="formData.lan_proxy_ifaces.length > 0">
                  <summary class="cursor-pointer text-xs font-semibold">高级设置 · 入接口限制</summary>
                  <div class="mt-2">
                    <!-- 可选入接口白名单（macvlan 多网关） -->
                    <div class="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-700 dark:bg-slate-800/40">
                      <label class="mb-1.5 flex items-center text-xs font-semibold text-slate-700 dark:text-slate-200">
                        入接口白名单（可选） <ConfigHelp :help="configHelp.lan_proxy_ifaces" />
                      </label>
                      <p class="mb-2 text-[11px] text-slate-400">留空时允许所有入接口。填写后，仅指定接口的流量使用源地址策略和全局分流。</p>
                      <div class="space-y-1.5">
                        <div v-for="(entry, index) in formData.lan_proxy_ifaces" :key="index" class="flex items-center gap-1.5">
                          <div class="min-w-0 flex-1">
                            <input
                            :aria-invalid="!!ifaceErrors[index] && (submitted || !!entry)"
                            v-model.trim="formData.lan_proxy_ifaces[index]"
                            placeholder="如 vnt_lan"
                            class="input flex-1 font-mono text-xs"
                          />
                            <p v-if="ifaceErrors[index] && (submitted || entry)" role="alert" class="mt-1 text-xs text-nord-rose">{{ ifaceErrors[index] }}</p>
                          </div>
                          <button type="button" :class="removeBtnClass" @click="removeLanProxyIface(index)">✕</button>
                        </div>
                      </div>
                      <select v-if="lanOptions.interfaces.length" class="input mt-2 text-xs" aria-label="选择入接口"
                        @change="formData.lan_proxy_ifaces.push($event.target.value); $event.target.value = ''">
                        <option value="" disabled selected>选择入接口</option>
                        <option v-for="name in lanOptions.interfaces" :key="name" :disabled="formData.lan_proxy_ifaces.includes(name)">{{ name }}</option>
                      </select>
                      <button type="button" :class="addBtnClass" class="mt-2 text-xs" @click="addLanProxyIface">
                        ＋ 自定义接口
                      </button>
                    </div>
                  </div>
                </details>

                <!-- 传统网卡 DNS（未启用一键策略时显示，保持兼容） -->
                <div v-if="!formData.route_policy" class="mt-4 border-t border-slate-200 pt-3 dark:border-slate-700">
                  <div class="mb-2 flex items-center justify-between">
                    <label class="flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                      网卡隧道 DNS <ConfigHelp :help="configHelp.dns" />
                    </label>
                    <span class="text-xs text-slate-400">第一行主用，其余备用</span>
                  </div>
                  <div class="space-y-2">
                    <div v-for="(entry, index) in formData.dns" :key="index" class="flex items-center gap-2">
                      <span
                        class="shrink-0 rounded-md px-2 py-1 text-[11px] font-medium"
                        :class="index === 0
                          ? 'bg-[var(--n-frost-bg)] text-nord-frost'
                          : 'bg-[var(--n-surface-2)] text-[var(--n-sub)]'"
                      >{{ index === 0 ? '主' : '备' }}</span>
                      <input
                        v-model="formData.dns[index]"
                        placeholder="例如：10.26.0.3"
                        class="input flex-1"
                        @input="formData.dns_explicit = true"
                        :ref="(el) => setDnsInputRef(el, index)"
                      />
                      <button
                        type="button"
                        :class="removeBtnClass"
                        @click="removeDns(index)"
                      >✕</button>
                    </div>
                  </div>
                  <button type="button" :class="addBtnClass" class="mt-2" @click="addDns">
                    <span class="text-base leading-none">＋</span> 添加 DNS 服务器
                  </button>
                </div>
              </div>
            </div>
          </div>

          <!-- 传输优化 -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('transport')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z" />
                </svg>
                传输优化
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.transport)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div v-show="sectionExpanded.transport" class="mt-4">
              <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      QUIC传输优化 <ConfigHelp :help="configHelp.rtx" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">重传丢包</div>
                  </div>
                  <input v-model="formData.rtx" type="checkbox" :class="checkboxClass" />
                </label>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      FEC前向纠错 <ConfigHelp :help="configHelp.fec" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">损失部分带宽提升稳定性</div>
                  </div>
                  <input v-model="formData.fec" type="checkbox" :class="checkboxClass" />
                </label>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      LZ4压缩 <ConfigHelp :help="configHelp.compress" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">减少传输数据量</div>
                  </div>
                  <input v-model="formData.compress" type="checkbox" :class="checkboxClass" />
                </label>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      关闭IPv4广播和组播 <ConfigHelp :help="configHelp.no_broadcast" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">停止转发本机发出的 IPv4 广播和组播</div>
                  </div>
                  <input v-model="formData.no_broadcast" type="checkbox" :class="checkboxClass" />
                </label>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      允许 IKEv2 客户端 <ConfigHelp :help="configHelp.allow_ikev2" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">信任服务端注入并固定中继 IKEv2 流量</div>
                  </div>
                  <input v-model="formData.allow_ikev2" type="checkbox" :class="checkboxClass" />
                </label>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      允许 WireGuard 客户端 <ConfigHelp :help="configHelp.allow_wireguard" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">信任服务端注入并固定中继 WireGuard 流量</div>
                  </div>
                  <input v-model="formData.allow_wireguard" type="checkbox" :class="checkboxClass" />
                </label>
              </div>
            </div>
          </div>

          <!-- 安全配置 -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('security')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"
                  />
                </svg>
                安全配置
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.security)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div v-show="sectionExpanded.security" class="mt-4">
              <div class="space-y-4">
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                      组网加密密码 <ConfigHelp :help="configHelp.password" />
                    </label>
                    <input v-model="formData.password" type="password" placeholder="留空则不加密" class="input" />
                  </div>
                  <div>
                    <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                      服务端证书校验模式 <ConfigHelp :help="configHelp.cert_mode" />
                    </label>
                    <AppSelect v-model="formData.cert_mode" :options="certificateModeOptions" aria-label="服务端证书校验模式" />
                  </div>
                  <div>
                    <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                      WS 伪装域名 <ConfigHelp :help="configHelp.ws_host" />
                    </label>
                    <input v-model="formData.ws_host" type="text" placeholder="speedtest.cn" class="input font-mono" />
                  </div>
                </div>
                <div v-if="formData.cert_mode === 'finger'">
                  <label class="mb-2 flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    证书指纹
                    <ConfigHelp :help="configHelp.fingerprint" />
                    <span class="text-xs text-slate-500 ml-1">(服务端启动时日志会输出指纹)</span>
                  </label>
                  <input
                    v-model="formData.fingerprint"
                    type="text"
                    placeholder="例如: 3bdd8675606837cdf95d5e13445606315762315a78555f9da652940a25feaec1"
                    class="input font-mono text-sm"
                  />
                </div>
              </div>
            </div>
          </div>

          <!-- 子网路由（点对网） -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('subnet')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M9 20l-5.447-2.724A1 1 0 013 16.382V5.618a1 1 0 011.447-.894L9 7m0 13l6-3m-6 3V7m6 10l4.553 2.276A1 1 0 0021 18.382V7.618a1 1 0 01-.806-.98L15 9m0 0V7m0 2v6"
                  />
                </svg>
                子网路由（点对网）
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.subnet)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div v-show="sectionExpanded.subnet" class="mt-4">
              <div class="space-y-4">
                <div>
                  <label class="mb-2 flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    自定义入栈网段
                    <ConfigHelp :help="configHelp.input" />
                    <span class="text-xs text-slate-500 ml-1">格式: CIDR,目标IP（不含默认出口网关）</span>
                  </label>
                  <div class="space-y-2">
                    <div v-for="(item, idx) in formData.input" :key="idx" class="flex gap-2">
                      <input v-model="formData.input[idx]" type="text" placeholder="例如: 192.168.0.0/24,10.26.0.2" class="input flex-1" />
                      <button @click="formData.input.splice(idx, 1)" :class="removeBtnClass">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                        </svg>
                      </button>
                    </div>
                    <button
                      @click="formData.input.push('')"
                      :class="addBtnClass"
                    >
                      + 添加入栈网段
                    </button>
                  </div>
                </div>

                <!-- 直连分流与 GeoIP -->
                <div class="rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                  <div class="mb-3 flex items-center justify-between gap-2">
                    <span class="flex items-center text-sm font-semibold text-slate-900 dark:text-white">
                      目标网段直连
                      <ConfigHelp :help="configHelp.direct_route" />
                    </span>
                    <span class="text-xs text-slate-400">适用于 Global 和智能分流</span>
                  </div>
                  <label v-if="formData.route_policy !== 'full'" :class="toggleLabelClass" class="mb-3">
                    <div class="flex-1">
                      <div class="text-sm font-medium text-slate-800 dark:text-white">
                        启用 <code class="rounded bg-slate-200/70 px-1 font-mono text-xs dark:bg-slate-700">geoip:cn</code> 国内直连
                      </div>
                      <div class="mt-0.5 text-xs text-slate-400">
                        搭配 0.0.0.0/0 出口路由使用，中国大陆 IPv4 自动走默认网关出口（默认动态更新，失败回退预置库）
                      </div>
                    </div>
                    <input v-model="geoipCnEnabled" type="checkbox" :class="checkboxClass" />
                  </label>
                  <div class="space-y-2">
                    <label class="block text-xs font-medium text-slate-500 dark:text-slate-400">
                      目标 IPv4 地址或网段。已有的本地子网路由会优先使用。
                    </label>
                    <div v-for="(item, idx) in formData.direct_route" :key="idx" class="flex gap-2">
                      <input
                        v-model="formData.direct_route[idx]"
                        type="text"
                        placeholder="例如 192.168.80.0/24"
                        :aria-invalid="!!targetDirectErrors[idx]"
                        :title="targetDirectErrors[idx]"
                        class="input flex-1 font-mono"
                      />
                      <button @click="formData.direct_route.splice(idx, 1)" :class="removeBtnClass">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                        </svg>
                      </button>
                    </div>
                    <button @click="formData.direct_route.push('')" :class="addBtnClass">
                      + 添加直连规则
                    </button>
                  </div>
                  <div class="mt-4 grid grid-cols-1 gap-4 md:grid-cols-3">
                    <div class="md:col-span-2">
                      <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                        GeoIP 动态更新地址 <ConfigHelp :help="configHelp.geoip_url" />
                      </label>
                      <input
                        v-model="formData.geoip_url"
                        type="text"
                        placeholder="默认: https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt"
                        class="input font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                        自动更新间隔(小时) <ConfigHelp :help="configHelp.geoip_update_interval_hours" />
                      </label>
                      <input
                        v-model.number="formData.geoip_update_interval_hours"
                        type="number"
                        min="0"
                        placeholder="24"
                        class="input"
                      />
                    </div>
                  </div>
                </div>
                <div>
                  <label class="mb-2 flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    出栈网段
                    <ConfigHelp :help="configHelp.output" />
                    <span class="text-xs text-slate-500 ml-1">格式: CIDR (允许转发的网段)</span>
                  </label>
                  <div class="space-y-2">
                    <div v-for="(item, idx) in formData.output" :key="idx" class="flex gap-2">
                      <input v-model="formData.output[idx]" type="text" placeholder="例如: 0.0.0.0/0" class="input flex-1" />
                      <button @click="formData.output.splice(idx, 1)" :class="removeBtnClass">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                        </svg>
                      </button>
                    </div>
                    <button
                      @click="formData.output.push('')"
                      :class="addBtnClass"
                    >
                      + 添加出栈网段
                    </button>
                  </div>
                </div>
                <div>
                  <label class="mb-2 flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    出栈网段映射
                    <ConfigHelp :help="configHelp.subnet_mapping" />
                    <span class="text-xs text-slate-500 ml-1">格式: 映射CIDR,真实CIDR（真实网段需在 output 中允许）</span>
                  </label>
                  <div class="space-y-2">
                    <div v-for="(item, idx) in formData.subnet_mapping" :key="idx" class="flex gap-2">
                      <input v-model="formData.subnet_mapping[idx]" type="text" placeholder="例如: 192.168.2.2/32,192.168.1.3/32" class="input flex-1" />
                      <button @click="formData.subnet_mapping.splice(idx, 1)" :class="removeBtnClass">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                        </svg>
                      </button>
                    </div>
                    <button @click="formData.subnet_mapping.push('')" :class="addBtnClass">
                      + 添加出栈网段映射
                    </button>
                  </div>
                </div>
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <label :class="toggleLabelClass">
                    <div class="flex-1">
                      <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                        自动同步节点子网 <ConfigHelp :help="configHelp.auto_sync_subnet" />
                      </div>
                      <div class="text-xs text-slate-400 mt-0.5">自动应用其他在线节点的出口网段</div>
                    </div>
                    <input v-model="formData.auto_sync_subnet" type="checkbox" :class="checkboxClass" />
                  </label>
                  <label :class="toggleLabelClass">
                    <div class="flex-1">
                      <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                        关闭内置NAT <ConfigHelp :help="configHelp.no_nat" />
                      </div>
                      <div class="text-xs text-slate-400 mt-0.5">使用系统网卡转发</div>
                    </div>
                    <input v-model="formData.no_nat" type="checkbox" :class="checkboxClass" />
                  </label>
                </div>
              </div>
            </div>
          </div>

          <!-- 端口映射 -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('portmap')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"
                  />
                </svg>
                端口映射
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.portmap)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div v-show="sectionExpanded.portmap" class="mt-4">
              <div class="space-y-4">
                <div>
                  <label class="mb-2 flex flex-wrap items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    映射规则
                    <ConfigHelp :help="configHelp.port_mapping" />
                    <span class="text-xs text-slate-500 ml-1">格式: 协议://监听地址-虚拟IP-目标地址</span>
                  </label>
                  <div class="space-y-2">
                    <div v-for="(item, idx) in formData.port_mapping" :key="idx" class="flex gap-2">
                      <input
                        v-model="formData.port_mapping[idx]"
                        type="text"
                        placeholder="例如: tcp://0.0.0.0:81-10.0.0.2-10.0.0.2:80"
                        class="input flex-1 font-mono"
                      />
                      <button @click="formData.port_mapping.splice(idx, 1)" :class="removeBtnClass">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                        </svg>
                      </button>
                    </div>
                    <button
                      @click="formData.port_mapping.push('')"
                      :class="addBtnClass"
                    >
                      + 添加映射规则
                    </button>
                  </div>
                </div>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      允许作为映射出口 <ConfigHelp :help="configHelp.allow_mapping" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">允许其他设备使用本机作跳板来进行端口映射</div>
                  </div>
                  <input v-model="formData.allow_mapping" type="checkbox" :class="checkboxClass" />
                </label>
                <label :class="toggleLabelClass">
                  <div class="flex-1">
                    <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                      允许服务端反代 <ConfigHelp :help="configHelp.allow_reverse_proxy" />
                    </div>
                    <div class="text-xs text-slate-400 mt-0.5">允许接入的 VNT 服务端将流量转发到本机或内网服务</div>
                  </div>
                  <input v-model="formData.allow_reverse_proxy" type="checkbox" :class="checkboxClass" />
                </label>
              </div>
            </div>
          </div>

          <!-- 设备配置 -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('device')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M9.75 17L9 20l-1 1h8l-1-1-.75-3M3 13h18M5 17h14a2 2 0 002-2V5a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z"
                  />
                </svg>
                设备配置
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.device)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div v-show="sectionExpanded.device" class="mt-4">
              <div class="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    设备名称 <ConfigHelp :help="configHelp.device_name" />
                  </label>
                  <input v-model="formData.device_name" type="text" placeholder="默认为主机名" class="input" />
                </div>
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    设备ID <ConfigHelp :help="configHelp.device_id" />
                  </label>
                  <input v-model="formData.device_id" type="text" placeholder="自动生成" class="input" />
                </div>
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    虚拟网卡名 <ConfigHelp :help="configHelp.tun_name" />
                  </label>
                  <input v-model="formData.tun_name" type="text" placeholder="可选" class="input" />
                </div>
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    绑定出口网卡 <ConfigHelp :help="configHelp.outbound_interface" />
                  </label>
                  <input
                    v-model="formData.outbound_interface"
                    type="text"
                    placeholder="例如 Ethernet、Wi-Fi、eth0"
                    class="input"
                  />
                  <p class="mt-1.5 text-xs leading-5 text-slate-400">服务端通信、P2P 打洞及转发流量将使用此网卡</p>
                </div>
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    事件脚本 <ConfigHelp :help="configHelp.event_script" />
                  </label>
                  <input
                    v-model="formData.event_script"
                    type="text"
                    placeholder="外部脚本路径，留空不触发"
                    class="input"
                  />
                  <p class="mt-1.5 text-xs leading-5 text-slate-400">
                    网卡创建成功、掉线、重连成功、IP 变化时以命令行参数调用事件脚本（例如 C:\scripts\vnt-event.bat）
                  </p>
                </div>
              </div>
            </div>
          </div>

          <!-- STUN配置 (高级) -->
          <div class="card">
            <div
              class="flex w-full cursor-pointer select-none items-center justify-between"
              @click="toggleSection('stun')"
            >
              <h4 :class="sectionTitleClass">
                <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M3.055 11H5a2 2 0 012 2v1a2 2 0 002 2 2 2 0 012 2v2.945M8 3.935V5.5A2.5 2.5 0 0010.5 8h.5a2 2 0 012 2 2 2 0 104 0 2 2 0 012-2h1.064M15 20.488V18a2 2 0 012-2h3.064M21 12a9 9 0 11-18 0 9 9 0 0118 0z"
                  />
                </svg>
                STUN配置 (高级)
              </h4>
              <svg :class="sectionChevronClass(sectionExpanded.stun)" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <div v-show="sectionExpanded.stun" class="mt-4">
              <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    UDP STUN服务器 <ConfigHelp :help="configHelp.udp_stun" />
                  </label>
                  <div class="space-y-2">
                    <div v-for="(item, idx) in formData.udp_stun" :key="idx" class="flex gap-2">
                      <input v-model="formData.udp_stun[idx]" type="text" placeholder="例如: stun.l.google.com:19302" class="input flex-1" />
                      <button @click="formData.udp_stun.splice(idx, 1)" :class="removeBtnClass">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                        </svg>
                      </button>
                    </div>
                    <button
                      @click="formData.udp_stun.push('')"
                      :class="addBtnClass"
                    >
                      + 添加UDP STUN
                    </button>
                  </div>
                </div>
                <div>
                  <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                    TCP STUN服务器 <ConfigHelp :help="configHelp.tcp_stun" />
                  </label>
                  <div class="space-y-2">
                    <div v-for="(item, idx) in formData.tcp_stun" :key="idx" class="flex gap-2">
                      <input v-model="formData.tcp_stun[idx]" type="text" placeholder="例如: stun.nextcloud.com:443" class="input flex-1" />
                      <button @click="formData.tcp_stun.splice(idx, 1)" :class="removeBtnClass">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
                        </svg>
                      </button>
                    </div>
                    <button
                      @click="formData.tcp_stun.push('')"
                      :class="addBtnClass"
                    >
                      + 添加TCP STUN
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- 订阅配置 -->
      <div v-if="canEdit" v-show="editMode === 'subscription'" class="h-full overflow-y-auto scrollbar-hide bg-[var(--n-bg)] p-4 sm:p-6">
        <div class="w-full">
          <div class="card">
            <div class="mb-4 flex items-start gap-3">
              <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-[5px] border border-[var(--n-frost-border)] bg-[var(--n-frost-bg)] text-nord-frost">
                <svg class="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13.828 10.172a4 4 0 010 5.656l-2 2a4 4 0 01-5.656-5.656l1.1-1.1m3.9 2.756a4 4 0 010-5.656l2-2a4 4 0 015.656 5.656l-1.1 1.1" />
                </svg>
              </div>
              <div>
                <h4 class="font-bold text-slate-900 dark:text-white">订阅服务端配置</h4>
                <p class="mt-1 text-sm leading-6 text-slate-500 dark:text-slate-400">
                  填入 VNTS 提供的订阅链接。启动时获取完整配置；运行中仅实时应用虚拟 IP、网关、掩码和出口路由，其他字段在下次启动时生效。
                </p>
              </div>
            </div>

            <div class="mb-5">
              <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
                配置名称 <ConfigHelp :help="configHelp.config_name" />
              </label>
              <input v-model="formData.config_name" type="text" placeholder="例如: 我的VPN配置" class="input" />
            </div>

            <P2pPathOptions
              v-model:transports="formData.p2p_transports"
              v-model:modes="formData.p2p_connection_modes"
            />
            <div class="mb-5 space-y-3">
              <label :class="toggleLabelClass">
                <div class="flex-1">
                  <div class="flex items-center text-sm font-medium text-slate-800 dark:text-white">
                    允许作为客户端中继 <ConfigHelp :help="configHelp.allow_client_relay" />
                  </div>
                  <div class="text-xs text-slate-400 mt-0.5">允许其他 VNT 设备经本机转发流量</div>
                </div>
                <input v-model="formData.allow_client_relay" type="checkbox" :class="checkboxClass" />
              </label>
              <ClientRelayAllowEditor
                v-if="formData.allow_client_relay"
                v-model="clientRelayAllowRows"
                :nodes="nodes"
                :errors="clientRelayAllowRuleErrors"
                :submitted="submitted"
              />
            </div>

            <label class="mb-2 flex items-center text-sm font-medium text-slate-600 dark:text-slate-300">
              订阅链接 <ConfigHelp :help="configHelp.subscription" />
            </label>
            <textarea
              v-model.trim="formData.subscription"
              rows="5"
              class="input min-h-32 resize-y font-mono text-xs leading-5"
              placeholder="可选：vnt2://join/2/…"
              spellcheck="false"
            ></textarea>
            <p class="mt-2 text-xs leading-5 text-slate-500 dark:text-slate-400">
              本地表单或 TOML 中明确填写的字段优先于订阅值；清空订阅链接并保存即可停止订阅。
            </p>

            <div class="mt-4 flex justify-end">
              <button
                type="button"
                class="btn-secondary"
                :disabled="subscriptionTesting || !formData.subscription.trim()"
                @click="testSubscription"
              >
                {{ subscriptionTesting ? "测试中…" : "测试" }}
              </button>
            </div>

            <div v-if="subscriptionPreview" class="mt-6 space-y-3 border-t border-slate-200 pt-5 dark:border-slate-700">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <h5 class="font-semibold text-slate-900 dark:text-white">服务端配置</h5>
                <span class="badge-green">
                  测试成功 · revision {{ subscriptionPreview.revision }}
                </span>
              </div>
              <dl class="grid gap-2 rounded-lg bg-slate-50 p-3 text-xs sm:grid-cols-2 dark:bg-slate-800/60">
                <div class="min-w-0"><dt class="text-slate-400">网络编号</dt><dd class="mt-0.5 break-all font-mono text-slate-700 dark:text-slate-200">{{ subscriptionPreview.network_code }}</dd></div>
                <div class="min-w-0"><dt class="text-slate-400">设备 ID</dt><dd class="mt-0.5 break-all font-mono text-slate-700 dark:text-slate-200">{{ subscriptionPreview.device_id }}</dd></div>
                <div class="min-w-0"><dt class="text-slate-400">设备名称</dt><dd class="mt-0.5 break-all font-mono text-slate-700 dark:text-slate-200">{{ subscriptionPreview.device_name || "-" }}</dd></div>
                <div class="min-w-0"><dt class="text-slate-400">虚拟 IP</dt><dd class="mt-0.5 break-all font-mono text-slate-700 dark:text-slate-200">{{ subscriptionPreview.ip || "-" }}</dd></div>
              </dl>
              <textarea
                :value="subscriptionPreview.config"
                rows="14"
                class="input w-full resize-y font-mono text-xs leading-5"
                aria-label="服务端配置预览"
                readonly
                spellcheck="false"
              ></textarea>
            </div>
          </div>
        </div>
      </div>

      <!-- TOML模式 -->
      <div v-if="canEdit" v-show="editMode === 'toml'" class="h-full">
        <textarea
          v-model="editorContent"
          class="h-full w-full resize-none bg-[var(--n-bg)] p-4 font-mono text-xs leading-5 text-[var(--n-ink)] focus:outline-none"
          spellcheck="false"
          placeholder="# 在此处输入 TOML 配置..."
        ></textarea>
      </div>
    </template>

    <template #footer>
      <div class="flex-1 text-left text-xs text-slate-500">
        <span v-if="editMode !== 'toml'" class="inline-flex items-center gap-1.5">
          <svg class="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" aria-hidden="true">
            <circle cx="10" cy="10" r="7.25" stroke="currentColor" stroke-width="1.5" />
            <path d="M10 9.25v4.25" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
            <circle cx="10" cy="6.5" r=".85" fill="currentColor" />
          </svg>
          字段旁的信息图标可查看详细用法
        </span>
        <span v-else>* 请使用标准 TOML 格式</span>
      </div>
      <button class="btn-ghost" @click="emit('close')">取消</button>
      <button
        :class="isInstanceRunning ? 'btn-ghost' : 'btn-primary'"
        :disabled="!canEdit || saving"
        @click="handleSave(false)"
      >
        保存配置
      </button>
      <button
        v-if="isInstanceRunning"
        class="btn-primary"
        :disabled="!canEdit || saving"
        title="保存并自动热重载（路由/策略不断连，底层参数变更自动重建连接）"
        @click="handleSave(true)"
      >
        保存并重载
      </button>
    </template>
  </AppModal>
</template>
