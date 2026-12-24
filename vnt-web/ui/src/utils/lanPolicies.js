import { isValidIpv4 } from "./ipv4.js";

const numberOf = (ip) => ip.split(".").reduce((n, octet) => n * 256 + Number(octet), 0);
const blockStart = (value, size) => Math.floor(value / size) * size;
const modes = ["direct", "smart", "lan", "full", "tunnel"];

export function newSource(kind = "ip", address = "") {
  return { kind, address, end: "", prefix: "24" };
}

export function newPolicy() {
  return { id: Symbol(), sources: [newSource()], mode: "smart", gateway: "", tunnelOnly: true };
}

export function parsePolicy(line) {
  const [list, mode, gateway = "", ...extra] = line.trim().split(/\s+/);
  if (!modes.includes(mode) || extra.length) throw new Error("源地址策略格式无效");
  const sources = list.split(",").map((entry) => {
    if (entry.includes("-")) {
      const [address, end] = entry.split(/-(.*)/);
      return { ...newSource("range", address), end };
    }
    if (entry.includes("/")) {
      const [address, prefix] = entry.split(/\/(.*)/);
      return { ...newSource("network", address), prefix };
    }
    return newSource("ip", entry);
  });
  return {
    id: Symbol(),
    sources,
    mode: mode === "tunnel" ? "full" : mode,
    gateway,
    tunnelOnly: mode !== "full",
  };
}

export function formatPolicy({ sources, mode, gateway, tunnelOnly = true }) {
  const list = sources.map(({ kind, address, prefix, end }) => {
    if (kind === "network") return address + "/" + prefix;
    if (kind === "range") return address + "-" + end;
    return address;
  }).join(",");
  const savedMode = mode === "full" && tunnelOnly ? "tunnel" : mode;
  return [list, savedMode, gateway].filter(Boolean).join(" ");
}

export function gatewayError(ip, local) {
  if (!isValidIpv4(ip)) return "请输入有效的网关 IPv4 地址";
  const value = numberOf(ip);
  const first = Number(ip.split(".")[0]);
  if (!value || first === 127 || (first >= 224 && first <= 239) || value === 4294967295)
    return "网关必须是有效的单播 IPv4 地址";
  if (!local?.trim()) return "";
  const [host, prefix = "24", ...rest] = local.trim().split("/");
  if (!isValidIpv4(host) || !/^\d{1,2}$/.test(prefix) || Number(prefix) > 30 || rest.length)
    return "请先检查本机虚拟 IP 和前缀长度";
  if (ip === host) return "不能选择本机作为网关";
  const size = 2 ** (32 - Number(prefix));
  const start = blockStart(numberOf(host), size);
  if (value <= start || value >= start + size - 1)
    return "网关须位于本机 VNT 网段内，且不能是网络地址或广播地址";
  return "";
}

// Mirror the backend's inclusive range decomposition. Keep arithmetic unsigned
// even when a range ends at 255.255.255.255.
function sourceError(source, seen, index) {
  const { kind, address, prefix, end } = source;
  if (!isValidIpv4(address)) return "请补全 IPv4 地址，每段为 0–255";
  let start = numberOf(address);
  let last = start;
  if (kind === "network") {
    if (!/^([1-9]|[12]\d|3[0-2])$/.test(prefix)) return "前缀长度应为 1–32";
    const size = 2 ** (32 - Number(prefix));
    start = blockStart(start, size);
    last = start + size - 1;
  } else if (kind === "range") {
    if (!isValidIpv4(end)) return "请补全结束地址，每段为 0–255";
    last = numberOf(end);
    if (last < start) return "结束地址不能小于起始地址";
  }
  while (start <= last) {
    let size = 1;
    while (start % (size * 2) === 0 && start + size * 2 - 1 <= last) size *= 2;
    if (size === 2 ** 32) return "不能覆盖全部 IPv4 地址，请设置全局策略";
    const key = start + ":" + size;
    if (seen.has(key)) return "与规则 " + (seen.get(key) + 1) + " 的源地址或拆分网段重复";
    seen.set(key, index);
    start += size;
  }
  return "";
}

export function policyErrors(rows, local) {
  const seen = new Map();
  return rows.map((row, index) => ({
    sources: row.sources.map((source) => sourceError(source, seen, index)),
    gateway: row.mode === "direct" ? "" : gatewayError(row.gateway, local),
  }));
}

export function interfaceError(name, names, index) {
  const value = name.trim();
  if (!/^[a-zA-Z0-9_.:-]{1,15}$/.test(value)) return "请输入 1–15 位接口名，仅支持字母、数字及 - _ . :";
  return names.slice(0, index).some((n) => n.trim() === value) ? "接口名重复" : "";
}
