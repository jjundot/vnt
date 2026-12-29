import { isValidIpv4 } from "./ipv4.js";

const ipv4ToInt = (ip) =>
  ip.trim().split(".").reduce((acc, part) => acc * 256 + Number(part), 0);

const truncateCidrKey = (address, prefix) => {
  const bits = Number(prefix);
  const size = 2 ** (32 - bits);
  const network = Math.floor(ipv4ToInt(address) / size) * size;
  return `${network}/${bits}`;
};

export function newTurnRule() {
  return {
    id: Symbol(),
    targetKind: "network",
    targetAddress: "",
    targetPrefix: "24",
    relays: [""],
    strict: false,
  };
}

export function parseTurnRule(line) {
  const raw = String(line || "").trim();
  const parts = raw.split(",").map((part) => part.trim());
  if (parts.length < 2 || parts.some((part) => !part)) {
    throw new Error(`中转规则格式无效: ${line}`);
  }
  const hasStrict = parts[parts.length - 1].toLowerCase() === "strict";
  const relayParts = hasStrict ? parts.slice(1, -1) : parts.slice(1);
  if (relayParts.length === 0) {
    throw new Error(`中转规则缺少中继节点 IP: ${line}`);
  }
  const targetRaw = parts[0];
  let targetKind = "ip";
  let targetAddress = targetRaw;
  let targetPrefix = "24";
  if (targetRaw.includes("/")) {
    const [address, prefix = ""] = targetRaw.split(/\/(.*)/);
    targetKind = "network";
    targetAddress = address;
    targetPrefix = prefix;
  }
  return {
    id: Symbol(),
    targetKind,
    targetAddress,
    targetPrefix,
    relays: relayParts,
    strict: hasStrict,
  };
}

export function formatTurnRule(row) {
  const target =
    row.targetKind === "network"
      ? `${row.targetAddress.trim()}/${String(row.targetPrefix).trim()}`
      : row.targetAddress.trim();
  const relays = [];
  for (const raw of row.relays || []) {
    const ip = String(raw || "").trim();
    if (ip && !relays.includes(ip)) relays.push(ip);
  }
  const parts = [target, ...relays];
  if (row.strict) parts.push("strict");
  return parts.join(",");
}

export function turnRuleErrors(rows) {
  const seenTargets = new Map();
  return rows.map((row, index) => {
    let target = "";
    const address = String(row.targetAddress || "").trim();
    const prefix = String(row.targetPrefix ?? "").trim();
    if (!isValidIpv4(address)) {
      target = "请输入有效的目标虚拟 IPv4 地址";
    } else if (row.targetKind === "network") {
      if (!/^(?:0|[1-9]|[12]\d|3[0-2])$/.test(prefix)) {
        target = "掩码前缀长度应为 0–32";
      }
    }
    if (!target) {
      const key = truncateCidrKey(address, row.targetKind === "network" ? prefix : 32);
      const formatted = formatTurnRule(row);
      if (seenTargets.has(key) && seenTargets.get(key).formatted !== formatted) {
        target = `与规则 ${seenTargets.get(key).index + 1} 的目标网段重复且配置冲突`;
      } else if (!seenTargets.has(key)) {
        seenTargets.set(key, { index, formatted });
      }
    }

    const relayList = Array.isArray(row.relays) && row.relays.length ? row.relays : [""];
    const seenRelays = new Set();
    const relays = relayList.map((raw) => {
      const ip = String(raw || "").trim();
      if (!isValidIpv4(ip)) return "请输入有效的中继节点虚拟 IPv4";
      if (seenRelays.has(ip)) return "中继节点 IP 重复";
      seenRelays.add(ip);
      return "";
    });

    return { target, relays };
  });
}
