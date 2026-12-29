import { isValidIpv4 } from "./ipv4.js";

function parseEndpoint(raw, label) {
  const value = String(raw || "").trim();
  if (!value) throw new Error(`${label}不能为空`);
  if (value === "*" || value.toLowerCase() === "any" || value === "0.0.0.0/0") {
    return { kind: "any", address: "0.0.0.0", prefix: "0" };
  }
  if (value.includes("/")) {
    const [address, prefix = ""] = value.split(/\/(.*)/);
    return { kind: "network", address: address.trim(), prefix: prefix.trim() };
  }
  return { kind: "ip", address: value, prefix: "32" };
}

function formatEndpoint(kind, address, prefix) {
  if (kind === "any") return "0.0.0.0/0";
  if (kind === "network") return `${String(address || "").trim()}/${String(prefix ?? "").trim()}`;
  return String(address || "").trim();
}

function endpointError(kind, address, prefix, label) {
  if (kind === "any") return "";
  const trimmed = String(address || "").trim();
  if (!isValidIpv4(trimmed)) return `请输入有效的${label} IPv4 地址`;
  if (kind === "network" && !/^(?:0|[1-9]|[12]\d|3[0-2])$/.test(String(prefix ?? "").trim())) {
    return `${label}掩码前缀长度应为 0–32`;
  }
  return "";
}

export function newClientRelayAllowRule() {
  return {
    id: Symbol(),
    srcKind: "network",
    srcAddress: "",
    srcPrefix: "24",
    destKind: "any",
    destAddress: "0.0.0.0",
    destPrefix: "0",
    bidirectional: true,
  };
}

export function parseClientRelayAllowRule(line) {
  const raw = String(line || "").trim();
  const parts = raw.split(",").map((part) => part.trim());
  if (parts.length < 1 || parts.length > 3 || parts.some((part) => !part)) {
    throw new Error(`客户端中继白名单规则格式无效: ${line}`);
  }
  if (parts.length === 1) {
    const src = parseEndpoint(parts[0], "源虚拟范围");
    return {
      id: Symbol(),
      srcKind: src.kind,
      srcAddress: src.address,
      srcPrefix: src.prefix,
      destKind: "any",
      destAddress: "0.0.0.0",
      destPrefix: "0",
      bidirectional: true,
    };
  }
  const src = parseEndpoint(parts[0], "源虚拟范围");
  const dest = parseEndpoint(parts[1], "目标虚拟范围");
  let bidirectional = false;
  if (parts.length === 3) {
    const mode = parts[2].toLowerCase();
    if (mode === "both" || mode === "bidirectional") {
      bidirectional = true;
    } else {
      throw new Error(`客户端中继白名单方向无效（仅支持 both）: ${line}`);
    }
  }
  return {
    id: Symbol(),
    srcKind: src.kind,
    srcAddress: src.address,
    srcPrefix: src.prefix,
    destKind: dest.kind,
    destAddress: dest.address,
    destPrefix: dest.prefix,
    bidirectional,
  };
}

export function formatClientRelayAllowRule(row) {
  const src = formatEndpoint(row.srcKind, row.srcAddress, row.srcPrefix);
  const dest = formatEndpoint(row.destKind, row.destAddress, row.destPrefix);
  return row.bidirectional ? `${src},${dest},both` : `${src},${dest}`;
}

export function clientRelayAllowErrors(rows) {
  return rows.map((row) => ({
    src: endpointError(row.srcKind, row.srcAddress, row.srcPrefix, "源虚拟"),
    dest: endpointError(row.destKind, row.destAddress, row.destPrefix, "目标虚拟"),
  }));
}
