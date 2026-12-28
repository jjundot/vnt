export const sources = [
  "https://gh.yc.dotx.online/",
  "https://v6.gh-proxy.com/",
  "https://gh-proxy.com/",
  "https://edgeone.gh-proxy.com/",
  "https://ghproxy.net/",
  "",
];

export async function withMirrors(action, progress) {
  for (const [i, prefix] of sources.entries()) {
    progress(prefix ? `镜像 ${i + 1}` : "GitHub");
    try {
      return await action(prefix);
    } catch (error) {
      if (!prefix) throw error;
    }
  }
}

export async function fetchAsset(prefix, file) {
  const response = await fetch(prefix + file.url, {
    signal: AbortSignal.timeout(120000), credentials: "omit", referrerPolicy: "no-referrer",
  });
  if (!response.ok || !response.body || Number(response.headers.get("content-length")) > file.size)
    throw new Error("下载响应无效");
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > file.size) {
      await reader.cancel();
      throw new Error("文件过大");
    }
    chunks.push(value);
  }
  if (size !== file.size) throw new Error("下载不完整");
  const blob = new Blob(chunks, { type: "application/octet-stream" });
  const hash = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  const hex = Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, "0")).join("");
  if ("sha256:" + hex !== file.digest) throw new Error("SHA256 不匹配");
  return blob;
}
