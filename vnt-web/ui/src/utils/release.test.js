import test from "node:test";
import assert from "node:assert/strict";
import { withMirrors, fetchAsset } from "./release.js";

test("mirror order, GitHub last", async () => {
  const attempts = [];
  await withMirrors(async prefix => {
    attempts.push(prefix);
    if (prefix) throw Error("offline");
  }, () => {});
  assert.deepEqual(attempts, [
    "https://gh.yc.dotx.online/",
    "https://v6.gh-proxy.com/",
    "https://gh-proxy.com/",
    "https://edgeone.gh-proxy.com/",
    "https://ghproxy.net/",
    "",
  ]);
});

test("skip same-size corrupt response and stop on matching digest", async t => {
  const file = { url: "https://github.com/test", size: 3,
    digest: "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" };
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => new Response(++calls === 1 ? "bad" : "abc"));
  const blob = await withMirrors(prefix => fetchAsset(prefix, file), () => {});
  assert.equal(await blob.text(), "abc");
  assert.equal(calls, 2);
});
