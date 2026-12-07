import assert from "node:assert/strict";
import test from "node:test";

import {
  buildDownloadSection,
  mergeDownloadSection,
} from "./update-release-downloads.mjs";

test("builds links for desktop installers and target tool bundles", () => {
  const section = buildDownloadSection({
    version: "2.0.0",
    tag: "v2.0.0",
    releaseUrl: "https://github.com/vnt-dev/vnt/releases/download/v2.0.0",
    assetNames: new Set([
      "VNT.Desktop_2.0.0_windows_x64-setup.exe",
      "vnt2-x86_64-unknown-linux-musl-v2.0.0.zip",
    ]),
  });

  assert.match(section, /VNT\.Desktop_2\.0\.0_windows_x64-setup\.exe/);
  assert.match(section, /vnt2-x86_64-unknown-linux-musl-v2\.0\.0\.zip/);
  assert.doesNotMatch(section, /VNT\.Desktop_2\.0\.0_windows_x64\.msi/);
});

test("lists the Windows 7 preview ZIP when present", () => {
  const args = {
    version: "2.0.0",
    tag: "v2.0.0",
    releaseUrl: "https://github.com/vnt-dev/vnt/releases/download/v2.0.0",
  };
  const filename = "vnt2-x86_64-win7-windows-msvc-v2.0.0.zip";
  assert.equal(buildDownloadSection({ ...args, assetNames: new Set() }), undefined);
  assert.ok(
    buildDownloadSection({ ...args, assetNames: new Set([filename]) }).includes(
      `| Windows 7 SP1（预览） | x86_64 | [ZIP](${args.releaseUrl}/${filename}) |`,
    ),
  );
});

test("replaces an existing release download section", () => {
  const oldSection = [
    "<!-- vnt-downloads:start -->",
    "old links",
    "<!-- vnt-downloads:end -->",
  ].join("\n");
  const merged = mergeDownloadSection(`Release notes\n\n${oldSection}\n`, "new links");

  assert.equal(merged, "Release notes\n\nnew links\n");
});
