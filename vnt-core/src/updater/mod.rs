//! Self-update of the standalone Web process. No client-provided URLs or paths.
use anyhow::{Context, Result, bail, ensure};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{LazyLock, OnceLock},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

mod trial;
pub use trial::{heartbeat, inherited_token, supervise};
const MIRRORS: &[&str] = &[
    "https://gh.yc.dotx.online/",
    "https://v6.gh-proxy.com/",
    "https://gh-proxy.com/",
    "https://edgeone.gh-proxy.com/",
    "https://ghproxy.net/",
    "",
];
const RELEASES_URL: &str = "https://github.com/jjundot/vnt/releases";
const MANIFEST_NAME: &str = "release-manifest.json";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const BUILD_NUMBER_STR: &str = env!("VNT_BUILD_NUMBER");
const WORK: &str = "VNT_UPDATE_WORK";
const LIMIT: u64 = 128 << 20;
static MINI: OnceLock<bool> = OnceLock::new();
static JOB: Mutex<Option<PathBuf>> = Mutex::new(None);
static DIR: Mutex<Option<tempfile::TempDir>> = Mutex::new(None);
static SWITCH: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);
static STATE: LazyLock<Mutex<Status>> = LazyLock::new(|| {
    Mutex::new(Status {
        current: VERSION,
        build: current_build(),
        target: target(),
        mini: *MINI.get().unwrap_or(&false),
        phase: std::env::var("VNT_UPDATE_RESULT").unwrap_or_else(|_| "idle".into()),
        message: String::new(),
    })
});

pub(super) fn current_build() -> u64 {
    BUILD_NUMBER_STR.parse().unwrap_or(0)
}

#[derive(Clone, Serialize)]
pub struct Status {
    current: &'static str,
    build: u64,
    target: &'static str,
    mini: bool,
    phase: String,
    message: String,
}
pub fn enable(mini: bool) -> Result<()> {
    trial::capture_context()?;
    let _ = MINI.set(mini);
    Ok(())
}
pub fn status() -> Status {
    let mut state = STATE.lock();
    if MINI.get().is_none() {
        state.phase = "unsupported".into();
    } else if state.phase == "trial" && trial::accepted() {
        state.phase = trial::outcome().into();
    }
    state.clone()
}
fn report(phase: &str, message: impl Into<String>) {
    let mut s = STATE.lock();
    s.phase = phase.into();
    s.message = message.into();
}
pub async fn switching() {
    SWITCH.notified().await
}
fn target() -> &'static str {
    match env!("VNT_BUILD_TARGET") {
        "x86_64-unknown-linux-gnu" => "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-gnu" => "aarch64-unknown-linux-musl",
        other => other,
    }
}
fn version(tag: &str) -> Result<[u32; 3]> {
    let mut parts = tag.split('.');
    let mut values = [0; 3];
    for v in &mut values {
        let n = parts.next().context("版本号无效")?;
        *v = n.parse()?;
        ensure!(v.to_string() == n, "版本号无效");
    }
    ensure!(parts.next().is_none(), "版本号无效");
    Ok(values)
}

fn is_newer_than(
    target_tag: &str,
    target_build: u64,
    current_ver: &str,
    current_build: u64,
) -> Result<bool> {
    let target_ver = version(target_tag.strip_prefix('v').context("版本无效")?)?;
    let current_ver = version(current_ver)?;
    Ok((target_ver, target_build) > (current_ver, current_build))
}

fn is_newer(target_tag: &str, target_build: u64) -> Result<bool> {
    is_newer_than(target_tag, target_build, VERSION, current_build())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub build: u64,
    pub assets: Vec<Asset>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Asset {
    pub name: String,
    pub size: u64,
    pub digest: Option<String>,
}
fn client() -> Result<reqwest::Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Ok(reqwest::Client::builder()
        .user_agent("vnt2_web")
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() < 6
                && matches!(
                    a.url().host_str(),
                    Some(
                        "github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                            | "gh.yc.dotx.online"
                            | "gh.dpik.top"
                            | "v6.gh-proxy.com"
                            | "gh-proxy.com"
                            | "edgeone.gh-proxy.com"
                            | "ghproxy.net"
                    )
                )
            {
                a.follow()
            } else {
                a.stop()
            }
        }))
        .connect_timeout(Duration::from_secs(6))
        .read_timeout(Duration::from_secs(15))
        .build()?)
}
fn parse_manifest(bytes: &[u8], expected_tag: Option<&str>) -> Result<Release> {
    let release: Release = serde_json::from_slice(bytes)?;
    let raw = release
        .tag_name
        .strip_prefix('v')
        .context("发布版本号无效")?;
    version(raw)?;
    if let Some(tag) = expected_tag {
        ensure!(
            release.tag_name == tag,
            "发布清单版本与所选版本不一致，请重新检查"
        );
    }
    ensure!(!release.assets.is_empty(), "发布清单未包含安装包");
    Ok(release)
}
fn cache_bust() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
async fn fetch_manifest(
    c: &reqwest::Client,
    prefix: &str,
    tag: Option<&str>,
) -> Result<Release> {
    let ts = cache_bust();
    let url = match tag {
        Some(tag) => format!("{prefix}{RELEASES_URL}/download/{tag}/{MANIFEST_NAME}?t={ts}"),
        None => format!("{prefix}{RELEASES_URL}/latest/download/{MANIFEST_NAME}?t={ts}"),
    };
    let mut res = c
        .get(url)
        .header(reqwest::header::CACHE_CONTROL, "no-cache")
        .timeout(Duration::from_secs(12))
        .send()
        .await?
        .error_for_status()?;
    let mut data = vec![];
    while let Some(b) = res.chunk().await? {
        ensure!(data.len() + b.len() <= 1 << 20, "发布清单过大");
        data.extend_from_slice(&b);
    }
    parse_manifest(&data, tag)
}
pub async fn manifest() -> Result<Release> {
    let c = client()?;
    for prefix in MIRRORS {
        if let Ok(r) = fetch_manifest(&c, prefix, None).await {
            return Ok(r);
        }
    }
    bail!("代理和直连源均无法获取发布清单")
}
pub async fn check() -> Result<String> {
    Ok(manifest().await?.tag_name)
}

async fn download(
    c: &reqwest::Client,
    url: String,
    size: u64,
    digest: &str,
    path: &Path,
) -> Result<()> {
    let mut res = c.get(url).timeout(Duration::from_secs(300)).send().await?;
    ensure!(res.status() == 200, "下载失败");
    let mut out = tokio::fs::File::create(path).await?;
    let mut hasher = Sha256::new();
    let mut count = 0;
    while let Some(chunk) = res.chunk().await? {
        count += chunk.len() as u64;
        ensure!(count <= size, "下载大小异常");
        hasher.update(&chunk);
        out.write_all(&chunk).await?;
        report("downloading", format!("正在下载 {}%", count * 100 / size));
    }
    out.flush().await?;
    ensure!(
        count == size && hex::encode(hasher.finalize()) == digest,
        "文件摘要不匹配"
    );
    Ok(())
}

fn extract(dir: &Path, mini: bool) -> Result<()> {
    let mut zip = zip::ZipArchive::new(fs::File::open(dir.join("package.zip"))?)?;
    let name = if mini {
        "vnt2_web_mini"
    } else if cfg!(windows) {
        "vnt2_web.exe"
    } else {
        "vnt2_web"
    };
    let mut entry = zip.by_name(name).context("包中没有匹配的 Web 内核")?;
    let size = entry.size();
    ensure!(entry.is_file() && size > 0 && size <= LIMIT, "内核大小异常");
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    let n = std::io::copy(&mut entry.by_ref().take(LIMIT + 1), &mut file)?;
    ensure!(n == size, "解压失败");
    file.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(std::env::current_exe()?)?.permissions().mode() & 0o777;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
    }
    file.as_file().sync_all()?;
    file.persist(dir.join("candidate.exe"))?;
    Ok(())
}
async fn prepare(
    tag: String,
    expected_build: u64,
    mini: bool,
    active: Vec<String>,
) -> Result<()> {
    let c = client()?;
    let mut manifest_res = None;
    for prefix in MIRRORS {
        if let Ok(r) = fetch_manifest(&c, prefix, Some(&tag)).await
            && (expected_build == 0 || r.build >= expected_build)
            && is_newer(&r.tag_name, r.build).unwrap_or(false)
        {
            manifest_res = Some(r);
            break;
        }
    }
    let r = manifest_res.context("无法获取更新后的版本清单，已取消升级")?;
    ensure!(
        is_newer(&r.tag_name, r.build)?,
        "只能升级到更高版本或更高构建号"
    );
    let target_build = r.build;
    let name = format!("vnt2-{}-{tag}.zip", target());
    let asset = r
        .assets
        .into_iter()
        .find(|a| a.name == name)
        .context("当前架构暂无升级包")?;
    let digest = asset
        .digest
        .as_deref()
        .and_then(|s| s.strip_prefix("sha256:"))
        .context("发布清单未提供 SHA256")?;
    ensure!(
        digest.len() == 64
            && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && (1..=LIMIT).contains(&asset.size),
        "发布信息无效"
    );
    let dir = trial::workspace()?;
    let archive = dir.join("package.zip");
    for (i, prefix) in MIRRORS.iter().enumerate() {
        report("downloading", format!("正在连接线路 {}", i + 1));
        let url = if target_build > 0 {
            format!("{prefix}{RELEASES_URL}/download/{tag}/{name}?b={target_build}")
        } else {
            format!("{prefix}{RELEASES_URL}/download/{tag}/{name}")
        };
        if download(&c, url, asset.size, digest, &archive)
            .await
            .is_ok()
        {
            report("verifying", "已核对文件摘要，正在解压");
            let path = dir.clone();
            tokio::task::spawn_blocking(move || extract(&path, mini)).await??;
            fs::remove_file(archive)?;
            return perform_restart(dir, active, Some((&tag[1..], target_build))).await;
        }
    }
    bail!("全部下载线路失败或摘要不匹配")
}
pub fn start(tag: String, build: u64, active: Vec<String>) -> Result<()> {
    let mini = *MINI.get().context("当前运行模式不支持自更新")?;
    ensure!(is_newer(&tag, build)?, "只能升级到更高版本或更高构建号");
    reserve("获取版本清单和摘要")?;
    tokio::spawn(async move {
        if let Err(e) = prepare(tag, build, mini, active).await {
            if let Ok(dir) = trial::workspace() {
                trial::cleanup_staging(&dir);
            }
            report("failed", e.to_string());
        }
    });
    Ok(())
}

fn reserve(message: &str) -> Result<()> {
    ensure!(MINI.get().is_some(), "当前运行模式不支持重启内核");
    status();
    let mut s = STATE.lock();
    ensure!(
        matches!(
            s.phase.as_str(),
            "idle" | "updated" | "restarted" | "rollback" | "failed"
        ),
        "正在更新或重启"
    );
    s.phase = "verifying".into();
    s.message = message.into();
    Ok(())
}

pub fn restart(active: Vec<String>) -> Result<()> {
    reserve("准备重启内核")?;
    tokio::spawn(async move {
        let result = match trial::workspace() {
            Ok(dir) => perform_restart(dir, active, None).await,
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            report("failed", e.to_string());
        }
    });
    Ok(())
}

// Only verified updates can select a replacement. Plain restart never executes
// a leftover candidate, even after a failed update in the same workspace.
async fn perform_restart(
    dir: PathBuf,
    active: Vec<String>,
    replacement: Option<(&str, u64)>,
) -> Result<()> {
    trial::preflight()?;
    let (target_ver, target_build) = replacement.unwrap_or((VERSION, current_build()));
    fs::write(dir.join("active"), serde_json::to_vec(&active)?)?;
    fs::write(dir.join("version"), target_ver)?;
    fs::write(dir.join("build"), target_build.to_string())?;
    fs::write(
        dir.join("operation"),
        if replacement.is_some() {
            "update"
        } else {
            "restart"
        },
    )?;
    report("switching", "正在重启并检查内核");
    tokio::time::sleep(Duration::from_millis(800)).await;
    *JOB.lock() = Some(dir);
    SWITCH.notify_one();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_versions_and_manifest_validation() {
        for invalid in ["1.0", "1.0.0-rc1", "1.0.01", "../x", "1.+1.0"] {
            assert!(version(invalid).is_err());
        }
        assert!(is_newer_than("v2.0.31", 0, "2.0.30", 99).unwrap());
        assert!(is_newer_than("v2.0.30", 43, "2.0.30", 42).unwrap());
        assert!(is_newer_than("v2.0.30", 1, "2.0.30", 0).unwrap());
        assert!(!is_newer_than("v2.0.30", 42, "2.0.30", 42).unwrap());
        assert!(!is_newer_than("v2.0.30", 41, "2.0.30", 42).unwrap());
        assert!(!is_newer_than("v2.0.29", 99, "2.0.30", 1).unwrap());

        let body = serde_json::json!({
            "tag_name": "v2.0.29",
            "build": 42,
            "assets": [{
                "name": "vnt2-x86_64-unknown-linux-musl-v2.0.29.zip",
                "size": 1024,
                "digest": format!("sha256:{}", "a".repeat(64)),
            }]
        })
        .to_string();
        let parsed = parse_manifest(body.as_bytes(), None).unwrap();
        assert_eq!(parsed.tag_name, "v2.0.29");
        assert_eq!(parsed.build, 42);
        assert_eq!(
            parse_manifest(body.as_bytes(), Some("v2.0.29"))
                .unwrap()
                .tag_name,
            "v2.0.29"
        );
        let legacy = serde_json::json!({
            "tag_name": "v2.0.29",
            "assets": [{
                "name": "vnt2-x86_64-unknown-linux-musl-v2.0.29.zip",
                "size": 1024,
                "digest": format!("sha256:{}", "a".repeat(64)),
            }]
        })
        .to_string();
        assert_eq!(parse_manifest(legacy.as_bytes(), None).unwrap().build, 0);
        assert!(parse_manifest(body.as_bytes(), Some("v2.0.28")).is_err());
        assert!(
            parse_manifest(br#"{"tag_name":"v2.0.29","assets":[]}"#, None).is_err()
        );
        assert!(
            parse_manifest(br#"{"tag_name":"v2.0.29-rc1","assets":[{"name":"a","size":1,"digest":null}]}"#, None)
                .is_err()
        );
    }

    #[test]
    fn extracts_only_selected_program() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut archive = zip::ZipWriter::new(fs::File::create(dir.path().join("package.zip"))?);
        for name in ["vnt2_web", "vnt2_web_mini", "vnt2_web.exe", "../unexpected"] {
            archive.start_file(name, zip::write::SimpleFileOptions::default())?;
            archive.write_all(name.as_bytes())?;
        }
        archive.finish()?;
        extract(dir.path(), true)?;
        assert_eq!(
            fs::read_to_string(dir.path().join("candidate.exe"))?,
            "vnt2_web_mini"
        );
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }
}
