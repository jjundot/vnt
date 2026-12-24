use crate::nat::cidr_set;
use crate::utils::http_get;
use crate::utils::task_control::TaskGroup;
use anyhow::{Context, bail, ensure};
use arc_swap::ArcSwap;
use ipnet::Ipv4Net;
use parking_lot::{Mutex, RwLock};
use rustp2p_core::socket::LocalInterface;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{self, Display, Formatter};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Default upstream public URL providing Mainland China IPv4 CIDRs (plain text, one CIDR per line).
pub const DEFAULT_GEOIP_CN_URL: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt";

/// Default periodic refresh interval in hours.
pub const DEFAULT_GEOIP_UPDATE_INTERVAL_HOURS: u32 = 24;

/// Timeout for the initial dynamic fetch when no cached dynamic DB exists on disk.
const STARTUP_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Retry interval when the dynamic fetch failed and we are temporarily on the built-in fallback.
const FALLBACK_RETRY_INTERVAL: Duration = Duration::from_secs(15 * 60);

const MIN_SANITY_ENTRIES: usize = 500;
const MAX_SANITY_ENTRIES: usize = 50_000;

const MAGIC: &[u8; 4] = b"VGEO";
const FORMAT_VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 4 + 4;

#[cfg(feature = "builtin-geoip")]
const BUILTIN_GEOIP_CN_LZ4: &[u8] = include_bytes!("../../assets/geoip_cn.lz4");

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GeoIpSource {
    Dynamic,
    Builtin,
    #[default]
    None,
}

impl Display for GeoIpSource {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dynamic => f.write_str("dynamic"),
            Self::Builtin => f.write_str("builtin"),
            Self::None => f.write_str("none"),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GeoIpStatus {
    pub source: GeoIpSource,
    pub cidr_count: usize,
    /// Unix timestamp in seconds when the active dynamic DB was last updated.
    pub updated_at: Option<i64>,
    /// Build date `YYYYMMDD` of the embedded preset database (when known).
    pub builtin_date: Option<u32>,
    pub url: String,
    pub last_error: Option<String>,
    pub updating: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CacheMeta {
    url: String,
    updated_at: i64,
    cidr_count: usize,
    sha256: String,
}

pub fn effective_geoip_url(configured: Option<&str>) -> String {
    configured
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_GEOIP_CN_URL)
        .to_owned()
}

pub fn effective_update_interval_hours(configured: Option<u32>) -> u32 {
    configured.unwrap_or(DEFAULT_GEOIP_UPDATE_INTERVAL_HOURS)
}

pub fn encode_compressed_cidrs(cidrs: &[Ipv4Net], date_yyyymmdd: u32) -> anyhow::Result<Vec<u8>> {
    let count = u32::try_from(cidrs.len()).context("geoip CIDR count exceeds u32")?;
    let mut raw = Vec::with_capacity(HEADER_LEN + cidrs.len() * 5);
    raw.extend_from_slice(MAGIC);
    raw.push(FORMAT_VERSION);
    raw.extend_from_slice(&date_yyyymmdd.to_be_bytes());
    raw.extend_from_slice(&count.to_be_bytes());
    for net in cidrs {
        let net = net.trunc();
        raw.extend_from_slice(&u32::from(net.network()).to_be_bytes());
        raw.push(net.prefix_len());
    }
    Ok(lz4_flex::compress_prepend_size(&raw))
}

pub fn decode_compressed_cidrs(compressed: &[u8]) -> anyhow::Result<(Vec<Ipv4Net>, u32)> {
    let raw = lz4_flex::decompress_size_prepended(compressed)
        .map_err(|error| anyhow::anyhow!("decompress geoip data failed: {error}"))?;
    ensure!(raw.len() >= HEADER_LEN, "geoip data truncated");
    ensure!(&raw[0..4] == MAGIC, "invalid geoip magic header");
    ensure!(
        raw[4] == FORMAT_VERSION,
        "unsupported geoip format version {}",
        raw[4]
    );
    let date = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
    let count = u32::from_be_bytes([raw[9], raw[10], raw[11], raw[12]]) as usize;
    let expected_len = HEADER_LEN + count * 5;
    ensure!(
        raw.len() == expected_len,
        "geoip payload length mismatch: expected {expected_len}, got {}",
        raw.len()
    );
    let mut cidrs = Vec::with_capacity(count);
    for chunk in raw[HEADER_LEN..].chunks_exact(5) {
        let ip = Ipv4Addr::from(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        let prefix = chunk[4];
        ensure!(prefix > 0 && prefix <= 32, "invalid geoip prefix {prefix}");
        cidrs.push(Ipv4Net::new_assert(ip, prefix));
    }
    Ok((cidrs, date))
}

/// Parses plain-text CIDR lists (e.g. `Loyalsoldier/geoip/release/text/cn.txt`),
/// ignoring blank lines, comments (`#`/`//`), and IPv6 lines.
pub fn parse_ipv4_cidr_text(text: &str) -> anyhow::Result<Vec<Ipv4Net>> {
    parse_ipv4_cidr_text_with_bounds(text, MIN_SANITY_ENTRIES, MAX_SANITY_ENTRIES)
}

fn parse_ipv4_cidr_text_with_bounds(
    text: &str,
    min_entries: usize,
    max_entries: usize,
) -> anyhow::Result<Vec<Ipv4Net>> {
    let mut raw = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with("//") || line.contains(':') {
            continue;
        }
        let token = line.split_whitespace().next().unwrap_or_default();
        if token.is_empty() {
            continue;
        }
        let net = if token.contains('/') {
            token
                .parse::<Ipv4Net>()
                .with_context(|| format!("invalid geoip IPv4 CIDR '{token}'"))?
                .trunc()
        } else if let Ok(ip) = token.parse::<Ipv4Addr>() {
            Ipv4Net::new_assert(ip, 32)
        } else {
            bail!("invalid geoip entry '{token}'")
        };
        ensure!(
            net.prefix_len() > 0,
            "geoip database must not contain 0.0.0.0/0"
        );
        raw.push(net);
    }
    ensure!(
        raw.len() >= min_entries,
        "geoip database has too few IPv4 entries ({}, minimum {min_entries})",
        raw.len()
    );
    ensure!(
        raw.len() <= max_entries,
        "geoip database has too many IPv4 entries ({}, maximum {max_entries})",
        raw.len()
    );
    Ok(cidr_set::canonicalize_cidrs(raw))
}

#[cfg(feature = "builtin-geoip")]
pub fn builtin_geoip_cn() -> anyhow::Result<(Vec<Ipv4Net>, u32)> {
    decode_compressed_cidrs(BUILTIN_GEOIP_CN_LZ4)
}

#[cfg(not(feature = "builtin-geoip"))]
pub fn builtin_geoip_cn() -> anyhow::Result<(Vec<Ipv4Net>, u32)> {
    bail!("builtin geoip:cn database is disabled in this build")
}

pub fn default_cache_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(dir) = std::env::var_os("PROGRAMDATA") {
            return PathBuf::from(dir).join("vnt").join("geoip");
        }
        if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(dir).join("vnt").join("geoip");
        }
    }
    #[cfg(unix)]
    {
        if let Some(dir) = std::env::var_os("XDG_CACHE_HOME")
            && !dir.is_empty()
        {
            return PathBuf::from(dir).join("vnt").join("geoip");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home).join(".cache").join("vnt").join("geoip");
        }
    }
    std::env::temp_dir().join("vnt-geoip")
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone)]
pub struct GeoIpManager {
    inner: Arc<GeoIpManagerInner>,
}

struct GeoIpManagerInner {
    cidrs: ArcSwap<Vec<Ipv4Net>>,
    intervals: ArcSwap<Vec<cidr_set::Ipv4Range>>,
    status: Mutex<GeoIpStatus>,
    changes_tx: watch::Sender<Arc<Vec<Ipv4Net>>>,
    url: RwLock<String>,
    interval_hours: AtomicU32,
    cache_dir: PathBuf,
    default_interface: RwLock<Option<LocalInterface>>,
    update_lock: tokio::sync::Mutex<()>,
    wake_updater: tokio::sync::Notify,
    min_entries: usize,
    max_entries: usize,
}

impl GeoIpManager {
    pub fn new(
        url: Option<String>,
        interval_hours: Option<u32>,
        default_interface: Option<LocalInterface>,
    ) -> Self {
        Self::new_with_options(
            url,
            interval_hours,
            default_interface,
            default_cache_dir(),
            MIN_SANITY_ENTRIES,
            MAX_SANITY_ENTRIES,
        )
    }

    pub(crate) fn new_with_options(
        url: Option<String>,
        interval_hours: Option<u32>,
        default_interface: Option<LocalInterface>,
        cache_dir: PathBuf,
        min_entries: usize,
        max_entries: usize,
    ) -> Self {
        let effective_url = effective_geoip_url(url.as_deref());
        let effective_interval = effective_update_interval_hours(interval_hours);
        let empty = Arc::new(Vec::new());
        let (changes_tx, _) = watch::channel(empty.clone());
        let status = GeoIpStatus {
            source: GeoIpSource::None,
            cidr_count: 0,
            updated_at: None,
            builtin_date: None,
            url: effective_url.clone(),
            last_error: None,
            updating: false,
        };
        Self {
            inner: Arc::new(GeoIpManagerInner {
                cidrs: ArcSwap::from(empty),
                intervals: ArcSwap::from(Arc::new(Vec::new())),
                status: Mutex::new(status),
                changes_tx,
                url: RwLock::new(effective_url),
                interval_hours: AtomicU32::new(effective_interval),
                cache_dir,
                default_interface: RwLock::new(default_interface),
                update_lock: tokio::sync::Mutex::new(()),
                wake_updater: tokio::sync::Notify::new(),
                min_entries,
                max_entries,
            }),
        }
    }

    pub fn cidrs(&self) -> Arc<Vec<Ipv4Net>> {
        self.inner.cidrs.load_full()
    }

    #[cfg(target_os = "android")]
    pub(crate) fn initialize_builtin_if_empty(&self) {
        if self.cidrs().is_empty() {
            self.load_builtin_fallback(None);
        }
    }

    /// Lock-free O(log N) lookup checking whether `ip` falls inside the active
    /// `geoip:cn` CIDR set. Returns `false` if the database has not been loaded yet.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let intervals = self.inner.intervals.load();
        if intervals.is_empty() {
            return false;
        }
        let value = u32::from(ip) as u64;
        let idx = intervals.partition_point(|&(start, _)| start <= value);
        idx > 0 && value < intervals[idx - 1].1
    }

    pub fn status(&self) -> GeoIpStatus {
        self.inner.status.lock().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<Vec<Ipv4Net>>> {
        self.inner.changes_tx.subscribe()
    }

    pub fn update_config(&self, url: Option<String>, interval_hours: Option<u32>) {
        let next_url = effective_geoip_url(url.as_deref());
        let next_interval = effective_update_interval_hours(interval_hours);
        let url_changed = {
            let mut guard = self.inner.url.write();
            if *guard != next_url {
                *guard = next_url.clone();
                true
            } else {
                false
            }
        };
        self.inner
            .interval_hours
            .store(next_interval, Ordering::Release);
        {
            let mut status = self.inner.status.lock();
            status.url = next_url;
        }
        if url_changed {
            self.inner.wake_updater.notify_one();
        }
    }

    /// Initializes the `geoip:cn` dataset:
    /// 1. Prefers an existing validated dynamic cache on disk (instant startup).
    /// 2. If no dynamic cache exists, tries a bounded dynamic fetch first.
    /// 3. Falls back to the embedded built-in `geoip:cn` DB if dynamic fetch fails.
    pub async fn initialize(&self) {
        if let Ok((cidrs, meta)) = self.load_disk_cache() {
            log::info!(
                "Loaded dynamic geoip:cn cache ({} CIDRs, updated_at={})",
                cidrs.len(),
                meta.updated_at
            );
            self.publish(cidrs, GeoIpSource::Dynamic, Some(meta.updated_at), None, None);
            let current_url = self.inner.url.read().clone();
            let interval_secs = i64::from(self.inner.interval_hours.load(Ordering::Acquire)) * 3600;
            let age = now_unix_secs().saturating_sub(meta.updated_at);
            if meta.url != current_url || (interval_secs > 0 && age >= interval_secs) {
                self.inner.wake_updater.notify_one();
            }
            return;
        }

        // No valid dynamic cache on disk: prefer dynamic first (bounded timeout),
        // falling back to embedded preset if unavailable.
        match tokio::time::timeout(STARTUP_FETCH_TIMEOUT, self.update_now()).await {
            Ok(Ok(_)) => return,
            Ok(Err(error)) => {
                log::warn!(
                    "Initial dynamic geoip:cn fetch failed, falling back to built-in database: {error:#}"
                );
                self.load_builtin_fallback(Some(format!("{error:#}")));
            }
            Err(_) => {
                let message = format!(
                    "initial dynamic geoip:cn fetch timed out after {}s",
                    STARTUP_FETCH_TIMEOUT.as_secs()
                );
                log::warn!("{message}, falling back to built-in database");
                self.load_builtin_fallback(Some(message));
            }
        }
    }

    pub fn spawn_updater_with_cancel(
        &self,
        task_group: &TaskGroup,
        cancel: CancellationToken,
    ) {
        let manager = self.clone();
        task_group.spawn(async move {
            manager.updater_loop(cancel).await;
        });
    }

    async fn updater_loop(&self, cancel: CancellationToken) {
        loop {
            if cancel.is_cancelled() {
                return;
            }
            let sleep_duration = {
                let status = self.inner.status.lock();
                let interval_hours = self.inner.interval_hours.load(Ordering::Acquire);
                if status.source != GeoIpSource::Dynamic {
                    FALLBACK_RETRY_INTERVAL
                } else if interval_hours == 0 {
                    Duration::from_secs(365 * 24 * 3600)
                } else {
                    let interval_secs = u64::from(interval_hours) * 3600;
                    let elapsed = status
                        .updated_at
                        .map(|ts| now_unix_secs().saturating_sub(ts).max(0) as u64)
                        .unwrap_or(interval_secs);
                    Duration::from_secs(interval_secs.saturating_sub(elapsed).max(60))
                }
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(sleep_duration) => {}
                _ = self.inner.wake_updater.notified() => {}
            }
            if cancel.is_cancelled() {
                return;
            }
            if let Err(error) = self.update_now().await {
                log::warn!("Background geoip:cn dynamic update failed: {error:#}");
            }
        }
    }

    /// Triggers an immediate dynamic fetch from the configured upstream URL.
    /// On failure, preserves the currently active dynamic cache or falls back to
    /// the embedded built-in database if nothing is loaded yet.
    pub async fn update_now(&self) -> anyhow::Result<GeoIpStatus> {
        let _guard = self.inner.update_lock.lock().await;
        let url = self.inner.url.read().clone();
        {
            let mut status = self.inner.status.lock();
            status.updating = true;
            status.url = url.clone();
        }
        let interface = self.inner.default_interface.read().clone();
        let fetch_result = async {
            let text = http_get::http_get_text_on_interface(&url, interface.as_ref())
                .await
                .with_context(|| format!("download geoip:cn from {url} failed"))?;
            let cidrs = parse_ipv4_cidr_text_with_bounds(
                &text,
                self.inner.min_entries,
                self.inner.max_entries,
            )?;
            let updated_at = now_unix_secs();
            if let Err(error) = self.save_disk_cache(&cidrs, &url, updated_at) {
                log::warn!("Persist geoip:cn dynamic cache failed (in-memory update still active): {error:#}");
            }
            Ok::<(Vec<Ipv4Net>, i64), anyhow::Error>((cidrs, updated_at))
        }
        .await;

        match fetch_result {
            Ok((cidrs, updated_at)) => {
                log::info!(
                    "Updated dynamic geoip:cn database from {} ({} CIDRs)",
                    url,
                    cidrs.len()
                );
                self.publish(cidrs, GeoIpSource::Dynamic, Some(updated_at), None, None);
                Ok(self.status())
            }
            Err(error) => {
                let message = format!("{error:#}");
                let need_fallback = self.inner.cidrs.load().is_empty();
                if need_fallback {
                    self.load_builtin_fallback(Some(message));
                } else {
                    let mut status = self.inner.status.lock();
                    status.updating = false;
                    status.last_error = Some(message);
                }
                Err(error)
            }
        }
    }

    fn load_builtin_fallback(&self, last_error: Option<String>) {
        match builtin_geoip_cn() {
            Ok((cidrs, date)) => {
                log::info!(
                    "Using built-in geoip:cn database ({} CIDRs, date={date})",
                    cidrs.len()
                );
                self.publish(cidrs, GeoIpSource::Builtin, None, Some(date), last_error);
            }
            Err(builtin_error) => {
                log::error!("Built-in geoip:cn fallback unavailable: {builtin_error:#}");
                let mut status = self.inner.status.lock();
                status.updating = false;
                status.last_error = Some(match last_error {
                    Some(prev) => format!("{prev}; builtin fallback failed: {builtin_error:#}"),
                    None => format!("builtin fallback failed: {builtin_error:#}"),
                });
            }
        }
    }

    fn publish(
        &self,
        cidrs: Vec<Ipv4Net>,
        source: GeoIpSource,
        updated_at: Option<i64>,
        builtin_date: Option<u32>,
        last_error: Option<String>,
    ) {
        let count = cidrs.len();
        let intervals = Arc::new(cidr_set::cidrs_to_intervals(cidrs.iter().copied()));
        let arc = Arc::new(cidrs);
        let changed = self.inner.cidrs.load().as_ref() != arc.as_ref();
        self.inner.intervals.store(intervals);
        self.inner.cidrs.store(arc.clone());
        {
            let mut status = self.inner.status.lock();
            status.source = source;
            status.cidr_count = count;
            status.updated_at = updated_at;
            if builtin_date.is_some() {
                status.builtin_date = builtin_date;
            }
            status.last_error = last_error;
            status.updating = false;
        }
        if changed {
            let _ = self.inner.changes_tx.send(arc);
        }
    }

    fn cache_paths(&self) -> (PathBuf, PathBuf) {
        (
            self.inner.cache_dir.join("geoip_cn.lz4"),
            self.inner.cache_dir.join("geoip_cn.meta.json"),
        )
    }

    fn load_disk_cache(&self) -> anyhow::Result<(Vec<Ipv4Net>, CacheMeta)> {
        let (data_path, meta_path) = self.cache_paths();
        let meta_bytes = std::fs::read(&meta_path).context("read geoip cache metadata")?;
        let meta: CacheMeta =
            serde_json::from_slice(&meta_bytes).context("parse geoip cache metadata")?;
        let data = std::fs::read(&data_path).context("read geoip cache payload")?;
        ensure!(
            sha256_hex(&data) == meta.sha256,
            "geoip cache sha256 mismatch"
        );
        let (cidrs, _) = decode_compressed_cidrs(&data)?;
        ensure!(
            cidrs.len() >= self.inner.min_entries && cidrs.len() <= self.inner.max_entries,
            "cached geoip entry count {} out of sanity bounds",
            cidrs.len()
        );
        Ok((cidrs, meta))
    }

    fn save_disk_cache(&self, cidrs: &[Ipv4Net], url: &str, updated_at: i64) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.inner.cache_dir)?;
        let (data_path, meta_path) = self.cache_paths();
        let compressed = encode_compressed_cidrs(cidrs, 0)?;
        let meta = CacheMeta {
            url: url.to_owned(),
            updated_at,
            cidr_count: cidrs.len(),
            sha256: sha256_hex(&compressed),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta)?;
        atomic_write(&data_path, &compressed)?;
        atomic_write(&meta_path, &meta_bytes)?;
        Ok(())
    }
}

fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, data)?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn encode_and_decode_round_trip() {
        let cidrs: Vec<Ipv4Net> = vec![
            "1.1.8.0/24".parse().unwrap(),
            "223.5.0.0/16".parse().unwrap(),
            "114.114.114.114/32".parse().unwrap(),
        ];
        let encoded = encode_compressed_cidrs(&cidrs, 20261211).unwrap();
        let (decoded, date) = decode_compressed_cidrs(&encoded).unwrap();
        assert_eq!(date, 20261211);
        assert_eq!(decoded, cidrs);
    }

    #[cfg(feature = "builtin-geoip")]
    #[test]
    fn builtin_asset_decodes_valid_cn_cidrs() {
        let (cidrs, date) = builtin_geoip_cn().unwrap();
        assert!(date >= 20260101, "unexpected builtin date: {date}");
        assert!(cidrs.len() >= 1000, "too few builtin CN CIDRs: {}", cidrs.len());
        // Well-known CN IPs (AliDNS 223.5.5.5, 114DNS 114.114.114.114) must be in geoip:cn
        assert!(cidrs.iter().any(|net| net.contains(&Ipv4Addr::new(223, 5, 5, 5))));
        assert!(cidrs.iter().any(|net| net.contains(&Ipv4Addr::new(114, 114, 114, 114))));
        // Well-known foreign IPs (8.8.8.8, 1.1.1.1) must not be in geoip:cn
        assert!(!cidrs.iter().any(|net| net.contains(&Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!cidrs.iter().any(|net| net.contains(&Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[test]
    fn parser_rejects_default_route_and_skips_ipv6() {
        let text = "# comment\n2400:3200::/32\n223.5.0.0/16\n114.114.114.0/24\n";
        let cidrs = parse_ipv4_cidr_text_with_bounds(text, 2, 100).unwrap();
        assert_eq!(cidrs.len(), 2);
        assert!(parse_ipv4_cidr_text_with_bounds("0.0.0.0/0\n1.1.1.0/24\n", 1, 100).is_err());
    }

    #[cfg(all(feature = "dynamic-http", feature = "builtin-geoip"))]
    #[tokio::test]
    async fn dynamic_preferred_and_falls_back_to_builtin_on_failure() {
        let dir = std::env::temp_dir().join(format!("vnt-geoip-test-{}", uuid::Uuid::new_v4()));
        // 1. Failing upstream falls back to built-in
        let manager = GeoIpManager::new_with_options(
            Some("http://127.0.0.1:1/unreachable.txt".to_string()),
            Some(24),
            None,
            dir.clone(),
            2,
            100,
        );
        manager.initialize().await;
        let status = manager.status();
        assert_eq!(status.source, GeoIpSource::Builtin);
        assert!(status.cidr_count >= 1000);
        assert!(status.last_error.is_some());

        // 2. Working upstream switches to Dynamic and persists cache
        let body = "223.5.0.0/16\n114.114.114.0/24\n";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(response.as_bytes()).await;
        });
        manager.update_config(Some(format!("http://{addr}/cn.txt")), Some(24));
        let updated = manager.update_now().await.unwrap();
        assert_eq!(updated.source, GeoIpSource::Dynamic);
        assert_eq!(updated.cidr_count, 2);
        assert!(updated.last_error.is_none());

        // 3. New manager instance loads persisted Dynamic cache without touching network
        let manager2 = GeoIpManager::new_with_options(
            Some("http://127.0.0.1:1/still-unreachable.txt".to_string()),
            Some(24),
            None,
            dir.clone(),
            2,
            100,
        );
        manager2.initialize().await;
        assert_eq!(manager2.status().source, GeoIpSource::Dynamic);
        assert_eq!(manager2.status().cidr_count, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "utility to regenerate vnt-core/assets/geoip_cn.lz4 from /tmp/geoip_cn_raw.txt"]
    fn generate_builtin_geoip_cn_asset() {
        let raw = std::fs::read_to_string("/tmp/geoip_cn_raw.txt").unwrap();
        let cidrs = parse_ipv4_cidr_text(&raw).unwrap();
        let compressed = encode_compressed_cidrs(&cidrs, 20261211).unwrap();
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/geoip_cn.lz4");
        std::fs::create_dir_all(out.parent().unwrap()).unwrap();
        std::fs::write(&out, &compressed).unwrap();
        println!(
            "Generated {} ({} CIDRs, {} bytes compressed)",
            out.display(),
            cidrs.len(),
            compressed.len()
        );
    }
}
