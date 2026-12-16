use crate::dns_router::rules::{
    BUILTIN_DIRECT_DOMAINS, BUILTIN_OVERSEAS_DOMAINS, DomainRules, DomainSuffixSet,
};
use crate::utils::task_control::TaskGroup;
use anyhow::{Context, ensure};
use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};
use rustp2p_core::socket::LocalInterface;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{self, Display, Formatter};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Default Loyalsoldier plain-text GeoSite rule lists (matching `geoip:cn` upstream).
pub const DEFAULT_GEOSITE_DIRECT_URL: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/direct-list.txt";
pub const DEFAULT_GEOSITE_OVERSEAS_URL: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/gfw.txt";

const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 3600);
const RETRY_INTERVAL: Duration = Duration::from_secs(30 * 60);
const MIN_DYNAMIC_DIRECT_RULES: usize = 500;
const MIN_DYNAMIC_OVERSEAS_RULES: usize = 100;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GeoSiteSource {
    Dynamic,
    #[default]
    Builtin,
}

impl Display for GeoSiteSource {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dynamic => f.write_str("dynamic"),
            Self::Builtin => f.write_str("builtin"),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GeoSiteStatus {
    pub source: GeoSiteSource,
    pub direct_count: usize,
    pub overseas_count: usize,
    pub updated_at: Option<i64>,
    pub last_error: Option<String>,
    pub updating: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GeoSiteCacheMeta {
    updated_at: i64,
    direct_sha256: String,
    overseas_sha256: String,
}

fn default_geosite_cache_dir() -> PathBuf {
    let mut base = crate::geoip::default_cache_dir();
    base.set_file_name("geosite");
    base
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone)]
pub struct GeoSiteManager {
    inner: Arc<GeoSiteManagerInner>,
}

struct GeoSiteManagerInner {
    rules: ArcSwap<DomainRules>,
    base_direct: RwLock<DomainSuffixSet>,
    base_overseas: RwLock<DomainSuffixSet>,
    custom_direct: RwLock<Vec<String>>,
    custom_overseas: RwLock<Vec<String>>,
    status: Mutex<GeoSiteStatus>,
    changes_tx: watch::Sender<Arc<DomainRules>>,
    cache_dir: PathBuf,
    #[cfg_attr(not(feature = "dynamic-http"), allow(dead_code))]
    default_interface: RwLock<Option<LocalInterface>>,
    update_lock: tokio::sync::Mutex<()>,
    wake_updater: tokio::sync::Notify,
}

impl GeoSiteManager {
    pub fn new(default_interface: Option<LocalInterface>) -> Self {
        Self::new_with_dir(default_interface, default_geosite_cache_dir())
    }

    pub(crate) fn new_with_dir(
        default_interface: Option<LocalInterface>,
        cache_dir: PathBuf,
    ) -> Self {
        let base_direct = DomainSuffixSet::from_iter(BUILTIN_DIRECT_DOMAINS.iter().copied());
        let base_overseas = DomainSuffixSet::from_iter(BUILTIN_OVERSEAS_DOMAINS.iter().copied());
        let initial_rules = Arc::new(DomainRules::with_custom(
            base_direct.clone(),
            base_overseas.clone(),
            &[],
            &[],
        ));
        let initial_status = GeoSiteStatus {
            source: GeoSiteSource::Builtin,
            direct_count: initial_rules.direct_count(),
            overseas_count: initial_rules.overseas_count(),
            updated_at: None,
            last_error: None,
            updating: false,
        };
        let (changes_tx, _) = watch::channel(initial_rules.clone());
        Self {
            inner: Arc::new(GeoSiteManagerInner {
                rules: ArcSwap::from(initial_rules),
                base_direct: RwLock::new(base_direct),
                base_overseas: RwLock::new(base_overseas),
                custom_direct: RwLock::new(Vec::new()),
                custom_overseas: RwLock::new(Vec::new()),
                status: Mutex::new(initial_status),
                changes_tx,
                cache_dir,
                default_interface: RwLock::new(default_interface),
                update_lock: tokio::sync::Mutex::new(()),
                wake_updater: tokio::sync::Notify::new(),
            }),
        }
    }

    pub fn rules(&self) -> Arc<DomainRules> {
        self.inner.rules.load_full()
    }

    pub fn status(&self) -> GeoSiteStatus {
        self.inner.status.lock().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<DomainRules>> {
        self.inner.changes_tx.subscribe()
    }

    /// Updates user-defined direct/overseas override domains immediately without restarting DNS.
    pub fn set_custom_domains(&self, direct: &[String], overseas: &[String]) {
        {
            let mut d = self.inner.custom_direct.write();
            let mut o = self.inner.custom_overseas.write();
            if d.as_slice() == direct && o.as_slice() == overseas {
                return;
            }
            *d = direct.to_vec();
            *o = overseas.to_vec();
        }
        self.rebuild_rules();
    }

    /// Loads any valid dynamic GeoSite cache from disk instantly; if missing or stale,
    /// wakes the background updater without blocking startup.
    pub fn initialize_sync(&self) {
        if let Ok((direct, overseas, meta)) = self.load_disk_cache() {
            log::info!(
                "Loaded dynamic GeoSite cache (direct={}, overseas={}, updated_at={})",
                direct.len(),
                overseas.len(),
                meta.updated_at
            );
            self.publish_base(direct, overseas, GeoSiteSource::Dynamic, Some(meta.updated_at), None);
            let age = now_unix_secs().saturating_sub(meta.updated_at);
            if age >= DEFAULT_REFRESH_INTERVAL.as_secs() as i64 {
                self.inner.wake_updater.notify_one();
            }
        } else {
            self.inner.wake_updater.notify_one();
        }
    }

    /// Spawns a cancellable background updater that refreshes `direct-list.txt` & `gfw.txt`.
    pub fn spawn_updater_with_cancel(&self, task_group: &TaskGroup, cancel: CancellationToken) {
        let manager = self.clone();
        task_group.spawn(async move {
            loop {
                let wait_duration = {
                    let status = manager.inner.status.lock();
                    if status.source == GeoSiteSource::Dynamic {
                        DEFAULT_REFRESH_INTERVAL
                    } else {
                        RETRY_INTERVAL
                    }
                };
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = manager.inner.wake_updater.notified() => {}
                    _ = tokio::time::sleep(wait_duration) => {}
                }
                if cancel.is_cancelled() {
                    break;
                }
                if let Err(error) = manager.update_now().await {
                    log::debug!("Background GeoSite refresh skipped/failed: {error:#}");
                }
            }
        });
    }

    /// Triggers an immediate dynamic fetch of full `geosite:cn` (`direct-list.txt`) & `gfw.txt`.
    pub async fn update_now(&self) -> anyhow::Result<GeoSiteStatus> {
        let _guard = self.inner.update_lock.lock().await;
        {
            let mut status = self.inner.status.lock();
            status.updating = true;
        }
        match self.fetch_dynamic_remote().await {
            Ok((direct_text, overseas_text)) => {
                let direct = DomainSuffixSet::from_rule_text(&direct_text);
                let overseas = DomainSuffixSet::from_rule_text(&overseas_text);
                ensure!(
                    direct.len() >= MIN_DYNAMIC_DIRECT_RULES,
                    "GeoSite direct list too small ({})",
                    direct.len()
                );
                ensure!(
                    overseas.len() >= MIN_DYNAMIC_OVERSEAS_RULES,
                    "GeoSite overseas list too small ({})",
                    overseas.len()
                );
                let updated_at = now_unix_secs();
                if let Err(error) =
                    self.save_disk_cache(direct_text.as_bytes(), overseas_text.as_bytes(), updated_at)
                {
                    log::warn!("Failed to persist GeoSite disk cache: {error:#}");
                }
                log::info!(
                    "Updated dynamic GeoSite database (direct={}, overseas={})",
                    direct.len(),
                    overseas.len()
                );
                self.publish_base(direct, overseas, GeoSiteSource::Dynamic, Some(updated_at), None);
                Ok(self.status())
            }
            Err(error) => {
                let msg = format!("{error:#}");
                {
                    let mut status = self.inner.status.lock();
                    status.updating = false;
                    status.last_error = Some(msg);
                }
                Err(error)
            }
        }
    }

    #[cfg(feature = "dynamic-http")]
    async fn fetch_dynamic_remote(&self) -> anyhow::Result<(String, String)> {
        let iface = self.inner.default_interface.read().clone();
        // Fetch via system/tunnel routing first (GitHub is often reachable via VNT tunnel),
        // falling back to physical interface if needed.
        let fetch_one = |url: &'static str, iface: Option<LocalInterface>| async move {
            match fetch_text_with_timeout(url, None).await {
                Ok(text) => Ok(text),
                Err(tunnel_err) => {
                    if iface.is_some() {
                        fetch_text_with_timeout(url, iface.as_ref())
                            .await
                            .with_context(|| {
                                format!("fetch {url} failed (default: {tunnel_err:#})")
                            })
                    } else {
                        Err(tunnel_err).with_context(|| format!("fetch {url} failed"))
                    }
                }
            }
        };
        let (direct_res, overseas_res) = tokio::join!(
            fetch_one(DEFAULT_GEOSITE_DIRECT_URL, iface.clone()),
            fetch_one(DEFAULT_GEOSITE_OVERSEAS_URL, iface),
        );
        Ok((direct_res?, overseas_res?))
    }

    #[cfg(not(feature = "dynamic-http"))]
    async fn fetch_dynamic_remote(&self) -> anyhow::Result<(String, String)> {
        anyhow::bail!("当前 mini 构建未启用 dynamic-http，使用内置精简 GeoSite 规则")
    }

    fn publish_base(
        &self,
        direct: DomainSuffixSet,
        overseas: DomainSuffixSet,
        source: GeoSiteSource,
        updated_at: Option<i64>,
        last_error: Option<String>,
    ) {
        *self.inner.base_direct.write() = direct;
        *self.inner.base_overseas.write() = overseas;
        self.rebuild_rules();
        let rules = self.inner.rules.load();
        let mut status = self.inner.status.lock();
        status.source = source;
        status.direct_count = rules.direct_count();
        status.overseas_count = rules.overseas_count();
        if updated_at.is_some() {
            status.updated_at = updated_at;
        }
        status.last_error = last_error;
        status.updating = false;
    }

    fn rebuild_rules(&self) {
        let base_direct = self.inner.base_direct.read().clone();
        let base_overseas = self.inner.base_overseas.read().clone();
        let custom_direct = self.inner.custom_direct.read().clone();
        let custom_overseas = self.inner.custom_overseas.read().clone();
        let next = Arc::new(DomainRules::with_custom(
            base_direct,
            base_overseas,
            &custom_direct,
            &custom_overseas,
        ));
        let direct_count = next.direct_count();
        let overseas_count = next.overseas_count();
        self.inner.rules.store(next.clone());
        {
            let mut status = self.inner.status.lock();
            status.direct_count = direct_count;
            status.overseas_count = overseas_count;
        }
        let _ = self.inner.changes_tx.send(next);
    }

    fn cache_paths(&self) -> (PathBuf, PathBuf, PathBuf) {
        (
            self.inner.cache_dir.join("geosite_direct.lz4"),
            self.inner.cache_dir.join("geosite_overseas.lz4"),
            self.inner.cache_dir.join("geosite.meta.json"),
        )
    }

    fn load_disk_cache(&self) -> anyhow::Result<(DomainSuffixSet, DomainSuffixSet, GeoSiteCacheMeta)> {
        let (direct_path, overseas_path, meta_path) = self.cache_paths();
        let meta_bytes = std::fs::read(&meta_path).context("read geosite cache metadata")?;
        let meta: GeoSiteCacheMeta =
            serde_json::from_slice(&meta_bytes).context("parse geosite cache metadata")?;
        let direct_lz4 = std::fs::read(&direct_path).context("read geosite direct cache")?;
        let overseas_lz4 = std::fs::read(&overseas_path).context("read geosite overseas cache")?;
        ensure!(
            sha256_hex(&direct_lz4) == meta.direct_sha256
                && sha256_hex(&overseas_lz4) == meta.overseas_sha256,
            "geosite cache checksum mismatch"
        );
        let direct_raw = lz4_flex::decompress_size_prepended(&direct_lz4)
            .map_err(|e| anyhow::anyhow!("decompress geosite direct failed: {e}"))?;
        let overseas_raw = lz4_flex::decompress_size_prepended(&overseas_lz4)
            .map_err(|e| anyhow::anyhow!("decompress geosite overseas failed: {e}"))?;
        let direct_text = std::str::from_utf8(&direct_raw).context("geosite direct utf8")?;
        let overseas_text = std::str::from_utf8(&overseas_raw).context("geosite overseas utf8")?;
        let direct = DomainSuffixSet::from_rule_text(direct_text);
        let overseas = DomainSuffixSet::from_rule_text(overseas_text);
        ensure!(
            direct.len() >= MIN_DYNAMIC_DIRECT_RULES && overseas.len() >= MIN_DYNAMIC_OVERSEAS_RULES,
            "geosite cache entries below sanity threshold"
        );
        Ok((direct, overseas, meta))
    }

    fn save_disk_cache(
        &self,
        direct_raw: &[u8],
        overseas_raw: &[u8],
        updated_at: i64,
    ) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.inner.cache_dir).context("create geosite cache dir")?;
        let (direct_path, overseas_path, meta_path) = self.cache_paths();
        let direct_lz4 = lz4_flex::compress_prepend_size(direct_raw);
        let overseas_lz4 = lz4_flex::compress_prepend_size(overseas_raw);
        let meta = GeoSiteCacheMeta {
            updated_at,
            direct_sha256: sha256_hex(&direct_lz4),
            overseas_sha256: sha256_hex(&overseas_lz4),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta)?;
        std::fs::write(&direct_path, &direct_lz4)?;
        std::fs::write(&overseas_path, &overseas_lz4)?;
        std::fs::write(&meta_path, &meta_bytes)?;
        Ok(())
    }
}

#[cfg(feature = "dynamic-http")]
async fn fetch_text_with_timeout(
    url: &str,
    interface: Option<&LocalInterface>,
) -> anyhow::Result<String> {
    const MAX_GEOSITE_BYTES: usize = 4 * 1024 * 1024;
    tokio::time::timeout(
        Duration::from_secs(25),
        crate::utils::http_get::http_get_text_with_limit(url, interface, MAX_GEOSITE_BYTES),
    )
    .await
    .map_err(|_| anyhow::anyhow!("请求 {url} 超时"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_router::rules::DomainRuleClass;

    #[test]
    fn custom_domains_and_disk_cache_round_trip() {
        let dir = std::env::temp_dir().join(format!("vnt-geosite-test-{}", uuid::Uuid::new_v4()));
        let mgr = GeoSiteManager::new_with_dir(None, dir.clone());
        assert_eq!(mgr.status().source, GeoSiteSource::Builtin);

        mgr.set_custom_domains(&["internal.example.org".into()], &["force-out.cn".into()]);
        let rules = mgr.rules();
        assert_eq!(rules.classify("internal.example.org"), DomainRuleClass::Direct);
        assert_eq!(rules.classify("force-out.cn"), DomainRuleClass::Overseas);

        // Write synthetic dynamic cache meeting minimum bounds and reload.
        let direct_text: String = (0..600).map(|i| format!("site{i}.cn-demo.test\n")).collect();
        let overseas_text: String = (0..150).map(|i| format!("over{i}.global.test\n")).collect();
        mgr.save_disk_cache(direct_text.as_bytes(), overseas_text.as_bytes(), 1_700_000_000)
            .unwrap();

        let mgr2 = GeoSiteManager::new_with_dir(None, dir.clone());
        mgr2.initialize_sync();
        assert_eq!(mgr2.status().source, GeoSiteSource::Dynamic);
        assert_eq!(
            mgr2.rules().classify("sub.site42.cn-demo.test"),
            DomainRuleClass::Direct
        );
        assert_eq!(
            mgr2.rules().classify("over99.global.test"),
            DomainRuleClass::Overseas
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
