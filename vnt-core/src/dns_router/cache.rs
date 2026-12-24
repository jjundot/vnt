use crate::dns_router::wire;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const MAX_RESPONSE_ENTRIES: usize = 2048;
const MAX_VERDICT_ENTRIES: usize = 2048;
const MIN_CACHE_TTL_SECS: u32 = 30;
const MAX_CACHE_TTL_SECS: u32 = 3600;
const NEGATIVE_TTL_SECS: u32 = 60;
const MIN_VERDICT_TTL_SECS: u32 = 300;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainVerdict {
    Direct,
    Overseas,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CacheScope {
    FullTunnel(Option<Ipv4Addr>),
    Split(Option<Ipv4Addr>),
    DirectOnly,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct CacheKey {
    scope: CacheScope,
    qname: String,
    qtype: u16,
    qclass: u16,
}

#[derive(Clone)]
struct CachedResponse {
    bytes: Vec<u8>,
    inserted_at: Instant,
    expires_at: Instant,
}

#[derive(Clone, Copy)]
struct CachedVerdict {
    verdict: DomainVerdict,
    inserted_at: Instant,
    expires_at: Instant,
}

#[derive(Default)]
struct CacheInner {
    responses: HashMap<CacheKey, CachedResponse>,
    verdicts: HashMap<String, CachedVerdict>,
}

/// Simple, bounded, TTL-aware in-memory DNS response & domain verdict cache.
#[derive(Default)]
pub struct DnsCache {
    inner: Mutex<CacheInner>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_response(
        &self,
        scope: CacheScope,
        qname: &str,
        qtype: u16,
        qclass: u16,
        tx_id: u16,
    ) -> Option<Vec<u8>> {
        let now = Instant::now();
        let key = CacheKey {
            scope,
            qname: qname.to_owned(),
            qtype,
            qclass,
        };
        let mut inner = self.inner.lock();
        if let Some(entry) = inner.responses.get(&key) {
            if now < entry.expires_at {
                let mut bytes = entry.bytes.clone();
                wire::set_tx_id(&mut bytes, tx_id);
                return Some(bytes);
            }
            inner.responses.remove(&key);
        }
        None
    }

    pub fn insert_response(
        &self,
        scope: CacheScope,
        qname: &str,
        qtype: u16,
        qclass: u16,
        bytes: Vec<u8>,
        raw_ttl: Option<u32>,
    ) {
        let now = Instant::now();
        let ttl_secs = match raw_ttl {
            Some(ttl) => ttl.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS),
            None => NEGATIVE_TTL_SECS,
        };
        let expires_at = now + Duration::from_secs(u64::from(ttl_secs));
        let key = CacheKey {
            scope,
            qname: qname.to_owned(),
            qtype,
            qclass,
        };

        let mut inner = self.inner.lock();
        if inner.responses.len() >= MAX_RESPONSE_ENTRIES && !inner.responses.contains_key(&key) {
            inner.responses.retain(|_, v| now < v.expires_at);
            if inner.responses.len() >= MAX_RESPONSE_ENTRIES {
                // Evict ~1/8 oldest entries to keep O(1) amortized insertions.
                let mut by_age: Vec<(CacheKey, Instant)> = inner
                    .responses
                    .iter()
                    .map(|(k, v)| (k.clone(), v.inserted_at))
                    .collect();
                by_age.sort_unstable_by_key(|(_, ts)| *ts);
                let evict_count = (MAX_RESPONSE_ENTRIES / 8).max(1);
                for (old_key, _) in by_age.into_iter().take(evict_count) {
                    inner.responses.remove(&old_key);
                }
            }
        }
        inner.responses.insert(
            key,
            CachedResponse {
                bytes,
                inserted_at: now,
                expires_at,
            },
        );
    }

    pub fn get_verdict(&self, qname: &str) -> Option<DomainVerdict> {
        let now = Instant::now();
        let mut inner = self.inner.lock();
        if let Some(entry) = inner.verdicts.get(qname).copied() {
            if now < entry.expires_at {
                return Some(entry.verdict);
            }
            inner.verdicts.remove(qname);
        }
        None
    }

    pub fn insert_verdict(&self, qname: &str, verdict: DomainVerdict, raw_ttl: Option<u32>) {
        let now = Instant::now();
        let ttl_secs = raw_ttl
            .unwrap_or(MIN_VERDICT_TTL_SECS)
            .clamp(MIN_VERDICT_TTL_SECS, MAX_CACHE_TTL_SECS);
        let expires_at = now + Duration::from_secs(u64::from(ttl_secs));

        let mut inner = self.inner.lock();
        if inner.verdicts.len() >= MAX_VERDICT_ENTRIES && !inner.verdicts.contains_key(qname) {
            inner.verdicts.retain(|_, v| now < v.expires_at);
            if inner.verdicts.len() >= MAX_VERDICT_ENTRIES {
                let mut by_age: Vec<(String, Instant)> = inner
                    .verdicts
                    .iter()
                    .map(|(k, v)| (k.clone(), v.inserted_at))
                    .collect();
                by_age.sort_unstable_by_key(|(_, ts)| *ts);
                let evict_count = (MAX_VERDICT_ENTRIES / 8).max(1);
                for (old_key, _) in by_age.into_iter().take(evict_count) {
                    inner.verdicts.remove(&old_key);
                }
            }
        }
        inner.verdicts.insert(
            qname.to_owned(),
            CachedVerdict {
                verdict,
                inserted_at: now,
                expires_at,
            },
        );
    }

    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.responses.clear();
        inner.verdicts.clear();
    }

    pub fn len(&self) -> usize {
        self.inner.lock().responses.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_response_and_patches_transaction_id() {
        let cache = DnsCache::new();
        let query = wire::build_simple_query(0x1111, "example.com", wire::QTYPE_A).unwrap();
        let parsed = wire::parse_query(&query).unwrap();
        let resp = wire::build_empty_response(&query, &parsed, wire::RCODE_NOERROR);

        cache.insert_response(
            CacheScope::Split(None),
            "example.com",
            wire::QTYPE_A,
            wire::QCLASS_IN,
            resp,
            Some(60),
        );
        let hit = cache
            .get_response(
                CacheScope::Split(None),
                "example.com",
                wire::QTYPE_A,
                wire::QCLASS_IN,
                0x9988,
            )
            .unwrap();
        assert_eq!(u16::from_be_bytes([hit[0], hit[1]]), 0x9988);
        assert!(
            cache
                .get_response(
                    CacheScope::Split(Some(Ipv4Addr::new(192, 168, 226, 22))),
                    "example.com",
                    wire::QTYPE_A,
                    wire::QCLASS_IN,
                    0x9988,
                )
                .is_none()
        );
        assert!(
            cache
                .get_response(
                    CacheScope::DirectOnly,
                    "example.com",
                    wire::QTYPE_A,
                    wire::QCLASS_IN,
                    0x9988,
                )
                .is_none()
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn caches_and_clears_domain_verdicts() {
        let cache = DnsCache::new();
        cache.insert_verdict("foo.example", DomainVerdict::Overseas, Some(120));
        assert_eq!(cache.get_verdict("foo.example"), Some(DomainVerdict::Overseas));
        cache.clear();
        assert_eq!(cache.get_verdict("foo.example"), None);
        assert_eq!(cache.len(), 0);
    }
}
