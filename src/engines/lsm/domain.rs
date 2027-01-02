//! Domain management layer for logical isolation and multi-tenancy.
//!
//! Implements a domain-scoped facade over `LsmStorageEngine`. Each domain gets a
//! deterministic system prefix derived from its name via FNV-64a; all KV operations
//! are transparently prefixed so keys from different domains never collide.
//!
//! Lifecycle and runtime state:
//! - `DomainState`: active vs. deleting (lazy background purge).
//! - `DomainRuntime`: non-serializable per-domain state (rate limiter).
//! - `DomainPurger`: background task that tombstones keys of deleting domains.
//!
//! Per-domain statistics are recorded in the `MetricsStore`.

use crate::control::{ControlPlane, Engine};
use crate::core::coop::{on_give_up, YieldEvery};
use crate::core::events::Resume;
use crate::engines::lsm::engine::{BatchOp, LsmEngineConfig, LsmStorageEngine};
use crate::engines::lsm::rate_limiter::{DomainQuota, RateLimiter};
use crate::engines::lsm::reader::{GetResult, Snapshot};
use crate::engines::lsm::watcher::{WalEvent, WatchMessage};
use crate::metrics::window::MetricsWindow;
use crate::metrics::MetricsStore;
use crate::storage::UnreadableRecord;
use anyhow::{anyhow, Result};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};
use tokio::sync::broadcast;

const SYS_DOMAIN_PREFIX: &[u8] = b"__sys:domain:";

/// Keys the post-scan loops of one method process between two yields; they
/// share one counter.
const KEY_LOOP_YIELD_INTERVAL: u32 = 4096;

/// Single-key write lock shards per domain. Not configurable — the number
/// only caps how often a conditional write waits on writes to other keys.
const KEY_WRITE_SHARDS: usize = 64;

/// Strips the domain's system prefix off every scanned key.
async fn strip_domain_prefix(raw_keys: Vec<Vec<u8>>, prefix_len: usize, coop: &mut YieldEvery) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(raw_keys.len());
    for key in raw_keys {
        coop.tick().await;
        out.push(key[prefix_len..].to_vec());
    }
    out
}

/// Keeps the user-keys containing `needle` (case-sensitive). A non-UTF-8 key
/// would be an invariant break (key validation guarantees UTF-8 keys) — skip
/// it rather than fail the request.
async fn filter_contains(keys: Vec<Vec<u8>>, needle: &str, coop: &mut YieldEvery) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for key in keys {
        coop.tick().await;
        if std::str::from_utf8(&key).is_ok_and(|s| s.contains(needle)) {
            out.push(key);
        }
    }
    out
}

/// Takes the page `offset..offset + limit` of `keys`; every key it skips or
/// leaves over ticks `coop`, so dropping them yields too.
async fn take_page(keys: Vec<Vec<u8>>, offset: usize, limit: usize, coop: &mut YieldEvery) -> Vec<Vec<u8>> {
    let mut page = Vec::with_capacity(keys.len().saturating_sub(offset).min(limit));
    for (i, key) in keys.into_iter().enumerate() {
        if i >= offset && page.len() < limit {
            page.push(key);
        } else {
            coop.tick().await;
        }
    }
    page
}

/// Counts `keys`, releasing them one by one; every key ticks `coop`, so
/// dropping the list yields too.
async fn count_and_release(keys: Vec<Vec<u8>>, coop: &mut YieldEvery) -> u64 {
    let mut count = 0;
    for _ in keys {
        coop.tick().await;
        count += 1;
    }
    count
}

/// Configuration for the domain management layer.
pub struct DomainConfig {
    pub max_user_key_length: usize,
    pub max_value_size: usize,
    pub default_domain: String,
    pub default_read_iops: u32,
    pub default_write_iops: u32,
    pub purger_batch_size: usize,
    pub purger_interval_secs: u64,
    pub max_bulk_delete_keys: usize,
}

impl Default for DomainConfig {
    fn default() -> Self {
        Self {
            max_user_key_length: 256,
            max_value_size: LsmEngineConfig::default().max_value_size,
            default_domain: "default".to_string(),
            default_read_iops: 1000,
            default_write_iops: 500,
            purger_batch_size: 100,
            purger_interval_secs: 5,
            max_bulk_delete_keys: 10_000,
        }
    }
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Longest TTL of a key: 100 years of 365 days.
pub(crate) const MAX_TTL_SECS: u64 = 3_153_600_000;

/// Accepts a TTL of 1 to [`MAX_TTL_SECS`] seconds.
pub(crate) fn check_ttl(ttl_secs: u64) -> Result<()> {
    anyhow::ensure!(
        ttl_secs != 0,
        "400 Bad Request: ttl must be at least 1 second; write the key without a ttl to keep it until it is deleted"
    );
    anyhow::ensure!(
        ttl_secs <= MAX_TTL_SECS,
        "400 Bad Request: ttl of {ttl_secs} seconds exceeds the maximum of {MAX_TTL_SECS}; \
         write the key without expiry to keep it until it is deleted"
    );
    Ok(())
}

/// [`expire_at_from`] at the current wall-clock second.
pub(crate) fn expire_at_from_ttl(ttl_secs: u64) -> u64 {
    expire_at_from(now_secs(), ttl_secs)
}

/// Absolute expiry stamp for a TTL in seconds, `now` in whole seconds. The
/// extra second compensates the sub-second remainder the truncation drops,
/// which would expire the entry early.
pub(crate) fn expire_at_from(now: u64, ttl_secs: u64) -> u64 {
    now + ttl_secs + 1
}

pub(crate) fn fnv64(data: &[u8]) -> u64 {
    const OFFSET: u64 = 14695981039346656037;
    const PRIME: u64 = 1099511628211;
    let mut h = OFFSET;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

/// Length of the internal key prefix `d:<16 hex>:` every domain key carries.
pub const DOMAIN_KEY_PREFIX_LEN: usize = 19;

/// Longest user key the domain layer accepts: the prefixed key must fit
/// `lsm.max_key_length`, otherwise accepted keys fail in the engine (500).
pub(crate) fn effective_user_key_limit(max_user_key_length: usize, lsm_max_key_length: usize) -> usize {
    max_user_key_length.min(lsm_max_key_length.saturating_sub(DOMAIN_KEY_PREFIX_LEN))
}

fn generate_prefix(name: &str) -> Vec<u8> {
    format!("d:{:016x}:", fnv64(name.as_bytes())).into_bytes()
}

pub(crate) fn sys_key(name: &str) -> Vec<u8> {
    let mut k = SYS_DOMAIN_PREFIX.to_vec();
    k.extend_from_slice(name.as_bytes());
    k
}

fn deleting_error(name: &str) -> anyhow::Error {
    anyhow!("410 Gone: Domain '{}' is being deleted", name)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub enum DomainState {
    #[default]
    Active,
    Deleting,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Domain {
    pub name: String,
    pub system_prefix: Vec<u8>,
    pub created_at: u64,
    /// Lifecycle state — `Active` or `Deleting` (lazy background purge).
    #[serde(default)]
    pub state: DomainState,
    /// Single-key writes over REST must carry `If-Match` or
    /// `If-None-Match: *`; fixed at creation.
    #[serde(default)]
    pub require_conditional_writes: bool,
}

impl Domain {
    fn new(name: &str, require_conditional_writes: bool) -> Self {
        Domain {
            name: name.to_string(),
            system_prefix: generate_prefix(name),
            created_at: now_secs(),
            state: DomainState::Active,
            require_conditional_writes,
        }
    }
}

/// Non-serializable, per-domain in-memory state.
struct DomainRuntime {
    rate_limiter: RateLimiter,
    /// The domain's metrics window, fetched on its first read and kept, so
    /// reads record without a lookup.
    metrics_window: OnceLock<Arc<MetricsWindow>>,
    /// Single-key write locks, sharded by key. A conditional write holds its
    /// shard exclusively from the precondition check through the write, so
    /// no other write of that key falls in between; unconditional writes
    /// hold it shared and keep running side by side.
    key_write_locks: [tokio::sync::RwLock<()>; KEY_WRITE_SHARDS],
    /// Set once the domain turns `Deleting`, never cleared: a domain created
    /// again under the same name gets a runtime of its own.
    deleting: AtomicBool,
}

impl DomainRuntime {
    fn new(quota: DomainQuota) -> Arc<Self> {
        Arc::new(Self {
            rate_limiter: RateLimiter::new(quota),
            metrics_window: OnceLock::new(),
            key_write_locks: std::array::from_fn(|_| tokio::sync::RwLock::new(())),
            deleting: AtomicBool::new(false),
        })
    }

    fn mark_deleting(&self) {
        self.deleting.store(true, Ordering::Release);
    }

    fn key_write_lock(&self, user_key: &[u8]) -> &tokio::sync::RwLock<()> {
        &self.key_write_locks[(fnv64(user_key) % KEY_WRITE_SHARDS as u64) as usize]
    }
}

/// Holds the domains: lookup, listing and recovery. Creates and deletes run
/// through the control plane, one at a time.
pub struct DomainRegistry {
    /// Persistent domain metadata (name → Domain), cached in memory.
    domains: RwLock<HashMap<String, Domain>>,
    /// The domain records the recovery could not read.
    unreadable: Vec<UnreadableRecord>,
    /// Non-serializable runtime state (rate limiter).
    runtimes: RwLock<HashMap<String, Arc<DomainRuntime>>>,
    engine: Arc<LsmStorageEngine>,
    config: DomainConfig,
    metrics: Arc<MetricsStore>,
    /// Unset for a standalone registry, whose purger then finalizes directly.
    control: OnceLock<Arc<ControlPlane>>,
}

impl DomainRegistry {
    /// Recovers the registry from the engine.
    pub async fn recover(
        engine: Arc<LsmStorageEngine>,
        config: DomainConfig,
        metrics: Arc<MetricsStore>,
    ) -> Result<Self> {
        let mut registry = Self {
            domains: RwLock::new(HashMap::new()),
            unreadable: Vec::new(),
            runtimes: RwLock::new(HashMap::new()),
            engine,
            config,
            metrics,
            control: OnceLock::new(),
        };
        registry.load_from_engine().await?;
        Ok(registry)
    }

    /// Tests only: [`Self::recover`], then the default domain unless it
    /// exists in any state, as a start creates it.
    #[cfg(test)]
    pub(crate) async fn recover_with_default(
        engine: Arc<LsmStorageEngine>,
        config: DomainConfig,
        metrics: Arc<MetricsStore>,
    ) -> Result<Self> {
        let registry = Self::recover(engine, config, metrics).await?;
        let name = registry.config.default_domain.clone();
        if registry.get_domain_any(&name).is_none() {
            registry.create_domain(&name).await?;
        }
        Ok(registry)
    }

    /// The domain records the recovery could not read.
    pub(crate) fn unreadable(&self) -> &[UnreadableRecord] {
        &self.unreadable
    }

    /// Returns a reference to the underlying storage engine.
    pub fn engine(&self) -> &Arc<LsmStorageEngine> {
        &self.engine
    }

    /// The metrics store the domains record into.
    pub fn metrics(&self) -> &Arc<MetricsStore> {
        &self.metrics
    }

    /// Set once at startup, before the purger runs.
    pub(crate) fn attach_control_plane(&self, control: Arc<ControlPlane>) {
        let _ = self.control.set(control);
    }

    /// Removes a purged domain — through the control plane once attached.
    async fn finish_purge(&self, name: &str) -> Result<()> {
        match self.control.get() {
            Some(control) => control.finalize_deletion(Engine::Kv, name).await,
            None => self.finalize_domain_deletion(name).await,
        }
    }

    fn make_runtime(&self) -> Arc<DomainRuntime> {
        DomainRuntime::new(DomainQuota {
            read_iops: self.config.default_read_iops,
            write_iops: self.config.default_write_iops,
        })
    }

    /// Loads all persisted domains. A record it cannot read goes into
    /// [`Self::unreadable`]; the domain reconciliation of the start writes it
    /// anew or stops.
    async fn load_from_engine(&mut self) -> Result<()> {
        let sys_keys = self.engine.scan_keys(SYS_DOMAIN_PREFIX).await?;
        let mut loaded = Vec::new();
        for key in sys_keys {
            let snap = self.engine.snapshot().await;
            if let Some(value) = self.engine.get_with_snapshot(&key, snap.snapshot()).await?.into_option() {
                match serde_json::from_slice::<Domain>(&value) {
                    Ok(domain) => loaded.push(domain),
                    Err(e) => self.unreadable.push(UnreadableRecord { key, error: e.to_string() }),
                }
            }
        }
        let mut cache = self.domains.write();
        let mut runtimes = self.runtimes.write();
        for domain in loaded {
            let runtime = self.make_runtime();
            if domain.state == DomainState::Deleting {
                runtime.mark_deleting();
            }
            runtimes.insert(domain.name.clone(), runtime);
            cache.insert(domain.name.clone(), domain);
        }
        Ok(())
    }

    /// Creates a new domain. Returns `Err` (409-style) if the name already exists.
    #[cfg(test)]
    pub(crate) async fn create_domain(&self, name: &str) -> Result<Domain> {
        self.create_domain_with(name, false).await
    }

    /// Creates a new domain with its [`Domain::require_conditional_writes`]
    /// setting; `Err` (409-style) if the name already exists. The check and
    /// the insert span an await: callers must not run two lifecycle changes
    /// at once.
    pub(crate) async fn create_domain_with(&self, name: &str, require_conditional_writes: bool) -> Result<Domain> {
        if self.domains.read().contains_key(name) {
            return Err(anyhow!("409 Conflict: Domain '{}' already exists", name));
        }
        let domain = Domain::new(name, require_conditional_writes);
        let data = serde_json::to_vec(&domain)?;
        self.engine.put(&sys_key(name), &data).await?;
        self.runtimes.write().insert(name.to_string(), self.make_runtime());
        self.domains.write().insert(name.to_string(), domain.clone());
        // The engine write above raised the epoch before `list_domains` changed.
        self.engine.raise_change_epoch();
        Ok(domain)
    }

    /// Looks up an **active** domain by name. Returns `None` for deleting domains.
    pub async fn get_domain(&self, name: &str) -> Result<Option<Domain>> {
        {
            let cache = self.domains.read();
            if let Some(d) = cache.get(name) {
                if d.state == DomainState::Deleting {
                    return Ok(None);
                }
                return Ok(Some(d.clone()));
            }
        }
        // Engine fallback (e.g. after a cold start that didn't hit load_from_engine).
        let key = sys_key(name);
        let snap = self.engine.snapshot().await;
        if let Some(value) = self.engine.get_with_snapshot(&key, snap.snapshot()).await?.into_option() {
            let domain: Domain = serde_json::from_slice(&value)?;
            if domain.state == DomainState::Deleting {
                return Ok(None);
            }
            let rt = self.make_runtime();
            self.runtimes
                .write()
                .entry(name.to_string())
                .or_insert_with(|| rt);
            self.domains.write().insert(name.to_string(), domain.clone());
            return Ok(Some(domain));
        }
        Ok(None)
    }

    /// Looks up a domain in any state.
    pub fn get_domain_any(&self, name: &str) -> Option<Domain> {
        self.domains.read().get(name).cloned()
    }

    /// Lists all **active** domains.
    pub async fn list_domains(&self) -> Result<Vec<Domain>> {
        Ok(self
            .domains
            .read()
            .values()
            .filter(|d| d.state == DomainState::Active)
            .cloned()
            .collect())
    }

    /// Transitions the domain to `Deleting` state and persists the change;
    /// stores taken before refuse every write from then on.
    ///
    /// Returns `Err` if the domain doesn't exist. Physical key cleanup is
    /// handled asynchronously by `DomainPurger`.
    pub(crate) async fn delete_domain(&self, name: &str) -> Result<()> {
        let mut domain = {
            let cache = self.domains.read();
            cache
                .get(name)
                .cloned()
                .ok_or_else(|| anyhow!("404 Not Found: Domain '{}' not found", name))?
        };
        domain.state = DomainState::Deleting;
        let data = serde_json::to_vec(&domain)?;
        self.engine.put(&sys_key(name), &data).await?;
        if let Some(runtime) = self.runtimes.read().get(name) {
            runtime.mark_deleting();
        }
        self.domains.write().insert(name.to_string(), domain);
        // The engine write above raised the epoch before `list_domains` changed.
        self.engine.raise_change_epoch();
        Ok(())
    }

    /// Lists domains currently in `Deleting` state (used by `DomainPurger`).
    pub fn list_deleting_domains(&self) -> Vec<Domain> {
        self.domains
            .read()
            .values()
            .filter(|d| d.state == DomainState::Deleting)
            .cloned()
            .collect()
    }

    /// Finalises a purged domain: removes metadata from engine and cache.
    pub(crate) async fn finalize_domain_deletion(&self, name: &str) -> Result<()> {
        self.engine.write_tombstone(&sys_key(name)).await?;
        // Runtime, then domain: a create_domain that passed the domains check
        // cannot lose its freshly inserted runtime.
        self.runtimes.write().remove(name);
        self.domains.write().remove(name);
        Ok(())
    }

    /// Returns a `DomainStore` for the named **active** domain.
    ///
    /// Returns `Err` with "410 Gone" prefix if the domain is in `Deleting` state,
    /// or "404 Not Found" prefix if it doesn't exist.
    pub async fn store(&self, name: &str) -> Result<DomainStore> {
        let (domain, runtime) = {
            let cache = self.domains.read();
            match cache.get(name) {
                None => return Err(anyhow!("404 Not Found: Domain '{}' not found", name)),
                Some(d) if d.state == DomainState::Deleting => return Err(deleting_error(name)),
                Some(d) => {
                    let rt = self
                        .runtimes
                        .read()
                        .get(name)
                        .cloned()
                        .ok_or_else(|| anyhow!("internal: no runtime for domain '{}'", name))?;
                    (d.clone(), rt)
                }
            }
        };
        Ok(DomainStore {
            domain,
            engine: Arc::clone(&self.engine),
            runtime,
            max_user_key_len: self.config.max_user_key_length,
            max_value_size: self.config.max_value_size,
            max_bulk_delete_keys: self.config.max_bulk_delete_keys,
            metrics: Arc::clone(&self.metrics),
        })
    }

    /// Returns a `DomainStore` for the built-in default domain.
    pub async fn default_store(&self) -> Result<DomainStore> {
        self.store(&self.config.default_domain).await
    }
}

/// Domain-scoped facade over `LsmStorageEngine`.
///
/// All operations transparently prepend `domain.system_prefix` to every key
/// and enforce per-domain rate limits before touching the engine.
pub struct DomainStore {
    domain: Domain,
    engine: Arc<LsmStorageEngine>,
    runtime: Arc<DomainRuntime>,
    max_user_key_len: usize,
    max_value_size: usize,
    max_bulk_delete_keys: usize,
    metrics: Arc<MetricsStore>,
}

/// Key metadata without the value bytes: TTL expiry and the
/// write time of the newest visible version. Backs `GET …/{key}/meta`;
/// never dereferences a VLog pointer.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyMeta {
    /// Absolute Unix seconds; 0 = no TTL set.
    pub expire_at: u64,
    /// Unix milliseconds of the newest visible version's write.
    pub last_modified_ms: u64,
}

/// Result of starting (or resuming) a KV watch: `resume` is already
/// domain-filtered/stripped, `rx` is the live stream, `epoch` the epoch of
/// its event ids.
pub struct WatchStart {
    pub resume: Resume<WalEvent>,
    pub rx: broadcast::Receiver<WatchMessage>,
    pub epoch: u64,
}

/// The change a single-key write makes.
#[derive(Debug, Clone, Copy)]
pub enum KeyWrite<'a> {
    /// Upserts `value`; with `ttl_secs` it expires that many seconds from now.
    Put { value: &'a [u8], ttl_secs: Option<u64> },
    /// Sets the NULL state.
    Null,
    /// Tombstones the key.
    Delete,
}

/// A precondition of a single-key write, checked against the write stamp of
/// the key's visible version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precondition {
    /// The key exists with exactly this version stamp (`If-Match`).
    IfMatch(u64),
    /// The key does not exist (`If-None-Match: *`).
    MustNotExist,
}

impl Precondition {
    /// Whether it holds for `current`, the visible version's stamp (`None` =
    /// the key does not exist).
    fn holds(self, current: Option<u64>) -> bool {
        match self {
            Precondition::IfMatch(stamp) => current == Some(stamp),
            Precondition::MustNotExist => current.is_none(),
        }
    }
}

/// A single-key write whose precondition did not hold; nothing was written.
#[derive(Debug, thiserror::Error)]
#[error("412 Precondition Failed: the key's current version does not satisfy the write precondition")]
pub struct PreconditionFailed {
    /// Version stamp of the key's visible version; `None` if it does not exist.
    pub current: Option<u64>,
}

/// A single-key write without preconditions to a domain that requires
/// them; nothing was written.
#[derive(Debug, thiserror::Error)]
#[error("428 Precondition Required: domain '{domain}' requires If-Match or If-None-Match: * on writes")]
pub struct PreconditionRequired {
    pub domain: String,
}

impl DomainStore {
    fn prefixed_key(&self, user_key: &[u8]) -> Vec<u8> {
        let mut k = self.domain.system_prefix.clone();
        k.extend_from_slice(user_key);
        k
    }

    /// The domain's metrics window, looked up once per runtime.
    fn metrics_window(&self) -> &MetricsWindow {
        self.runtime.metrics_window.get_or_init(|| self.metrics.domain_window(&self.domain.name))
    }

    /// Takes a read token; an inline read that gives up gets it back, so
    /// that its run on the reader pool takes the only one.
    fn check_read(&self) -> bool {
        if !self.runtime.rate_limiter.check_read() {
            return false;
        }
        let runtime = Arc::clone(&self.runtime);
        on_give_up(move || runtime.rate_limiter.refund_read());
        true
    }

    fn validate_user_key(&self, key: &[u8]) -> Result<()> {
        anyhow::ensure!(!key.is_empty(), "400 Bad Request: Key must not be empty");
        anyhow::ensure!(
            key.len() <= self.max_user_key_len,
            "400 Bad Request: Key length {} exceeds maximum of {} bytes",
            key.len(),
            self.max_user_key_len
        );
        anyhow::ensure!(
            std::str::from_utf8(key).is_ok(),
            "400 Bad Request: key must be valid UTF-8"
        );
        Ok(())
    }

    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    /// Upserts a key-value pair in this domain.
    pub async fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.write_with(key, KeyWrite::Put { value, ttl_secs: None }, &[], false).await
    }

    /// Upserts a key-value pair with a TTL (seconds from now).
    pub async fn put_with_ttl(&self, key: &[u8], value: &[u8], ttl_secs: u64) -> Result<()> {
        self.write_with(key, KeyWrite::Put { value, ttl_secs: Some(ttl_secs) }, &[], false).await
    }

    /// Executes a single-key write if every precondition holds for the key's
    /// visible version; otherwise fails with [`PreconditionFailed`] and
    /// writes nothing. A domain that requires conditional writes rejects one
    /// without preconditions with [`PreconditionRequired`], after key
    /// validation, the TTL and value size checks (puts only) and the rate limit; the
    /// shorthands such as [`Self::put`] never do. Check and write run under
    /// the key's write lock, so no
    /// other single-key write of the domain falls in between —
    /// [`Self::delete_by_prefix`] takes no key lock.
    pub async fn write(&self, key: &[u8], op: KeyWrite<'_>, preconditions: &[Precondition]) -> Result<()> {
        self.write_with(key, op, preconditions, self.domain.require_conditional_writes).await
    }

    async fn write_with(
        &self,
        key: &[u8],
        op: KeyWrite<'_>,
        preconditions: &[Precondition],
        require_preconditions: bool,
    ) -> Result<()> {
        self.validate_user_key(key)?;
        if let KeyWrite::Put { value, ttl_secs } = op {
            ttl_secs.map_or(Ok(()), check_ttl)?;
            self.check_value_size(value)?;
        }
        if !self.runtime.rate_limiter.check_write() {
            self.metrics.record_rate_limit_rejection(&self.domain.name);
            return Err(anyhow!("429 Too Many Requests: write rate limit exceeded"));
        }
        if require_preconditions && preconditions.is_empty() {
            return Err(PreconditionRequired { domain: self.domain.name.clone() }.into());
        }
        let lock = self.runtime.key_write_lock(key);
        let key = self.prefixed_key(key);
        let elapsed_us = if preconditions.is_empty() {
            let _shared = lock.read().await;
            self.apply(&key, op).await?
        } else {
            let _exclusive = lock.write().await;
            let current = self.engine.get_latest_with_metadata(&key).await?.map(|m| m.stamp);
            if !preconditions.iter().all(|p| p.holds(current)) {
                return Err(PreconditionFailed { current }.into());
            }
            self.apply(&key, op).await?
        };
        self.metrics.record_write(&self.domain.name, elapsed_us);
        Ok(())
    }

    fn check_value_size(&self, value: &[u8]) -> Result<()> {
        anyhow::ensure!(
            value.len() <= self.max_value_size,
            "413 Payload Too Large: value of {} bytes exceeds lsm.max_value_size ({} bytes)",
            value.len(),
            self.max_value_size
        );
        Ok(())
    }

    /// Refuses a write once the domain is deleting. The engine runs it under
    /// the write's in-flight guard, so a delete's drain waits for every
    /// write it let through.
    fn admit(&self) -> Result<()> {
        if self.runtime.deleting.load(Ordering::Acquire) {
            return Err(deleting_error(&self.domain.name));
        }
        Ok(())
    }

    /// Runs `op` on the domain-prefixed `key`; returns the engine write's
    /// latency in microseconds.
    async fn apply(&self, key: &[u8], op: KeyWrite<'_>) -> Result<u64> {
        let start = std::time::Instant::now();
        let admit = || self.admit();
        match op {
            KeyWrite::Put { value, ttl_secs } => {
                self.engine.write_kv_pair_admitted(key, value, ttl_secs.map(expire_at_from_ttl), admit).await?
            }
            KeyWrite::Null => self.engine.write_null_admitted(key, admit).await?,
            KeyWrite::Delete => self.engine.write_tombstone_admitted(key, admit).await?,
        }
        Ok(start.elapsed().as_micros() as u64)
    }

    /// Test-only: see `LsmStorageEngine::put_expired_for_test`.
    #[cfg(test)]
    pub(crate) async fn put_expired_for_test(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.validate_user_key(key)?;
        self.engine.write_kv_pair_admitted(&self.prefixed_key(key), value, Some(1), || self.admit()).await
    }

    /// Reads a value by user key — three-valued: `Present`,
    /// `Null` (key exists in the NULL state), or `Absent`. Records latency
    /// and hit/miss in MetricsStore (a `Null` read counts as a hit).
    pub async fn get(&self, key: &[u8]) -> Result<GetResult> {
        Ok(self.get_with_stamp(key).await?.0)
    }

    /// Like [`Self::get`], but also returns `expire_at` (absolute Unix
    /// seconds, 0 = no TTL), which backs the `X-Expires-At` response header,
    /// and the write stamp of the version read (0 = absent), which backs the
    /// `ETag`. Same validation, rate-limiting and hit/miss accounting as
    /// `get`; unlike [`Self::get_with_snapshot`] this reads the current state
    /// without registering a snapshot and goes through the read rate limiter.
    pub async fn get_with_stamp(&self, key: &[u8]) -> Result<(GetResult, u64, u64)> {
        self.validate_user_key(key)?;
        if !self.check_read() {
            self.metrics.record_rate_limit_rejection(&self.domain.name);
            return Err(anyhow!("429 Too Many Requests: read rate limit exceeded"));
        }
        let start = std::time::Instant::now();
        let result = self.engine.get_latest_with_stamp(&self.prefixed_key(key)).await?;
        let elapsed_us = start.elapsed().as_micros() as u64;
        self.metrics.record_read(self.metrics_window(), elapsed_us, !matches!(result.0, GetResult::Absent));
        Ok(result)
    }

    /// Reads a key's TTL expiry and last-modified time without its value
    /// bytes — backs `GET …/{key}/meta`; never dereferences a
    /// VLog pointer. Same validation and rate-limiting as `get`, including
    /// the same hit/miss rule (a `Null` key is a hit, only an absent key is
    /// a miss) — the read still spends a rate-limit token on the domain path.
    pub async fn get_meta(&self, key: &[u8]) -> Result<Option<KeyMeta>> {
        self.validate_user_key(key)?;
        if !self.check_read() {
            self.metrics.record_rate_limit_rejection(&self.domain.name);
            return Err(anyhow!("429 Too Many Requests: read rate limit exceeded"));
        }
        let start = std::time::Instant::now();
        let result = self.engine.get_latest_with_metadata(&self.prefixed_key(key)).await?;
        let elapsed_us = start.elapsed().as_micros() as u64;
        self.metrics.record_read(self.metrics_window(), elapsed_us, result.is_some());
        Ok(result.map(|m| KeyMeta { expire_at: m.expire_at, last_modified_ms: m.last_modified_ms }))
    }

    /// Tombstones a key (hard delete).
    pub async fn delete(&self, key: &[u8]) -> Result<()> {
        self.write_with(key, KeyWrite::Delete, &[], false).await
    }

    /// Sets a key to the technical NULL state: an update, not a delete — the
    /// key stays visible with no value and appears in scans. A non-existent
    /// key is upserted into the NULL state.
    pub async fn set_null(&self, key: &[u8]) -> Result<()> {
        self.write_with(key, KeyWrite::Null, &[], false).await
    }

    /// Returns all live user-keys whose raw form starts with `prefix`.
    pub async fn scan_keys(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>> {
        if !self.check_read() {
            return Err(anyhow!("429 Too Many Requests: read rate limit exceeded"));
        }
        let full_prefix = self.prefixed_key(prefix);
        let raw_keys = self.engine.scan_keys(&full_prefix).await?;
        let mut coop = YieldEvery::new(KEY_LOOP_YIELD_INTERVAL);
        Ok(strip_domain_prefix(raw_keys, self.domain.system_prefix.len(), &mut coop).await)
    }

    /// Returns one page of live user-keys whose raw form starts with
    /// `prefix`, optionally narrowed by a case-sensitive `contains`
    /// substring filter on the user key — same filter semantics as
    /// `delete_by_prefix` (a non-UTF-8 key is skipped, not an error). One
    /// read token per call: the scan itself stays unbounded,
    /// same server cost as `scan_keys`/`count_keys` — only the wire response
    /// is capped. `total` counts the filtered set before `offset`/`limit`
    /// are applied; returns `(page, total)`.
    pub async fn scan_keys_page(
        &self,
        prefix: &[u8],
        contains: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<Vec<u8>>, u64)> {
        if !self.check_read() {
            return Err(anyhow!("429 Too Many Requests: read rate limit exceeded"));
        }
        let full_prefix = self.prefixed_key(prefix);
        let raw_keys = self.engine.scan_keys(&full_prefix).await?;
        let mut coop = YieldEvery::new(KEY_LOOP_YIELD_INTERVAL);
        let matched = strip_domain_prefix(raw_keys, self.domain.system_prefix.len(), &mut coop).await;
        let matched = match contains {
            Some(needle) => filter_contains(matched, needle, &mut coop).await,
            None => matched,
        };
        let total = matched.len() as u64;
        let page = take_page(matched, offset, limit, &mut coop).await;
        Ok((page, total))
    }

    /// Counts live user-keys whose raw form starts with `prefix` — same scan
    /// as `scan_keys`, without materializing the stripped key strings; the
    /// scanned list is released key by key with yield points.
    pub async fn count_keys(&self, prefix: &[u8]) -> Result<u64> {
        if !self.check_read() {
            return Err(anyhow!("429 Too Many Requests: read rate limit exceeded"));
        }
        let full_prefix = self.prefixed_key(prefix);
        let keys = self.engine.scan_keys(&full_prefix).await?;
        let mut coop = YieldEvery::new(KEY_LOOP_YIELD_INTERVAL);
        Ok(count_and_release(keys, &mut coop).await)
    }

    /// Deletes every live user-key matching `prefix`, optionally narrowed by
    /// a case-sensitive `contains` substring filter on the user key. Order
    /// is binding: the write token is checked
    /// before the scan runs, so a request that will fail the write limit
    /// never pays for scan work; the scan itself pulls its own read token
    /// (`scan_keys`). Atomic — one `write_batch` call for the whole
    /// selection, so either every matched key is gone or (on a cap
    /// violation) none is.
    pub async fn delete_by_prefix(&self, prefix: &[u8], contains: Option<&str>) -> Result<usize> {
        anyhow::ensure!(!prefix.is_empty(), "400 Bad Request: prefix must not be empty");
        if !self.runtime.rate_limiter.check_write() {
            self.metrics.record_rate_limit_rejection(&self.domain.name);
            return Err(anyhow!("429 Too Many Requests: write rate limit exceeded"));
        }

        let matched = self.scan_keys(prefix).await?;
        let mut coop = YieldEvery::new(KEY_LOOP_YIELD_INTERVAL);
        let matched = match contains {
            Some(needle) => filter_contains(matched, needle, &mut coop).await,
            None => matched,
        };

        anyhow::ensure!(
            matched.len() <= self.max_bulk_delete_keys,
            "413 Payload Too Large: {} keys match the selection, limit is {}",
            matched.len(),
            self.max_bulk_delete_keys
        );

        let count = matched.len();
        let mut ops: Vec<BatchOp> = Vec::with_capacity(count);
        for k in matched {
            coop.tick().await;
            ops.push(BatchOp::Delete { key: self.prefixed_key(&k) });
        }
        let start = std::time::Instant::now();
        self.engine.write_batch_admitted(ops, || self.admit()).await?;
        self.metrics.record_write(&self.domain.name, start.elapsed().as_micros() as u64);
        Ok(count)
    }

    /// Test-only: drains and locks this domain's read bucket so the next
    /// read deterministically answers 429 — no refill race no matter how
    /// slow the test runs (avoids flaky tests).
    #[cfg(test)]
    pub fn drain_read_budget_for_test(&self) {
        self.runtime.rate_limiter.read_bucket.drain_for_test();
    }

    /// Test-only: locks out the refill of this domain's read bucket and keeps
    /// its tokens, so only reads and refunds change them.
    #[cfg(test)]
    pub fn lock_read_refill_for_test(&self) {
        self.runtime.rate_limiter.read_bucket.lock_refill_for_test();
    }

    /// Test-only: write-bucket counterpart of
    /// [`Self::drain_read_budget_for_test`] — used to prove the write-token
    /// check in [`Self::delete_by_prefix`] runs before the scan: draining
    /// only the write bucket leaves the read bucket
    /// untouched, so a following read still succeeds.
    #[cfg(test)]
    pub fn drain_write_budget_for_test(&self) {
        self.runtime.rate_limiter.write_bucket.drain_for_test();
    }

    /// Refuses an entry this domain can never hold: an invalid key or a value
    /// over the limit. Any other failure to write it lies in the store.
    pub(crate) fn check_entry(&self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        self.validate_user_key(key)?;
        value.map_or(Ok(()), |value| self.check_value_size(value))
    }

    /// Restore-path upsert: same key and value size validation as
    /// [`Self::put`]/[`Self::put_with_ttl`] but takes the absolute
    /// `expire_at` directly (no now-relative round trip) and bypasses the
    /// rate limiter (admin-only maintenance operation — the restore throttle
    /// is `scan_batch_size`/`scan_pause_ms`).
    pub(crate) async fn put_unthrottled(&self, key: &[u8], value: &[u8], expire_at: Option<u64>) -> Result<()> {
        self.validate_user_key(key)?;
        self.check_value_size(value)?;
        let start = std::time::Instant::now();
        self.engine.write_kv_pair_admitted(&self.prefixed_key(key), value, expire_at, || self.admit()).await?;
        self.metrics.record_write(&self.domain.name, start.elapsed().as_micros() as u64);
        Ok(())
    }

    /// Restore-path variant of [`Self::set_null`] — same rate-limiter bypass
    /// rationale as [`Self::put_unthrottled`].
    pub(crate) async fn set_null_unthrottled(&self, key: &[u8]) -> Result<()> {
        self.validate_user_key(key)?;
        let start = std::time::Instant::now();
        self.engine.write_null_admitted(&self.prefixed_key(key), || self.admit()).await?;
        self.metrics.record_write(&self.domain.name, start.elapsed().as_micros() as u64);
        Ok(())
    }

    /// Reads a value against an externally held snapshot, with `expire_at`
    /// (backup export) instead of reading the current state
    /// like [`Self::get`] — lets the backup writer pin every read
    /// of a domain export to the same point in time. Bypasses the rate
    /// limiter (admin-only maintenance operation).
    pub async fn get_with_snapshot(&self, key: &[u8], snapshot: &Snapshot) -> Result<(GetResult, u64)> {
        self.validate_user_key(key)?;
        self.engine.get_with_expiry(&self.prefixed_key(key), snapshot).await
    }

    /// Returns all user-keys (raw form) visible under `snapshot` and
    /// starting with `prefix` (backup export) — the
    /// snapshot-pinned counterpart of [`Self::scan_keys`]. Bypasses the rate
    /// limiter (admin maintenance operation).
    pub async fn scan_keys_with_snapshot(&self, prefix: &[u8], snapshot: &Snapshot) -> Result<Vec<Vec<u8>>> {
        let full_prefix = self.prefixed_key(prefix);
        let raw_keys = self.engine.scan_keys_with_snapshot(&full_prefix, snapshot).await?;
        let mut coop = YieldEvery::new(KEY_LOOP_YIELD_INTERVAL);
        Ok(strip_domain_prefix(raw_keys, self.domain.system_prefix.len(), &mut coop).await)
    }

    /// Subscribes to write events for this domain (domain prefix already
    /// stripped), optionally resuming from `last_event_id`.
    ///
    /// Step order is binding: subscribing to the raw
    /// engine broadcast happens *before* the ring snapshot, so nothing can
    /// be lost between the snapshot and the relay task picking up live
    /// traffic — only overlap, which the caller suppresses using the
    /// returned `Resume`'s `head` (a live event with `seq <= head` is a
    /// re-delivery of what was just replayed).
    #[allow(clippy::disallowed_methods, reason = "the watch route runs on the reader pool")]
    pub fn watch_from(&self, last_event_id: Option<&str>) -> WatchStart {
        let mut raw_rx = self.engine.watch_subscribe(); // step 1: subscribe first
        let resume = self.strip_domain_prefix(self.engine.watch_decide_resume(last_event_id)); // step 2

        let prefix = self.domain.system_prefix.clone();
        let prefix_len = prefix.len();
        let (tx, rx) = broadcast::channel(self.engine.wal_event_channel_capacity());
        tokio::spawn(async move {
            // step 3: relay task
            loop {
                match raw_rx.recv().await {
                    Ok(event) => {
                        if event.key.starts_with(&prefix) {
                            let stripped = WalEvent {
                                seq: event.seq,
                                key: event.key[prefix_len..].to_vec(),
                                op: event.op,
                            };
                            if tx.send(WatchMessage::Event(stripped)).is_err() {
                                break;
                            }
                        }
                    }
                    // A silent `continue` would hide the gap forever — the
                    // domain-filtered stream isn't sequence-contiguous by
                    // construction, so the client can't infer it either.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if tx.send(WatchMessage::Gap).is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        WatchStart { resume, rx, epoch: self.engine.watch_epoch() } // step 4
    }

    /// Current head of the engine's watch-stream sequence
    /// — stamps a `reset` triggered by a live lag, as opposed to one from
    /// the initial resume decision, which already carries its own `head`.
    pub fn watch_head(&self) -> u64 {
        self.engine.watch_head()
    }

    /// Filters a resume's replay list to this domain's keys and strips the
    /// domain prefix — the ring holds raw (prefixed) keys across every
    /// domain; `head` and non-`Replay` variants pass
    /// through unchanged.
    fn strip_domain_prefix(&self, resume: Resume<WalEvent>) -> Resume<WalEvent> {
        match resume {
            Resume::Replay { events, head } => {
                let prefix = &self.domain.system_prefix;
                let prefix_len = prefix.len();
                let events = events
                    .into_iter()
                    .filter(|e| e.key.starts_with(prefix))
                    .map(|e| WalEvent { seq: e.seq, key: e.key[prefix_len..].to_vec(), op: e.op })
                    .collect();
                Resume::Replay { events, head }
            }
            other => other,
        }
    }
}

/// Background task that tombstones all keys belonging to `Deleting` domains.
///
/// Operates in batches to avoid starving normal I/O. After all keys of a
/// domain are purged, the domain metadata is removed permanently.
pub struct DomainPurger {
    engine: Arc<LsmStorageEngine>,
    registry: Arc<DomainRegistry>,
    pub batch_size: usize,
}

impl DomainPurger {
    pub fn new(engine: Arc<LsmStorageEngine>, registry: Arc<DomainRegistry>, batch_size: usize) -> Self {
        Self { engine, registry, batch_size }
    }

    /// Performs one purge cycle: finds deleting domains and tombstones their
    /// keys; none while writes are refused for want of disk space or memory.
    pub async fn purge_tick(&self) -> Result<()> {
        if self.engine.writes_refused() {
            return Ok(());
        }
        for domain in self.registry.list_deleting_domains() {
            let prefix = domain.system_prefix.clone();
            let all_keys = self.engine.scan_keys(&prefix).await?;
            if all_keys.is_empty() {
                // Rescanned under a drain: a write that held its guard during
                // the scan above may not have applied its key yet. The finalize
                // writes too, so it runs after the drain.
                let empty = {
                    let _drain = self.engine.drain_writes().await;
                    self.engine.scan_keys_limited(&prefix, 1).await?.is_empty()
                };
                if empty {
                    self.registry.finish_purge(&domain.name).await?;
                }
                continue;
            }
            for key in all_keys.iter().take(self.batch_size) {
                self.engine.write_tombstone(key).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::events::{format_event_id, stream_epoch, ResetReason};
    use crate::core::wal::WriteAheadLog;
    use crate::engines::lsm::engine::{LsmEngineConfig, TestHook, TestHooks};
    use crate::engines::lsm::watcher::WATCH_TAG;
    use crate::metrics::{MetricsConfig, MetricsStore};
    use crate::storage::vlog::VLog;
    use crate::storage::file_manager::FileManager;
    use crate::storage::manifest::ManifestManager;

    async fn make_setup() -> (Arc<LsmStorageEngine>, Arc<DomainRegistry>, tempfile::TempDir) {
        make_setup_with_engine_config(LsmEngineConfig::default()).await
    }

    // Some watch tests need a non-default `watch_replay_buffer_size`
    // or `wal_event_channel_capacity` — every other test keeps using the
    // default-config `make_setup` above.
    async fn make_setup_with_engine_config(
        engine_config: LsmEngineConfig,
    ) -> (Arc<LsmStorageEngine>, Arc<DomainRegistry>, tempfile::TempDir) {
        make_setup_with_hooks(engine_config, TestHooks::default()).await
    }

    async fn make_setup_with_hooks(
        engine_config: LsmEngineConfig,
        hooks: TestHooks,
    ) -> (Arc<LsmStorageEngine>, Arc<DomainRegistry>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let wal_path = dir.path().join("wal.log");
        let wal = Arc::new(WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = dir.path().join("vlog.log");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let fm = Arc::new(FileManager::new(dir.path()).await.unwrap());
        let mm = Arc::new(ManifestManager::new(dir.path()));
        let mut engine = LsmStorageEngine::new(
            wal, wal_path, vlog, vlog_path, fm, mm,
            crate::engines::lsm::engine::LsmEngineOptions {
                engine: engine_config,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        engine.hooks = hooks;
        let engine = Arc::new(engine);
        let metrics = MetricsStore::new(MetricsConfig::default());
        let registry =
            Arc::new(DomainRegistry::recover_with_default(Arc::clone(&engine), DomainConfig::default(), metrics).await.unwrap());
        (engine, registry, dir)
    }

    async fn make_registry() -> (Arc<DomainRegistry>, tempfile::TempDir) {
        let (_, registry, dir) = make_setup().await;
        (registry, dir)
    }

    /// The next message of a watch stream.
    async fn next_message(rx: &mut broadcast::Receiver<WatchMessage>) -> WatchMessage {
        // Upper bound against hanging only.
        let next = compio::time::timeout(std::time::Duration::from_secs(10), rx.recv());
        next.await.expect("no watch message arrives").unwrap()
    }

    /// Puts `key`; panics if it is not there afterwards, as the test would
    /// then wait for its event in vain.
    async fn put_watched(store: &DomainStore, key: &[u8]) {
        store.put(key, b"v").await.unwrap();
        assert_eq!(store.get(key).await.unwrap(), GetResult::Present(b"v".to_vec()), "the put is lost");
    }

    // 1. Create domain → get_domain returns it.
    #[test]
    fn test_create_and_get_domain() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            let domain = registry.create_domain("alpha").await.unwrap();
            assert_eq!(domain.name, "alpha");
            let fetched = registry.get_domain("alpha").await.unwrap();
            assert!(fetched.is_some());
            assert_eq!(fetched.unwrap().name, "alpha");
        })
    }

    // 2. Duplicate domain → 409-style error.
    #[test]
    fn test_duplicate_domain_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("beta").await.unwrap();
            let err = registry.create_domain("beta").await;
            assert!(err.is_err());
            assert!(err.unwrap_err().to_string().contains("409"));
        })
    }

    // KV point reads (value and meta) register no snapshot.
    #[test]
    fn test_point_reads_register_no_snapshot() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, _dir) = make_setup().await;
            let store = registry.default_store().await.unwrap();
            store.put(b"k", b"v").await.unwrap();
            let acquired = engine.snapshot_registry().acquire_count();

            assert_eq!(store.get(b"k").await.unwrap(), GetResult::Present(b"v".to_vec()));
            assert_eq!(store.get_with_stamp(b"k").await.unwrap().0, GetResult::Present(b"v".to_vec()));
            assert!(store.get_meta(b"k").await.unwrap().is_some());
            assert_eq!(engine.snapshot_registry().acquire_count(), acquired);
        })
    }

    // After a domain's first read the read path looks up
    // no map -- the window hangs off the domain's runtime -- and the numbers
    // `/metrics` reports stay what they were.
    #[test]
    fn test_reads_record_metrics_without_a_map_lookup() {
        crate::core::engine_runtime::block_on(async {
            let (engine, _, _dir) = make_setup().await;
            let metrics = MetricsStore::new(MetricsConfig::default());
            let registry = DomainRegistry::recover(engine, DomainConfig::default(), Arc::clone(&metrics)).await.unwrap();
            let store = registry.default_store().await.unwrap();
            store.put(b"k", b"v").await.unwrap();
            store.get(b"k").await.unwrap();
            let lookups = metrics.domain_map_reads();

            for _ in 0..100 {
                assert_eq!(store.get(b"k").await.unwrap(), GetResult::Present(b"v".to_vec()));
                assert!(store.get_meta(b"k").await.unwrap().is_some());
            }
            registry.default_store().await.unwrap().get(b"k").await.unwrap();
            assert_eq!(metrics.domain_map_reads(), lookups, "the read path must not look up the domain map");

            metrics.tick_all();
            let window = metrics.get_domain_metrics("default").unwrap();
            assert_eq!((window.read_ops, window.write_ops), (202, 1));
            assert_eq!(window.cache_hit_rate, 1.0);
            assert_eq!(metrics.system.total_reads.load(Ordering::Relaxed), 202);
            assert_eq!(metrics.engine_metrics()[0].read_ops, 202);
        })
    }

    // 3. put in domain A, get in domain B → None (isolation).
    #[test]
    fn test_domain_isolation() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("tenant-a").await.unwrap();
            registry.create_domain("tenant-b").await.unwrap();
            let store_a = registry.store("tenant-a").await.unwrap();
            let store_b = registry.store("tenant-b").await.unwrap();
            store_a.put(b"secret", b"value-a").await.unwrap();
            let result = store_b.get(b"secret").await.unwrap();
            assert_eq!(result, GetResult::Absent, "Domain B must not see Domain A's keys");
        })
    }

    // 4. scan_keys in domain A sees only its own keys.
    #[test]
    fn test_scan_keys_isolation() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("scan-a").await.unwrap();
            registry.create_domain("scan-b").await.unwrap();
            let store_a = registry.store("scan-a").await.unwrap();
            let store_b = registry.store("scan-b").await.unwrap();
            store_a.put(b"key:1", b"v1").await.unwrap();
            store_a.put(b"key:2", b"v2").await.unwrap();
            store_b.put(b"key:1", b"vb").await.unwrap();
            let keys_a = store_a.scan_keys(b"key:").await.unwrap();
            assert_eq!(keys_a.len(), 2);
            assert!(keys_a.contains(&b"key:1".to_vec()));
            assert!(keys_a.contains(&b"key:2".to_vec()));
            let keys_b = store_b.scan_keys(b"key:").await.unwrap();
            assert_eq!(keys_b.len(), 1);
            assert!(keys_b.contains(&b"key:1".to_vec()));
        })
    }

    // The start creates the default domain, not the recovery.
    #[test]
    fn test_recover_creates_no_domain() {
        crate::core::engine_runtime::block_on(async {
            let (engine, _, _dir) = make_setup().await;
            let metrics = MetricsStore::new(MetricsConfig::default());
            let empty = tempfile::TempDir::new().unwrap();
            let fresh = reopen_engine(&empty).await;
            let registry = DomainRegistry::recover(fresh, DomainConfig::default(), Arc::clone(&metrics)).await.unwrap();
            assert!(registry.list_domains().await.unwrap().is_empty());
            let registry = DomainRegistry::recover(engine, DomainConfig::default(), metrics).await.unwrap();
            assert_eq!(registry.list_domains().await.unwrap().len(), 1, "the setup's default domain");
        })
    }

    #[test]
    fn damaged_domain_record_is_kept_aside_by_the_key_value_registry() {
        crate::core::engine_runtime::block_on(async {
            let (engine, _, _dir) = make_setup().await;
            let unknown_state = br#"{"name":"gone","system_prefix":[],"created_at":1,"state":"Purging"}"#;
            for value in [&b"{"[..], unknown_state] {
                engine.put(b"__sys:domain:gone", value).await.unwrap();
                let metrics = MetricsStore::new(MetricsConfig::default());
                let registry = DomainRegistry::recover(Arc::clone(&engine), DomainConfig::default(), metrics).await.unwrap();
                assert!(registry.get_domain_any("gone").is_none());
                let [record] = registry.unreadable() else { panic!("one record: {:?}", registry.unreadable()) };
                assert_eq!(record.key, b"__sys:domain:gone");
                assert!(!record.error.is_empty());
            }
        })
    }

    // 7. delete_domain → domain no longer visible via get_domain.
    #[test]
    fn test_delete_domain() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("to-delete").await.unwrap();
            registry.delete_domain("to-delete").await.unwrap();
            let result = registry.get_domain("to-delete").await.unwrap();
            assert!(result.is_none());
        })
    }

    // 8. Prefix is deterministic.
    #[test]
    fn test_prefix_is_deterministic() {
        crate::core::engine_runtime::block_on(async {
            let p1 = generate_prefix("myapp");
            let p2 = generate_prefix("myapp");
            assert_eq!(p1, p2);
            assert_ne!(generate_prefix("myapp"), generate_prefix("myapp2"));
        })
    }

    #[test]
    fn test_domain_key_prefix_len_matches_generated_prefix() {
        assert_eq!(generate_prefix("any-name").len(), DOMAIN_KEY_PREFIX_LEN);
    }

    #[test]
    fn test_effective_user_key_limit_leaves_room_for_the_prefix() {
        assert_eq!(effective_user_key_limit(256, 256), 237);
        assert_eq!(effective_user_key_limit(256, 512), 256);
        assert_eq!(effective_user_key_limit(100, 512), 100);
    }

    // Test: Domain in Deleting state → store() returns 410.
    #[test]
    fn test_deleting_domain_returns_410() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("gone-soon").await.unwrap();
            registry.delete_domain("gone-soon").await.unwrap();
            let err = registry.store("gone-soon").await;
            assert!(err.is_err());
            let msg = format!("{}", err.err().unwrap());
            assert!(msg.contains("410"), "expected 410 in error: {msg}");
        })
    }

    // A store taken before the delete keeps its domain; every write it still
    // tries is refused under the in-flight guard and reaches neither the WAL
    // nor the MemTable.
    #[test]
    fn test_writes_through_a_store_of_a_deleting_domain_are_refused() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, dir) = make_setup().await;
            registry.create_domain("doomed").await.unwrap();
            let store = registry.store("doomed").await.unwrap();
            store.put(b"p:1", b"v").await.unwrap();
            registry.delete_domain("doomed").await.unwrap();
            let wal = dir.path().join("wal.log");
            let wal_len = std::fs::metadata(&wal).unwrap().len();

            let refusals = [
                store.put(b"k", b"v").await,
                store.put_with_ttl(b"k", b"v", 60).await,
                store.delete(b"p:1").await,
                store.set_null(b"k").await,
                store.write(b"k", KeyWrite::Null, &[Precondition::MustNotExist]).await,
                store.put_unthrottled(b"k", b"v", None).await,
                store.set_null_unthrottled(b"k").await,
                store.delete_by_prefix(b"p:", None).await.map(|_| ()),
            ];
            for refused in refusals {
                assert_eq!(refused.unwrap_err().to_string(), "410 Gone: Domain 'doomed' is being deleted");
            }
            assert_eq!(std::fs::metadata(&wal).unwrap().len(), wal_len, "nothing may reach the WAL");
            let prefix = store.domain().system_prefix.clone();
            assert_eq!(engine.scan_keys(&prefix).await.unwrap(), [[prefix.as_slice(), b"p:1"].concat()]);
        })
    }

    // Test: Domain-Purge removes all keys → scan_keys returns empty.
    #[test]
    fn test_domain_purge_removes_keys() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, _dir) = make_setup().await;
            registry.create_domain("purge-test").await.unwrap();
            let store = registry.store("purge-test").await.unwrap();
            store.put(b"key1", b"val1").await.unwrap();
            store.put(b"key2", b"val2").await.unwrap();
            let prefix = store.domain().system_prefix.clone();

            registry.delete_domain("purge-test").await.unwrap();

            let cfg = DomainConfig::default();
            let purger = DomainPurger::new(Arc::clone(&engine), Arc::clone(&registry), cfg.purger_batch_size);
            // Run two ticks: first removes keys, second finalises metadata.
            purger.purge_tick().await.unwrap();
            purger.purge_tick().await.unwrap();

            let remaining = engine.scan_keys(&prefix).await.unwrap();
            assert!(remaining.is_empty(), "All domain keys must be removed after purge");
            assert!(registry.get_domain("purge-test").await.unwrap().is_none());
        })
    }

    // Test 6: while writes are refused, a purge tick writes nothing; after
    // the block the purge goes on.
    #[test]
    fn test_no_purge_while_writes_are_refused() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, _dir) = make_setup().await;
            registry.create_domain("purge-test").await.unwrap();
            registry.store("purge-test").await.unwrap().put(b"key1", b"val1").await.unwrap();
            registry.delete_domain("purge-test").await.unwrap();
            let purger = DomainPurger::new(Arc::clone(&engine), Arc::clone(&registry), 100);

            engine.resources().block_for_test(false, false);
            let lsn = engine.last_applied_lsn();
            purger.purge_tick().await.unwrap();
            assert_eq!(engine.last_applied_lsn(), lsn, "no tombstone during the block");

            engine.resources().unblock_for_test();
            purger.purge_tick().await.unwrap();
            purger.purge_tick().await.unwrap();
            assert!(registry.get_domain("purge-test").await.unwrap().is_none());
        })
    }

    // A write that holds its in-flight guard with a key not yet applied keeps
    // the purger's final empty scan waiting; once the key is in, the scan
    // finds it and the domain is not finalized.
    #[test]
    fn test_purger_rescans_under_a_drain_before_it_finalizes() {
        crate::core::engine_runtime::block_on(async {
            let key = [generate_prefix("doomed").as_slice(), b"late"].concat();
            let hook = Arc::new(TestHook::default());
            let hooks = TestHooks { before_kv_pair_apply: Some((key.clone(), Arc::clone(&hook))), ..Default::default() };
            let (engine, registry, _dir) = make_setup_with_hooks(LsmEngineConfig::default(), hooks).await;
            registry.create_domain("doomed").await.unwrap();
            registry.delete_domain("doomed").await.unwrap();

            let mut writer = compio::runtime::spawn({
                let (engine, key) = (Arc::clone(&engine), key.clone());
                async move { engine.write_kv_pair(&key, b"v", None).await }
            });
            hook.reached_by(&mut writer).await;
            let purger = DomainPurger::new(Arc::clone(&engine), Arc::clone(&registry), 100);
            let tick = compio::runtime::spawn(async move { purger.purge_tick().await });
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            assert!(!tick.is_finished(), "the final scan must wait for the write in flight");

            hook.release.notify_one();
            writer.await.unwrap().unwrap();
            tick.await.unwrap().unwrap();
            assert_eq!(engine.scan_keys(&key).await.unwrap(), [key]);
            assert!(registry.list_deleting_domains().iter().any(|d| d.name == "doomed"), "must not be finalized");
        })
    }

    // Test 1a: all five DomainStore operations reject a non-UTF-8 key with a
    // "400 "-prefixed error.
    #[test]
    fn test_invalid_utf8_key_rejected_on_all_five_ops() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("utf8-test").await.unwrap();
            let store = registry.store("utf8-test").await.unwrap();
            let bad_key: &[u8] = &[0xFF, 0xFE];

            let err = store.put(bad_key, b"v").await.unwrap_err();
            assert!(err.to_string().starts_with("400"), "put: {err}");

            let err = store.put_with_ttl(bad_key, b"v", 60).await.unwrap_err();
            assert!(err.to_string().starts_with("400"), "put_with_ttl: {err}");

            let err = store.get(bad_key).await.unwrap_err();
            assert!(err.to_string().starts_with("400"), "get: {err}");

            let err = store.delete(bad_key).await.unwrap_err();
            assert!(err.to_string().starts_with("400"), "delete: {err}");

            let err = store.set_null(bad_key).await.unwrap_err();
            assert!(err.to_string().starts_with("400"), "set_null: {err}");
        })
    }

    const TTL_ZERO: &str =
        "400 Bad Request: ttl must be at least 1 second; write the key without a ttl to keep it until it is deleted";

    #[test]
    fn ttl_range_store_accepts_one_to_the_maximum_and_refuses_the_rest() {
        crate::core::engine_runtime::block_on(async {
            assert_eq!(MAX_TTL_SECS, 3_153_600_000);
            let (_, registry, _dir) = make_setup().await;
            let store = registry.default_store().await.unwrap();
            store.put(b"k", b"v").await.unwrap();

            let refusals = [
                (0, TTL_ZERO),
                (MAX_TTL_SECS + 1, "400 Bad Request: ttl of 3153600001 seconds exceeds the maximum of 3153600000; write the key without expiry to keep it until it is deleted"),
                (u64::MAX, "400 Bad Request: ttl of 18446744073709551615 seconds exceeds the maximum of 3153600000; write the key without expiry to keep it until it is deleted"),
            ];
            for (ttl, text) in refusals {
                let err = store.put_with_ttl(b"k", b"new", ttl).await.unwrap_err();
                assert_eq!(err.to_string(), text);
                assert_eq!(store.get(b"k").await.unwrap(), GetResult::Present(b"v".to_vec()), "ttl {ttl}");
                assert_eq!(store.get_meta(b"k").await.unwrap().unwrap().expire_at, 0, "ttl {ttl}");
            }

            // Not read back: it may expire while the test runs.
            store.put_with_ttl(b"a", b"v", 1).await.unwrap();
            store.put_with_ttl(b"b", b"v", MAX_TTL_SECS).await.unwrap();
            assert_eq!(store.get(b"b").await.unwrap(), GetResult::Present(b"v".to_vec()));
            assert!(store.get_meta(b"b").await.unwrap().unwrap().expire_at > MAX_TTL_SECS);
        })
    }

    #[test]
    fn ttl_range_store_checks_the_ttl_after_the_key_and_before_value_size_and_preconditions() {
        crate::core::engine_runtime::block_on(async {
            let (_, registry, _dir) = make_setup().await;
            registry.create_domain_with("strict", true).await.unwrap();
            let store = registry.store("strict").await.unwrap();
            let value = vec![b'v'; store.max_value_size + 1];
            let op = KeyWrite::Put { value: &value, ttl_secs: Some(0) };

            let err = store.write(b"k", op, &[]).await.unwrap_err();
            assert_eq!(err.to_string(), TTL_ZERO);
            let long_key = vec![b'k'; store.max_user_key_len + 1];
            let err = store.write(&long_key, op, &[]).await.unwrap_err();
            assert!(err.to_string().starts_with("400 Bad Request: Key length"), "{err}");
        })
    }

    // Test 1b: valid UTF-8 keys (accent, 4-byte emoji codepoint) are unaffected.
    #[test]
    fn test_valid_utf8_keys_unaffected() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("utf8-ok").await.unwrap();
            let store = registry.store("utf8-ok").await.unwrap();

            store.put("clé".as_bytes(), b"v1").await.unwrap();
            assert_eq!(store.get("clé".as_bytes()).await.unwrap(), GetResult::Present(b"v1".to_vec()));

            store.put("🎉".as_bytes(), b"v2").await.unwrap();
            assert_eq!(store.get("🎉".as_bytes()).await.unwrap(), GetResult::Present(b"v2".to_vec()));

            store.set_null("clé".as_bytes()).await.unwrap();
            store.delete("🎉".as_bytes()).await.unwrap();
        })
    }

    // Test 5: the length limit counts bytes, not chars — 100 four-byte emoji
    // codepoints (400 bytes) exceed the default 256-byte max_user_key_length.
    #[test]
    fn test_key_length_limit_counts_bytes_not_chars() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("utf8-len").await.unwrap();
            let store = registry.store("utf8-len").await.unwrap();
            let long_key = "🎉".repeat(100);
            assert_eq!(long_key.len(), 400, "sanity: emoji key must be 400 bytes");
            let err = store.put(long_key.as_bytes(), b"v").await.unwrap_err();
            assert!(err.to_string().starts_with("400"), "expected 400 prefix, got: {err}");
        })
    }

    // Test 2 (ScanKeys half): a partial-codepoint byte prefix (0xC3, the lead
    // byte of the whole Latin-1 "ä/ö/ü…" block) is a legitimate raw-byte scan
    // query and still finds every key in that block.
    #[test]
    fn test_scan_keys_partial_codepoint_prefix() {
        crate::core::engine_runtime::block_on(async {
            let (registry, _dir) = make_registry().await;
            registry.create_domain("utf8-scan").await.unwrap();
            let store = registry.store("utf8-scan").await.unwrap();
            store.put("älg".as_bytes(), b"v1").await.unwrap();
            store.put("äpple".as_bytes(), b"v2").await.unwrap();
            store.put("zebra".as_bytes(), b"v3").await.unwrap();

            let found = store.scan_keys(&[0xC3]).await.unwrap();
            assert_eq!(found.len(), 2, "expected both ä-prefixed keys, got {found:?}");
        })
    }

    // get_with_snapshot/scan_keys_with_snapshot must strip the domain prefix
    // like their unpinned counterparts and stay isolated between domains.
    #[test]
    fn test_get_and_scan_keys_with_snapshot_strip_domain_prefix() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, _dir) = make_setup().await;
            registry.create_domain("backup-a").await.unwrap();
            registry.create_domain("backup-b").await.unwrap();
            let store_a = registry.store("backup-a").await.unwrap();
            let store_b = registry.store("backup-b").await.unwrap();

            store_a.put(b"key:1", b"va").await.unwrap();
            store_b.put(b"key:1", b"vb").await.unwrap();
            let snap = engine.snapshot().await;

            let (result_a, _) = store_a.get_with_snapshot(b"key:1", snap.snapshot()).await.unwrap();
            assert_eq!(result_a, GetResult::Present(b"va".to_vec()));
            let (result_b, _) = store_b.get_with_snapshot(b"key:1", snap.snapshot()).await.unwrap();
            assert_eq!(result_b, GetResult::Present(b"vb".to_vec()));

            let keys_a = store_a.scan_keys_with_snapshot(b"key:", snap.snapshot()).await.unwrap();
            assert_eq!(keys_a, vec![b"key:1".to_vec()], "must be domain-a's raw user key, not prefixed");
        })
    }

    // Writes after the snapshot are invisible to the pinned domain read/scan,
    // while the domain's live view has moved on.
    #[test]
    fn test_domain_snapshot_consistency() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, _dir) = make_setup().await;
            registry.create_domain("snap-dom").await.unwrap();
            let store = registry.store("snap-dom").await.unwrap();
            store.put(b"k1", b"old").await.unwrap();
            let snap = engine.snapshot().await;
            store.put(b"k1", b"new").await.unwrap();
            store.put(b"k2", b"created-after").await.unwrap();

            let (result, _) = store.get_with_snapshot(b"k1", snap.snapshot()).await.unwrap();
            assert_eq!(result, GetResult::Present(b"old".to_vec()));

            let keys = store.scan_keys_with_snapshot(b"k", snap.snapshot()).await.unwrap();
            assert_eq!(keys, vec![b"k1".to_vec()]);

            assert_eq!(store.get(b"k1").await.unwrap(), GetResult::Present(b"new".to_vec()));
        })
    }

    // Test 1: 10 writes, disconnect after event 3, reconnect with its id ->
    // exactly events 4..=10, in order, as a gapless Replay (no reset).
    #[test]
    fn test_watch_resume_gapless_after_reconnect() {
        crate::core::engine_runtime::block_on(async {
            let (_engine, registry, _dir) = make_setup().await;
            registry.create_domain("w1").await.unwrap();
            let store = registry.store("w1").await.unwrap();

            let started = store.watch_from(None);
            assert!(matches!(started.resume, Resume::Live));
            let mut rx = started.rx;

            for i in 0..10 {
                put_watched(&store, format!("k{i}").as_bytes()).await;
            }

            let mut last_id = String::new();
            for _ in 0..3 {
                match next_message(&mut rx).await {
                    WatchMessage::Event(e) => last_id = format_event_id(WATCH_TAG, stream_epoch(0), e.seq),
                    WatchMessage::Gap => panic!("unexpected gap"),
                }
            }

            let resumed = store.watch_from(Some(&last_id));
            match resumed.resume {
                Resume::Replay { events, .. } => {
                    assert_eq!(events.len(), 7, "expected events 4..=10, got {events:?}");
                    for (i, e) in events.iter().enumerate() {
                        assert_eq!(e.key, format!("k{}", i + 3).into_bytes());
                    }
                }
                _ => panic!("expected a gapless replay"),
            }
        })
    }

    // Test 3: watch_replay_buffer_size = 4, 10 writes, resume from event 1 ->
    // reset(window_exceeded); the stream still continues live afterward.
    #[test]
    fn test_watch_window_exceeded_resets_then_live_continues() {
        crate::core::engine_runtime::block_on(async {
            let engine_config = LsmEngineConfig { watch_replay_buffer_size: 4, ..LsmEngineConfig::default() };
            let (_engine, registry, _dir) = make_setup_with_engine_config(engine_config).await;
            registry.create_domain("w3").await.unwrap();
            let store = registry.store("w3").await.unwrap();

            for i in 0..10 {
                store.put(format!("k{i}").as_bytes(), b"v").await.unwrap();
            }
            let id = format_event_id(WATCH_TAG, stream_epoch(0), 1);
            let mut resumed = store.watch_from(Some(&id));
            match resumed.resume {
                Resume::Reset { reason: ResetReason::WindowExceeded, .. } => {}
                _ => panic!("expected window_exceeded"),
            }

            put_watched(&store, b"after").await;
            match next_message(&mut resumed.rx).await {
                WatchMessage::Event(e) => assert_eq!(e.key, b"after"),
                WatchMessage::Gap => panic!("unexpected gap"),
            }
        })
    }

    // Test 4: a resume id from a different epoch -> reset(restart). The
    // fabricated epoch stands in for "a different process" — see
    // core::events::tests for the fully parameterized version of this row.
    #[test]
    fn test_watch_resume_wrong_epoch_is_restart() {
        crate::core::engine_runtime::block_on(async {
            let (_engine, registry, _dir) = make_setup().await;
            registry.create_domain("w4").await.unwrap();
            let store = registry.store("w4").await.unwrap();
            store.put(b"k", b"v").await.unwrap();

            let fake_epoch = stream_epoch(0).wrapping_add(1);
            let id = format_event_id(WATCH_TAG, fake_epoch, 1);
            let started = store.watch_from(Some(&id));
            match started.resume {
                Resume::Reset { reason: ResetReason::Restart, .. } => {}
                _ => panic!("expected restart on epoch mismatch"),
            }
        })
    }

    // Test 5: a tiny wal_event_channel_capacity plus a non-draining
    // receiver must eventually lag -- proves watch_from wires the configured
    // capacity through rather than a hardcoded value. Whether this channel
    // overflows (Lagged) or the relay task falls behind on the engine channel
    // and reports a Gap depends on when the relay task runs; both become the
    // same reset(lagged) at the kv.rs handler level.
    #[test]
    fn test_watch_slow_client_channel_lags_when_capacity_exceeded() {
        crate::core::engine_runtime::block_on(async {
            let engine_config = LsmEngineConfig { wal_event_channel_capacity: 2, ..LsmEngineConfig::default() };
            let (_engine, registry, _dir) = make_setup_with_engine_config(engine_config).await;
            registry.create_domain("w5").await.unwrap();
            let store = registry.store("w5").await.unwrap();

            let started = store.watch_from(None);
            let mut rx = started.rx;

            for i in 0..10 {
                put_watched(&store, format!("k{i}").as_bytes()).await;
            }

            let lagged = async {
                for _ in 0..10 {
                    match rx.recv().await {
                        Err(broadcast::error::RecvError::Lagged(_)) | Ok(WatchMessage::Gap) => return true,
                        Ok(WatchMessage::Event(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return false,
                    }
                }
                false
            };
            let saw_lag = compio::time::timeout(std::time::Duration::from_secs(30), lagged)
                .await
                .expect("the receiver neither lagged nor saw a gap");
            assert!(saw_lag, "a burst past channel capacity must eventually lag a non-draining receiver");
        })
    }

    // Test 6: no Last-Event-ID -> Live (no replay, no reset), plus every
    // live event still carries a real seq (id: is additive).
    #[test]
    fn test_watch_no_last_event_id_is_additive_live_only() {
        crate::core::engine_runtime::block_on(async {
            let (_engine, registry, _dir) = make_setup().await;
            registry.create_domain("w6").await.unwrap();
            let store = registry.store("w6").await.unwrap();

            let started = store.watch_from(None);
            assert!(matches!(started.resume, Resume::Live));
            let mut rx = started.rx;

            put_watched(&store, b"only").await;
            match next_message(&mut rx).await {
                WatchMessage::Event(e) => {
                    assert_eq!(e.key, b"only");
                    assert!(e.seq > 0, "seq must be assigned even without a resume attempt");
                }
                WatchMessage::Gap => panic!("unexpected gap"),
            }
        })
    }

    // Test 11: watch_replay_buffer_size = 0 -> id: still assigned, and even
    // an immediate reconnect with the just-received id resets (cap == 0 is
    // checked before the window arithmetic).
    #[test]
    fn test_watch_cap_zero_ids_present_but_every_resume_is_window_exceeded() {
        crate::core::engine_runtime::block_on(async {
            let engine_config = LsmEngineConfig { watch_replay_buffer_size: 0, ..LsmEngineConfig::default() };
            let (_engine, registry, _dir) = make_setup_with_engine_config(engine_config).await;
            registry.create_domain("w11").await.unwrap();
            let store = registry.store("w11").await.unwrap();

            let started = store.watch_from(None);
            let mut rx = started.rx;
            put_watched(&store, b"k").await;
            let last_id = match next_message(&mut rx).await {
                WatchMessage::Event(e) => {
                    assert!(e.seq > 0, "id must be assigned even with the ring disabled");
                    format_event_id(WATCH_TAG, stream_epoch(0), e.seq)
                }
                WatchMessage::Gap => panic!("unexpected gap"),
            };

            let resumed = store.watch_from(Some(&last_id));
            match resumed.resume {
                Resume::Reset { reason: ResetReason::WindowExceeded, .. } => {}
                _ => panic!("cap == 0 must always reset, even for the just-received id"),
            }
        })
    }

    // Test 12: an id tagged for a different stream (the events stream's
    // "g") must reset as unknown_id, never silently succeed.
    #[test]
    fn test_watch_foreign_tag_is_unknown_id() {
        crate::core::engine_runtime::block_on(async {
            let (_engine, registry, _dir) = make_setup().await;
            registry.create_domain("w12").await.unwrap();
            let store = registry.store("w12").await.unwrap();
            store.put(b"k", b"v").await.unwrap();

            let id = format_event_id("g", stream_epoch(0), 1);
            let started = store.watch_from(Some(&id));
            match started.resume {
                Resume::Reset { reason: ResetReason::UnknownId, .. } => {}
                _ => panic!("a foreign tag must reset as unknown_id, not silently succeed"),
            }
        })
    }

    // Replay is filtered to this domain's keys and prefix-stripped, exactly
    // like the live relay -- a foreign domain's
    // events in the same engine-wide ring must never surface here.
    #[test]
    fn test_watch_replay_is_isolated_and_stripped_per_domain() {
        crate::core::engine_runtime::block_on(async {
            let (_engine, registry, _dir) = make_setup().await;
            registry.create_domain("wa").await.unwrap();
            registry.create_domain("wb").await.unwrap();
            let store_a = registry.store("wa").await.unwrap();
            let store_b = registry.store("wb").await.unwrap();

            let started = store_a.watch_from(None);
            let mut rx = started.rx;

            store_b.put(b"other-domain-key", b"v").await.unwrap();
            put_watched(&store_a, b"mine").await;
            match next_message(&mut rx).await {
                WatchMessage::Event(e) => {
                    assert_eq!(e.key, b"mine", "domain B's key must never reach domain A's live stream");
                }
                WatchMessage::Gap => panic!("unexpected gap"),
            }

            // Resuming from before either write: replay must contain only A's
            // key, raw-prefix-stripped, even though the ring holds both.
            let before_id = format_event_id(WATCH_TAG, stream_epoch(0), 0);
            let resumed = store_a.watch_from(Some(&before_id));
            match resumed.resume {
                Resume::Replay { events, .. } => {
                    assert_eq!(events.len(), 1, "expected exactly A's own write, got {events:?}");
                    assert_eq!(events[0].key, b"mine");
                }
                _ => panic!("expected a gapless replay"),
            }
        })
    }

    /// Reopens an `LsmStorageEngine` on `dir`'s existing WAL/VLog/SSTable
    /// files (same file names as `make_setup`) — mirrors `engine.rs`'s own
    /// `engine_on` test helper; needed here to prove `delete_by_prefix`'s
    /// batch survives a real restart.
    async fn reopen_engine(dir: &tempfile::TempDir) -> Arc<LsmStorageEngine> {
        let wal_path = dir.path().join("wal.log");
        let wal = Arc::new(WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = dir.path().join("vlog.log");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let fm = Arc::new(FileManager::new(dir.path()).await.unwrap());
        let mm = Arc::new(ManifestManager::new(dir.path()));
        Arc::new(
            LsmStorageEngine::new(
                wal, wal_path, vlog, vlog_path, fm, mm,
                crate::engines::lsm::engine::LsmEngineOptions::default(),
            )
            .await
            .unwrap(),
        )
    }

    // Test 11: delete_by_prefix's write_batch is atomic across a restart —
    // every key of the deleted selection stays gone after WAL recovery, the
    // same property the existing engine-level write_batch tests prove,
    // exercised here through the domain-scoped bulk-delete path.
    #[test]
    fn test_delete_by_prefix_atomic_and_recovered() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, dir) = make_setup().await;
            registry.create_domain("bulk-recover").await.unwrap();
            let store = registry.store("bulk-recover").await.unwrap();
            store.put(b"p:1", b"v1").await.unwrap();
            store.put(b"p:2", b"v2").await.unwrap();
            store.put(b"p:3", b"v3").await.unwrap();
            store.put(b"other", b"vx").await.unwrap();

            let deleted = store.delete_by_prefix(b"p:", None).await.unwrap();
            assert_eq!(deleted, 3);

            drop(store);
            drop(registry);
            drop(engine);

            let engine2 = reopen_engine(&dir).await;
            let metrics = MetricsStore::new(MetricsConfig::default());
            let registry2 = DomainRegistry::recover(Arc::clone(&engine2), DomainConfig::default(), metrics)
                .await
                .unwrap();
            let store2 = registry2.store("bulk-recover").await.unwrap();
            assert_eq!(store2.get(b"p:1").await.unwrap(), GetResult::Absent);
            assert_eq!(store2.get(b"p:2").await.unwrap(), GetResult::Absent);
            assert_eq!(store2.get(b"p:3").await.unwrap(), GetResult::Absent);
            assert_eq!(store2.get(b"other").await.unwrap(), GetResult::Present(b"vx".to_vec()));
        })
    }

    // A 20 000-key `scan_keys_page` with a `contains`
    // filter hands the thread back, so a point `get` spawned after it
    // answers first.
    #[test]
    fn test_scan_keys_page_interleaves_with_get() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, _dir) = make_setup().await;
            let domain = registry.create_domain("paged").await.unwrap();
            let ops: Vec<BatchOp> = (0..20_000u32)
                .map(|i| BatchOp::Put {
                    key: [domain.system_prefix.as_slice(), format!("k:{i:05}").as_bytes()].concat(),
                    value: b"v".to_vec(),
                })
                .collect();
            engine.write_batch(ops).await.unwrap();

            let scanner = registry.store("paged").await.unwrap();
            let reader = registry.store("paged").await.unwrap();
            let order = crate::core::coop::completion_order(
                async move {
                    let (page, total) = scanner.scan_keys_page(b"k:", Some("1"), 0, 10).await.unwrap();
                    assert_eq!(page.len(), 10);
                    // 20 000 minus the 9^4 five-digit numbers below 20 000 that
                    // use no '1' at all.
                    assert_eq!(total, 13_439);
                },
                async move {
                    assert_eq!(reader.get(b"k:00001").await.unwrap(), GetResult::Present(b"v".to_vec()));
                },
            )
            .await;
            assert_eq!(order, ["small", "long"]);
        })
    }

    // Dropping the keys a page skips or leaves over hands the
    // thread back — one key above a yield interval leaves exactly one
    // interval of keys to drop for `limit = 1`.
    #[test]
    fn test_take_page_yields_while_dropping_keys() {
        crate::core::engine_runtime::block_on(async {
            let keys: Vec<Vec<u8>> = (0..=KEY_LOOP_YIELD_INTERVAL).map(|i| i.to_be_bytes().to_vec()).collect();
            let order = crate::core::coop::completion_order(
                async move {
                    let mut coop = YieldEvery::new(KEY_LOOP_YIELD_INTERVAL);
                    assert_eq!(take_page(keys, 0, 1, &mut coop).await.len(), 1);
                },
                async {},
            )
            .await;
            assert_eq!(order, ["small", "long"]);
        })
    }

    #[test]
    fn test_take_page_applies_offset_and_limit() {
        crate::core::engine_runtime::block_on(async {
            let keys: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i]).collect();
            let cases: [(usize, usize, &[u8]); 7] = [
                (0, usize::MAX, &[0, 1, 2, 3, 4]),
                (1, 2, &[1, 2]),
                (3, 10, &[3, 4]),
                (2, usize::MAX, &[2, 3, 4]),
                (5, 1, &[]),
                (9, 1, &[]),
                (0, 0, &[]),
            ];
            let mut coop = YieldEvery::new(KEY_LOOP_YIELD_INTERVAL);
            for (offset, limit, expected) in cases {
                let expected: Vec<Vec<u8>> = expected.iter().map(|&i| vec![i]).collect();
                let page = take_page(keys.clone(), offset, limit, &mut coop).await;
                assert_eq!(page, expected, "offset={offset} limit={limit}");
            }
        })
    }

    // Releasing the counted keys hands the thread back — one
    // key above a yield interval gives exactly one yield.
    #[test]
    fn test_count_and_release_yields_while_dropping_keys() {
        crate::core::engine_runtime::block_on(async {
            let keys: Vec<Vec<u8>> = (0..=KEY_LOOP_YIELD_INTERVAL).map(|i| i.to_be_bytes().to_vec()).collect();
            let order = crate::core::coop::completion_order(
                async move {
                    let mut coop = YieldEvery::new(KEY_LOOP_YIELD_INTERVAL);
                    assert_eq!(count_and_release(keys, &mut coop).await, KEY_LOOP_YIELD_INTERVAL as u64 + 1);
                },
                async {},
            )
            .await;
            assert_eq!(order, ["small", "long"]);
        })
    }

    // Two conditional writes race with the same ETag, each through its own
    // `DomainStore` like two requests: exactly one wins, the other fails and
    // names the winner's version as current.
    #[test]
    fn test_parallel_conditional_writes_single_winner() {
        crate::core::engine_runtime::block_on(async {
            let (_, registry, _dir) = make_setup().await;
            let store = registry.default_store().await.unwrap();
            store.put(b"k", b"v0").await.unwrap();
            let read = store.get_with_stamp(b"k").await.unwrap().2;

            let tasks: Vec<_> = (0..2)
                .map(|i| {
                    let registry = Arc::clone(&registry);
                    compio::runtime::spawn(async move {
                        let store = registry.default_store().await.unwrap();
                        let value = format!("v{}", i + 1);
                        let op = KeyWrite::Put { value: value.as_bytes(), ttl_secs: None };
                        store.write(b"k", op, &[Precondition::IfMatch(read)]).await
                    })
                })
                .collect();
            let mut won = 0;
            let mut lost = Vec::new();
            for task in tasks {
                match task.await.unwrap() {
                    Ok(()) => won += 1,
                    Err(e) => lost.push(e.downcast::<PreconditionFailed>().expect("a precondition failure")),
                }
            }
            assert_eq!((won, lost.len()), (1, 1));
            let winner = store.get_with_stamp(b"k").await.unwrap().2;
            assert_eq!(lost[0].current, Some(winner));
        })
    }

    // A domain that requires conditional writes rejects `write` without
    // preconditions; the unconditional shorthands (the non-REST write
    // paths) are not affected.
    #[test]
    fn test_required_preconditions_bind_only_write() {
        crate::core::engine_runtime::block_on(async {
            let (_, registry, _dir) = make_setup().await;
            registry.create_domain_with("strict", true).await.unwrap();
            let store = registry.store("strict").await.unwrap();

            let err = store.write(b"k", KeyWrite::Null, &[]).await.unwrap_err();
            let required = err.downcast::<PreconditionRequired>().expect("a missing precondition");
            assert_eq!(required.domain, "strict");
            assert_eq!(store.get(b"k").await.unwrap(), GetResult::Absent, "nothing was written");

            store.put(b"k", b"v").await.unwrap();
            store.set_null(b"k").await.unwrap();
            store.delete(b"k").await.unwrap();
        })
    }

    // require_conditional_writes is persisted with the domain and survives a
    // restart; a domain created without it keeps it off.
    #[test]
    fn test_conditional_writes_setting_survives_recover() {
        crate::core::engine_runtime::block_on(async {
            let (engine, registry, dir) = make_setup().await;
            registry.create_domain_with("strict", true).await.unwrap();
            registry.create_domain("plain").await.unwrap();
            drop(registry);
            drop(engine);

            let engine2 = reopen_engine(&dir).await;
            let metrics = MetricsStore::new(MetricsConfig::default());
            let registry2 = DomainRegistry::recover(engine2, DomainConfig::default(), metrics).await.unwrap();
            assert!(registry2.get_domain("strict").await.unwrap().unwrap().require_conditional_writes);
            assert!(!registry2.get_domain("plain").await.unwrap().unwrap().require_conditional_writes);
        })
    }
}
