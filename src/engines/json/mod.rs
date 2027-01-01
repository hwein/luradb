//! JSON document engine — runs on its own dedicated LSM instance so JSON
//! workloads (bulk imports, compaction) never impact KV performance.

pub mod bulk;
pub mod document;
pub mod domain;
pub mod error;
pub mod index;
pub mod purger;
pub mod query;
pub mod reindex;

pub use bulk::BulkLoadResult;
pub use document::{etag_value, Document, ExpectedVersion, Precondition};
pub use domain::{JsonDomain, JsonDomainState};
pub use error::JsonStoreError;
pub use index::{IndexDefinition, IndexFieldType};
pub use purger::JsonDomainPurger;
pub use query::{DocumentListResult, FilterCondition, ListOptions, SearchQuery, SearchResult};
pub use reindex::{ReindexResult, ReindexStatus};

use crate::config::{BlockCacheConfig, JsonStoreConfig};
use crate::control::{ControlPlane, Engine};
#[cfg(test)]
use crate::core::wal::WriteAheadLog;
use crate::engines::lsm::compaction::CompactionConfig;
use crate::engines::lsm::engine::{BatchOp, LsmEngineConfig, LsmEngineOptions, LsmStorageEngine};
use crate::engines::lsm::janitor::JanitorConfig;
use crate::engines::lsm::reader::Snapshot;
use crate::engines::StorageEngine;
use crate::metrics::{EngineKind, MetricsStore};
use crate::storage::UnreadableRecord;
#[cfg(test)]
use crate::storage::{file_manager::FileManager, manifest::ManifestManager, vlog::VLog};
use anyhow::Result;
use document::{
    doc_key, generate_uuid_v4, new_generation, reject_deep_nesting, reject_reserved_fields,
    validate_document_key, StoredDocument, DOC_KEY_OVERHEAD,
};
use domain::JsonDomainRegistry;
use index::IndexRegistry;
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
#[cfg(test)]
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

/// Number of document-write lock shards. Not configurable —
/// the number only caps the collision probability.
const DOC_WRITE_SHARDS: usize = 64;

/// Upper bound on document keys; `json.lsm.max_key_length` may cap it further.
const MAX_DOCUMENT_KEY_LENGTH: usize = 256;
/// Documents, then index entries, per re-index batch, and the throttle pause
/// between batches.
const REINDEX_BATCH_SIZE: usize = 500;
const REINDEX_PAUSE_MS: u64 = 10;
/// Finished re-index tasks whose status stays readable, per domain.
const MAX_FINISHED_REINDEX_TASKS: usize = 20;

/// Central entry point for all JSON-store operations.
pub struct JsonEngine {
    engine: Arc<LsmStorageEngine>,
    domains: Arc<JsonDomainRegistry>,
    indexes: Arc<IndexRegistry>,
    max_value_size: usize,
    max_document_key_length: usize,
    max_lsm_key_length: usize,
    bulk_body_limit_bytes: usize,
    reindex_batch_size: usize,
    reindex_pause_ms: u64,
    /// Started re-index tasks; the domain scopes status lookups (no
    /// cross-domain task reads).
    reindex_tasks: RwLock<reindex::ReindexTasks>,
    /// Domains with a currently running re-index (domain → task_id).
    reindex_running: SyncMutex<HashMap<String, String>>,
    /// Ends every re-index at its next chunk.
    reindex_stopping: AtomicBool,
    /// Notified whenever a domain leaves `reindex_running`.
    reindex_idle: tokio::sync::Notify,
    /// Serializes read→write in document writes so version checks (OCC)
    /// cannot race, and fences writers against the purger's
    /// finalize: domain state is checked under the shard guard.
    /// Sharded per document reference — writes on keys of
    /// different shards no longer wait for each other.
    doc_write_locks: [tokio::sync::Mutex<()>; DOC_WRITE_SHARDS],
    /// Publishes the index events and finishes purges. Unset for a
    /// standalone engine, which then publishes nothing.
    control: OnceLock<Arc<ControlPlane>>,
    /// Engine-aggregate op/latency window. No `Option`,
    /// no setter — always supplied at bootstrap.
    metrics: Arc<MetricsStore>,
    /// Test-only: parks the next `search_documents` after its index scans,
    /// before it reads the page.
    #[cfg(test)]
    search_parked: SyncMutex<Option<Arc<crate::engines::lsm::engine::TestHook>>>,
    /// Test-only: parks the next `list_documents` after its key scan, before
    /// it reads the page.
    #[cfg(test)]
    list_parked: SyncMutex<Option<Arc<crate::engines::lsm::engine::TestHook>>>,
    /// Test-only: parks the next `bulk_load` between its reads and its write.
    #[cfg(test)]
    import_parked: SyncMutex<Option<Arc<crate::engines::lsm::engine::TestHook>>>,
    /// Test-only: parks a `bulk_load` that found the index definitions
    /// changed, before it plans its documents again.
    #[cfg(test)]
    replan_parked: SyncMutex<Option<Arc<crate::engines::lsm::engine::TestHook>>>,
    /// Test-only: parks registered writes, one per hook, between computing
    /// their index keys and writing, also when there is nothing to write.
    #[cfg(test)]
    write_parked: crate::engines::lsm::engine::TestHookQueue,
    /// Test-only: parks a re-index, once per hook, before a chunk of documents
    /// or entries takes its write shards.
    #[cfg(test)]
    reindex_step_parked: crate::engines::lsm::engine::TestHookQueue,
    /// Test-only: the next re-index panics once it passed `reindex_step_parked`.
    #[cfg(test)]
    panic_next_reindex: AtomicBool,
    /// Test-only: parks searches, one per hook, right before their snapshot.
    #[cfg(test)]
    search_before_snapshot: crate::engines::lsm::engine::TestHookQueue,
    /// Test-only: parks searches, one per hook, right after their snapshot.
    #[cfg(test)]
    search_after_snapshot: crate::engines::lsm::engine::TestHookQueue,
}

impl JsonEngine {
    /// Tests only: [`Self::bootstrap_with_wal`] on a local WAL committer
    /// instead of the storage hub.
    #[cfg(test)]
    pub async fn bootstrap(config: &JsonStoreConfig, metrics: Arc<MetricsStore>) -> Result<Arc<Self>> {
        let wal = WriteAheadLog::new(&config.wal_path).await?;
        Self::bootstrap_with_wal(config, wal, metrics).await
    }

    /// Tests only: creates the dedicated JSON LSM instance from `config`,
    /// with `wal` as the log at `config.wal_path`, starts its background
    /// tasks (flush, compaction, janitor) and creates the default domain if
    /// it is missing, as a start does.
    #[cfg(test)]
    pub async fn bootstrap_with_wal(
        config: &JsonStoreConfig,
        wal: WriteAheadLog,
        metrics: Arc<MetricsStore>,
    ) -> Result<Arc<Self>> {
        let wal_path = PathBuf::from(&config.wal_path);
        let vlog_path = PathBuf::from(&config.vlog_path);
        let wal = Arc::new(wal);
        let vlog = Arc::new(VLog::new(&vlog_path).await?);
        let file_manager = Arc::new(FileManager::new(&config.sstable_dir).await?);
        let manifest_manager = Arc::new(ManifestManager::new(&config.sstable_dir));
        let options = Self::lsm_options(config, BlockCacheConfig::default());
        let engine = Arc::new(
            LsmStorageEngine::new(wal, wal_path, vlog, vlog_path, file_manager, manifest_manager, options).await?,
        );
        engine.start_background_tasks();
        let json = Self::open(config, engine, metrics).await?;
        if json.get_domain_any("default").is_none() {
            json.create_domain("default").await?;
        }
        Ok(json)
    }

    /// Key limit of the LSM instances: every index key fits, whatever the
    /// configured length of document keys.
    fn lsm_key_limit(config: &JsonStoreConfig) -> usize {
        config.lsm.max_key_length.max(index::MAX_INDEX_KEY_LEN)
    }

    /// Options of the JSON engine's LSM instances, with `block_cache`.
    pub fn lsm_options(config: &JsonStoreConfig, block_cache: BlockCacheConfig) -> LsmEngineOptions {
        LsmEngineOptions {
            engine: LsmEngineConfig {
                max_key_length: Self::lsm_key_limit(config),
                max_value_size: config.lsm.max_value_size,
                watch_replay_buffer_size: 0, // no watch endpoint on the JSON engine
                ..LsmEngineConfig::default()
            },
            compaction: CompactionConfig::default(),
            janitor: JanitorConfig::default(),
            block_cache,
            ..LsmEngineOptions::default()
        }
    }

    /// The JSON engine on `engine`, a recovered instance whose background
    /// tasks run.
    pub async fn open(
        config: &JsonStoreConfig,
        engine: Arc<LsmStorageEngine>,
        metrics: Arc<MetricsStore>,
    ) -> Result<Arc<Self>> {
        let domains = Arc::new(JsonDomainRegistry::recover(Arc::clone(&engine)).await?);
        let indexes = Arc::new(IndexRegistry::recover(Arc::clone(&engine)).await?);
        Ok(Arc::new(Self {
            engine,
            domains,
            indexes,
            max_value_size: config.lsm.max_value_size,
            // The configured limit counts the internal prefix of a document key.
            max_document_key_length: MAX_DOCUMENT_KEY_LENGTH
                .min(config.lsm.max_key_length.saturating_sub(DOC_KEY_OVERHEAD)),
            max_lsm_key_length: Self::lsm_key_limit(config),
            bulk_body_limit_bytes: config.bulk_body_limit_bytes,
            reindex_batch_size: REINDEX_BATCH_SIZE,
            reindex_pause_ms: REINDEX_PAUSE_MS,
            reindex_tasks: RwLock::default(),
            reindex_running: SyncMutex::new(HashMap::new()),
            reindex_stopping: AtomicBool::new(false),
            reindex_idle: tokio::sync::Notify::new(),
            doc_write_locks: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            control: OnceLock::new(),
            metrics,
            #[cfg(test)]
            search_parked: SyncMutex::new(None),
            #[cfg(test)]
            list_parked: SyncMutex::new(None),
            #[cfg(test)]
            import_parked: SyncMutex::new(None),
            #[cfg(test)]
            replan_parked: SyncMutex::new(None),
            #[cfg(test)]
            write_parked: Default::default(),
            #[cfg(test)]
            reindex_step_parked: Default::default(),
            #[cfg(test)]
            panic_next_reindex: AtomicBool::new(false),
            #[cfg(test)]
            search_before_snapshot: Default::default(),
            #[cfg(test)]
            search_after_snapshot: Default::default(),
        }))
    }

    /// The dedicated JSON LSM instance.
    pub fn engine(&self) -> &Arc<LsmStorageEngine> {
        &self.engine
    }

    /// Set once at startup, before the purger runs.
    pub(crate) fn attach_control_plane(&self, control: Arc<ControlPlane>) {
        let _ = self.control.set(control);
    }

    /// Max HTTP body size for bulk imports (applied at router build).
    pub fn bulk_body_limit_bytes(&self) -> usize {
        self.bulk_body_limit_bytes
    }

    /// Ends the running re-indexes, then gracefully shuts down the underlying
    /// LSM instance.
    pub async fn shutdown(&self) {
        self.stop_reindex().await;
        self.engine.shutdown().await;
    }

    /// Creates a new JSON domain, bypassing the control plane.
    #[cfg(test)]
    pub(crate) async fn create_domain(&self, name: &str) -> Result<JsonDomain, JsonStoreError> {
        self.domains.create_domain(name).await
    }

    /// Creates a new JSON domain with its `require_conditional_writes` setting.
    pub(crate) async fn create_domain_with(
        &self,
        name: &str,
        require_conditional_writes: bool,
    ) -> Result<JsonDomain, JsonStoreError> {
        self.domains.create_domain_with(name, require_conditional_writes).await
    }

    /// Looks up an active JSON domain.
    pub fn get_domain(&self, name: &str) -> Option<JsonDomain> {
        self.domains.get_domain(name)
    }

    /// Looks up a domain regardless of state (detail views expose `Deleting`).
    pub fn get_domain_any(&self, name: &str) -> Option<JsonDomain> {
        self.domains.get_domain_any(name)
    }

    /// Lists all JSON domains including deleting ones (state in the model).
    pub fn list_domains(&self) -> Vec<JsonDomain> {
        self.domains.list_domains()
    }

    /// The domain records the recovery could not read.
    pub(crate) fn unreadable_domains(&self) -> &[UnreadableRecord] {
        self.domains.unreadable()
    }

    /// Marks a JSON domain as deleting; the purger cleans up in background.
    /// A running re-index is not aborted here — it stops itself at the next
    /// chunk via its per-chunk domain-state check (run_reindex).
    pub(crate) async fn delete_domain(&self, name: &str) -> Result<(), JsonStoreError> {
        self.domains.delete_domain(name).await
    }

    /// Removes a purged domain's metadata for good, and with it the status
    /// of its re-index tasks.
    pub(crate) async fn finalize_deletion(&self, name: &str) -> Result<(), JsonStoreError> {
        self.domains.finalize_deletion(name).await?;
        self.reindex_tasks.write().remove_domain(name);
        Ok(())
    }

    /// Removes a purged domain — through the control plane once attached.
    async fn finish_purge(&self, name: &str) -> Result<()> {
        match self.control.get() {
            Some(control) => control.finalize_deletion(Engine::Json, name).await,
            None => Ok(self.finalize_deletion(name).await?),
        }
    }

    /// Returns once every document write that holds its lock shard ended;
    /// later ones see the current domain state.
    pub(crate) async fn quiesce_writes(&self) {
        drop(self.lock_shards((0..DOC_WRITE_SHARDS).collect()).await);
    }

    /// The lock shard a write of `key` in `domain` holds.
    #[cfg(test)]
    pub(crate) async fn doc_write_lock_for_test(&self, domain: &str, key: &str) -> tokio::sync::MutexGuard<'_, ()> {
        self.doc_write_locks[Self::shard(domain, key)].lock().await
    }

    /// Registered writes of `domain`.
    #[cfg(test)]
    fn running_writes_for_test(&self, domain: &str) -> usize {
        self.indexes.running_writes_for_test(domain)
    }

    /// Registered writes an index change of `domain` waits for right now.
    #[cfg(test)]
    fn ddl_waits_for_test(&self, domain: &str) -> usize {
        self.indexes.ddl_waits_for_test(domain)
    }

    /// Whether the index registry holds an entry for the name `domain`.
    #[cfg(test)]
    fn index_register_has_for_test(&self, domain: &str) -> bool {
        self.indexes.has_domain_for_test(domain)
    }

    /// Creates an index definition on `field` for an existing domain.
    ///
    /// Existing documents are NOT back-indexed here (that is re-indexing);
    /// every write that ends after this returned maintains the index.
    pub async fn create_index(
        &self,
        domain: &str,
        field: &str,
        field_type: IndexFieldType,
    ) -> Result<IndexDefinition, JsonStoreError> {
        let def = self.indexes.create_index(&self.domains, domain, field, field_type).await?;
        if let Some(control) = self.control.get() {
            control.publish_global(Engine::Json, "index_created", domain, Some(field.to_string()));
        }
        Ok(def)
    }

    /// All index definitions of a domain.
    pub fn get_indexes(&self, domain: &str) -> Result<Vec<IndexDefinition>, JsonStoreError> {
        self.domains.require_active(domain)?;
        Ok(self.indexes.get_indexes(domain))
    }

    /// Like [`Self::get_indexes`], but read from the persisted definitions
    /// visible under `snapshot` instead of the live cache (backup
    /// export) — index DDL during an export must not leak into the
    /// archive that pins its documents to an earlier point in time.
    pub async fn get_indexes_with_snapshot(
        &self,
        domain: &str,
        snapshot: &Snapshot,
    ) -> Result<Vec<IndexDefinition>, JsonStoreError> {
        self.domains.require_active(domain)?;
        // Key layout of index.rs (its prefix constant is module-private).
        let prefix = format!("__sys:index:{domain}:");
        let keys = self.engine.scan_keys_with_snapshot(prefix.as_bytes(), snapshot).await?;
        let mut defs = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(bytes) = self.engine.get_with_snapshot(&key, snapshot).await?.into_option() {
                defs.push(serde_json::from_slice(&bytes)?);
            }
        }
        Ok(defs)
    }

    /// Removes an index definition and tombstones the field's `IDX:` entries.
    pub async fn delete_index(&self, domain: &str, field: &str) -> Result<(), JsonStoreError> {
        self.indexes.delete_index(&self.domains, domain, field).await?;
        if let Some(control) = self.control.get() {
            control.publish_global(Engine::Json, "index_dropped", domain, Some(field.to_string()));
        }
        Ok(())
    }

    /// Lock shard of a document reference. Domain and key both feed the hash,
    /// so equal keys of different domains need not share a shard.
    fn shard(domain: &str, key: &str) -> usize {
        let mut hasher = DefaultHasher::new();
        domain.hash(&mut hasher);
        key.hash(&mut hasher);
        (hasher.finish() % DOC_WRITE_SHARDS as u64) as usize
    }

    /// Acquires several shards at once. Sole owner of the acquisition order
    /// (ascending shard index, deduplicated), which is what makes concurrent
    /// multi-key writers deadlock-free.
    async fn lock_shards(
        &self,
        mut shards: Vec<usize>,
    ) -> Vec<tokio::sync::MutexGuard<'_, ()>> {
        shards.sort_unstable();
        shards.dedup();
        let mut guards = Vec::with_capacity(shards.len());
        for shard in shards {
            guards.push(self.doc_write_locks[shard].lock().await);
        }
        guards
    }

    /// Stores `content` under a system-generated UUIDv4 key.
    pub async fn create_document(
        &self,
        domain: &str,
        content: Value,
    ) -> Result<Document, JsonStoreError> {
        reject_reserved_fields(&content)?;
        reject_deep_nesting(&content)?;
        let key = generate_uuid_v4();
        let _guard = self.doc_write_locks[Self::shard(domain, &key)].lock().await;
        let dom = self.domains.require_active(domain)?;
        if key.len() > self.max_document_key_length {
            return Err(JsonStoreError::InvalidKey(format!(
                "generated UUID key needs {} chars but the effective key limit is {} — raise json.lsm.max_key_length",
                key.len(),
                self.max_document_key_length
            )));
        }
        self.write_document(&dom, &key, content, new_generation(), 1, None).await
    }

    /// Upserts a document under a caller-supplied key, incrementing the
    /// version (last-write-wins, no version check).
    pub async fn put_document(
        &self,
        domain: &str,
        key: &str,
        content: Value,
    ) -> Result<Document, JsonStoreError> {
        self.put_document_with_version(domain, key, content, &[]).await
    }

    /// Upsert under write preconditions, checked in order under the key's
    /// write shard: `Precondition::IfMatch` is the optimistic concurrency
    /// check (fails with `VersionConflict` if the document is missing or
    /// generation or version differ — a stale ETag of a deleted incarnation
    /// never matches); `Precondition::MustNotExist` is the create-only write
    /// (fails with `DocumentAlreadyExists` if it is present). A domain that
    /// requires conditional writes rejects one without preconditions with
    /// `PreconditionRequired`, after key, content and domain checks.
    pub async fn put_document_with_version(
        &self,
        domain: &str,
        key: &str,
        content: Value,
        preconditions: &[Precondition],
    ) -> Result<Document, JsonStoreError> {
        validate_document_key(key, self.max_document_key_length)?;
        reject_reserved_fields(&content)?;
        reject_deep_nesting(&content)?;
        let _guard = self.doc_write_locks[Self::shard(domain, key)].lock().await;
        let dom = self.domains.require_active(domain)?;
        require_preconditions(&dom, preconditions)?;
        let old = self.read_stored(&dom, key).await?;
        check_preconditions(&dom, key, old.as_ref(), preconditions)?;
        // No predecessor → new incarnation with a fresh random generation.
        let (generation, version) = match &old {
            Some(o) => (o.generation, o.version + 1),
            None => (new_generation(), 1),
        };
        self.write_document(&dom, key, content, generation, version, old.as_ref().map(|o| &o.content))
            .await
    }

    /// Reads a document. Returns `None` if the key does not exist.
    pub async fn get_document(
        &self,
        domain: &str,
        key: &str,
    ) -> Result<Option<Document>, JsonStoreError> {
        let start = std::time::Instant::now();
        validate_document_key(key, self.max_document_key_length)?;
        let dom = self.domains.require_active(domain)?;
        let result = self.read_stored(&dom, key).await?.map(|stored| Document {
            key: key.to_string(),
            domain: dom.name.clone(),
            content: stored.content,
            version: stored.version,
            generation: stored.generation,
        });
        self.metrics.record_engine_read(EngineKind::Json, start.elapsed().as_micros() as u64);
        Ok(result)
    }

    /// Like [`Self::get_document`], but against an externally held snapshot
    /// instead of one acquired internally (backup export) —
    /// lets the backup writer pin every document read of a domain export to
    /// the same point in time. Keys come from the engine's own scan, so they
    /// are not re-validated: a lowered key limit must not make stored
    /// documents unexportable.
    pub async fn get_document_with_snapshot(
        &self,
        domain: &str,
        key: &str,
        snapshot: &Snapshot,
    ) -> Result<Option<Document>, JsonStoreError> {
        let start = std::time::Instant::now();
        let dom = self.domains.require_active(domain)?;
        let result = self.read_stored_with_snapshot(&dom, key, snapshot).await?.map(|stored| Document {
            key: key.to_string(),
            domain: dom.name.clone(),
            content: stored.content,
            version: stored.version,
            generation: stored.generation,
        });
        self.metrics.record_engine_read(EngineKind::Json, start.elapsed().as_micros() as u64);
        Ok(result)
    }

    /// Deletes a document and all its index entries in one atomic batch.
    /// Returns `false` if it did not exist.
    pub async fn delete_document(&self, domain: &str, key: &str) -> Result<bool, JsonStoreError> {
        self.delete_document_with_version(domain, key, &[]).await
    }

    /// Delete under write preconditions, checked like in
    /// [`Self::put_document_with_version`].
    pub async fn delete_document_with_version(
        &self,
        domain: &str,
        key: &str,
        preconditions: &[Precondition],
    ) -> Result<bool, JsonStoreError> {
        let start = std::time::Instant::now();
        validate_document_key(key, self.max_document_key_length)?;
        let _guard = self.doc_write_locks[Self::shard(domain, key)].lock().await;
        let dom = self.domains.require_active(domain)?;
        require_preconditions(&dom, preconditions)?;
        let old = self.read_stored(&dom, key).await?;
        check_preconditions(&dom, key, old.as_ref(), preconditions)?;
        let Some(old) = old else {
            return Ok(false);
        };
        let registration = self.indexes.begin_write(&dom.name);
        let mut ops: Vec<BatchOp> = Self::index_entry_keys(&registration.defs, &dom, key, &old.content)
            .into_iter()
            .map(|key| BatchOp::Delete { key })
            .collect();
        ops.push(BatchOp::Delete { key: doc_key(&dom.system_prefix, key) });
        #[cfg(test)]
        self.write_parked.pause().await;
        self.engine.write_batch(ops).await?;
        self.metrics.record_engine_write(EngineKind::Json, start.elapsed().as_micros() as u64);
        Ok(true)
    }

    async fn read_stored(
        &self,
        dom: &JsonDomain,
        key: &str,
    ) -> Result<Option<StoredDocument>, JsonStoreError> {
        let raw = self.engine.get(&doc_key(&dom.system_prefix, key)).await?;
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Like [`Self::read_stored`], but against an externally held snapshot
    /// (exports, listing, search) instead of the current state.
    async fn read_stored_with_snapshot(
        &self,
        dom: &JsonDomain,
        key: &str,
        snapshot: &Snapshot,
    ) -> Result<Option<StoredDocument>, JsonStoreError> {
        let raw = self
            .engine
            .get_with_snapshot(&doc_key(&dom.system_prefix, key), snapshot)
            .await?
            .into_option();
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Persists the document plus index maintenance in ONE atomic batch:
    /// stale index entries are tombstoned, the document and the new index
    /// entries are written (synchronous indexing).
    async fn write_document(
        &self,
        dom: &JsonDomain,
        key: &str,
        content: Value,
        generation: u64,
        version: u64,
        old_content: Option<&Value>,
    ) -> Result<Document, JsonStoreError> {
        let start = std::time::Instant::now();
        let stored = StoredDocument { version, generation, content };
        let payload = serde_json::to_vec(&stored)?;
        if payload.len() > self.max_value_size {
            return Err(JsonStoreError::PayloadTooLarge {
                size: payload.len(),
                max: self.max_value_size,
            });
        }
        let registration = self.indexes.begin_write(&dom.name);
        let new_keys = Self::index_entry_keys(&registration.defs, dom, key, &stored.content);
        let old_keys = old_content
            .map(|c| Self::index_entry_keys(&registration.defs, dom, key, c))
            .unwrap_or_default();
        let mut ops: Vec<BatchOp> = old_keys
            .difference(&new_keys)
            .cloned()
            .map(|key| BatchOp::Delete { key })
            .collect();
        ops.push(BatchOp::Put {
            key: doc_key(&dom.system_prefix, key),
            value: payload,
        });
        for idx_key in new_keys {
            ops.push(BatchOp::Put { key: idx_key, value: Vec::new() });
        }
        #[cfg(test)]
        self.write_parked.pause().await;
        self.engine.write_batch(ops).await?;
        self.metrics.record_engine_write(EngineKind::Json, start.elapsed().as_micros() as u64);
        Ok(Document {
            key: key.to_string(),
            domain: dom.name.clone(),
            content: stored.content,
            version,
            generation,
        })
    }

    /// All index-entry keys for `content` under the index definitions `defs`;
    /// a write takes them from its registration. Non-indexable values produce
    /// no entry.
    fn index_entry_keys(
        defs: &[IndexDefinition],
        dom: &JsonDomain,
        key: &str,
        content: &Value,
    ) -> HashSet<Vec<u8>> {
        defs.iter()
            .filter_map(|def| index::document_index_key(&dom.system_prefix, def, key, content))
            .collect()
    }
}

fn require_preconditions(dom: &JsonDomain, preconditions: &[Precondition]) -> Result<(), JsonStoreError> {
    if dom.require_conditional_writes && preconditions.is_empty() {
        return Err(JsonStoreError::PreconditionRequired { domain: dom.name.clone() });
    }
    Ok(())
}

/// Checks `preconditions` in order against the stored document (`None` =
/// absent); the first that fails decides the error.
fn check_preconditions(
    dom: &JsonDomain,
    key: &str,
    old: Option<&StoredDocument>,
    preconditions: &[Precondition],
) -> Result<(), JsonStoreError> {
    let current = old.map(|o| etag_value(o.generation, o.version));
    for precondition in preconditions {
        match precondition {
            Precondition::IfMatch(expected) => {
                if !old.is_some_and(|o| o.generation == expected.generation && o.version == expected.version) {
                    return Err(JsonStoreError::VersionConflict {
                        expected: etag_value(expected.generation, expected.version),
                        actual: current,
                    });
                }
            }
            Precondition::MustNotExist => {
                if let Some(etag) = current {
                    return Err(JsonStoreError::DocumentAlreadyExists {
                        domain: dom.name.clone(),
                        key: key.to_string(),
                        etag,
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage_thread::{TestHub, WalTarget};
    use serde_json::json;

    fn config_in(dir: &std::path::Path) -> JsonStoreConfig {
        JsonStoreConfig {
            wal_path: dir.join("json.wal").to_string_lossy().into_owned(),
            vlog_path: dir.join("json.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.join("json_sstables").to_string_lossy().into_owned(),
            ..JsonStoreConfig::default()
        }
    }

    /// Bootstraps on `config`; with `on_hub` a fresh storage hub writes the WAL.
    async fn bootstrap_on(config: &JsonStoreConfig, on_hub: bool) -> (Arc<JsonEngine>, Option<TestHub>) {
        let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
        if !on_hub {
            return (JsonEngine::bootstrap(config, metrics).await.unwrap(), None);
        }
        let hub = TestHub::start(&[(WalTarget::Json, std::path::Path::new(&config.wal_path))]);
        let engine = JsonEngine::bootstrap_with_wal(config, hub.wal(WalTarget::Json), metrics).await.unwrap();
        (engine, Some(hub))
    }

    async fn make_engine() -> (Arc<JsonEngine>, tempfile::TempDir) {
        let (engine, _, dir) = make_engine_on(false).await;
        (engine, dir)
    }

    /// [`make_engine`]; with `on_hub` a running storage hub writes the WAL.
    async fn make_engine_on(on_hub: bool) -> (Arc<JsonEngine>, Option<TestHub>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let (engine, hub) = bootstrap_on(&config_in(dir.path()), on_hub).await;
        (engine, hub, dir)
    }

    // 1. Bootstrap creates a working second LSM instance (put/get roundtrip).
    #[test]
    fn test_bootstrap_put_get_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.engine().put(b"doc:1", b"{}").await.unwrap();
            let snap = json.engine().snapshot().await;
            let got = json
                .engine()
                .get_with_snapshot(b"doc:1", snap.snapshot())
                .await
                .unwrap()
                .into_option();
            assert_eq!(got, Some(b"{}".to_vec()));
            json.shutdown().await;
        })
    }

    // 2. Bootstrap creates the sstable directory if it does not exist.
    #[test]
    fn test_bootstrap_creates_sstable_dir() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let sstable_dir = dir.path().join("nested").join("sstables");
            let config = JsonStoreConfig {
                wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
                vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
                sstable_dir: sstable_dir.to_string_lossy().into_owned(),
                ..JsonStoreConfig::default()
            };
            let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
            let json = JsonEngine::bootstrap(&config, metrics).await.unwrap();
            assert!(sstable_dir.is_dir());
            json.shutdown().await;
        })
    }

    // 3. create_document → get_document returns identical content, with the
    //    WAL local and on the storage hub.
    #[test]
    fn test_create_then_get_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let (json, _hub, _dir) = make_engine_on(on_hub).await;
                json.create_domain("people").await.unwrap();
                let content = json!({"name": "Ada", "tags": ["a", "b"], "age": 42});
                let doc = json.create_document("people", content.clone()).await.unwrap();
                assert_eq!(doc.version, 1);
                let fetched = json.get_document("people", &doc.key).await.unwrap().unwrap();
                assert_eq!(fetched.content, content);
                assert_eq!(fetched.version, 1);
                assert_eq!(fetched.domain, "people");
            }
        })
    }

    // 4. create_document generates a valid UUIDv4 key.
    #[test]
    fn test_create_generates_uuid_v4() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let doc = json.create_document("default", json!({})).await.unwrap();
            let k = &doc.key;
            assert_eq!(k.len(), 36);
            let bytes: Vec<char> = k.chars().collect();
            for &pos in &[8, 13, 18, 23] {
                assert_eq!(bytes[pos], '-', "dash expected at {pos} in {k}");
            }
            assert_eq!(bytes[14], '4', "version nibble must be 4 in {k}");
            assert!(matches!(bytes[19], '8' | '9' | 'a' | 'b'), "invalid variant in {k}");
            assert!(k
                .chars()
                .all(|c| c == '-' || c.is_ascii_hexdigit()));
        })
    }

    // 5. put_document → get_document returns identical content.
    #[test]
    fn test_put_then_get_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("catalog").await.unwrap();
            let content = json!({"sku": "X-1", "price": 9.99});
            json.put_document("catalog", "item-1", content.clone()).await.unwrap();
            let fetched = json.get_document("catalog", "item-1").await.unwrap().unwrap();
            assert_eq!(fetched.content, content);
            assert_eq!(fetched.key, "item-1");
        })
    }

    // 6. put_document twice increments the version, with the WAL local and
    //    on the storage hub.
    #[test]
    fn test_put_twice_increments_version() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let (json, _hub, _dir) = make_engine_on(on_hub).await;
                let v1 = json.put_document("default", "k", json!({"n": 1})).await.unwrap();
                assert_eq!(v1.version, 1);
                let v2 = json.put_document("default", "k", json!({"n": 2})).await.unwrap();
                assert_eq!(v2.version, 2);
                let fetched = json.get_document("default", "k").await.unwrap().unwrap();
                assert_eq!(fetched.version, 2);
                assert_eq!(fetched.content, json!({"n": 2}));
            }
        })
    }

    // 7. delete_document → get_document returns None, with the WAL local and
    //    on the storage hub.
    #[test]
    fn test_delete_then_get_none() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let (json, _hub, _dir) = make_engine_on(on_hub).await;
                json.put_document("default", "gone", json!({})).await.unwrap();
                assert!(json.delete_document("default", "gone").await.unwrap());
                assert!(json.get_document("default", "gone").await.unwrap().is_none());
            }
        })
    }

    // 8. delete_document on a missing key returns false.
    #[test]
    fn test_delete_missing_returns_false() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            assert!(!json.delete_document("default", "never-existed").await.unwrap());
        })
    }

    // 9. Empty key is rejected with InvalidKey.
    #[test]
    fn test_empty_key_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let err = json.put_document("default", "", json!({})).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::InvalidKey(_)), "got: {err}");
        })
    }

    // 10. Key containing a colon is rejected with InvalidKey.
    #[test]
    fn test_colon_key_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let err = json.put_document("default", "a:b", json!({})).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::InvalidKey(_)), "got: {err}");
        })
    }

    // 10b. A document with a reserved top-level field smuggled in before
    //      this check existed (direct write_batch, bypassing
    //      create_document/put_document_with_version) stays readable via
    //      get_document -- overshadowed, no new read error (no
    //      migration/scan step for existing data).
    #[test]
    fn test_legacy_document_with_reserved_field_stays_readable() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let dom = json.get_domain("default").unwrap();
            let stored = StoredDocument {
                version: 1,
                generation: new_generation(),
                content: json!({"_key": "smuggled", "x": 1}),
            };
            let payload = serde_json::to_vec(&stored).unwrap();
            json.engine()
                .write_batch(vec![BatchOp::Put { key: doc_key(&dom.system_prefix, "legacy"), value: payload }])
                .await
                .unwrap();

            let fetched = json.get_document("default", "legacy").await.unwrap().unwrap();
            assert_eq!(fetched.content, json!({"_key": "smuggled", "x": 1}));
        })
    }

    // 11. Domain create → get_domain returns it.
    #[test]
    fn test_create_and_get_domain() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let created = json.create_domain("alpha").await.unwrap();
            assert_eq!(created.system_prefix.len(), 16);
            let fetched = json.get_domain("alpha").unwrap();
            assert_eq!(fetched.name, "alpha");
            assert_eq!(fetched.system_prefix, created.system_prefix);
        })
    }

    // 12. Duplicate domain → DomainAlreadyExists.
    #[test]
    fn test_duplicate_domain_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("beta").await.unwrap();
            let err = json.create_domain("beta").await.unwrap_err();
            assert!(matches!(err, JsonStoreError::DomainAlreadyExists(_)), "got: {err}");
        })
    }

    // 14. Same key in two domains is isolated.
    #[test]
    fn test_domain_isolation() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("tenant-a").await.unwrap();
            json.create_domain("tenant-b").await.unwrap();
            json.put_document("tenant-a", "secret", json!({"of": "a"})).await.unwrap();
            assert!(json.get_document("tenant-b", "secret").await.unwrap().is_none());
        })
    }

    // 15. put_document into an unknown domain → DomainNotFound.
    #[test]
    fn test_put_into_unknown_domain_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let err = json.put_document("nope", "k", json!({})).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::DomainNotFound(_)), "got: {err}");
        })
    }

    // 16. Default domain exists after bootstrap/recovery.
    #[test]
    fn test_default_domain_exists() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            assert!(json.get_domain("default").is_some());
        })
    }

    // 17. list_domains contains all domains; deleting ones carry their state
    //     (they are listed, not hidden).
    #[test]
    fn test_list_domains() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("one").await.unwrap();
            json.create_domain("two").await.unwrap();
            json.delete_domain("two").await.unwrap();
            let domains = json.list_domains();
            let state_of = |n: &str| domains.iter().find(|d| d.name == n).map(|d| d.state.clone());
            assert_eq!(state_of("default"), Some(JsonDomainState::Active));
            assert_eq!(state_of("one"), Some(JsonDomainState::Active));
            assert_eq!(state_of("two"), Some(JsonDomainState::Deleting));
            assert!(json.get_domain("two").is_none(), "deleting domain is not resolvable for CRUD");
        })
    }

    // 18. create_index → get_indexes returns it.
    #[test]
    fn test_create_and_get_index() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let defs = json.get_indexes("default").unwrap();
            assert_eq!(defs.len(), 1);
            assert_eq!(defs[0].field, "city");
            assert_eq!(defs[0].field_type, IndexFieldType::String);
        })
    }

    // 19. Duplicate index on the same field → IndexAlreadyExists.
    #[test]
    fn test_duplicate_index_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let err = json
                .create_index("default", "city", IndexFieldType::Number)
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::IndexAlreadyExists { .. }), "got: {err}");
        })
    }

    // 20. Index on an unknown domain → DomainNotFound.
    #[test]
    fn test_index_on_unknown_domain_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let err = json
                .create_index("nope", "city", IndexFieldType::String)
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::DomainNotFound(_)), "got: {err}");
        })
    }

    // 21. delete_index removes the definition.
    #[test]
    fn test_delete_index() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "age", IndexFieldType::Number).await.unwrap();
            json.delete_index("default", "age").await.unwrap();
            assert!(json.get_indexes("default").unwrap().is_empty());
            let err = json.delete_index("default", "age").await.unwrap_err();
            assert!(matches!(err, JsonStoreError::IndexNotFound { .. }), "got: {err}");
        })
    }

    // 22. Index definitions survive an engine restart (recovery), with the
    //     WAL local and on the storage hub.
    #[test]
    fn test_index_recovery_after_restart() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let dir = tempfile::TempDir::new().unwrap();
                let config = config_in(dir.path());
                {
                    let (json, _hub) = bootstrap_on(&config, on_hub).await;
                    json.create_domain("persistent").await.unwrap();
                    json.create_index("persistent", "city", IndexFieldType::String).await.unwrap();
                    json.shutdown().await;
                }
                let (json, _hub) = bootstrap_on(&config, on_hub).await;
                assert!(json.get_domain("persistent").is_some(), "domain must survive restart");
                let defs = json.get_indexes("persistent").unwrap();
                assert_eq!(defs.len(), 1);
                assert_eq!(defs[0].field, "city");
                json.shutdown().await;
            }
        })
    }

    // Writes of an engine that stopped without a shutdown -- no flush, no
    // truncate -- come back from the WAL the storage hub wrote.
    #[test]
    fn test_unflushed_writes_come_back_from_the_hub_written_wal() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = config_in(dir.path());
            let (json, hub) = bootstrap_on(&config, true).await;
            json.create_domain("crash").await.unwrap();
            json.put_document("crash", "doc", json!({"name": "clé ✓"})).await.unwrap();
            json.engine().stop_background_tasks().await;
            drop(json);
            drop(hub);
            assert!(std::fs::metadata(&config.wal_path).unwrap().len() > 0, "the writes are only in the WAL");

            let (json, _hub) = bootstrap_on(&config, true).await;
            assert!(json.get_domain("crash").is_some());
            let doc = json.get_document("crash", "doc").await.unwrap().unwrap();
            assert_eq!(doc.content, json!({"name": "clé ✓"}));
            json.shutdown().await;
        })
    }

    // 22a. require_conditional_writes is persisted with the domain and
    //      survives a restart; a domain created without it keeps it off.
    #[test]
    fn test_conditional_writes_setting_survives_restart() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = JsonStoreConfig {
                wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
                vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
                sstable_dir: dir.path().join("json_sstables").to_string_lossy().into_owned(),
                ..JsonStoreConfig::default()
            };
            {
                let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
                let json = JsonEngine::bootstrap(&config, metrics).await.unwrap();
                json.create_domain_with("strict", true).await.unwrap();
                json.create_domain("plain").await.unwrap();
                json.shutdown().await;
            }
            let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
            let json = JsonEngine::bootstrap(&config, metrics).await.unwrap();
            assert!(json.get_domain("strict").unwrap().require_conditional_writes);
            assert!(!json.get_domain("plain").unwrap().require_conditional_writes);
            json.shutdown().await;
        })
    }

    // 22b. get_indexes_with_snapshot serves the definitions pinned by the
    //      snapshot, so index DDL during a backup export cannot leak into an
    //      archive whose documents come from an earlier point in time.
    #[test]
    fn test_get_indexes_with_snapshot_ignores_later_ddl() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let snap = json.engine().snapshot().await;
            json.create_index("default", "age", IndexFieldType::Number).await.unwrap();

            let defs = json.get_indexes_with_snapshot("default", snap.snapshot()).await.unwrap();
            assert_eq!(defs.len(), 1, "the index created after the snapshot must not appear");
            assert_eq!(defs[0].field, "city");
            assert_eq!(defs[0].field_type, IndexFieldType::String);
            assert_eq!(json.get_indexes("default").unwrap().len(), 2, "live view sees both");
        })
    }

    // 30. Conditional update with the correct version succeeds; the
    //     generation stays stable across updates.
    #[test]
    fn test_occ_correct_version_succeeds() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let created = json.put_document("default", "k", json!({"n": 1})).await.unwrap();
            let doc = json
                .put_document_with_version(
                    "default",
                    "k",
                    json!({"n": 2}),
                    &[Precondition::IfMatch(ExpectedVersion { generation: created.generation, version: 1 })],
                )
                .await
                .unwrap();
            assert_eq!(doc.version, 2);
            assert_eq!(doc.generation, created.generation);
        })
    }

    // 31. Wrong expected version → VersionConflict with actual ETag value.
    #[test]
    fn test_occ_wrong_version_conflicts() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let created = json.put_document("default", "k", json!({"n": 1})).await.unwrap();
            json.put_document("default", "k", json!({"n": 2})).await.unwrap();
            let err = json
                .put_document_with_version(
                    "default",
                    "k",
                    json!({"n": 3}),
                    &[Precondition::IfMatch(ExpectedVersion { generation: created.generation, version: 1 })],
                )
                .await
                .unwrap_err();
            match err {
                JsonStoreError::VersionConflict { expected, actual } => {
                    assert_eq!(expected, etag_value(created.generation, 1));
                    assert_eq!(actual, Some(etag_value(created.generation, 2)));
                }
                other => panic!("got: {other}"),
            }
            let unchanged = json.get_document("default", "k").await.unwrap().unwrap();
            assert_eq!(unchanged.content, json!({"n": 2}));
        })
    }

    // 32. Conditional update on a missing document → VersionConflict without
    //     an actual version.
    #[test]
    fn test_occ_missing_document() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let err = json
                .put_document_with_version(
                    "default",
                    "nope",
                    json!({}),
                    &[Precondition::IfMatch(ExpectedVersion { generation: 0, version: 1 })],
                )
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::VersionConflict { actual: None, .. }), "got: {err}");
        })
    }

    // 33. Two parallel conditional updates → exactly one wins.
    #[test]
    fn test_occ_parallel_updates_single_winner() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let created = json.put_document("default", "k", json!({"n": 0})).await.unwrap();
            let expected = ExpectedVersion { generation: created.generation, version: 1 };
            let tasks: Vec<_> = (0..2)
                .map(|i| {
                    let engine = Arc::clone(&json);
                    compio::runtime::spawn(async move {
                        engine
                            .put_document_with_version(
                                "default",
                                "k",
                                json!({"winner": i}),
                                &[Precondition::IfMatch(expected)],
                            )
                            .await
                    })
                })
                .collect();
            let mut ok = 0;
            let mut conflicts = 0;
            for t in tasks {
                match t.await.unwrap() {
                    Ok(_) => ok += 1,
                    Err(JsonStoreError::VersionConflict { .. }) => conflicts += 1,
                    Err(e) => panic!("unexpected error: {e}"),
                }
            }
            assert_eq!(ok, 1);
            assert_eq!(conflicts, 1);
        })
    }

    // 34. Conditional delete: correct version succeeds, wrong version conflicts.
    #[test]
    fn test_occ_conditional_delete() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let created = json.put_document("default", "k", json!({"n": 1})).await.unwrap();
            json.put_document("default", "k", json!({"n": 2})).await.unwrap();
            let generation = created.generation;
            let err = json
                .delete_document_with_version(
                    "default",
                    "k",
                    &[Precondition::IfMatch(ExpectedVersion { generation, version: 1 })],
                )
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::VersionConflict { .. }), "got: {err}");
            assert!(json
                .delete_document_with_version(
                    "default",
                    "k",
                    &[Precondition::IfMatch(ExpectedVersion { generation, version: 2 })],
                )
                .await
                .unwrap());
            assert!(json.get_document("default", "k").await.unwrap().is_none());
        })
    }

    // 38. ABA guard: a stale ExpectedVersion of a deleted incarnation must
    //     not match the recreated document, even though both are version 1.
    #[test]
    fn test_occ_stale_version_after_delete_recreate() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let old_doc = json.put_document("default", "k", json!({"n": 1})).await.unwrap();
            let stale =
                ExpectedVersion { generation: old_doc.generation, version: old_doc.version };
            assert!(json.delete_document("default", "k").await.unwrap());

            let new_doc = json.put_document("default", "k", json!({"n": 2})).await.unwrap();
            assert_eq!(new_doc.version, 1);
            assert_ne!(
                new_doc.generation, old_doc.generation,
                "recreate must roll a fresh generation"
            );

            let err = json
                .put_document_with_version("default", "k", json!({"n": 3}), &[Precondition::IfMatch(stale)])
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::VersionConflict { .. }), "got: {err}");
            let err = json
                .delete_document_with_version("default", "k", &[Precondition::IfMatch(stale)])
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::VersionConflict { .. }), "got: {err}");
            let unchanged = json.get_document("default", "k").await.unwrap().unwrap();
            assert_eq!(unchanged.content, json!({"n": 2}), "lost update must not happen");
        })
    }

    // 39. Two parallel create-only-PUTs on the same free key → exactly one
    //     creates, the other sees DocumentAlreadyExists; the key's write
    //     shard serializes the race (same pattern as test 33).
    #[test]
    fn test_create_only_parallel_puts_single_winner() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let tasks: Vec<_> = (0..2)
                .map(|i| {
                    let engine = Arc::clone(&json);
                    compio::runtime::spawn(async move {
                        engine
                            .put_document_with_version(
                                "default",
                                "k",
                                json!({"winner": i}),
                                &[Precondition::MustNotExist],
                            )
                            .await
                    })
                })
                .collect();
            let mut created = 0;
            let mut exists = 0;
            for t in tasks {
                match t.await.unwrap() {
                    Ok(doc) => {
                        assert_eq!(doc.version, 1);
                        created += 1;
                    }
                    Err(JsonStoreError::DocumentAlreadyExists { .. }) => exists += 1,
                    Err(e) => panic!("unexpected error: {e}"),
                }
            }
            assert_eq!(created, 1);
            assert_eq!(exists, 1);
        })
    }

    // 40. A held write shard blocks only keys of that shard: a put on a key
    //     of another shard runs through, one on the same shard waits.
    #[test]
    fn test_writes_serialize_per_shard_only() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let held = JsonEngine::shard("default", "anchor");
            let other_shard_key = (0..)
                .map(|i| format!("o{i}"))
                .find(|k| JsonEngine::shard("default", k) != held)
                .unwrap();
            let same_shard_key = (0..)
                .map(|i| format!("s{i}"))
                .find(|k| JsonEngine::shard("default", k) == held)
                .unwrap();

            let guard = json.doc_write_locks[held].lock().await;

            let free = compio::runtime::spawn({
                let json = Arc::clone(&json);
                async move { json.put_document("default", &other_shard_key, json!({"n": 1})).await }
            });
            compio::time::timeout(std::time::Duration::from_secs(5), free)
                .await
                .expect("a key of another shard must not wait")
                .unwrap()
                .unwrap();

            let parked = compio::runtime::spawn({
                let json = Arc::clone(&json);
                async move { json.put_document("default", &same_shard_key, json!({"n": 2})).await }
            });
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert!(!parked.is_finished(), "a key of the held shard must wait");
            drop(guard);
            parked.await.unwrap().unwrap();
        })
    }

    // 41. The same document reference always maps to the same shard, and the
    //     domain is part of the hash (no forced collision across domains).
    #[test]
    fn test_shard_is_stable_and_domain_aware() {
        crate::core::engine_runtime::block_on(async {
            assert_eq!(JsonEngine::shard("a", "k"), JsonEngine::shard("a", "k"));
            assert!((0..DOC_WRITE_SHARDS).contains(&JsonEngine::shard("a", "k")));
            let differs = (0..64).any(|i| {
                let key = format!("k{i}");
                JsonEngine::shard("a", &key) != JsonEngine::shard("b", &key)
            });
            assert!(differs, "domain must feed the hash");
        })
    }

    async fn default_prefix(json: &JsonEngine) -> Vec<u8> {
        json.get_domain("default").unwrap().system_prefix
    }

    async fn scan_field(json: &JsonEngine, prefix: &[u8], field: &str) -> Vec<Vec<u8>> {
        json.engine()
            .scan_keys(&index::index_field_prefix(prefix, field))
            .await
            .unwrap()
    }

    // 23. put_document writes an IDX entry (verified via raw LSM lookup).
    #[test]
    fn test_put_creates_index_entry() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "u1", json!({"city": "Essen"})).await.unwrap();
            let prefix = default_prefix(&json).await;
            let idx = index::index_key(&prefix, "city", b"Essen", "u1");
            assert!(json.engine().get(&idx).await.unwrap().is_some());
        })
    }

    // 24. Update replaces the stale index entry with the new one, in one
    //     batch, with the WAL local and on the storage hub.
    #[test]
    fn test_update_swaps_index_entry() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let (json, _hub, _dir) = make_engine_on(on_hub).await;
                json.create_index("default", "city", IndexFieldType::String).await.unwrap();
                json.put_document("default", "u1", json!({"city": "Essen"})).await.unwrap();
                json.put_document("default", "u1", json!({"city": "Berlin"})).await.unwrap();
                let prefix = default_prefix(&json).await;
                let old_idx = index::index_key(&prefix, "city", b"Essen", "u1");
                let new_idx = index::index_key(&prefix, "city", b"Berlin", "u1");
                assert!(json.engine().get(&old_idx).await.unwrap().is_none(), "stale entry must be gone");
                assert!(json.engine().get(&new_idx).await.unwrap().is_some());
            }
        })
    }

    // 25. delete_document removes the index entry.
    #[test]
    fn test_delete_removes_index_entry() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "u1", json!({"city": "Essen"})).await.unwrap();
            json.delete_document("default", "u1").await.unwrap();
            let prefix = default_prefix(&json).await;
            assert!(scan_field(&json, &prefix, "city").await.is_empty());
            assert!(json.get_document("default", "u1").await.unwrap().is_none());
        })
    }

    // 26. Missing indexed field → no entry, no error.
    #[test]
    fn test_missing_field_not_indexed() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "u1", json!({"name": "Ada"})).await.unwrap();
            let prefix = default_prefix(&json).await;
            assert!(scan_field(&json, &prefix, "city").await.is_empty());
        })
    }

    // 27. null in the indexed field → no entry.
    #[test]
    fn test_null_field_not_indexed() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "u1", json!({"city": null})).await.unwrap();
            let prefix = default_prefix(&json).await;
            assert!(scan_field(&json, &prefix, "city").await.is_empty());
        })
    }

    // 28. Empty string is a valid indexed value.
    #[test]
    fn test_empty_string_indexed() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "u1", json!({"city": ""})).await.unwrap();
            let prefix = default_prefix(&json).await;
            let idx = index::index_key(&prefix, "city", b"", "u1");
            assert!(json.engine().get(&idx).await.unwrap().is_some());
        })
    }

    // 29. Multiple indexes per domain are all maintained.
    #[test]
    fn test_multiple_indexes_maintained() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.create_index("default", "age", IndexFieldType::Number).await.unwrap();
            json.put_document("default", "u1", json!({"city": "Essen", "age": 30})).await.unwrap();
            let prefix = default_prefix(&json).await;
            let age30 = index::encode_index_value(&json!(30), IndexFieldType::Number).unwrap();
            assert!(json.engine().get(&index::index_key(&prefix, "city", b"Essen", "u1")).await.unwrap().is_some());
            assert!(json.engine().get(&index::index_key(&prefix, "age", &age30, "u1")).await.unwrap().is_some());

            json.put_document("default", "u1", json!({"city": "Essen", "age": 31})).await.unwrap();
            let age31 = index::encode_index_value(&json!(31), IndexFieldType::Number).unwrap();
            assert!(json.engine().get(&index::index_key(&prefix, "age", &age30, "u1")).await.unwrap().is_none());
            assert!(json.engine().get(&index::index_key(&prefix, "age", &age31, "u1")).await.unwrap().is_some());
            assert!(json.engine().get(&index::index_key(&prefix, "city", b"Essen", "u1")).await.unwrap().is_some(), "unchanged field entry must survive");

            json.delete_document("default", "u1").await.unwrap();
            assert!(scan_field(&json, &prefix, "city").await.is_empty());
            assert!(scan_field(&json, &prefix, "age").await.is_empty());
        })
    }

    // 35. delete_index tombstones the field's IDX entries; other fields keep theirs.
    #[test]
    fn test_delete_index_tombstones_entries() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.create_index("default", "age", IndexFieldType::Number).await.unwrap();
            json.put_document("default", "u1", json!({"city": "Essen", "age": 30})).await.unwrap();
            json.delete_index("default", "city").await.unwrap();
            let prefix = default_prefix(&json).await;
            assert!(scan_field(&json, &prefix, "city").await.is_empty(), "IDX entries must be gone");
            assert_eq!(scan_field(&json, &prefix, "age").await.len(), 1, "other index untouched");
        })
    }

    // 36. Keys longer than json.lsm.max_key_length minus the internal prefix
    //     are rejected by validate_document_key with InvalidKey (400), not
    //     StorageError (500); keys at that limit still work.
    #[test]
    fn test_overlong_key_invalid_key_not_storage_error() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let err = json
                .put_document("default", &"x".repeat(240), json!({}))
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::InvalidKey(_)), "got: {err}");
            // 235 = json.lsm.max_key_length (256) - 21 prefix bytes → still valid.
            json.put_document("default", &"x".repeat(235), json!({})).await.unwrap();
        })
    }

    // 36b. Documents stored under a key that a later config lowers below
    //      stay readable through the snapshot path: the backup export feeds
    //      back keys the engine itself produced, so re-validating them would
    //      abort every export of the domain. The live path keeps validating.
    #[test]
    fn test_snapshot_read_ignores_lowered_key_limit() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = JsonStoreConfig {
                wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
                vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
                sstable_dir: dir.path().join("json_sstables").to_string_lossy().into_owned(),
                ..JsonStoreConfig::default()
            };
            let long_key = "k".repeat(100);
            {
                let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
                let json = JsonEngine::bootstrap(&config, metrics).await.unwrap();
                json.put_document("default", &long_key, json!({"n": 1})).await.unwrap();
                json.shutdown().await;
            }
            let lowered = JsonStoreConfig {
                lsm: crate::config::JsonLsmConfig { max_key_length: 32 + DOC_KEY_OVERHEAD, ..config.lsm },
                ..config
            };
            let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
            let json = JsonEngine::bootstrap(&lowered, metrics).await.unwrap();
            let snap = json.engine().snapshot().await;
            let doc = json
                .get_document_with_snapshot("default", &long_key, snap.snapshot())
                .await
                .unwrap()
                .expect("the stored document must stay exportable");
            assert_eq!(doc.content, json!({"n": 1}));
            assert!(
                matches!(json.get_document("default", &long_key).await, Err(JsonStoreError::InvalidKey(_))),
                "caller input on the live path is still validated"
            );
            json.shutdown().await;
        })
    }

    // 37. create_document with an effective key limit below the UUID length
    //     fails with a clear InvalidKey error instead of writing documents
    //     unreachable via get/put/delete.
    #[test]
    fn test_create_document_rejects_too_small_key_limit() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = JsonStoreConfig {
                wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
                vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
                sstable_dir: dir.path().join("json_sstables").to_string_lossy().into_owned(),
                lsm: crate::config::JsonLsmConfig { max_key_length: 20 + DOC_KEY_OVERHEAD, ..Default::default() },
                ..JsonStoreConfig::default()
            };
            let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
            let json = JsonEngine::bootstrap(&config, metrics).await.unwrap();
            let err = json.create_document("default", json!({})).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::InvalidKey(_)), "got: {err}");
            json.shutdown().await;
        })
    }

    // With both LSM limits at their startup lower
    // bounds, a domain with a maximal name and a document with a 1-byte key work.
    #[test]
    fn test_lsm_limits_at_lower_bounds_still_work() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = JsonStoreConfig {
                wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
                vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
                sstable_dir: dir.path().join("json_sstables").to_string_lossy().into_owned(),
                lsm: crate::config::JsonLsmConfig {
                    max_key_length: domain::min_lsm_key_length(50),
                    max_value_size: crate::config::JSON_LSM_MIN_VALUE_SIZE,
                },
                ..JsonStoreConfig::default()
            };
            config.validate().unwrap();
            let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
            let json = JsonEngine::bootstrap(&config, metrics).await.unwrap();

            let domain = "d".repeat(50);
            json.create_domain(&domain).await.unwrap();
            json.put_document(&domain, "a", json!({"n": 1})).await.unwrap();
            let doc = json.get_document(&domain, "a").await.unwrap().expect("document stored");
            assert_eq!(doc.content, json!({"n": 1}));
            json.shutdown().await;
        })
    }

    // 42. Entries longer than json.lsm.max_key_length are written: long value,
    //     long field and long key, for a string and a number index.
    #[test]
    fn json_index_entry_is_written_for_a_long_value_a_long_field_and_a_long_key() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let (text, number) = ("t".repeat(128), "n".repeat(128));
            json.create_index("default", &text, IndexFieldType::String).await.unwrap();
            json.create_index("default", &number, IndexFieldType::Number).await.unwrap();
            let (key, value) = ("k".repeat(235), json!("v".repeat(300)));
            json.put_document("default", &key, json!({text.as_str(): value, number.as_str(): 7})).await.unwrap();

            let prefix = default_prefix(&json).await;
            let expected = [
                (&text, index::encode_index_value(&value, IndexFieldType::String).unwrap()),
                (&number, index::encode_index_value(&json!(7), IndexFieldType::Number).unwrap()),
            ];
            for (field, encoded) in expected {
                let entry = index::index_key(&prefix, field, &encoded, &key);
                assert!(json.engine().get(&entry).await.unwrap().is_some(), "no entry of {} bytes", entry.len());
            }
        })
    }

    // 43. An update replaces the entry of a long value, a delete removes it.
    #[test]
    fn json_index_entry_of_a_long_value_goes_with_update_and_delete() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let prefix = default_prefix(&json).await;
            for value in ["a".repeat(300), format!("{}b", "a".repeat(299))] {
                json.put_document("default", "a", json!({"city": value})).await.unwrap();
                let encoded = index::encode_index_value(&json!(value), IndexFieldType::String).unwrap();
                let entry = index::index_key(&prefix, "city", &encoded, "a");
                assert_eq!(scan_field(&json, &prefix, "city").await, [entry]);
            }
            json.delete_document("default", "a").await.unwrap();
            assert!(scan_field(&json, &prefix, "city").await.is_empty());
        })
    }

    // 44. At the startup lower bound of json.lsm.max_key_length an index on
    //     the longest field is created and finds a document with a long value.
    #[test]
    fn json_index_entry_and_the_index_definition_fit_at_the_lowest_key_limit() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = JsonStoreConfig {
                lsm: crate::config::JsonLsmConfig {
                    max_key_length: domain::min_lsm_key_length(50),
                    ..Default::default()
                },
                ..config_in(dir.path())
            };
            let (json, _) = bootstrap_on(&config, false).await;
            let (domain, field, key) = ("d".repeat(50), "f".repeat(128), "k".repeat(48));
            json.create_domain(&domain).await.unwrap();
            json.create_index(&domain, &field, IndexFieldType::String).await.unwrap();
            let value = json!("v".repeat(300));
            json.put_document(&domain, &key, json!({field.as_str(): value})).await.unwrap();

            let query = SearchQuery { filters: HashMap::from([(field, FilterCondition::Eq(value))]), ..Default::default() };
            let found = json.search_documents(&domain, query).await.unwrap();
            assert_eq!(found.total, 1);
            assert_eq!(found.documents[0].key, key);
        })
    }

    // Test 5: create_index/delete_index publish index_created/index_dropped
    // with engine "json" and the field name as `object`.
    #[test]
    fn test_index_events_published_with_field_as_object() {
        crate::core::engine_runtime::block_on(async {
            let (json, dir) = make_engine().await;
            let bus = Arc::new(crate::core::events::GlobalEventBus::new(16, 16));
            let kv = crate::control::testing::kv_registry(dir.path()).await;
            crate::control::testing::start(dir.path(), kv, Some(Arc::clone(&json)), None, Arc::clone(&bus)).await;
            let mut rx = bus.subscribe();

            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.delete_index("default", "city").await.unwrap();

            let created = rx.try_recv().unwrap();
            assert_eq!(created.engine, Some("json"));
            assert_eq!(created.kind, "index_created");
            assert_eq!(created.domain, "default");
            assert_eq!(created.object.as_deref(), Some("city"));

            let dropped = rx.try_recv().unwrap();
            assert_eq!(dropped.kind, "index_dropped");
            assert_eq!(dropped.object.as_deref(), Some("city"));
        })
    }

    // Without a control plane, domain and index ops succeed unchanged, no panic.
    #[test]
    fn test_lifecycle_and_index_ops_without_control_plane_succeed() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("no-bus").await.unwrap();
            json.create_index("no-bus", "city", IndexFieldType::String).await.unwrap();
            json.delete_index("no-bus", "city").await.unwrap();
            json.delete_domain("no-bus").await.unwrap();
        })
    }

    // Test 7: put_document (-> put_document_with_version -> write_document)
    // is exactly 1 write_op; a conditional put_document_with_version (which
    // reads the old version first) is still exactly 1 write_op and 0
    // read_ops -- the read-before-write does not count; delete_document is
    // exactly 1 write_op.
    #[test]
    fn test_engine_metrics_no_double_counting() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;

            // aggregate_engine only sums fully ticked buckets.
            let created = json.put_document("default", "k", json!({"n": 1})).await.unwrap();
            json.metrics.tick_all();
            let after_put = json.metrics.engine_metrics();
            assert_eq!(after_put[EngineKind::Json as usize].write_ops, 1);

            json.put_document_with_version(
                "default",
                "k",
                json!({"n": 2}),
                &[Precondition::IfMatch(ExpectedVersion { generation: created.generation, version: 1 })],
            )
            .await
            .unwrap();
            json.metrics.tick_all();
            let after_conditional_put = json.metrics.engine_metrics();
            assert_eq!(
                after_conditional_put[EngineKind::Json as usize].write_ops, 2,
                "exactly one more write_op, not two"
            );
            assert_eq!(
                after_conditional_put[EngineKind::Json as usize].read_ops, 0,
                "the read-before-write inside put_document_with_version must not count"
            );

            json.delete_document("default", "k").await.unwrap();
            json.metrics.tick_all();
            let after_delete = json.metrics.engine_metrics();
            assert_eq!(after_delete[EngineKind::Json as usize].write_ops, 3);
        })
    }

    pub(super) type Task<T> = compio::runtime::JoinHandle<T>;

    /// Upper bound against hanging only.
    const HANG_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

    /// The result of `task`; fails instead of waiting forever.
    pub(super) async fn ended<T>(task: Task<T>) -> T {
        compio::time::timeout(HANG_LIMIT, task).await.expect("the task never ends").unwrap()
    }

    async fn yield_to_tasks() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    /// Waits until an index change of `default` waits for exactly `writes`
    /// writes; fails once `change` ended instead.
    pub(super) async fn waits_for<T>(json: &JsonEngine, change: &Task<T>, writes: usize) {
        let waiting = async {
            while json.ddl_waits_for_test("default") != writes {
                assert!(!change.is_finished(), "the index change ended instead of waiting for {writes} writes");
                tokio::task::yield_now().await;
            }
        };
        compio::time::timeout(HANG_LIMIT, waiting).await.expect("the index change waits for other writes");
    }

    fn put(
        json: &Arc<JsonEngine>,
        domain: &'static str,
        key: &str,
        content: Value,
    ) -> Task<Result<Document, JsonStoreError>> {
        let (json, key) = (Arc::clone(json), key.to_string());
        compio::runtime::spawn(async move { json.put_document(domain, &key, content).await })
    }

    pub(super) fn create_index(
        json: &Arc<JsonEngine>,
        domain: &'static str,
        field: &'static str,
        field_type: IndexFieldType,
    ) -> Task<Result<IndexDefinition, JsonStoreError>> {
        let json = Arc::clone(json);
        compio::runtime::spawn(async move { json.create_index(domain, field, field_type).await })
    }

    pub(super) fn delete_index(
        json: &Arc<JsonEngine>,
        domain: &'static str,
        field: &'static str,
    ) -> Task<Result<(), JsonStoreError>> {
        let json = Arc::clone(json);
        compio::runtime::spawn(async move { json.delete_index(domain, field).await })
    }

    /// A key that starts with `name` and whose write shard in `domain` meets
    /// `fits`.
    fn key_on(domain: &str, name: &str, fits: impl Fn(usize) -> bool) -> String {
        (0..10_000).map(|i| format!("{name}-{i}")).find(|key| fits(JsonEngine::shard(domain, key))).unwrap()
    }

    /// Keys on `N` different write shards of `default`.
    fn keys_apart<const N: usize>() -> [String; N] {
        std::array::from_fn(|n| key_on("default", &format!("k{n}"), |shard| shard % N == n))
    }

    fn fields(json: &JsonEngine, domain: &str) -> Vec<String> {
        json.get_indexes(domain).unwrap().into_iter().map(|def| def.field).collect()
    }

    /// The index entries of `field` in `domain`.
    pub(super) async fn entries_in(json: &JsonEngine, domain: &str, field: &str) -> Vec<Vec<u8>> {
        scan_field(json, &json.get_domain(domain).unwrap().system_prefix, field).await
    }

    /// Key of the entry a write of `key` with `value` makes in an index of
    /// the type of `value`.
    pub(super) fn entry_in(json: &JsonEngine, domain: &str, field: &str, value: Value, key: &str) -> Vec<u8> {
        let field_type = if value.is_number() { IndexFieldType::Number } else { IndexFieldType::String };
        let encoded = index::encode_index_value(&value, field_type).unwrap();
        index::index_key(&json.get_domain(domain).unwrap().system_prefix, field, &encoded, key)
    }

    /// The keys of the documents in `default` whose `field` meets `condition`.
    pub(super) async fn found(json: &JsonEngine, field: &str, condition: FilterCondition) -> Vec<String> {
        let query = SearchQuery { filters: HashMap::from([(field.to_string(), condition)]), ..SearchQuery::default() };
        let result = json.search_documents("default", query).await.unwrap();
        assert_eq!(result.total, result.documents.len() as u64);
        result.documents.into_iter().map(|d| d.key).collect()
    }

    const TOO_DEEP: &str =
        "document is nested deeper than 121 levels of arrays and objects; store it with fewer nested levels";

    /// `n` nested arrays, the innermost empty.
    fn nested_arrays(n: usize) -> Value {
        (1..n).fold(json!([]), |inner, _| json!([inner]))
    }

    /// `n` nested objects around `innermost`, which counts as the first.
    fn nested_in_objects(n: usize, innermost: Value) -> Value {
        (1..n).fold(innermost, |inner, _| json!({"a": inner}))
    }

    fn nested_objects(n: usize) -> Value {
        nested_in_objects(n, json!({}))
    }

    fn nested_objects_leaf(n: usize) -> Value {
        nested_in_objects(n, json!({"a": 1}))
    }

    #[test]
    fn deep_nesting_engine_limit_matches_every_output() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let pairs = [
                (nested_arrays(121), nested_arrays(122)),
                (nested_objects(121), nested_objects(122)),
                (nested_objects_leaf(121), nested_objects_leaf(122)),
                (json!({"a": [nested_objects(119)]}), json!({"a": [nested_objects(120)]})),
                (json!([nested_arrays(120), 1, "x"]), json!([nested_arrays(121), 1, "x"])),
                (json!([1, "x", nested_arrays(120)]), json!([1, "x", nested_arrays(121)])),
                (
                    json!({"a": 1, "deep": nested_objects(120), "z": 2}),
                    json!({"a": 1, "deep": nested_objects(121), "z": 2}),
                ),
            ];
            for (i, (at_limit, above)) in pairs.into_iter().enumerate() {
                let key = format!("at-{i}");
                json.put_document("default", &key, at_limit.clone()).await.unwrap();
                let doc = json.get_document("default", &key).await.unwrap().unwrap();
                assert_eq!(doc.content, at_limit, "pair {i}");
                let line = bulk::document_to_ndjson_line(&doc);
                assert_eq!(bulk::parse_ndjson_line(&line).unwrap(), (Some(key), at_limit), "pair {i}");

                let key = format!("above-{i}");
                let err = json.put_document("default", &key, above).await.unwrap_err();
                assert!(matches!(err, JsonStoreError::TooDeeplyNested { max: 121 }), "pair {i}: {err}");
                assert_eq!(err.to_string(), TOO_DEEP);
                assert!(json.get_document("default", &key).await.unwrap().is_none(), "pair {i}");
            }
            let wide = Value::Array(vec![json!([]); 10_000]);
            json.put_document("default", "wide", wide).await.unwrap();
            let err = json.create_document("default", nested_arrays(122)).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::TooDeeplyNested { .. }), "{err}");
            assert_eq!(json.count_documents("default").await.unwrap(), 8);
        })
    }

    #[test]
    fn deep_nesting_engine_rejected_write_keeps_the_stored_document() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.put_document("default", "k", json!({"n": 1})).await.unwrap();
            let err = json.put_document("default", "k", nested_arrays(122)).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::TooDeeplyNested { .. }), "{err}");
            let doc = json.get_document("default", "k").await.unwrap().unwrap();
            assert_eq!((doc.content, doc.version), (json!({"n": 1}), 1));

            let err = json.put_document("nope", "x", nested_arrays(122)).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::TooDeeplyNested { .. }), "{err}");
            let err = json.put_document("default", "a:b", nested_arrays(122)).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::InvalidKey(_)), "{err}");
            let reserved = json!({"_key": 1, "a": nested_arrays(121)});
            let err = json.put_document("default", "r", reserved).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::ReservedField { .. }), "{err}");
        })
    }

    #[test]
    fn deep_nesting_engine_rejects_without_waiting_for_the_write_lock() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let hook = json.write_parked.push();
            let mut first = put(&json, "default", "k", json!({"n": 1}));
            hook.reached_by(&mut first).await;
            let err = ended(put(&json, "default", "k", nested_arrays(122))).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::TooDeeplyNested { .. }), "{err}");
            assert!(!first.is_finished());
            hook.release.notify_one();
            ended(first).await.unwrap();
            let doc = json.get_document("default", "k").await.unwrap().unwrap();
            assert_eq!(doc.content, json!({"n": 1}));
        })
    }

    // 45. A delete of an index waits for every write of its domain under way,
    //     deletes of documents included, and for none of another domain; it
    //     removes their entries too.
    #[test]
    fn json_index_race_delete_waits_only_for_writes_of_its_domain() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            for domain in ["other", "third"] {
                json.create_domain(domain).await.unwrap();
            }
            for domain in ["default", "other"] {
                json.create_index(domain, "city", IndexFieldType::String).await.unwrap();
            }
            let [k1, k2] = keys_apart();
            let taken = [&k1, &k2].map(|key| JsonEngine::shard("default", key));
            let kb = key_on("other", "kb", |shard| !taken.contains(&shard));
            json.put_document("default", &k2, json!({"city": "Bonn"})).await.unwrap();

            let [h2, h1, hb] = std::array::from_fn(|_| json.write_parked.push());
            let mut w2 = compio::runtime::spawn({
                let (json, k2) = (Arc::clone(&json), k2.clone());
                async move { json.delete_document("default", &k2).await }
            });
            h2.reached_by(&mut w2).await;
            let mut w1 = put(&json, "default", &k1, json!({"city": "Essen"}));
            h1.reached_by(&mut w1).await;
            let mut wb = put(&json, "other", &kb, json!({"city": "Lyon"}));
            hb.reached_by(&mut wb).await;

            let delete = delete_index(&json, "default", "city");
            waits_for(&json, &delete, 2).await;
            assert!(fields(&json, "default").is_empty());
            ended(create_index(&json, "third", "city", IndexFieldType::String)).await.unwrap();
            h1.release.notify_one();
            ended(w1).await.unwrap();
            waits_for(&json, &delete, 1).await;
            h2.release.notify_one();
            assert!(ended(w2).await.unwrap());
            ended(delete).await.unwrap();
            assert!(!wb.is_finished());
            assert!(entries_in(&json, "default", "city").await.is_empty());

            hb.release.notify_one();
            ended(wb).await.unwrap();
            assert_eq!(entries_in(&json, "other", "city").await, [entry_in(&json, "other", "city", json!("Lyon"), &kb)]);
        })
    }

    // 46. A write that starts while an index is being deleted neither waits
    //     nor keeps the delete waiting, also one queued behind an earlier
    //     write of its shard.
    #[test]
    fn json_index_race_writes_never_wait_for_index_changes() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let k1 = key_on("default", "k1", |shard| shard > DOC_WRITE_SHARDS / 2);
            let held = JsonEngine::shard("default", &k1);
            let k2 = key_on("default", "k2", |shard| shard == held);
            let k3 = key_on("default", "k3", |shard| shard < held);

            let h1 = json.write_parked.push();
            let mut w1 = put(&json, "default", &k1, json!({"city": "Essen"}));
            h1.reached_by(&mut w1).await;
            let mut w2 = put(&json, "default", &k2, json!({"city": "Bonn"}));
            yield_to_tasks().await;
            assert!(!w2.is_finished(), "a key of the held shard must wait");
            let delete = delete_index(&json, "default", "city");
            waits_for(&json, &delete, 1).await;
            ended(put(&json, "default", &k3, json!({"city": "Lyon"}))).await.unwrap();
            let lyon = entry_in(&json, "default", "city", json!("Lyon"), &k3);
            assert_eq!(json.engine().get(&lyon).await.unwrap(), None);

            let h2 = json.write_parked.push();
            h1.release.notify_one();
            ended(w1).await.unwrap();
            h2.reached_by(&mut w2).await;
            ended(delete).await.unwrap();
            assert!(!w2.is_finished());
            h2.release.notify_one();
            ended(w2).await.unwrap();
            assert!(entries_in(&json, "default", "city").await.is_empty());
        })
    }

    // 47. Entries of an index whose delete a crash cut short stay until an
    //     index on the field is created.
    #[test]
    fn json_index_race_create_removes_entries_left_by_an_interrupted_delete() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = config_in(dir.path());
            let (json, _) = bootstrap_on(&config, false).await;
            json.create_index("default", "a", IndexFieldType::Number).await.unwrap();
            json.put_document("default", "d", json!({"a": 1})).await.unwrap();
            json.engine().delete(b"__sys:index:default:a").await.unwrap();
            json.shutdown().await;
            drop(json);

            let (json, _) = bootstrap_on(&config, false).await;
            assert_eq!(entries_in(&json, "default", "a").await, [entry_in(&json, "default", "a", json!(1), "d")]);
            json.put_document("default", "d", json!({"a": 2})).await.unwrap();
            json.create_index("default", "a", IndexFieldType::Number).await.unwrap();
            assert!(entries_in(&json, "default", "a").await.is_empty());
            assert!(found(&json, "a", FilterCondition::Eq(json!(1))).await.is_empty());
            json.shutdown().await;
        })
    }

    // 48. A create answers once the writes under way have ended: those that
    //     began before it, and those that began before its definition counts.
    #[test]
    fn json_index_race_create_waits_for_writes_under_way() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let [k1, k2, k3] = keys_apart();
            let [h2, h1] = std::array::from_fn(|_| json.write_parked.push());
            let mut w2 = put(&json, "default", &k2, json!({"city": "Bonn"}));
            h2.reached_by(&mut w2).await;
            let mut w1 = put(&json, "default", &k1, json!({"city": "Essen"}));
            h1.reached_by(&mut w1).await;
            let create = create_index(&json, "default", "city", IndexFieldType::String);
            waits_for(&json, &create, 2).await;
            assert!(fields(&json, "default").is_empty());
            ended(put(&json, "default", &k3, json!({"city": "Lyon"}))).await.unwrap();
            h1.release.notify_one();
            ended(w1).await.unwrap();
            waits_for(&json, &create, 1).await;
            h2.release.notify_one();
            ended(create).await.unwrap();
            ended(w2).await.unwrap();

            let (ddl, h4) = (json.indexes.ddl_parked.push(), json.write_parked.push());
            let mut create = create_index(&json, "default", "n", IndexFieldType::Number);
            ddl.reached_by(&mut create).await;
            let mut w4 = put(&json, "default", "k4", json!({"n": 1}));
            h4.reached_by(&mut w4).await;
            ddl.release.notify_one();
            waits_for(&json, &create, 1).await;
            assert_eq!(fields(&json, "default"), ["city", "n"]);
            h4.release.notify_one();
            ended(w4).await.unwrap();
            ended(create).await.unwrap();
            json.put_document("default", "k5", json!({"n": 2})).await.unwrap();
            assert_eq!(entries_in(&json, "default", "n").await, [entry_in(&json, "default", "n", json!(2), "k5")]);
        })
    }

    // 49. A write whose future is dropped no longer keeps an index change
    //     waiting.
    #[test]
    fn json_index_race_a_dropped_write_releases_its_registration() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let hook = json.write_parked.push();
            let mut write = put(&json, "default", "k1", json!({"city": "Essen"}));
            hook.reached_by(&mut write).await;
            let delete = delete_index(&json, "default", "city");
            waits_for(&json, &delete, 1).await;
            assert_eq!(json.running_writes_for_test("default"), 1);
            drop(write);
            ended(delete).await.unwrap();
            assert_eq!(json.running_writes_for_test("default"), 0);
            assert!(entries_in(&json, "default", "city").await.is_empty());
            assert!(json.get_document("default", "k1").await.unwrap().is_none());
        })
    }

    // 50. An abandoned delete leaves no entry to an index of another type
    //     created next, not even from a write still under way then; an
    //     abandoned create leaves neither a definition nor its lock.
    #[test]
    fn json_index_race_no_stale_entry_after_an_abandoned_delete() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let [k1, k2] = keys_apart();
            let hook = json.write_parked.push();
            let mut write = put(&json, "default", &k1, json!({"city": "Essen"}));
            hook.reached_by(&mut write).await;
            let delete = delete_index(&json, "default", "city");
            waits_for(&json, &delete, 1).await;
            drop(delete);
            let abandoned = async {
                while json.ddl_waits_for_test("default") != 0 {
                    tokio::task::yield_now().await;
                }
            };
            compio::time::timeout(HANG_LIMIT, abandoned).await.expect("the dropped delete still waits");
            let create = create_index(&json, "default", "city", IndexFieldType::Number);
            waits_for(&json, &create, 1).await;
            ended(put(&json, "default", &k2, json!({"city": 7}))).await.unwrap();
            hook.release.notify_one();
            ended(write).await.unwrap();
            ended(create).await.unwrap();
            assert!(entries_in(&json, "default", "city").await.is_empty());
            json.put_document("default", "k3", json!({"city": 5})).await.unwrap();
            assert_eq!(entries_in(&json, "default", "city").await, [entry_in(&json, "default", "city", json!(5), "k3")]);
            assert!(found(&json, "city", FilterCondition::Lt(json!(0))).await.is_empty());

            let ddl = json.indexes.ddl_parked.push();
            let mut create = create_index(&json, "default", "m", IndexFieldType::String);
            ddl.reached_by(&mut create).await;
            drop(create);
            assert_eq!(fields(&json, "default"), ["city"]);
            assert_eq!(json.engine().get(b"__sys:index:default:m").await.unwrap(), None);
            ended(create_index(&json, "default", "m", IndexFieldType::String)).await.unwrap();
        })
    }

    // 51. A delete of an index waits for the write step of an import and
    //     removes its entries.
    #[test]
    fn json_index_race_delete_waits_for_an_import_step() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let [k1, k2, k3] = keys_apart();
            let hook = json.write_parked.push();
            let mut import = compio::runtime::spawn({
                let json = Arc::clone(&json);
                let docs = vec![(Some(k1), json!({"city": "Essen"})), (Some(k2), json!({"city": "Bonn"}))];
                async move { json.bulk_load("default", docs).await }
            });
            hook.reached_by(&mut import).await;
            let delete = delete_index(&json, "default", "city");
            waits_for(&json, &delete, 1).await;
            ended(put(&json, "default", &k3, json!({"city": "Lyon"}))).await.unwrap();
            hook.release.notify_one();
            assert_eq!(ended(import).await.unwrap().imported, 2);
            ended(delete).await.unwrap();
            assert!(entries_in(&json, "default", "city").await.is_empty());
        })
    }

    // 52. Index changes wait for each other within a domain only; the purger
    //     waits for one of its domain without keeping writes waiting.
    #[test]
    fn json_index_race_index_changes_hold_no_other_domain() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("other").await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let ddl = json.indexes.ddl_parked.push();
            let mut delete = delete_index(&json, "default", "city");
            ddl.reached_by(&mut delete).await;
            ended(create_index(&json, "other", "m", IndexFieldType::String)).await.unwrap();
            let create = create_index(&json, "default", "m", IndexFieldType::String);
            yield_to_tasks().await;
            assert!(!create.is_finished(), "index changes of a domain run one at a time");
            ddl.release.notify_one();
            ended(delete).await.unwrap();
            ended(create).await.unwrap();

            json.create_domain("doomed").await.unwrap();
            for field in ["x", "y"] {
                json.create_index("doomed", field, IndexFieldType::String).await.unwrap();
            }
            let ddl = json.indexes.ddl_parked.push();
            let mut delete = delete_index(&json, "doomed", "x");
            ddl.reached_by(&mut delete).await;
            json.delete_domain("doomed").await.unwrap();
            let purger = JsonDomainPurger::new(Arc::clone(&json), 100);
            let purge = compio::runtime::spawn(async move { purger.purge_tick().await });
            yield_to_tasks().await;
            assert!(!purge.is_finished(), "the purger waits for the index change");
            assert!(json.get_domain_any("doomed").is_some());
            ended(put(&json, "default", "k", json!({"n": 1}))).await.unwrap();
            ddl.release.notify_one();
            ended(delete).await.unwrap();
            ended(purge).await.unwrap();
            assert!(json.get_domain_any("doomed").is_none());
            json.create_domain("doomed").await.unwrap();
            assert!(fields(&json, "doomed").is_empty(), "a new domain of the name has no index");
        })
    }

    // 52b. Indexes loaded at a start and those created after it have
    //      different ids.
    #[test]
    fn json_index_race_ids_stay_unique_after_a_restart() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = config_in(dir.path());
            let (json, _) = bootstrap_on(&config, false).await;
            for field in ["a", "b"] {
                json.create_index("default", field, IndexFieldType::String).await.unwrap();
            }
            json.shutdown().await;
            drop(json);

            let (json, _) = bootstrap_on(&config, false).await;
            json.create_index("default", "c", IndexFieldType::String).await.unwrap();
            let ids: HashSet<u64> = json.get_indexes("default").unwrap().iter().map(|def| def.id).collect();
            assert_eq!(ids.len(), 3);
            json.shutdown().await;
        })
    }

    // 53. An entry too long to delete fails create and delete of its index;
    //     neither leaves a definition.
    #[test]
    fn json_index_race_leftovers_beyond_the_key_limit_fail_create_and_delete() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = |max_key_length| JsonStoreConfig {
                lsm: crate::config::JsonLsmConfig { max_key_length, ..Default::default() },
                ..config_in(dir.path())
            };
            let (json, _) = bootstrap_on(&config(1000), false).await;
            json.create_index("default", "tag", IndexFieldType::String).await.unwrap();
            let prefix = default_prefix(&json).await;
            for field in ["city", "tag"] {
                json.engine().put(&index::index_key(&prefix, field, &[b'x'; 700], "a"), b"").await.unwrap();
            }
            json.shutdown().await;
            drop(json);

            let (json, _) = bootstrap_on(&config(700), false).await;
            let err = json.create_index("default", "city", IndexFieldType::String).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::StorageError(_)), "got: {err}");
            assert_eq!(fields(&json, "default"), ["tag"]);
            assert_eq!(json.engine().get(b"__sys:index:default:city").await.unwrap(), None);
            let err = json.delete_index("default", "tag").await.unwrap_err();
            assert!(matches!(err, JsonStoreError::StorageError(_)), "got: {err}");
            assert!(fields(&json, "default").is_empty());
            assert_eq!(json.engine().get(b"__sys:index:default:tag").await.unwrap(), None);
            json.shutdown().await;
        })
    }

    // 54. Requests to a domain that does not exist leave nothing in the
    //     index registry.
    #[test]
    fn json_index_race_unknown_domains_leave_no_register_entry() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let content = json!({"f": "x"});
            let docs = vec![(Some("k".to_string()), content.clone())];
            let errors = [
                json.create_index("nope", "f", IndexFieldType::String).await.unwrap_err(),
                json.delete_index("nope", "f").await.unwrap_err(),
                json.put_document("nope", "k", content.clone()).await.unwrap_err(),
                json.delete_document("nope", "k").await.unwrap_err(),
                json.bulk_load("nope", docs).await.unwrap_err(),
            ];
            for err in errors {
                assert!(matches!(err, JsonStoreError::DomainNotFound(_)), "got: {err}");
            }
            assert!(!json.index_register_has_for_test("nope"));
            json.create_domain("nope").await.unwrap();
            json.put_document("nope", "k", content).await.unwrap();
            assert!(json.index_register_has_for_test("nope"));
        })
    }
}
