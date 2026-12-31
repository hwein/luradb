//! Re-indexing of existing documents.
//!
//! Runs as a background task: scans all documents of a domain and writes
//! missing index entries in throttled batches, then goes through the entries
//! of each index the same way and removes those that match no document.
//! Each chunk runs under all document-write shards (concurrent updates cannot
//! be clobbered with stale entries) and re-checks the domain state (a domain
//! deleted mid-run ends the task as `Failed`). It registers as a write, so an
//! index change waits for it, and covers only the indexes the run started with
//! that still exist: one deleted or created mid-run, even on the same field,
//! gets no entries and loses none; the run goes on for the others. A shutdown
//! ends a run as `Failed` ahead of its next chunk and keeps what it wrote.

use super::document::{doc_scan_prefix, generate_uuid_v4, parse_doc_key, DOC_KEY_OVERHEAD};
use super::domain::JsonDomain;
use super::error::JsonStoreError;
use super::index::{document_index_key, index_field_prefix, parse_index_key, IndexDefinition};
use super::{JsonEngine, DOC_WRITE_SHARDS, MAX_FINISHED_REINDEX_TASKS};
use crate::core::coop::YieldEvery;
use crate::engines::lsm::engine::BatchOp;
use crate::engines::StorageEngine;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum ReindexStatus {
    Running { processed: u64, total_estimated: u64 },
    /// `skipped` of the `processed` documents could not be read or indexed.
    Completed { processed: u64, skipped: u64, duration_secs: u64 },
    Failed { error: String, processed: u64 },
}

#[derive(Debug, Clone, Serialize)]
pub struct ReindexResult {
    pub task_id: String,
    pub status: ReindexStatus,
}

/// Documents a run has visited, and those of them it could not index.
#[derive(Default)]
struct Visited {
    processed: u64,
    skipped: u64,
}

struct ReindexTask {
    domain: String,
    /// Start order of the tasks; decides which finished task goes first.
    seq: u64,
    status: ReindexStatus,
}

/// Re-index tasks by id. Per domain only the newest
/// `MAX_FINISHED_REINDEX_TASKS` finished ones are kept.
#[derive(Default)]
pub(super) struct ReindexTasks {
    next_seq: u64,
    tasks: HashMap<String, ReindexTask>,
}

impl ReindexTasks {
    /// Status of a task, if it belongs to `domain`.
    fn status(&self, domain: &str, task_id: &str) -> Option<ReindexStatus> {
        self.tasks
            .get(task_id)
            .filter(|task| task.domain == domain)
            .map(|task| task.status.clone())
    }

    fn start(&mut self, task_id: &str, domain: &str, status: ReindexStatus) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.tasks
            .insert(task_id.to_string(), ReindexTask { domain: domain.to_string(), seq, status });
    }

    /// Updates a task that is still kept; a removed one stays removed.
    fn set_running(&mut self, task_id: &str, status: ReindexStatus) {
        if let Some(task) = self.tasks.get_mut(task_id) {
            task.status = status;
        }
    }

    /// Records the end of a task that is still kept and drops the oldest
    /// finished task of its domain beyond the cap.
    fn finish(&mut self, task_id: &str, status: ReindexStatus) {
        let Some(task) = self.tasks.get_mut(task_id) else {
            return;
        };
        task.status = status;
        let domain = task.domain.clone();
        let mut finished: Vec<(u64, String)> = self
            .tasks
            .iter()
            .filter(|(_, t)| t.domain == domain && !matches!(t.status, ReindexStatus::Running { .. }))
            .map(|(id, t)| (t.seq, id.clone()))
            .collect();
        finished.sort_unstable();
        let excess = finished.len().saturating_sub(MAX_FINISHED_REINDEX_TASKS);
        for (_, id) in &finished[..excess] {
            self.tasks.remove(id);
        }
    }

    pub(super) fn remove_domain(&mut self, domain: &str) {
        self.tasks.retain(|_, task| task.domain != domain);
    }
}

/// Takes the domain out of the running re-indexes when its task ends, on
/// every exit path: otherwise a panic would refuse every later re-index of the
/// domain and hold up the shutdown.
struct ReindexGuard {
    engine: Arc<JsonEngine>,
    domain: String,
}

impl Drop for ReindexGuard {
    fn drop(&mut self) {
        self.engine.reindex_running.lock().remove(&self.domain);
        self.engine.reindex_idle.notify_waiters();
    }
}

impl JsonEngine {
    /// Starts a background re-index over ALL active indexes of the domain.
    pub fn reindex_domain(self: &Arc<Self>, domain: &str) -> Result<ReindexResult, JsonStoreError> {
        let dom = self.domains.require_active(domain)?;
        let defs = self.indexes.get_indexes(&dom.name);
        self.spawn_reindex(dom, defs)
    }

    /// Starts a background re-index for one specific index definition.
    pub fn reindex_index(
        self: &Arc<Self>,
        domain: &str,
        field: &str,
    ) -> Result<ReindexResult, JsonStoreError> {
        let dom = self.domains.require_active(domain)?;
        let def = self
            .indexes
            .get_indexes(&dom.name)
            .into_iter()
            .find(|d| d.field == field)
            .ok_or_else(|| JsonStoreError::IndexNotFound {
                domain: dom.name.clone(),
                field: field.to_string(),
            })?;
        self.spawn_reindex(dom, vec![def])
    }

    /// Current status of a re-index task, if it belongs to `domain`.
    pub fn get_reindex_status(&self, domain: &str, task_id: &str) -> Option<ReindexStatus> {
        self.reindex_tasks.read().status(domain, task_id)
    }

    /// Ends every re-index at its next chunk and returns once none runs.
    pub async fn stop_reindex(&self) {
        self.reindex_stopping.store(true, Ordering::Relaxed);
        for (domain, id) in self.reindex_running.lock().iter() {
            tracing::info!("[reindex] waiting for re-index {id} of domain '{domain}' to stop at its next checkpoint");
        }
        loop {
            let mut idle = std::pin::pin!(self.reindex_idle.notified());
            idle.as_mut().enable();
            if self.reindex_running.lock().is_empty() {
                return;
            }
            idle.await;
        }
    }

    /// Parks a re-index ahead of the next chunk no other hook takes.
    #[cfg(test)]
    pub(crate) fn park_reindex_step_for_test(&self) -> Arc<crate::engines::lsm::engine::TestHook> {
        self.reindex_step_parked.push()
    }

    #[cfg(test)]
    fn panic_next_reindex_for_test(&self) {
        self.panic_next_reindex.store(true, Ordering::Relaxed);
    }

    fn spawn_reindex(
        self: &Arc<Self>,
        dom: JsonDomain,
        defs: Vec<IndexDefinition>,
    ) -> Result<ReindexResult, JsonStoreError> {
        let task_id = generate_uuid_v4();
        {
            let mut running = self.reindex_running.lock();
            if let Some(existing) = running.get(&dom.name) {
                return Err(JsonStoreError::ReindexInProgress {
                    domain: dom.name.clone(),
                    task_id: existing.clone(),
                });
            }
            running.insert(dom.name.clone(), task_id.clone());
        }
        let status = ReindexStatus::Running { processed: 0, total_estimated: 0 };
        self.reindex_tasks.write().start(&task_id, &dom.name, status.clone());

        let running = ReindexGuard { engine: Arc::clone(self), domain: dom.name.clone() };
        let tid = task_id.clone();
        compio::runtime::spawn(async move {
            let ReindexGuard { engine, domain } = &running;
            let started = std::time::Instant::now();
            let mut visited = Visited::default();
            let result = engine.run_reindex(&tid, &dom, &defs, &mut visited).await;
            let Visited { processed, skipped } = visited;
            let final_status = match result {
                Ok(()) => ReindexStatus::Completed {
                    processed,
                    skipped,
                    duration_secs: started.elapsed().as_secs(),
                },
                Err(e) => {
                    tracing::warn!("[reindex] task {tid} of domain '{domain}' failed after {processed} docs: {e}");
                    ReindexStatus::Failed { error: e.to_string(), processed }
                }
            };
            engine.reindex_tasks.write().finish(&tid, final_status);
        })
        .detach();
        Ok(ReindexResult { task_id, status })
    }

    async fn run_reindex(
        &self,
        task_id: &str,
        dom: &JsonDomain,
        defs: &[IndexDefinition],
        visited: &mut Visited,
    ) -> Result<(), JsonStoreError> {
        let pause = std::time::Duration::from_millis(self.reindex_pause_ms);
        let keys = self.engine.scan_keys(&doc_scan_prefix(&dom.system_prefix)).await?;
        let total = keys.len() as u64;
        self.set_running_status(task_id, 0, total);
        self.check_reindex_stop()?;

        // One yield per chunk — the chunk itself is bounded.
        let mut coop = YieldEvery::new(1);
        for chunk in keys.chunks(self.reindex_batch_size) {
            coop.tick().await;
            self.reindex_chunk(dom, defs, chunk, visited).await?;
            self.set_running_status(task_id, visited.processed, total);
            compio::time::sleep(pause).await;
        }
        drop(keys);

        for def in defs {
            self.check_reindex_stop()?;
            let entries = self.engine.scan_keys(&index_field_prefix(&dom.system_prefix, &def.field)).await?;
            for chunk in entries.chunks(self.reindex_batch_size) {
                coop.tick().await;
                self.reconcile_chunk(dom, def, chunk).await?;
                compio::time::sleep(pause).await;
            }
        }
        Ok(())
    }

    fn check_reindex_stop(&self) -> Result<(), JsonStoreError> {
        if self.reindex_stopping.load(Ordering::Relaxed) {
            return Err(JsonStoreError::ShuttingDown);
        }
        Ok(())
    }

    /// Runs ahead of every chunk, before it takes the write shards.
    async fn begin_reindex_step(&self) -> Result<(), JsonStoreError> {
        #[cfg(test)]
        {
            self.reindex_step_parked.pause().await;
            assert!(!self.panic_next_reindex.swap(false, Ordering::Relaxed), "a test makes the re-index panic");
        }
        self.check_reindex_stop()
    }

    fn set_running_status(&self, task_id: &str, processed: u64, total: u64) {
        self.reindex_tasks
            .write()
            .set_running(task_id, ReindexStatus::Running { processed, total_estimated: total });
    }

    async fn reindex_chunk(
        &self,
        dom: &JsonDomain,
        defs: &[IndexDefinition],
        chunk: &[Vec<u8>],
        visited: &mut Visited,
    ) -> Result<(), JsonStoreError> {
        self.begin_reindex_step().await?;
        // read → existence check → write of a chunk runs under every write
        // shard so concurrent updates/deletes cannot be overwritten with
        // stale index entries — the chunk's keys are not known upfront.
        let _guards = self.lock_shards((0..DOC_WRITE_SHARDS).collect()).await;
        // Domain deleted mid-run? Stop instead of racing the purger
        // (checked under the shards, which the purger holds to finalize).
        self.domains.require_active(&dom.name)?;
        let mut registration = self.indexes.begin_write(&dom.name);
        registration.defs.retain(|current| defs.iter().any(|def| def.id == current.id));
        let mut ops = Vec::new();
        for lsm_key in chunk {
            let indexed = self.index_ops_for_doc(dom, &registration.defs, lsm_key, &mut ops).await?;
            visited.processed += 1;
            if !indexed {
                visited.skipped += 1;
            }
        }
        #[cfg(test)]
        self.write_parked.pause().await;
        Ok(self.engine.write_batch(ops).await?)
    }

    /// Adds the missing index entries of a document to `ops`. `false` if the
    /// document is unreadable or an entry of it exceeds the key limit.
    async fn index_ops_for_doc(
        &self,
        dom: &JsonDomain,
        defs: &[IndexDefinition],
        lsm_key: &[u8],
        ops: &mut Vec<BatchOp>,
    ) -> Result<bool, JsonStoreError> {
        let Some((_, document_key)) = parse_doc_key(lsm_key) else {
            let key = String::from_utf8_lossy(&lsm_key[DOC_KEY_OVERHEAD..]);
            tracing::warn!("[reindex] skipping a document with an unreadable key: {key}");
            return Ok(false);
        };
        let stored = match self.read_stored(dom, &document_key).await {
            Ok(Some(stored)) => stored,
            Ok(None) => return Ok(true),
            Err(e) => {
                tracing::warn!("[reindex] skipping corrupt document '{document_key}': {e}");
                return Ok(false);
            }
        };
        let mut too_long = None;
        for def in defs {
            let Some(idx_key) = document_index_key(&dom.system_prefix, def, &document_key, &stored.content) else {
                continue;
            };
            if idx_key.len() > self.max_lsm_key_length {
                too_long = too_long.max(Some(idx_key.len()));
            } else if self.engine.get(&idx_key).await?.is_none() {
                ops.push(BatchOp::Put { key: idx_key, value: Vec::new() });
            }
        }
        if let Some(len) = too_long {
            tracing::warn!(
                "[reindex] skipping document '{document_key}': an index key of {len} bytes exceeds the limit of {} bytes",
                self.max_lsm_key_length
            );
        }
        Ok(too_long.is_none())
    }

    /// Removes the entries of `chunk`, all of the index `def`, that match no
    /// document; none once that index is gone. Runs under every write shard
    /// like [`Self::reindex_chunk`], so no document changes between the
    /// comparison and the removal.
    async fn reconcile_chunk(
        &self,
        dom: &JsonDomain,
        def: &IndexDefinition,
        chunk: &[Vec<u8>],
    ) -> Result<(), JsonStoreError> {
        self.begin_reindex_step().await?;
        let _guards = self.lock_shards((0..DOC_WRITE_SHARDS).collect()).await;
        self.domains.require_active(&dom.name)?;
        let registration = self.indexes.begin_write(&dom.name);
        let exists = registration.defs.iter().any(|current| current.id == def.id);
        let chunk = if exists { chunk } else { &[] };
        let mut ops = Vec::new();
        for entry in chunk {
            if self.entry_matches(dom, def, entry).await {
                continue;
            }
            if entry.len() > self.max_lsm_key_length {
                return Err(JsonStoreError::IndexEntryTooLong { len: entry.len(), max: self.max_lsm_key_length });
            }
            ops.push(BatchOp::Delete { key: entry.clone() });
        }
        #[cfg(test)]
        self.write_parked.pause().await;
        Ok(self.engine.write_batch(ops).await?)
    }

    /// Whether a write of its document would produce `entry`. An unreadable
    /// document keeps its entries: nothing tells whether they match.
    async fn entry_matches(&self, dom: &JsonDomain, def: &IndexDefinition, entry: &[u8]) -> bool {
        let Some((_, _, _, document_key)) = parse_index_key(entry) else {
            return false;
        };
        match self.read_stored(dom, &document_key).await {
            Ok(Some(stored)) => {
                document_index_key(&dom.system_prefix, def, &document_key, &stored.content).as_deref() == Some(entry)
            }
            Ok(None) => false,
            Err(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{FilterCondition, IndexFieldType, JsonDomainPurger, JsonEngine, SearchQuery};
    use super::super::document::{doc_key, StoredDocument};
    use super::super::index::{encode_index_value, index_key};
    use super::super::tests::{create_index, delete_index, ended, entries_in, entry_in, found, waits_for};
    use super::*;
    use crate::config::{JsonLsmConfig, JsonStoreConfig};
    use crate::engines::lsm::engine::{within_hang_limit, TestHook};
    use serde_json::{json, Value};
    use std::collections::HashMap;

    async fn make_engine_cfg(
        batch: usize,
        pause_ms: u64,
    ) -> (Arc<JsonEngine>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let mut engine = engine_in(dir.path(), JsonLsmConfig::default().max_key_length).await;
        let tuned = Arc::get_mut(&mut engine).unwrap();
        tuned.reindex_batch_size = batch;
        tuned.reindex_pause_ms = pause_ms;
        (engine, dir)
    }

    /// The engine on the data in `dir`, with this `json.lsm.max_key_length`.
    async fn engine_in(dir: &std::path::Path, max_key_length: usize) -> Arc<JsonEngine> {
        let config = JsonStoreConfig {
            wal_path: dir.join("json.wal").to_string_lossy().into_owned(),
            vlog_path: dir.join("json.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.join("json_sstables").to_string_lossy().into_owned(),
            lsm: JsonLsmConfig { max_key_length, ..Default::default() },
            ..JsonStoreConfig::default()
        };
        let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
        JsonEngine::bootstrap(&config, metrics).await.unwrap()
    }

    async fn wait_done(json: &Arc<JsonEngine>, domain: &str, task_id: &str) -> ReindexStatus {
        for _ in 0..500 {
            match json.get_reindex_status(domain, task_id) {
                Some(s @ ReindexStatus::Completed { .. }) | Some(s @ ReindexStatus::Failed { .. }) => {
                    return s;
                }
                _ => compio::time::sleep(std::time::Duration::from_millis(5)).await,
            }
        }
        panic!("reindex task {task_id} did not finish");
    }

    /// Shuts the engine down, bounded against hanging only.
    async fn shut_down(json: &JsonEngine) {
        within_hang_limit(json.shutdown(), "the shutdown never ends").await;
    }

    fn city_query(value: &str) -> SearchQuery {
        SearchQuery {
            filters: HashMap::from([(
                "city".to_string(),
                FilterCondition::Eq(json!(value)),
            )]),
            ..Default::default()
        }
    }

    // 1. Docs written BEFORE index creation become searchable after re-index.
    #[test]
    fn test_reindex_makes_existing_docs_searchable() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            for i in 0..10 {
                json.put_document("default", &format!("d{i}"), json!({"city": "Essen"})).await.unwrap();
            }
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            assert_eq!(
                json.search_documents("default", city_query("Essen")).await.unwrap().total,
                0,
                "before re-index nothing is indexed"
            );
            let result = json.reindex_domain("default").unwrap();
            let status = wait_done(&json, "default", &result.task_id).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 10, .. }), "got: {status:?}");
            assert_eq!(json.search_documents("default", city_query("Essen")).await.unwrap().total, 10);
        })
    }

    // 2. Re-index is idempotent.
    #[test]
    fn test_reindex_idempotent() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let r1 = json.reindex_domain("default").unwrap();
            wait_done(&json, "default", &r1.task_id).await;
            let r2 = json.reindex_domain("default").unwrap();
            wait_done(&json, "default", &r2.task_id).await;
            assert_eq!(json.search_documents("default", city_query("Essen")).await.unwrap().total, 1);
        })
    }

    // 3. Documents without the indexed field are skipped without error.
    #[test]
    fn test_reindex_partial_documents() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            json.put_document("default", "b", json!({"name": "no-city"})).await.unwrap();
            json.put_document("default", "c", json!({"city": "Essen"})).await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let result = json.reindex_index("default", "city").unwrap();
            let status = wait_done(&json, "default", &result.task_id).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 3, .. }), "got: {status:?}");
            assert_eq!(json.search_documents("default", city_query("Essen")).await.unwrap().total, 2);
        })
    }

    // 4. Status transitions from Running to Completed.
    #[test]
    fn test_status_tracking() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 20).await;
            for i in 0..5 {
                json.put_document("default", &format!("d{i}"), json!({"city": "X"})).await.unwrap();
            }
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let result = json.reindex_domain("default").unwrap();
            assert!(matches!(result.status, ReindexStatus::Running { .. }));
            let status = wait_done(&json, "default", &result.task_id).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 5, .. }), "got: {status:?}");
        })
    }

    // 5. A second re-index on the same domain is rejected while one runs.
    #[test]
    fn test_double_reindex_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 50).await;
            for i in 0..5 {
                json.put_document("default", &format!("d{i}"), json!({"city": "X"})).await.unwrap();
            }
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let first = json.reindex_domain("default").unwrap();
            let err = json.reindex_domain("default").unwrap_err();
            assert!(matches!(err, JsonStoreError::ReindexInProgress { .. }), "got: {err}");
            wait_done(&json, "default", &first.task_id).await;
            // After completion a new run is allowed again.
            let second = json.reindex_domain("default").unwrap();
            wait_done(&json, "default", &second.task_id).await;
        })
    }

    // 6. Re-index on an unknown domain fails immediately.
    #[test]
    fn test_reindex_unknown_domain() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            let err = json.reindex_domain("nope").unwrap_err();
            assert!(matches!(err, JsonStoreError::DomainNotFound(_)), "got: {err}");
        })
    }

    // 7. Regression: delete_index tombstones the field's IDX entries — after
    //    recreate + re-index a search must not serve pre-delete values.
    #[test]
    fn test_recreated_index_serves_no_stale_values() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            json.delete_index("default", "city").await.unwrap();
            // Update while no index exists: nothing maintains the old entry.
            json.put_document("default", "a", json!({"city": "Berlin"})).await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let result = json.reindex_domain("default").unwrap();
            wait_done(&json, "default", &result.task_id).await;
            assert_eq!(json.search_documents("default", city_query("Essen")).await.unwrap().total, 0);
            assert_eq!(json.search_documents("default", city_query("Berlin")).await.unwrap().total, 1);
        })
    }

    // 8. Regression: a domain deleted mid-run ends the re-index as Failed at
    //    the next chunk instead of writing into the deleted domain.
    #[test]
    fn test_reindex_fails_when_domain_deleted_mid_run() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            json.create_domain("doomed").await.unwrap();
            json.put_document("doomed", "a", json!({"city": "X"})).await.unwrap();
            json.put_document("doomed", "b", json!({"city": "Y"})).await.unwrap();
            json.create_index("doomed", "city", IndexFieldType::String).await.unwrap();
            // Block the first chunk on one write shard (a chunk takes all of
            // them); delete the domain meanwhile.
            let guard = json.doc_write_locks[0].lock().await;
            let result = json.reindex_domain("doomed").unwrap();
            json.delete_domain("doomed").await.unwrap();
            drop(guard);
            let status = wait_done(&json, "doomed", &result.task_id).await;
            assert!(matches!(status, ReindexStatus::Failed { .. }), "got: {status:?}");
        })
    }

    async fn finished_task(json: &Arc<JsonEngine>, domain: &str) -> String {
        let result = json.reindex_domain(domain).unwrap();
        wait_done(json, domain, &result.task_id).await;
        result.task_id
    }

    // 9. Only the 20 newest finished tasks of a domain stay readable; the
    //    tasks of other domains are not counted and not displaced.
    #[test]
    fn test_reindex_keeps_the_last_finished_tasks_of_a_domain() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.create_domain("other").await.unwrap();
            let other = finished_task(&json, "other").await;
            let mut ids = Vec::new();
            for _ in 0..21 {
                ids.push(finished_task(&json, "default").await);
            }
            assert!(json.get_reindex_status("default", &ids[0]).is_none());
            for id in &ids[1..] {
                assert!(json.get_reindex_status("default", id).is_some(), "task {id} was dropped");
            }
            assert!(json.get_reindex_status("other", &other).is_some());
        })
    }

    // 10. A domain's tasks go when its deletion ends — not earlier, not those
    //     of other domains, and not for a new domain of the same name.
    #[test]
    fn test_reindex_tasks_go_with_their_domain() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.create_domain("doomed").await.unwrap();
            json.create_domain("other").await.unwrap();
            let doomed = finished_task(&json, "doomed").await;
            let other = finished_task(&json, "other").await;

            json.delete_domain("doomed").await.unwrap();
            assert!(json.get_reindex_status("doomed", &doomed).is_some(), "kept while deleting");
            let purger = JsonDomainPurger::new(Arc::clone(&json), 100);
            purger.purge_tick().await.unwrap();
            purger.purge_tick().await.unwrap();
            assert!(json.get_reindex_status("doomed", &doomed).is_none());
            assert!(json.get_reindex_status("other", &other).is_some());

            json.create_domain("doomed").await.unwrap();
            assert!(json.get_reindex_status("doomed", &doomed).is_none());
        })
    }

    // 11. A task that ends after its domain is gone does not bring its entry
    //     back.
    #[test]
    fn test_reindex_ending_after_its_domain_is_gone_leaves_no_task() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            json.create_domain("doomed").await.unwrap();
            json.put_document("doomed", "a", json!({"city": "X"})).await.unwrap();
            json.create_index("doomed", "city", IndexFieldType::String).await.unwrap();
            let guard = json.doc_write_locks[0].lock().await;
            let result = json.reindex_domain("doomed").unwrap();
            json.delete_domain("doomed").await.unwrap();
            json.finalize_deletion("doomed").await.unwrap();
            drop(guard);
            for _ in 0..500 {
                if !json.reindex_running.lock().contains_key("doomed") {
                    break;
                }
                compio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert!(!json.reindex_running.lock().contains_key("doomed"), "task did not end");
            assert!(json.get_reindex_status("doomed", &result.task_id).is_none());
        })
    }

    fn running(processed: u64, total_estimated: u64) -> ReindexStatus {
        ReindexStatus::Running { processed, total_estimated }
    }

    fn finish_task(tasks: &mut ReindexTasks, domain: &str, id: &str) {
        tasks.start(id, domain, running(0, 0));
        tasks.finish(id, ReindexStatus::Completed { processed: 0, skipped: 0, duration_secs: 0 });
    }

    // 12. The oldest finished task goes first by start order, not by id order;
    //     progress lands on a kept task; a removed task stays removed.
    #[test]
    fn test_reindex_tasks_keep_start_order_and_stay_removed() {
        let mut tasks = ReindexTasks::default();
        finish_task(&mut tasks, "d", "z");
        for i in 0..MAX_FINISHED_REINDEX_TASKS {
            finish_task(&mut tasks, "d", &format!("a{i:02}"));
        }
        assert!(tasks.status("d", "z").is_none());
        assert!(tasks.status("d", "a00").is_some());

        tasks.start("held", "d", running(0, 0));
        tasks.set_running("held", running(1, 2));
        let status = tasks.status("d", "held");
        assert!(
            matches!(status, Some(ReindexStatus::Running { processed: 1, total_estimated: 2 })),
            "got: {status:?}"
        );

        tasks.start("gone", "e", running(0, 0));
        tasks.remove_domain("e");
        tasks.set_running("gone", running(1, 2));
        tasks.finish("gone", ReindexStatus::Completed { processed: 2, skipped: 0, duration_secs: 0 });
        assert!(tasks.status("e", "gone").is_none());
    }

    // 13. A running task reports its progress before the first chunk is done.
    #[test]
    fn test_reindex_reports_progress_while_running() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            json.put_document("default", "a", json!({"city": "X"})).await.unwrap();
            json.put_document("default", "b", json!({"city": "Y"})).await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            // The first chunk waits for this shard, after the total is known.
            let guard = json.doc_write_locks[0].lock().await;
            let result = json.reindex_domain("default").unwrap();
            let mut status = None;
            for _ in 0..500 {
                status = json.get_reindex_status("default", &result.task_id);
                if !matches!(status, Some(ReindexStatus::Running { total_estimated: 0, .. })) {
                    break;
                }
                compio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert!(
                matches!(status, Some(ReindexStatus::Running { processed: 0, total_estimated: 2 })),
                "got: {status:?}"
            );
            drop(guard);
            wait_done(&json, "default", &result.task_id).await;
        })
    }

    async fn reindex(json: &Arc<JsonEngine>) -> ReindexStatus {
        let result = json.reindex_domain("default").unwrap();
        wait_done(json, "default", &result.task_id).await
    }

    fn prefix(json: &JsonEngine) -> Vec<u8> {
        json.get_domain("default").unwrap().system_prefix
    }

    /// Key of the entry in `default` that holds `value` in the form of a write.
    fn entry(json: &JsonEngine, field: &str, value: &Value, key: &str) -> Vec<u8> {
        index_key(&prefix(json), field, &encode_index_value(value, IndexFieldType::String).unwrap(), key)
    }

    /// Key of the entry in `default` that holds `value` whole.
    fn whole_entry(json: &JsonEngine, value: &str, key: &str) -> Vec<u8> {
        index_key(&prefix(json), "city", value.as_bytes(), key)
    }

    /// Writes `key` past the engine.
    async fn put_raw(json: &JsonEngine, key: &[u8]) {
        json.engine().put(key, b"").await.unwrap();
    }

    /// Stores a document past the engine, which would refuse its key.
    async fn put_raw_document(json: &JsonEngine, key: &str, content: Value) {
        let payload = serde_json::to_vec(&StoredDocument { version: 1, generation: 1, content }).unwrap();
        json.engine().put(&doc_key(&prefix(json), key), &payload).await.unwrap();
    }

    async fn entries(json: &JsonEngine, field: &str) -> Vec<Vec<u8>> {
        json.engine().scan_keys(&index_field_prefix(&prefix(json), field)).await.unwrap()
    }

    // 14. An unreadable document counts as skipped and keeps its entry; the
    //     rest is indexed, long values included.
    #[test]
    fn json_reindex_reports_skipped_documents_and_indexes_the_rest() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            let long = "x".repeat(300);
            json.put_document("default", "ok", json!({"city": "Essen"})).await.unwrap();
            json.put_document("default", "long", json!({"city": long})).await.unwrap();
            json.engine().put(&doc_key(&prefix(&json), "bad"), b"not a document").await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let bad = whole_entry(&json, "Bonn", "bad");
            put_raw(&json, &bad).await;

            let status = reindex(&json).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 3, skipped: 1, .. }), "got: {status:?}");
            let body = serde_json::to_string(&status).unwrap();
            assert!(body.starts_with(r#"{"state":"completed","processed":3,"skipped":1,"duration_secs":"#), "{body}");
            assert_eq!(json.search_documents("default", city_query(&long)).await.unwrap().total, 1);
            assert_eq!(json.search_documents("default", city_query("Essen")).await.unwrap().total, 1);
            assert!(json.engine().get(&bad).await.unwrap().is_some());
        })
    }

    // 15. A document whose stored key is not UTF-8 counts as skipped.
    #[test]
    fn json_reindex_counts_a_document_with_an_unreadable_key_as_skipped() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.put_document("default", "ok", json!({"city": "Essen"})).await.unwrap();
            let mut unreadable = doc_scan_prefix(&prefix(&json));
            unreadable.extend_from_slice(&[0xFF, 0xFE]);
            json.engine().put(&unreadable, b"{}").await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let status = reindex(&json).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 2, skipped: 1, .. }), "got: {status:?}");
        })
    }

    // 16. Two entries beyond the key limit skip their document once; its
    //     other entry is written.
    #[test]
    fn json_reindex_skips_a_document_once_and_writes_the_entries_that_fit() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = engine_in(dir.path(), 700).await;
            let (f, g, key, long) = ("f".repeat(128), "g".repeat(128), "k".repeat(300), "v".repeat(300));
            put_raw_document(&json, &key, json!({f.as_str(): long, g.as_str(): long, "n": 7})).await;
            json.put_document("default", "ok", json!({"n": 1})).await.unwrap();
            json.create_index("default", &f, IndexFieldType::String).await.unwrap();
            json.create_index("default", &g, IndexFieldType::String).await.unwrap();
            json.create_index("default", "n", IndexFieldType::Number).await.unwrap();

            let status = reindex(&json).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 2, skipped: 1, .. }), "got: {status:?}");
            let query = SearchQuery {
                filters: HashMap::from([("n".to_string(), FilterCondition::Eq(json!(7)))]),
                ..Default::default()
            };
            let found = json.search_documents("default", query).await.unwrap();
            let keys: Vec<&str> = found.documents.iter().map(|d| d.key.as_str()).collect();
            assert_eq!(keys, [key]);
        })
    }

    // 17. An entry that holds a long value whole gives way to the shortened
    //     one of its document.
    #[test]
    fn json_reindex_removes_entries_of_the_former_form() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = engine_in(dir.path(), 700).await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let value = json!("a".repeat(300));
            json.put_document("default", "a", json!({"city": value})).await.unwrap();
            put_raw(&json, &whole_entry(&json, &"x".repeat(300), "a")).await;
            put_raw(&json, &whole_entry(&json, &"a".repeat(300), "a")).await;

            let status = reindex(&json).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 1, skipped: 0, .. }), "got: {status:?}");
            assert_eq!(entries(&json, "city").await, [entry(&json, "city", &value, "a")]);
            let query = SearchQuery {
                filters: HashMap::from([("city".to_string(), FilterCondition::Gte(json!("x")))]),
                ..Default::default()
            };
            assert_eq!(json.search_documents("default", query).await.unwrap().total, 0);
        })
    }

    // 17b. Entries that hold a number as its nearest f64 alone, in 8 bytes, are
    //      not found by equality and give way to the exact form.
    #[test]
    fn exact_number_index_reindex_replaces_entries_of_the_former_form() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.put_document("default", "a", json!({"n": 7})).await.unwrap();
            json.put_document("default", "b", json!({"n": 9007199254740993u64})).await.unwrap();
            json.create_index("default", "n", IndexFieldType::Number).await.unwrap();
            json.put_document("default", "a", json!({"n": 7})).await.unwrap();
            for (f, key) in [(9007199254740993u64 as f64, "b"), (5.0, "gone")] {
                let former = (f.to_bits() ^ 0x8000_0000_0000_0000).to_be_bytes();
                put_raw(&json, &index_key(&prefix(&json), "n", &former, key)).await;
            }
            let search = async |condition| {
                let query = SearchQuery { filters: HashMap::from([("n".to_string(), condition)]), ..Default::default() };
                let found = json.search_documents("default", query).await.unwrap();
                (found.total, found.documents.into_iter().map(|d| d.key).collect::<Vec<_>>())
            };
            let b_exactly = FilterCondition::Eq(json!(9007199254740993u64));
            assert_eq!(search(b_exactly.clone()).await, (0, vec![]));
            assert_eq!(search(FilterCondition::Gte(json!(5))).await, (2, vec!["a".to_string(), "b".to_string()]));
            assert_eq!(search(FilterCondition::Lt(json!(5))).await, (1, vec![]));

            let status = reindex(&json).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 2, skipped: 0, .. }), "got: {status:?}");
            let exact = |n: Value, key: &str| {
                let encoded = encode_index_value(&n, IndexFieldType::Number).unwrap();
                assert_eq!(encoded.len(), 16);
                index_key(&prefix(&json), "n", &encoded, key)
            };
            assert_eq!(entries(&json, "n").await, [exact(json!(7), "a"), exact(json!(9007199254740993u64), "b")]);
            assert_eq!(search(b_exactly).await, (1, vec!["b".to_string()]));
            assert_eq!(search(FilterCondition::Lt(json!(5))).await, (0, vec![]));
        })
    }

    // 18. Entries without a document, of an earlier value or without a
    //     document key go, over several batches; matching ones stay.
    #[test]
    fn json_reindex_removes_entries_that_match_no_document() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(2, 0).await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let inline = "q".repeat(256);
            json.put_document("default", "k", json!({"city": inline})).await.unwrap();
            json.put_document("default", "e", json!({"city": "Essen"})).await.unwrap();
            for (value, key) in
                [("Essen", "gone1"), ("Bonn", "gone2"), ("Lyon", "gone3"), ("x", "gone4"), ("Berlin", "e")]
            {
                put_raw(&json, &whole_entry(&json, value, key)).await;
            }
            let mut orphan = index_field_prefix(&prefix(&json), "city");
            orphan.extend_from_slice(b"orphan");
            put_raw(&json, &orphan).await;

            let status = reindex(&json).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 2, skipped: 0, .. }), "got: {status:?}");
            let expected = [whole_entry(&json, "Essen", "e"), whole_entry(&json, &inline, "k")];
            assert_eq!(entries(&json, "city").await, expected);
        })
    }

    // 19. An entry without a document beyond the key limit cannot be removed:
    //     the task fails and names the limit it takes.
    #[test]
    fn json_reindex_fails_on_an_entry_it_cannot_remove() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = engine_in(dir.path(), 1000).await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            put_raw(&json, &whole_entry(&json, &"x".repeat(700), "a")).await;
            shut_down(&json).await;
            drop(json);

            let json = engine_in(dir.path(), 700).await;
            let ReindexStatus::Failed { error, processed: 0 } = reindex(&json).await else {
                panic!("the task must fail");
            };
            assert_eq!(
                error,
                "an index entry of 728 bytes matches no document and exceeds the key limit of 700 bytes; \
                 raise json.lsm.max_key_length to at least 728 and re-index"
            );
            shut_down(&json).await;
        })
    }

    // 20. Removing entries stops once the domain is deleted.
    #[test]
    fn json_reindex_stops_reconciling_when_the_domain_is_deleted() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.create_domain("doomed").await.unwrap();
            json.create_index("doomed", "city", IndexFieldType::String).await.unwrap();
            let doomed = json.get_domain("doomed").unwrap().system_prefix;
            let gone = index_key(&doomed, "city", b"Essen", "gone");
            put_raw(&json, &gone).await;

            let guard = json.doc_write_locks[0].lock().await;
            let result = json.reindex_domain("doomed").unwrap();
            json.delete_domain("doomed").await.unwrap();
            drop(guard);
            let status = wait_done(&json, "doomed", &result.task_id).await;
            assert!(matches!(status, ReindexStatus::Failed { .. }), "got: {status:?}");
            assert!(json.engine().get(&gone).await.unwrap().is_some());
        })
    }

    // 21. An entry beyond the key limit that matches its document stays, and
    //     the task completes.
    #[test]
    fn json_reindex_keeps_a_fitting_entry_longer_than_the_key_limit() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = engine_in(dir.path(), 1000).await;
            let (field, key, value) = ("f".repeat(128), "k".repeat(300), json!("v".repeat(300)));
            json.create_index("default", &field, IndexFieldType::String).await.unwrap();
            put_raw_document(&json, &key, json!({field.as_str(): value})).await;
            let fitting = entry(&json, &field, &value, &key);
            assert_eq!(fitting.len(), 740);
            put_raw(&json, &fitting).await;
            shut_down(&json).await;
            drop(json);

            let json = engine_in(dir.path(), 700).await;
            let status = reindex(&json).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 1, skipped: 1, .. }), "got: {status:?}");
            assert_eq!(entries(&json, &field).await, [fitting]);
            shut_down(&json).await;
        })
    }

    // 22. An entry exactly at the key limit is written and removed like any
    //     shorter one.
    #[test]
    fn json_reindex_writes_and_removes_entries_at_the_key_limit() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = engine_in(dir.path(), 700).await;
            let (field, key, value) = ("f".repeat(128), "k".repeat(260), json!("v".repeat(300)));
            put_raw_document(&json, &key, json!({field.as_str(): value})).await;
            json.create_index("default", &field, IndexFieldType::String).await.unwrap();
            let [written, orphan] = [key.as_str(), &"o".repeat(260)].map(|key| entry(&json, &field, &value, key));
            assert_eq!((written.len(), orphan.len()), (700, 700));
            put_raw(&json, &orphan).await;

            let status = reindex(&json).await;
            assert!(matches!(status, ReindexStatus::Completed { processed: 1, skipped: 0, .. }), "got: {status:?}");
            assert_eq!(entries(&json, &field).await, [written]);
        })
    }

    /// Starts a re-index of `domain` and returns its task id once it parks at
    /// `hook`.
    async fn park_reindex(json: &Arc<JsonEngine>, domain: &str, hook: &TestHook) -> String {
        let task_id = json.reindex_domain(domain).unwrap().task_id;
        parks_at(json, domain, &task_id, hook).await;
        task_id
    }

    /// Waits until the re-index parks at `hook`; fails if it ends instead.
    async fn parks_at(json: &Arc<JsonEngine>, domain: &str, task_id: &str, hook: &TestHook) {
        tokio::select! {
            _ = hook.reached.notified() => {}
            status = wait_done(json, domain, task_id) => panic!("the task ended before it parked: {status:?}"),
        }
    }

    async fn completes(json: &Arc<JsonEngine>, domain: &str, task_id: &str, documents: u64) {
        let status = wait_done(json, domain, task_id).await;
        assert!(
            matches!(status, ReindexStatus::Completed { processed, skipped: 0, .. } if processed == documents),
            "got: {status:?}"
        );
    }

    // 23. A delete of an index waits for the step of a re-index under way,
    //     over documents or over entries, and no later step writes for it.
    #[test]
    fn json_reindex_race_delete_waits_for_a_running_step() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            json.create_domain("other").await.unwrap();
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            json.put_document("default", "b", json!({"city": "Bonn"})).await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let hook = json.write_parked.push();
            let task = park_reindex(&json, "default", &hook).await;
            let delete = delete_index(&json, "default", "city");
            waits_for(&json, &delete, 1).await;
            ended(create_index(&json, "other", "city", IndexFieldType::String)).await.unwrap();
            hook.release.notify_one();
            ended(delete).await.unwrap();
            completes(&json, "default", &task, 2).await;
            assert!(entries(&json, "city").await.is_empty());

            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            put_raw(&json, &whole_entry(&json, "Lyon", "a")).await;
            let [documents, stale] = std::array::from_fn(|_| json.write_parked.push());
            let task = park_reindex(&json, "default", &documents).await;
            documents.release.notify_one();
            parks_at(&json, "default", &task, &stale).await;
            let delete = delete_index(&json, "default", "city");
            waits_for(&json, &delete, 1).await;
            stale.release.notify_one();
            ended(delete).await.unwrap();
            completes(&json, "default", &task, 1).await;
            assert!(entries(&json, "city").await.is_empty());
        })
    }

    // 24. An index deleted during a re-index gets no entries from it; the
    //     others get theirs.
    #[test]
    fn json_reindex_race_writes_no_entries_for_an_index_deleted_mid_run() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            json.put_document("default", "a", json!({"city": "Essen", "n": 1})).await.unwrap();
            json.put_document("default", "b", json!({"city": "Essen", "n": 2})).await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.create_index("default", "n", IndexFieldType::Number).await.unwrap();
            let [first, second] = std::array::from_fn(|_| json.reindex_step_parked.push());
            let task = park_reindex(&json, "default", &first).await;
            first.release.notify_one();
            parks_at(&json, "default", &task, &second).await;
            let ddl = json.indexes.ddl_parked.push();
            let mut delete = delete_index(&json, "default", "city");
            ddl.reached_by(&mut delete).await;
            ddl.release.notify_one();
            ended(delete).await.unwrap();
            second.release.notify_one();
            completes(&json, "default", &task, 2).await;
            assert!(entries(&json, "city").await.is_empty());
            assert_eq!(found(&json, "n", FilterCondition::Eq(json!(2))).await, ["b"]);
            assert_eq!(found(&json, "n", FilterCondition::Eq(json!(1))).await, ["a"]);
        })
    }

    // 25. An index deleted and created again during a re-index, of the same
    //     type and in the same second too, gets no entries from it; a run in
    //     another domain is not affected.
    #[test]
    fn json_reindex_race_skips_an_index_recreated_meanwhile() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            *json.indexes.created_at_for_test.lock() = Some(1000);
            json.put_document("default", "a", json!({"f": "x", "g": "x"})).await.unwrap();
            json.put_document("default", "b", json!({"f": "y", "g": "y"})).await.unwrap();
            for field in ["f", "g"] {
                json.create_index("default", field, IndexFieldType::String).await.unwrap();
            }
            json.create_domain("other").await.unwrap();
            json.put_document("other", "c", json!({"f": "z"})).await.unwrap();
            json.create_index("other", "f", IndexFieldType::String).await.unwrap();

            let [first, second] = std::array::from_fn(|_| json.reindex_step_parked.push());
            let task = park_reindex(&json, "default", &first).await;
            first.release.notify_one();
            parks_at(&json, "default", &task, &second).await;
            let third = json.reindex_step_parked.push();
            let other = park_reindex(&json, "other", &third).await;
            for (field, field_type) in [("f", IndexFieldType::Number), ("g", IndexFieldType::String)] {
                json.delete_index("default", field).await.unwrap();
                json.create_index("default", field, field_type).await.unwrap();
            }
            let defs = json.get_indexes("default").unwrap();
            let created: Vec<_> = defs.iter().map(|d| (d.field.as_str(), d.created_at)).collect();
            assert_eq!(created, [("f", 1000), ("g", 1000)]);

            third.release.notify_one();
            completes(&json, "other", &other, 1).await;
            assert_eq!(entries_in(&json, "other", "f").await, [entry_in(&json, "other", "f", json!("z"), "c")]);
            second.release.notify_one();
            completes(&json, "default", &task, 2).await;
            assert!(entries(&json, "f").await.is_empty());
            assert!(entries(&json, "g").await.is_empty());
            assert!(found(&json, "g", FilterCondition::Eq(json!("y"))).await.is_empty());
        })
    }

    // 26. The removal of stale entries leaves those of an index created
    //     meanwhile alone.
    #[test]
    fn json_reindex_race_reconcile_skips_a_replaced_index() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(500, 0).await;
            json.create_index("default", "n", IndexFieldType::String).await.unwrap();
            json.put_document("default", "a", json!({"n": 7})).await.unwrap();
            let seven = entry_in(&json, "default", "n", json!(7), "a");
            put_raw(&json, &seven).await;
            let [documents, stale] = std::array::from_fn(|_| json.reindex_step_parked.push());
            let task = park_reindex(&json, "default", &documents).await;
            documents.release.notify_one();
            parks_at(&json, "default", &task, &stale).await;
            json.delete_index("default", "n").await.unwrap();
            let ddl = json.indexes.ddl_parked.push();
            let mut create = create_index(&json, "default", "n", IndexFieldType::Number);
            ddl.reached_by(&mut create).await;
            ddl.release.notify_one();
            ended(create).await.unwrap();
            json.put_document("default", "a", json!({"n": 7})).await.unwrap();
            stale.release.notify_one();
            completes(&json, "default", &task, 1).await;
            assert_eq!(found(&json, "n", FilterCondition::Eq(json!(7))).await, ["a"]);
            assert!(json.engine().get(&seven).await.unwrap().is_some());
        })
    }

    const SHUTTING_DOWN: &str = "the server is shutting down; start the re-index again after the restart";

    fn assert_stopped(status: ReindexStatus, documents: u64) {
        let ReindexStatus::Failed { error, processed } = status else { panic!("got: {status:?}") };
        assert_eq!((error.as_str(), processed), (SHUTTING_DOWN, documents));
    }

    /// Two documents, not in the index on their field yet.
    async fn two_unindexed_documents(json: &Arc<JsonEngine>, domain: &str) {
        for key in ["a", "b"] {
            json.put_document(domain, key, json!({"city": "Essen"})).await.unwrap();
        }
        json.create_index(domain, "city", IndexFieldType::String).await.unwrap();
    }

    fn two_stops(json: &Arc<JsonEngine>) -> [compio::runtime::JoinHandle<()>; 2] {
        [(); 2].map(|()| {
            let json = Arc::clone(json);
            compio::runtime::spawn(async move { json.stop_reindex().await })
        })
    }

    async fn still_wait(stops: &[compio::runtime::JoinHandle<()>]) {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(stops.iter().all(|stop| !stop.is_finished()), "a stop did not wait for the re-index");
    }

    /// Upper bound against hanging only.
    async fn all_end(stops: impl IntoIterator<Item = compio::runtime::JoinHandle<()>>) {
        for stop in stops {
            compio::time::timeout(std::time::Duration::from_secs(5), stop).await.expect("the stop never ends").unwrap();
        }
    }

    // 27. A stop waits for the running re-indexes of every domain, and each
    //     ends as failed ahead of its next chunk.
    #[test]
    fn shutdown_reindex_waits_for_running_tasks_and_fails_them() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            json.create_domain("other").await.unwrap();
            for domain in ["default", "other"] {
                two_unindexed_documents(&json, domain).await;
            }
            let [first, second] = std::array::from_fn(|_| json.reindex_step_parked.push());
            let default = park_reindex(&json, "default", &first).await;
            let other = park_reindex(&json, "other", &second).await;
            let stops = two_stops(&json);
            still_wait(&stops).await;

            second.release.notify_one();
            assert_stopped(wait_done(&json, "other", &other).await, 0);
            still_wait(&stops).await;

            first.release.notify_one();
            all_end(stops).await;
            assert_stopped(json.get_reindex_status("default", &default).unwrap(), 0);
            for domain in ["default", "other"] {
                assert_eq!(json.search_documents(domain, city_query("Essen")).await.unwrap().total, 0, "{domain}");
            }
        })
    }

    // 28. The shutdown of the engine ends a re-index that goes through the
    //     entries; those it wrote stay.
    #[test]
    fn shutdown_reindex_engine_shutdown_stops_in_the_reconciliation() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let [documents, stale] = std::array::from_fn(|_| json.reindex_step_parked.push());
            let task = park_reindex(&json, "default", &documents).await;
            documents.release.notify_one();
            parks_at(&json, "default", &task, &stale).await;
            let engine = Arc::clone(&json);
            let shutdown = [compio::runtime::spawn(async move { engine.shutdown().await })];
            still_wait(&shutdown).await;

            stale.release.notify_one();
            all_end(shutdown).await;
            assert_stopped(json.get_reindex_status("default", &task).unwrap(), 1);
            assert_eq!(json.search_documents("default", city_query("Essen")).await.unwrap().total, 1);
        })
    }

    // 29. A re-index that panics neither holds up a stop nor keeps its domain
    //     taken.
    #[test]
    fn shutdown_reindex_ends_after_a_task_that_panicked() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine_cfg(1, 0).await;
            two_unindexed_documents(&json, "default").await;
            let hook = json.reindex_step_parked.push();
            json.panic_next_reindex_for_test();
            park_reindex(&json, "default", &hook).await;
            let stops = two_stops(&json);
            still_wait(&stops).await;

            hook.release.notify_one();
            all_end(stops).await;
            assert!(json.reindex_running.lock().is_empty());
            json.reindex_domain("default").unwrap();
        })
    }
}
