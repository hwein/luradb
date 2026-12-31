//! Background cleanup for deleted JSON domains.
//!
//! Purge order per tick: `DOC:` entries first, then `IDX:` entries, then the
//! index definitions and the domain metadata — so a crash mid-purge simply
//! resumes on the next start (the domain stays in `Deleting` state).

use super::document::doc_scan_prefix;
use super::index::index_domain_prefix;
use super::{JsonEngine, DOC_WRITE_SHARDS};
use crate::engines::lsm::engine::BatchOp;
use std::sync::Arc;

/// Keys tombstoned per purger tick and seconds between ticks.
pub const PURGER_BATCH_SIZE: usize = 100;
pub const PURGER_INTERVAL_SECS: u64 = 5;

pub struct JsonDomainPurger {
    engine: Arc<JsonEngine>,
    batch_size: usize,
}

impl JsonDomainPurger {
    pub fn new(engine: Arc<JsonEngine>, batch_size: usize) -> Self {
        Self { engine, batch_size }
    }

    /// One purge cycle: tombstones up to `batch_size` keys per deleting
    /// domain; finalizes the domain once no data keys remain. The scans run
    /// under every document-write shard: a writer still in flight lands its
    /// keys before the final empty scan, every later one sees the domain
    /// `Deleting` and writes nothing — so removing the index definitions and
    /// the finalize need no shard. No cycle runs while writes are refused for
    /// want of disk space or memory.
    pub async fn purge_tick(&self) -> anyhow::Result<()> {
        if self.engine.engine().writes_refused() {
            return Ok(());
        }
        for domain in self.engine.domains.list_deleting_domains() {
            let emptied = {
                let _guards = self.engine.lock_shards((0..DOC_WRITE_SHARDS).collect()).await;
                let doc_keys = self
                    .engine
                    .engine()
                    .scan_keys_limited(&doc_scan_prefix(&domain.system_prefix), self.batch_size)
                    .await?;
                let idx_keys = self
                    .engine
                    .engine()
                    .scan_keys_limited(&index_domain_prefix(&domain.system_prefix), self.batch_size)
                    .await?;
                if doc_keys.is_empty() && idx_keys.is_empty() {
                    true
                } else {
                    let ops: Vec<BatchOp> = doc_keys
                        .into_iter()
                        .chain(idx_keys)
                        .take(self.batch_size)
                        .map(|key| BatchOp::Delete { key })
                        .collect();
                    self.engine.engine().write_batch(ops).await?;
                    false
                }
            };
            // Without the shards: the definitions wait for an index change of
            // the domain under way, a domain delete waits for the shards, and
            // the finalize may queue behind one.
            if emptied {
                self.engine.indexes.purge_domain_definitions(&domain.name).await?;
                self.engine.finish_purge(&domain.name).await?;
                tracing::info!("[JsonDomainPurger] domain '{}' fully purged", domain.name);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{IndexFieldType, JsonEngine, JsonStoreError};
    use super::*;
    use crate::config::JsonStoreConfig;
    use crate::metrics::{MetricsConfig, MetricsStore};
    use serde_json::json;

    fn config_for(dir: &tempfile::TempDir) -> JsonStoreConfig {
        JsonStoreConfig {
            wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
            vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.path().join("json_sst").to_string_lossy().into_owned(),
            ..JsonStoreConfig::default()
        }
    }

    async fn seeded_engine(dir: &tempfile::TempDir) -> Arc<JsonEngine> {
        let metrics = MetricsStore::new(MetricsConfig::default());
        let json = JsonEngine::bootstrap(&config_for(dir), metrics).await.unwrap();
        json.create_domain("doomed").await.unwrap();
        json.create_index("doomed", "city", IndexFieldType::String).await.unwrap();
        for i in 0..5 {
            json.put_document("doomed", &format!("d{i}"), json!({"city": "Essen"})).await.unwrap();
        }
        json
    }

    fn purger(json: &Arc<JsonEngine>, batch: usize) -> JsonDomainPurger {
        JsonDomainPurger::new(Arc::clone(json), batch)
    }

    // 1./2. Deleting state blocks CRUD with DomainDeleting (→ 410).
    #[test]
    fn test_deleting_domain_blocks_crud() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = seeded_engine(&dir).await;
            json.delete_domain("doomed").await.unwrap();

            let err = json.put_document("doomed", "x", json!({})).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::DomainDeleting(_)), "got: {err}");
            let err = json.get_document("doomed", "d0").await.unwrap_err();
            assert!(matches!(err, JsonStoreError::DomainDeleting(_)), "got: {err}");
            let err = json
                .create_index("doomed", "x", IndexFieldType::String)
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::DomainDeleting(_)), "got: {err}");
        })
    }

    // 3./4. Purge removes DOC and IDX entries, then the metadata.
    #[test]
    fn test_purge_removes_all_data() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = seeded_engine(&dir).await;
            let prefix = json.get_domain("doomed").unwrap().system_prefix;
            json.delete_domain("doomed").await.unwrap();

            let purger = purger(&json, 100);
            // Tick 1 tombstones data, tick 2 finalizes metadata.
            purger.purge_tick().await.unwrap();
            purger.purge_tick().await.unwrap();

            assert!(json.engine().scan_keys(&doc_scan_prefix(&prefix)).await.unwrap().is_empty());
            assert!(json.engine().scan_keys(&index_domain_prefix(&prefix)).await.unwrap().is_empty());
            assert!(json.engine().scan_keys(b"__sys:index:doomed:").await.unwrap().is_empty());
            assert!(
                json.domains.get_domain_any("doomed").is_none(),
                "metadata must be gone after finalize"
            );
        })
    }

    // Test 6: while writes are refused, a purge tick writes nothing; after
    // the block the purge goes on.
    #[test]
    fn test_no_purge_while_writes_are_refused() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = seeded_engine(&dir).await;
            json.delete_domain("doomed").await.unwrap();
            let purger = purger(&json, 100);

            json.engine().resources().block_for_test(false, false);
            let lsn = json.engine().last_applied_lsn();
            purger.purge_tick().await.unwrap();
            assert_eq!(json.engine().last_applied_lsn(), lsn, "no tombstone during the block");

            json.engine().resources().unblock_for_test();
            purger.purge_tick().await.unwrap();
            purger.purge_tick().await.unwrap();
            assert!(json.domains.get_domain_any("doomed").is_none());
        })
    }

    // Small batches need several ticks but converge.
    #[test]
    fn test_purge_in_small_batches() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = seeded_engine(&dir).await;
            let prefix = json.get_domain("doomed").unwrap().system_prefix;
            json.delete_domain("doomed").await.unwrap();
            let purger = purger(&json, 2);
            for _ in 0..12 {
                purger.purge_tick().await.unwrap();
                if json.domains.get_domain_any("doomed").is_none() {
                    let entries = json.engine().scan_keys(&index_domain_prefix(&prefix)).await.unwrap();
                    assert!(entries.is_empty(), "index entries outlive their domain");
                    return;
                }
            }
            panic!("purge did not converge with small batches");
        })
    }

    // Regression: purge must converge even when tombstones are flushed to
    // SSTables between ticks (scan_keys used to resurrect purged keys).
    #[test]
    fn test_purge_converges_across_flushes() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = seeded_engine(&dir).await; // 5 DOC + 5 IDX keys > batch_size
            json.delete_domain("doomed").await.unwrap();
            let purger = purger(&json, 2);
            for _ in 0..12 {
                purger.purge_tick().await.unwrap();
                json.engine().freeze_active_memtable();
                json.engine().flush_memtable().await.unwrap();
                if json.domains.get_domain_any("doomed").is_none() {
                    return;
                }
            }
            panic!("purge did not converge across flushes");
        })
    }

    // 5. A deleting domain survives a restart and the purge resumes.
    #[test]
    fn test_purge_resumes_after_restart() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            {
                let json = seeded_engine(&dir).await;
                json.delete_domain("doomed").await.unwrap();
                json.shutdown().await;
            }
            let json = JsonEngine::bootstrap(&config_for(&dir), MetricsStore::new(MetricsConfig::default())).await.unwrap();
            let deleting = json.domains.list_deleting_domains();
            assert_eq!(deleting.len(), 1, "deleting domain must survive restart");

            let purger = purger(&json, 100);
            purger.purge_tick().await.unwrap();
            purger.purge_tick().await.unwrap();
            assert!(json.domains.get_domain_any("doomed").is_none());
            json.shutdown().await;
        })
    }

    // 6. list_domains includes deleting domains with their state.
    #[test]
    fn test_list_includes_deleting_with_state() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = seeded_engine(&dir).await;
            json.delete_domain("doomed").await.unwrap();
            let domains = json.list_domains();
            let doomed = domains.iter().find(|d| d.name == "doomed").unwrap();
            assert_eq!(doomed.state, super::super::JsonDomainState::Deleting);
        })
    }

    // Regression: a default domain still Deleting at restart must not break
    // bootstrap (recover() used to fail with DomainAlreadyExists → boot loop).
    #[test]
    fn test_bootstrap_survives_deleting_default_domain() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            {
                let json = JsonEngine::bootstrap(&config_for(&dir), MetricsStore::new(MetricsConfig::default())).await.unwrap();
                json.put_document("default", "d0", json!({"city": "Essen"})).await.unwrap();
                json.delete_domain("default").await.unwrap();
                json.shutdown().await;
            }
            // Restart before the purge finished: boot must succeed, default stays Deleting.
            let json = JsonEngine::bootstrap(&config_for(&dir), MetricsStore::new(MetricsConfig::default())).await.unwrap();
            assert!(json.get_domain("default").is_none(), "deleting default must not be active");

            let purger = purger(&json, 100);
            purger.purge_tick().await.unwrap();
            purger.purge_tick().await.unwrap();
            assert!(json.domains.get_domain_any("default").is_none());
            json.shutdown().await;
        })
    }

    // After the purger finalized a deleted default domain, the next bootstrap
    // recreates it as Active.
    #[test]
    fn test_default_domain_recreated_after_purge() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            {
                let json = JsonEngine::bootstrap(&config_for(&dir), MetricsStore::new(MetricsConfig::default())).await.unwrap();
                json.put_document("default", "d0", json!({"city": "Essen"})).await.unwrap();
                json.delete_domain("default").await.unwrap();
                let purger = purger(&json, 100);
                purger.purge_tick().await.unwrap();
                purger.purge_tick().await.unwrap();
                assert!(json.domains.get_domain_any("default").is_none());
                json.shutdown().await;
            }
            let json = JsonEngine::bootstrap(&config_for(&dir), MetricsStore::new(MetricsConfig::default())).await.unwrap();
            let default = json.domains.get_domain_any("default").expect("default must be recreated");
            assert_eq!(default.state, super::super::JsonDomainState::Active);
            json.shutdown().await;
        })
    }

    // Regression: a writer that passed require_active before the
    // domain was deleted must not land its write after the purger finalized —
    // orphan DOC keys would resurrect in a recreated same-name domain.
    #[test]
    fn test_inflight_write_cannot_land_after_finalize() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let json = JsonEngine::bootstrap(&config_for(&dir), MetricsStore::new(MetricsConfig::default())).await.unwrap();
            json.create_domain("doomed").await.unwrap();
            let prefix = json.get_domain("doomed").unwrap().system_prefix;

            // In-flight writer: parked on its key's write shard, held by the test.
            let guard = json.doc_write_locks[JsonEngine::shard("doomed", "zombie")].lock().await;
            let writer = compio::runtime::spawn({
                let json = Arc::clone(&json);
                async move { json.put_document("doomed", "zombie", json!({"n": 1})).await }
            });
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            json.delete_domain("doomed").await.unwrap();
            // The purger takes all shards, so it must block instead of finalizing.
            let tick = compio::runtime::spawn({
                let p = purger(&json, 100);
                async move { p.purge_tick().await }
            });
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert!(
                json.domains.get_domain_any("doomed").is_some(),
                "purger must not finalize while a writer is in flight"
            );
            drop(guard);

            let err = writer.await.unwrap().unwrap_err();
            assert!(
                matches!(
                    err,
                    JsonStoreError::DomainDeleting(_) | JsonStoreError::DomainNotFound(_)
                ),
                "got: {err}"
            );
            tick.await.unwrap().unwrap();
            assert!(json.domains.get_domain_any("doomed").is_none());
            assert!(
                json.engine().scan_keys(&doc_scan_prefix(&prefix)).await.unwrap().is_empty(),
                "no orphan DOC keys may survive the purge"
            );
        })
    }
}
