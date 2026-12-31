//! Bulk operations for the JSON store: NDJSON mass import
//! and streaming export.

use super::document::{
    doc_key, doc_scan_prefix, generate_uuid_v4, new_generation, parse_doc_key,
    reject_deep_nesting, reject_reserved_fields, validate_document_key, Document, StoredDocument,
};
use super::error::JsonStoreError;
use super::{IndexDefinition, JsonDomain, JsonEngine};
use crate::core::coop::{self, YieldEvery};
use crate::engines::lsm::engine::BatchOp;
use crate::engines::lsm::reader::Snapshot;
use crate::metrics::EngineKind;
use futures::Stream;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::Arc;

/// Documents or document keys processed between two yields.
const DOC_LOOP_YIELD_INTERVAL: u32 = 4096;
/// Stored documents an import reads between two yields.
const IMPORT_YIELD_INTERVAL: u32 = 100;

#[derive(Debug, Default)]
pub struct BulkLoadResult {
    pub imported: u64,
    pub failed: u64,
    /// `(document key or "line N", error message)` per failed document.
    pub errors: Vec<(String, String)>,
}

/// One document key of an import.
struct ImportDoc {
    key: String,
    /// The lines with this key, `(line, content)` in input order.
    lines: Vec<(usize, Value)>,
    /// The [`stored_state`] that `plan` follows.
    base: Option<(u64, u64)>,
    plan: ImportPlan,
}

/// What an import does to one document key.
#[derive(Default)]
struct ImportPlan {
    ops: Vec<BatchOp>,
    imported: u64,
    /// `(line, error message)` per failed line.
    errors: Vec<(usize, String)>,
}

/// Generation and version of a stored document; every write changes them.
fn stored_state(stored: &Option<StoredDocument>) -> Option<(u64, u64)> {
    stored.as_ref().map(|o| (o.generation, o.version))
}

/// Parses one NDJSON line: extracts `_key` (optional), strips `_version`
/// (assigned by the store, not the import), unwraps `_content` for
/// non-object documents (see [`document_to_ndjson_line`]).
pub(crate) fn parse_ndjson_line(line: &str) -> Result<(Option<String>, Value), String> {
    let value: Value = serde_json::from_str(line).map_err(|e| format!("invalid JSON: {e}"))?;
    let Value::Object(mut map) = value else {
        return Err("line is not a JSON object".to_string());
    };
    let key = match map.remove("_key") {
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("_key must be a string".to_string()),
        None => None,
    };
    map.remove("_version");
    let content = if map.len() == 1 && map.contains_key("_content") {
        map.remove("_content").unwrap()
    } else {
        Value::Object(map)
    };
    Ok((key, content))
}

type ParsedNdjson = (Vec<(Option<String>, Value)>, Vec<(String, String)>);

/// Parses a whole NDJSON body into `(documents, per-line parse errors)` —
/// the pure function [`JsonEngine::bulk_load_ndjson`] offloads. Blank lines
/// are skipped.
fn parse_ndjson_body(ndjson: &str) -> ParsedNdjson {
    let mut docs = Vec::new();
    let mut errors = Vec::new();
    for (i, line) in ndjson.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_ndjson_line(line) {
            Ok(pair) => docs.push(pair),
            Err(msg) => errors.push((format!("line {}", i + 1), msg)),
        }
    }
    (docs, errors)
}

/// Merges content with `_key`/`_version` metadata into one JSON object.
/// Non-object content is wrapped under `_content`.
pub fn document_to_value(doc: &Document) -> Value {
    let mut map = match &doc.content {
        Value::Object(m) => m.clone(),
        other => {
            let mut m = Map::new();
            m.insert("_content".to_string(), other.clone());
            m
        }
    };
    map.insert("_key".to_string(), Value::String(doc.key.clone()));
    map.insert("_version".to_string(), Value::from(doc.version));
    Value::Object(map)
}

/// Serializes a document as one NDJSON line with `_key`/`_version` metadata.
pub fn document_to_ndjson_line(doc: &Document) -> String {
    document_to_value(doc).to_string()
}

impl JsonEngine {
    /// Plans the lines of `doc` on top of `stored`, one version per line that
    /// fits; only the content of the last such line gets written and indexed.
    fn plan_import(
        &self,
        dom: &JsonDomain,
        defs: &[IndexDefinition],
        doc: &mut ImportDoc,
        stored: Option<StoredDocument>,
    ) {
        doc.base = stored_state(&stored);
        doc.plan = ImportPlan::default();
        let (generation, mut version) = doc.base.unwrap_or_else(|| (new_generation(), 0));
        let mut last = None;
        for (line, content) in &doc.lines {
            let next = StoredDocument { version: version + 1, generation, content };
            let error = match serde_json::to_vec(&next) {
                Ok(payload) if payload.len() <= self.max_value_size => {
                    version = next.version;
                    doc.plan.imported += 1;
                    last = Some((content, payload));
                    continue;
                }
                Ok(payload) => JsonStoreError::PayloadTooLarge { size: payload.len(), max: self.max_value_size },
                Err(e) => JsonStoreError::SerializationError(e),
            };
            doc.plan.errors.push((*line, error.to_string()));
        }
        let Some((content, payload)) = last else { return };
        let new_keys = Self::index_entry_keys(defs, dom, &doc.key, content);
        let old_keys = stored
            .map(|o| Self::index_entry_keys(defs, dom, &doc.key, &o.content))
            .unwrap_or_default();
        let ops = &mut doc.plan.ops;
        ops.extend(old_keys.difference(&new_keys).cloned().map(|key| BatchOp::Delete { key }));
        ops.push(BatchOp::Put { key: doc_key(&dom.system_prefix, &doc.key), value: payload });
        ops.extend(new_keys.into_iter().map(|key| BatchOp::Put { key, value: Vec::new() }));
    }

    /// Imports documents in one atomic write: an error of the call never
    /// leaves a part of them stored. Per-document errors are recorded and
    /// skipped.
    ///
    /// The documents are read and planned without a lock; the write shards
    /// of all keys are held for [`Self::write_import`] alone, so an import
    /// does not keep single-document writers waiting while it reads.
    pub async fn bulk_load(
        &self,
        domain: &str,
        documents: Vec<(Option<String>, Value)>,
    ) -> Result<BulkLoadResult, JsonStoreError> {
        let start = std::time::Instant::now();
        let dom = self.domains.require_active(domain)?;
        let mut errors = Vec::new();
        let mut failed_lines: Vec<(usize, String, String)> = Vec::new();

        let mut docs: Vec<ImportDoc> = Vec::new();
        let mut positions: HashMap<String, usize> = HashMap::new();
        let mut coop = YieldEvery::new(DOC_LOOP_YIELD_INTERVAL);
        for (line, (maybe_key, content)) in documents.into_iter().enumerate() {
            coop.tick().await;
            let key = maybe_key.unwrap_or_else(generate_uuid_v4);
            if let Err(e) = validate_document_key(&key, self.max_document_key_length) {
                errors.push((key, e.to_string()));
                continue;
            }
            if let Err(e) = reject_reserved_fields(&content).and_then(|()| reject_deep_nesting(&content)) {
                failed_lines.push((line, key, e.to_string()));
                continue;
            }
            let position = *positions.entry(key.clone()).or_insert(docs.len());
            if position == docs.len() {
                docs.push(ImportDoc { key, lines: Vec::new(), base: None, plan: ImportPlan::default() });
            }
            docs[position].lines.push((line, content));
        }

        let defs = self.indexes.get_indexes(&dom.name);
        let mut coop = YieldEvery::new(IMPORT_YIELD_INTERVAL);
        for doc in &mut docs {
            coop.tick().await;
            let stored = self.read_stored(&dom, &doc.key).await?;
            self.plan_import(&dom, &defs, doc, stored);
        }
        #[cfg(test)]
        {
            let hook = self.import_parked.lock().take();
            if let Some(hook) = hook {
                hook.pause().await;
            }
        }
        let imported = self.write_import(domain, docs, defs, &mut failed_lines).await?;

        failed_lines.sort_unstable_by_key(|(line, ..)| *line);
        errors.extend(failed_lines.into_iter().map(|(_, key, message)| (key, message)));
        self.metrics.record_engine_write(EngineKind::Json, start.elapsed().as_micros() as u64);
        Ok(BulkLoadResult { imported, failed: errors.len() as u64, errors })
    }

    /// Writes planned documents as one batch under the write shards of all
    /// their keys, so no other write of them and no purge of the domain comes
    /// in between. Plans a document again if it changed since it was read,
    /// and every document if the index definitions are no longer `defs`.
    /// Adds the failed lines to `failed` and returns the number of imported
    /// ones.
    async fn write_import(
        &self,
        domain: &str,
        mut docs: Vec<ImportDoc>,
        mut defs: Vec<IndexDefinition>,
        failed: &mut Vec<(usize, String, String)>,
    ) -> Result<u64, JsonStoreError> {
        let shards = docs.iter().map(|doc| Self::shard(domain, &doc.key)).collect();
        let _guards = self.lock_shards(shards).await;
        let dom = self.domains.require_active(domain)?;
        let mut coop = YieldEvery::new(IMPORT_YIELD_INTERVAL);
        for doc in &mut docs {
            coop.tick().await;
            let stored = self.read_stored(&dom, &doc.key).await?;
            if stored_state(&stored) != doc.base {
                self.plan_import(&dom, &defs, doc, stored);
            }
        }
        // Index definitions change without the shards until the write is
        // registered, also while this reads.
        #[cfg(test)]
        let mut replans = 0..10;
        let _registration = loop {
            let registration = self.indexes.begin_write(&dom.name);
            if registration.defs == defs {
                break registration;
            }
            defs = registration.defs.clone();
            // Planning again reads every document: an index change does not wait for that.
            drop(registration);
            #[cfg(test)]
            replans.next().expect("the import never settles on its index definitions");
            #[cfg(test)]
            {
                let hook = self.replan_parked.lock().take();
                if let Some(hook) = hook {
                    hook.pause().await;
                }
            }
            for doc in &mut docs {
                coop.tick().await;
                let stored = self.read_stored(&dom, &doc.key).await?;
                self.plan_import(&dom, &defs, doc, stored);
            }
        };

        let mut imported = 0;
        let mut ops: Vec<BatchOp> = Vec::new();
        for ImportDoc { key, plan, .. } in docs {
            imported += plan.imported;
            ops.extend(plan.ops);
            failed.extend(plan.errors.into_iter().map(|(line, message)| (line, key.clone(), message)));
        }
        #[cfg(test)]
        self.write_parked.pause().await;
        self.engine.write_batch(ops).await?;
        Ok(imported)
    }

    /// NDJSON convenience wrapper around [`JsonEngine::bulk_load`]. Unparseable
    /// lines are reported as `("line N", message)` and skipped.
    ///
    /// Line parsing is pure CPU work and runs on the blocking pool, which is
    /// why the body arrives owned.
    pub async fn bulk_load_ndjson(
        &self,
        domain: &str,
        ndjson: String,
    ) -> Result<BulkLoadResult, JsonStoreError> {
        let (docs, parse_errors) = coop::offload(move || parse_ndjson_body(&ndjson)).await;
        let mut result = self.bulk_load(domain, docs).await?;
        result.failed += parse_errors.len() as u64;
        result.errors.extend(parse_errors);
        Ok(result)
    }

    /// Streams all documents of a domain as they are now. The key list is
    /// scanned upfront (the LSM has no public streaming scan); document
    /// values are fetched lazily one at a time, at the same snapshot, which
    /// stays registered until the stream ends or is dropped. Corrupt entries
    /// are skipped. The stream owns an engine Arc, so it can outlive the
    /// caller (HTTP body).
    pub async fn bulk_export(
        self: &Arc<Self>,
        domain: &str,
    ) -> Result<impl Stream<Item = Document> + Send + 'static, JsonStoreError> {
        let start = std::time::Instant::now();
        let dom = self.domains.require_active(domain)?;
        let snapshot = self.engine.settled_snapshot().await;
        let keys = self
            .engine
            .scan_keys_with_snapshot(&doc_scan_prefix(&dom.system_prefix), snapshot.snapshot())
            .await?;
        self.metrics.record_engine_read(EngineKind::Json, start.elapsed().as_micros() as u64);
        let engine = Arc::clone(self);
        Ok(futures::stream::unfold(
            (engine, keys.into_iter(), dom, snapshot),
            move |(engine, mut iter, dom, snapshot)| async move {
                loop {
                    let lsm_key = iter.next()?;
                    let Some((_, document_key)) = parse_doc_key(&lsm_key) else {
                        tracing::warn!("[bulk_export] unparseable doc key {:?}, skipping", lsm_key);
                        continue;
                    };
                    match engine.read_stored_with_snapshot(&dom, &document_key, snapshot.snapshot()).await {
                        Ok(Some(stored)) => {
                            let doc = Document {
                                key: document_key,
                                domain: dom.name.clone(),
                                content: stored.content,
                                version: stored.version,
                                generation: stored.generation,
                            };
                            return Some((doc, (engine, iter, dom, snapshot)));
                        }
                        Ok(None) => continue,
                        Err(e) => {
                            tracing::warn!(
                                "[bulk_export] skipping corrupt document '{document_key}': {e}"
                            );
                            continue;
                        }
                    }
                }
            },
        ))
    }

    /// Lists all live document keys of a domain visible under `snapshot`
    /// (backup export), pairing with
    /// [`JsonEngine::get_document_with_snapshot`] for the per-document read.
    /// Unparseable LSM keys are skipped, like `bulk_export`.
    pub async fn scan_document_keys_with_snapshot(
        &self,
        domain: &str,
        snapshot: &Snapshot,
    ) -> Result<Vec<String>, JsonStoreError> {
        let dom = self.domains.require_active(domain)?;
        let keys = self
            .engine
            .scan_keys_with_snapshot(&doc_scan_prefix(&dom.system_prefix), snapshot)
            .await?;
        let mut coop = YieldEvery::new(DOC_LOOP_YIELD_INTERVAL);
        let mut document_keys = Vec::with_capacity(keys.len());
        for lsm_key in &keys {
            coop.tick().await;
            if let Some((_, document_key)) = parse_doc_key(lsm_key) {
                document_keys.push(document_key);
            }
        }
        Ok(document_keys)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{IndexFieldType, JsonEngine};
    use super::*;
    use crate::config::JsonStoreConfig;
    use crate::control::resources::WriteBlocked;
    use crate::engines::lsm::engine::TestHook;
    use futures::StreamExt;
    use serde_json::json;
    use std::sync::Arc;

    async fn make_engine() -> (Arc<JsonEngine>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let config = JsonStoreConfig {
            wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
            vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.path().join("json_sstables").to_string_lossy().into_owned(),
            ..JsonStoreConfig::default()
        };
        let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
        let engine = JsonEngine::bootstrap(&config, metrics).await.unwrap();
        (engine, dir)
    }

    // A 10 000-line NDJSON import hands the
    // thread back while it reads the stored documents — parsing runs off the engine thread
    // entirely — so a `get_document` on another domain answers first.
    #[test]
    fn test_bulk_load_ndjson_interleaves_with_get_document() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("other").await.unwrap();
            json.put_document("other", "small", json!({"n": 1})).await.unwrap();
            let ndjson: String =
                (0..10_000).map(|i| format!("{{\"_key\": \"d{i:05}\", \"n\": {i}}}\n")).collect();

            let importer = Arc::clone(&json);
            let reader = Arc::clone(&json);
            let order = crate::core::coop::completion_order(
                async move {
                    let result = importer.bulk_load_ndjson("default", ndjson).await.unwrap();
                    assert_eq!(result.imported, 10_000);
                    assert_eq!(result.failed, 0);
                },
                async move {
                    assert!(reader.get_document("other", "small").await.unwrap().is_some());
                },
            )
            .await;
            assert_eq!(order, ["small", "long"]);
        })
    }

    // 1. Bulk load → every doc retrievable.
    #[test]
    fn test_bulk_load_basic() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let docs = (0..5)
                .map(|i| (Some(format!("d{i}")), json!({"n": i})))
                .collect();
            let result = json.bulk_load("default", docs).await.unwrap();
            assert_eq!(result.imported, 5);
            assert_eq!(result.failed, 0);
            for i in 0..5 {
                let doc = json.get_document("default", &format!("d{i}")).await.unwrap().unwrap();
                assert_eq!(doc.content, json!({"n": i}));
            }
        })
    }

    // 2. Bulk load maintains index entries.
    #[test]
    fn test_bulk_load_with_index() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let docs = vec![
                (Some("a".to_string()), json!({"city": "Essen"})),
                (Some("b".to_string()), json!({"city": "Essen"})),
                (Some("c".to_string()), json!({"city": "Berlin"})),
            ];
            json.bulk_load("default", docs).await.unwrap();
            let query = super::super::SearchQuery {
                filters: std::collections::HashMap::from([(
                    "city".to_string(),
                    super::super::FilterCondition::Eq(json!("Essen")),
                )]),
                ..Default::default()
            };
            let found = json.search_documents("default", query).await.unwrap();
            assert_eq!(found.total, 2);
        })
    }

    // 2b. Bulk load writes the entry of a long value; an update and a delete
    //     find it.
    #[test]
    fn json_index_entry_is_written_by_bulk_load_for_a_long_value() {
        crate::core::engine_runtime::block_on(async {
            use super::super::index::{encode_index_value, index_field_prefix, index_key};
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let prefix = json.get_domain("default").unwrap().system_prefix;
            let field_prefix = index_field_prefix(&prefix, "city");
            let entry = |value: &Value| {
                index_key(&prefix, "city", &encode_index_value(value, IndexFieldType::String).unwrap(), "a")
            };
            let (first, second) = (json!("a".repeat(300)), json!("b".repeat(300)));

            let docs = vec![(Some("a".to_string()), json!({"city": first}))];
            assert_eq!(json.bulk_load("default", docs).await.unwrap().imported, 1);
            assert_eq!(json.engine().scan_keys(&field_prefix).await.unwrap(), [entry(&first)]);
            json.put_document("default", "a", json!({"city": second})).await.unwrap();
            assert_eq!(json.engine().scan_keys(&field_prefix).await.unwrap(), [entry(&second)]);
            json.delete_document("default", "a").await.unwrap();
            assert!(json.engine().scan_keys(&field_prefix).await.unwrap().is_empty());
        })
    }

    // 3. A bad document is skipped, the rest is imported.
    #[test]
    fn test_bulk_load_continues_on_error() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let docs = vec![
                (Some("ok-1".to_string()), json!({"n": 1})),
                (Some("bad:key".to_string()), json!({"n": 2})),
                (Some("ok-2".to_string()), json!({"n": 3})),
            ];
            let result = json.bulk_load("default", docs).await.unwrap();
            assert_eq!(result.imported, 2);
            assert_eq!(result.failed, 1);
            assert_eq!(result.errors.len(), 1);
            assert_eq!(result.errors[0].0, "bad:key");
            assert!(json.get_document("default", "ok-2").await.unwrap().is_some());
        })
    }

    // 4. Existing keys are updated with incremented versions — also when the
    //    same key repeats within one bulk call.
    #[test]
    fn test_bulk_load_updates_versions() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.put_document("default", "k", json!({"v": "pre"})).await.unwrap();
            let docs = vec![
                (Some("k".to_string()), json!({"v": "first"})),
                (Some("k".to_string()), json!({"v": "second"})),
            ];
            let result = json.bulk_load("default", docs).await.unwrap();
            assert_eq!(result.imported, 2);
            let doc = json.get_document("default", "k").await.unwrap().unwrap();
            assert_eq!(doc.version, 3);
            assert_eq!(doc.content, json!({"v": "second"}));
        })
    }

    // 5./6. Export streams all documents; empty domain → empty stream.
    #[test]
    fn test_bulk_export() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            for i in 0..4 {
                json.put_document("default", &format!("e{i}"), json!({"n": i})).await.unwrap();
            }
            let stream = json.bulk_export("default").await.unwrap();
            let docs: Vec<Document> = stream.collect().await;
            assert_eq!(docs.len(), 4);

            json.create_domain("empty").await.unwrap();
            let stream = json.bulk_export("empty").await.unwrap();
            let docs: Vec<Document> = stream.collect().await;
            assert!(docs.is_empty());
        })
    }

    /// Reads `stream` to its end: key, `n` and version of each document.
    async fn states(stream: impl Stream<Item = Document>) -> Vec<(String, i64, u64)> {
        stream.map(|d| (d.key, d.content["n"].as_i64().unwrap(), d.version)).collect().await
    }

    fn state(key: &str, n: i64, version: u64) -> (String, i64, u64) {
        (key.to_string(), n, version)
    }

    // Writes after the start of an export do not show in its stream; the next
    // export shows them.
    #[test]
    fn json_export_snapshot_streams_the_state_at_its_start() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            for key in ["d1", "d2", "d3"] {
                json.put_document("default", key, json!({"n": 1})).await.unwrap();
            }
            let stream = json.bulk_export("default").await.unwrap();
            json.put_document("default", "d3", json!({"n": 2})).await.unwrap();
            assert!(json.delete_document("default", "d2").await.unwrap());
            json.put_document("default", "d4", json!({"n": 1})).await.unwrap();
            assert_eq!(states(stream).await, [state("d1", 1, 1), state("d2", 1, 1), state("d3", 1, 1)]);

            let stream = json.bulk_export("default").await.unwrap();
            assert_eq!(states(stream).await, [state("d1", 1, 1), state("d3", 2, 2), state("d4", 1, 1)]);
        })
    }

    // An export holds its snapshot until its stream was read to the end or
    // dropped.
    #[test]
    fn json_export_snapshot_is_released_when_the_stream_ends_or_is_dropped() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            for key in ["d1", "d2"] {
                json.put_document("default", key, json!({"n": 1})).await.unwrap();
            }
            let registered = || json.engine().snapshot_registry().active_count();
            for to_the_end in [true, false] {
                let mut stream = Box::pin(json.bulk_export("default").await.unwrap());
                assert_eq!(registered(), 1);
                assert_eq!(stream.next().await.unwrap().key, "d1");
                assert_eq!(registered(), 1, "the stream is still open");
                if to_the_end {
                    assert_eq!(stream.next().await.unwrap().key, "d2");
                    assert!(stream.next().await.is_none());
                    assert_eq!(registered(), 0, "the stream was read to its end");
                }
                drop(stream);
                assert_eq!(registered(), 0);
            }
        })
    }

    // An export waits for the writes in flight when it starts and hides the
    // later ones, which do not wait for it.
    #[test]
    fn json_export_snapshot_waits_for_earlier_writes_and_hides_later_ones() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.put_document("default", "d1", json!({"n": 1})).await.unwrap();
            let in_flight = json.engine().write_stamp_for_test().await;
            let export = compio::runtime::spawn({
                let json = Arc::clone(&json);
                async move { states(json.bulk_export("default").await.unwrap()).await }
            });
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            assert!(!export.is_finished(), "the export must wait for the write in flight");
            // Upper bound against hanging only.
            let put = json.put_document("default", "d9", json!({"n": 9}));
            compio::time::timeout(std::time::Duration::from_secs(10), put)
                .await
                .expect("a write waits for the waiting export")
                .unwrap();
            drop(in_flight);
            assert_eq!(export.await.unwrap(), [state("d1", 1, 1)]);
        })
    }

    // A document created/updated after the snapshot must not appear via the
    // pinned scan/read pair, while the live (unpinned) read sees the update.
    #[test]
    fn test_export_with_snapshot_hides_later_writes() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.put_document("default", "d1", json!({"n": 1})).await.unwrap();
            let snap = json.engine().snapshot().await;

            json.put_document("default", "d1", json!({"n": 2})).await.unwrap(); // update after snapshot
            json.put_document("default", "d2", json!({"n": 99})).await.unwrap(); // new doc after snapshot

            let keys = json
                .scan_document_keys_with_snapshot("default", snap.snapshot())
                .await
                .unwrap();
            assert_eq!(keys, vec!["d1".to_string()], "d2 was created after the snapshot");

            let doc = json
                .get_document_with_snapshot("default", "d1", snap.snapshot())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(doc.content, json!({"n": 1}), "must see the pre-snapshot version");
            assert_eq!(doc.version, 1);

            let live = json.get_document("default", "d1").await.unwrap().unwrap();
            assert_eq!(live.content, json!({"n": 2}), "live state must show the update");
        })
    }

    // A document deleted after the snapshot must still be readable/listed
    // through the pinned snapshot, even though the live view has moved on.
    #[test]
    fn test_export_with_snapshot_sees_doc_deleted_after_snapshot() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.put_document("default", "gone", json!({"n": 1})).await.unwrap();
            let snap = json.engine().snapshot().await;
            json.delete_document("default", "gone").await.unwrap();

            let keys = json
                .scan_document_keys_with_snapshot("default", snap.snapshot())
                .await
                .unwrap();
            assert_eq!(keys, vec!["gone".to_string()]);
            let doc = json
                .get_document_with_snapshot("default", "gone", snap.snapshot())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(doc.content, json!({"n": 1}));

            assert!(json.get_document("default", "gone").await.unwrap().is_none(), "live state must show it deleted");
        })
    }

    // 7. NDJSON parsing: _key extraction, missing _key → generated UUID.
    #[test]
    fn test_ndjson_parsing_and_generated_keys() {
        crate::core::engine_runtime::block_on(async {
            let (parsed_key, content) =
                parse_ndjson_line(r#"{"_key": "doc1", "city": "Essen"}"#).unwrap();
            assert_eq!(parsed_key, Some("doc1".to_string()));
            assert_eq!(content, json!({"city": "Essen"}));
            let (no_key, _) = parse_ndjson_line(r#"{"city": "Essen"}"#).unwrap();
            assert_eq!(no_key, None);
            assert!(parse_ndjson_line("not json").is_err());
            assert!(parse_ndjson_line(r#"[1, 2]"#).is_err());

            let (json, _dir) = make_engine().await;
            json.bulk_load_ndjson("default", "{\"city\": \"Lyon\"}\n".to_string()).await.unwrap();
            let stream = json.bulk_export("default").await.unwrap();
            let docs: Vec<Document> = stream.collect().await;
            assert_eq!(docs.len(), 1);
            assert_eq!(docs[0].key.len(), 36, "generated key must be a UUID");
        })
    }

    // 8. Roundtrip: NDJSON load → export → identical content, including an
    //    underscore-prefixed user field that is not a reserved name (_foo)
    //    and a non-object document (every acceptable document survives
    //    export → re-import unchanged).
    #[test]
    fn test_ndjson_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let ndjson = concat!(
                "{\"_key\": \"r1\", \"city\": \"Essen\", \"n\": 1}\n",
                "{\"_key\": \"r2\", \"city\": \"Berlin\", \"n\": 2}\n",
                "{\"_key\": \"r3\", \"_foo\": \"bar\"}\n",
                "{\"_key\": \"r4\", \"_content\": 99}\n",
            );
            let result = json.bulk_load_ndjson("default", ndjson.to_string()).await.unwrap();
            assert_eq!(result.imported, 4);
            assert_eq!(result.failed, 0);

            let stream = json.bulk_export("default").await.unwrap();
            let lines: Vec<String> = stream.map(|d| document_to_ndjson_line(&d)).collect().await;
            assert_eq!(lines.len(), 4);
            let reparsed: Vec<(Option<String>, Value)> =
                lines.iter().map(|l| parse_ndjson_line(l).unwrap()).collect();
            assert!(reparsed.contains(&(Some("r1".to_string()), json!({"city": "Essen", "n": 1}))));
            assert!(reparsed.contains(&(Some("r2".to_string()), json!({"city": "Berlin", "n": 2}))));
            assert!(reparsed.contains(&(Some("r3".to_string()), json!({"_foo": "bar"}))));
            assert!(reparsed.contains(&(Some("r4".to_string()), json!(99))));
        })
    }

    // 8b. A leftover reserved field after meta-extraction is rejected as a
    //     per-line import error; other lines still import. Line 1: after
    //     `_key` extraction the map is
    //     {"_content":1,"x":2} -- length 2, so the `_content`-unwrap rule
    //     (map.len() == 1) does not fire and `_content` survives as a
    //     leftover user field.
    #[test]
    fn test_bulk_load_rejects_leftover_reserved_field() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let ndjson = concat!(
                "{\"_key\":\"a\",\"_content\":1,\"x\":2}\n",
                "{\"_key\":\"b\",\"city\":\"Lyon\"}\n",
            );
            let result = json.bulk_load_ndjson("default", ndjson.to_string()).await.unwrap();
            assert_eq!(result.imported, 1);
            assert_eq!(result.failed, 1);
            assert_eq!(result.errors.len(), 1);
            assert_eq!(result.errors[0].0, "a", "error must name the key");
            assert!(
                result.errors[0].1.contains("field '_content'"),
                "error must name the field: {}",
                result.errors[0].1
            );
            assert!(json.get_document("default", "b").await.unwrap().is_some());
            assert!(json.get_document("default", "a").await.unwrap().is_none());
        })
    }

    // 9. A key longer than json.lsm.max_key_length minus the internal prefix
    //    is skipped (failed+errors), the import continues.
    #[test]
    fn test_bulk_load_skips_overlong_key() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let long_key = "k".repeat(250); // > json.lsm.max_key_length (256) - 21 prefix bytes
            let docs = vec![
                (Some("ok-1".to_string()), json!({"n": 1})),
                (Some(long_key.clone()), json!({"n": 2})),
                (Some("ok-2".to_string()), json!({"n": 3})),
            ];
            let result = json.bulk_load("default", docs).await.unwrap();
            assert_eq!(result.imported, 2);
            assert_eq!(result.failed, 1);
            assert_eq!(result.errors.len(), 1);
            assert_eq!(result.errors[0].0, long_key);
            assert!(json.get_document("default", "ok-2").await.unwrap().is_some());
        })
    }

    // 10. bulk_load's read→write cycle is serialized against put_document:
    //     regardless of ordering, the version chain has no duplicates and
    //     exactly one index entry (matching the final content) survives.
    #[test]
    fn test_bulk_load_serialized_with_put() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "k", json!({"city": "Essen"})).await.unwrap();

            let bulk = {
                let json = Arc::clone(&json);
                compio::runtime::spawn(async move {
                    json.bulk_load("default", vec![(Some("k".to_string()), json!({"city": "Bochum"}))])
                        .await
                })
            };
            let put = {
                let json = Arc::clone(&json);
                compio::runtime::spawn(
                    async move { json.put_document("default", "k", json!({"city": "Berlin"})).await },
                )
            };
            bulk.await.unwrap().unwrap();
            put.await.unwrap().unwrap();

            let doc = json.get_document("default", "k").await.unwrap().unwrap();
            assert_eq!(doc.version, 3, "both writers must see each other's version");
            let city = doc.content["city"].as_str().unwrap();
            let prefix = json.get_domain("default").unwrap().system_prefix;
            let field_prefix = super::super::index::index_field_prefix(&prefix, "city");
            let entries = json.engine().scan_keys(&field_prefix).await.unwrap();
            assert_eq!(
                entries,
                vec![super::super::index::index_key(&prefix, "city", city.as_bytes(), "k")],
                "exactly one index entry, matching the final content"
            );
        })
    }

    // 11. Deadlock probe: two concurrent imports over the same
    //     keys in opposite order finish — the ascending shard acquisition is
    //     the proof object; a naive per-key order would deadlock here.
    #[test]
    fn test_concurrent_bulk_loads_with_opposite_key_order() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let keys: Vec<String> = (0..8).map(|i| format!("k{i}")).collect();
            let forward: Vec<_> = keys.iter().map(|k| (Some(k.clone()), json!({"v": "f"}))).collect();
            let backward: Vec<_> =
                keys.iter().rev().map(|k| (Some(k.clone()), json!({"v": "b"}))).collect();

            let a = compio::runtime::spawn({
                let json = Arc::clone(&json);
                async move { json.bulk_load("default", forward).await }
            });
            let b = compio::runtime::spawn({
                let json = Arc::clone(&json);
                async move { json.bulk_load("default", backward).await }
            });
            let bound = std::time::Duration::from_secs(10);
            compio::time::timeout(bound, a).await.expect("bulk A deadlocked").unwrap().unwrap();
            compio::time::timeout(bound, b).await.expect("bulk B deadlocked").unwrap().unwrap();

            for key in &keys {
                let doc = json.get_document("default", key).await.unwrap().unwrap();
                assert_eq!(doc.version, 2, "both imports must see each other's version");
            }
        })
    }

    // Test 6: bulk_load with N documents increments json.write_ops by
    // exactly 1, not N, with exactly one latency sample -- proof of the
    // "one call = one op" rule.
    #[test]
    fn test_bulk_load_counts_as_one_write_op() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let docs = (0..7)
                .map(|i| (Some(format!("d{i}")), json!({"n": i})))
                .collect();
            let result = json.bulk_load("default", docs).await.unwrap();
            assert_eq!(result.imported, 7);

            // aggregate_engine only sums fully ticked buckets.
            json.metrics.tick_all();
            let m = json.metrics.engine_metrics();
            assert_eq!(
                m[EngineKind::Json as usize].write_ops, 1,
                "one call, one op -- not one per document"
            );
        })
    }

    type Docs = Vec<(Option<String>, Value)>;
    type Import = compio::runtime::JoinHandle<Result<BulkLoadResult, JsonStoreError>>;

    /// `n` documents under the keys `d000`, `d001`, ...
    fn numbered(n: usize) -> Docs {
        (0..n).map(|i| (Some(format!("d{i:03}")), json!({"n": i}))).collect()
    }

    fn start_import(json: &Arc<JsonEngine>, domain: &'static str, docs: Docs) -> Import {
        let json = Arc::clone(json);
        compio::runtime::spawn(async move { json.bulk_load(domain, docs).await })
    }

    /// Puts a new hook into `slot`.
    fn arm(slot: &parking_lot::Mutex<Option<Arc<TestHook>>>) -> Arc<TestHook> {
        let hook = Arc::new(TestHook::default());
        *slot.lock() = Some(Arc::clone(&hook));
        hook
    }

    /// Starts an import and returns once it is parked between its reads and
    /// its write.
    async fn park_import(json: &Arc<JsonEngine>, domain: &'static str, docs: Docs) -> (Arc<TestHook>, Import) {
        let hook = arm(&json.import_parked);
        let mut import = start_import(json, domain, docs);
        hook.reached_by(&mut import).await;
        (hook, import)
    }

    /// The keys of the documents in `default` whose `city` is `value`.
    async fn keys_in_city(json: &JsonEngine, value: &str) -> Vec<String> {
        let query = super::super::SearchQuery {
            filters: std::collections::HashMap::from([(
                "city".to_string(),
                super::super::FilterCondition::Eq(json!(value)),
            )]),
            limit: 1000,
            ..Default::default()
        };
        let found = json.search_documents("default", query).await.unwrap();
        found.documents.into_iter().map(|d| d.key).collect()
    }

    // A reader running between the yields of an import sees none of its
    // documents or all of them.
    #[test]
    fn import_atomic_json_readers_see_none_or_all_documents() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let import = start_import(&json, "default", numbered(1000));
            let (mut counts, mut polls) = (Vec::new(), 0);
            while !import.is_finished() {
                counts.push(json.count_documents("default").await.unwrap());
                counts.dedup();
                polls += 1;
                tokio::task::yield_now().await;
            }
            assert_eq!(import.await.unwrap().unwrap().imported, 1000);
            assert!(polls > 5, "the import yields");
            assert!(counts.iter().all(|count| [0, 1000].contains(count)), "{counts:?}");
            assert_eq!(json.count_documents("default").await.unwrap(), 1000);
        })
    }

    // An unreadable stored document under one of the keys fails the import;
    // no other document is stored.
    #[test]
    fn import_atomic_json_unreadable_document_stores_nothing() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let prefix = json.get_domain("default").unwrap().system_prefix;
            let unreadable = doc_key(&prefix, "d149");
            json.engine().put(&unreadable, b"not a document").await.unwrap();

            let err = json.bulk_load("default", numbered(300)).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::SerializationError(_)), "got: {err}");
            assert_eq!(json.engine().scan_keys(&doc_scan_prefix(&prefix)).await.unwrap(), [unreadable]);
        })
    }

    // Writes refused at the write step: nothing is stored, and the same
    // import then creates every document.
    #[test]
    fn import_atomic_json_refused_write_stores_nothing() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let (hook, import) = park_import(&json, "default", numbered(300)).await;
            json.engine().resources().block_for_test(false, false);
            hook.release.notify_one();
            match import.await.unwrap() {
                Err(JsonStoreError::StorageError(e)) => assert!(WriteBlocked::in_chain(&e).is_some(), "got: {e}"),
                other => panic!("the write must be refused, got: {other:?}"),
            }
            assert_eq!(json.count_documents("default").await.unwrap(), 0);

            json.engine().resources().unblock_for_test();
            assert_eq!(json.bulk_load("default", numbered(300)).await.unwrap().imported, 300);
            assert_eq!(json.get_document("default", "d000").await.unwrap().unwrap().version, 1);
        })
    }

    // A key repeated in one import counts and versions every line, but only
    // the last content is ever visible or indexed.
    #[test]
    fn import_atomic_json_repeated_key_shows_its_last_line_only() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "k", json!({"city": "Lyon"})).await.unwrap();
            let mut docs = numbered(300);
            docs[0] = (Some("k".to_string()), json!({"city": "Nantes"}));
            docs[249] = (Some("k".to_string()), json!({"city": "Lille"}));

            let import = start_import(&json, "default", docs);
            let (mut versions, mut polls) = (Vec::new(), 0);
            while !import.is_finished() {
                versions.push(json.get_document("default", "k").await.unwrap().unwrap().version);
                versions.dedup();
                polls += 1;
                tokio::task::yield_now().await;
            }
            let result = import.await.unwrap().unwrap();
            assert_eq!((result.imported, result.failed), (300, 0));
            assert!(polls > 2, "the import yields");
            assert!(versions.iter().all(|version| [1, 3].contains(version)), "{versions:?}");

            let doc = json.get_document("default", "k").await.unwrap().unwrap();
            assert_eq!((doc.version, doc.content), (3, json!({"city": "Lille"})));
            assert_eq!(keys_in_city(&json, "Lille").await, ["k"]);
            assert!(keys_in_city(&json, "Nantes").await.is_empty());
            assert!(keys_in_city(&json, "Lyon").await.is_empty());
        })
    }

    // A document written between the reads and the write of an import counts
    // as its predecessor: version and index entries follow from it.
    #[test]
    fn import_atomic_json_builds_on_a_document_written_meanwhile() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            let docs = (0..300).map(|i| (Some(format!("d{i:03}")), json!({"city": "Lille"}))).collect();
            let (hook, import) = park_import(&json, "default", docs).await;
            let written = json.put_document("default", "d000", json!({"city": "Nantes"})).await.unwrap();
            hook.release.notify_one();
            assert_eq!(import.await.unwrap().unwrap().imported, 300);

            let doc = json.get_document("default", "d000").await.unwrap().unwrap();
            assert_eq!((doc.version, doc.generation), (2, written.generation));
            assert_eq!(doc.content, json!({"city": "Lille"}));
            assert!(keys_in_city(&json, "Nantes").await.is_empty());
            assert_eq!(keys_in_city(&json, "Lille").await.len(), 300);
        })
    }

    // A domain deleted between the reads and the write of an import gets
    // none of its documents.
    #[test]
    fn import_atomic_json_into_a_deleted_domain_stores_nothing() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("doomed").await.unwrap();
            let prefix = json.get_domain("doomed").unwrap().system_prefix;
            let (hook, import) = park_import(&json, "doomed", numbered(300)).await;
            json.delete_domain("doomed").await.unwrap();
            hook.release.notify_one();
            let err = import.await.unwrap().unwrap_err();
            assert!(matches!(err, JsonStoreError::DomainDeleting(_)), "got: {err}");

            let purger = super::super::JsonDomainPurger::new(Arc::clone(&json), 100);
            purger.purge_tick().await.unwrap();
            assert!(json.get_domain_any("doomed").is_none(), "there was nothing to purge");
            assert!(json.engine().scan_keys(&doc_scan_prefix(&prefix)).await.unwrap().is_empty());
        })
    }

    // An index created between the reads and the write of an import covers
    // every document of it, also one created while the import plans its
    // documents again for the first; it does so once per change.
    #[test]
    fn import_atomic_json_fills_an_index_created_meanwhile() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let docs = (0..300).map(|i| (Some(format!("d{i:03}")), json!({"city": "Lille", "n": i}))).collect();
            let (hook, mut import) = park_import(&json, "default", docs).await;
            json.create_index("default", "city", IndexFieldType::String).await.unwrap();
            json.put_document("default", "d007", json!({"city": "Nantes"})).await.unwrap();
            let first = arm(&json.replan_parked);
            hook.release.notify_one();
            first.reached_by(&mut import).await;
            json.create_index("default", "n", IndexFieldType::Number).await.unwrap();
            let second = arm(&json.replan_parked);
            first.release.notify_one();
            second.reached_by(&mut import).await;
            let third = arm(&json.replan_parked);
            second.release.notify_one();
            tokio::select! {
                _ = third.reached.notified() => panic!("planned again without a change"),
                result = import => assert_eq!(result.unwrap().unwrap().imported, 300),
            }

            assert_eq!(keys_in_city(&json, "Lille").await.len(), 300);
            assert!(keys_in_city(&json, "Nantes").await.is_empty());
            let prefix = json.get_domain("default").unwrap().system_prefix;
            let numbers = super::super::index::index_field_prefix(&prefix, "n");
            assert_eq!(json.engine().scan_keys(&numbers).await.unwrap().len(), 300);
        })
    }

    // The size limit holds for the document as written: with the stored
    // version at 7 the second line just fits as version 9; at 8 it no longer
    // does, fails, and the valid line before it stays.
    #[test]
    fn import_atomic_json_checks_the_size_of_the_written_document() {
        crate::core::engine_runtime::block_on(async {
            let long = json!("x".repeat(100));
            for (stored, imported, content) in [(7, 2, long.clone()), (8, 1, json!("short"))] {
                let (mut json, _dir) = make_engine().await;
                let generation = json.put_document("default", "k", json!("v1")).await.unwrap().generation;
                let fits = StoredDocument { version: 9, generation, content: &long };
                let limit = serde_json::to_vec(&fits).unwrap().len();
                Arc::get_mut(&mut json).unwrap().max_value_size = limit;

                let docs = vec![(Some("k".to_string()), json!("short")), (Some("k".to_string()), long.clone())];
                let (hook, import) = park_import(&json, "default", docs).await;
                for version in 2..=stored {
                    assert_eq!(json.put_document("default", "k", json!("between")).await.unwrap().version, version);
                }
                hook.release.notify_one();
                let result = import.await.unwrap().unwrap();
                assert_eq!((result.imported, result.failed), (imported, 2 - imported));
                if imported == 1 {
                    let message = format!("payload of {} bytes exceeds maximum of {limit} bytes", limit + 1);
                    assert_eq!(result.errors, [("k".to_string(), message)]);
                }
                let doc = json.get_document("default", "k").await.unwrap().unwrap();
                assert_eq!((doc.version, doc.content), (9, content));
            }
        })
    }

    // Failed lines are listed in input order, invalid keys first; a failed
    // line of a repeated key takes no version.
    #[test]
    fn test_bulk_load_error_order() {
        crate::core::engine_runtime::block_on(async {
            let (mut json, _dir) = make_engine().await;
            Arc::get_mut(&mut json).unwrap().max_value_size = 200;
            let large = json!("x".repeat(200));
            let line = |key: &str, content: Value| (Some(key.to_string()), content);
            let docs = vec![
                line("k", large.clone()),
                line("r", json!({"_key": 1})),
                line("bad:key", json!(1)),
                line("m", large.clone()),
                line("k", json!("fits")),
                line("k", large),
            ];
            let result = json.bulk_load("default", docs).await.unwrap();
            assert_eq!((result.imported, result.failed), (1, 5));
            let keys: Vec<&str> = result.errors.iter().map(|(key, _)| key.as_str()).collect();
            assert_eq!(keys, ["bad:key", "k", "r", "m", "k"]);
            let doc = json.get_document("default", "k").await.unwrap().unwrap();
            assert_eq!((doc.version, doc.content), (1, json!("fits")));
            assert_eq!(json.count_documents("default").await.unwrap(), 1);
        })
    }
}
