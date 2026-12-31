//! Search & query engine for the JSON store.
//!
//! Filters run exclusively over index entries (no full table scans): an
//! `Eq` filter is a prefix scan on `IDX:{prefix}:{field}:{value}:`, range
//! filters scan the field's entries and compare encoded bytes — the sortable
//! index value encoding makes byte order equal value order. A long string is
//! shortened in its entry; a range filter reads its document where the
//! stored part does not decide.

use super::document::{doc_scan_prefix, parse_doc_key, Document};
use super::domain::JsonDomain;
use super::error::JsonStoreError;
use super::index::{
    self, encode_index_value, extract_field, index_field_prefix, index_scan_prefix, shortened_value_head,
    sortable_value, IndexDefinition,
};
use super::JsonEngine;
use crate::core::coop::YieldEvery;
use crate::engines::lsm::reader::Snapshot;
use crate::metrics::EngineKind;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};

pub const DEFAULT_LIMIT: u32 = 50;
pub const MAX_LIMIT: u32 = 1000;

/// Documents read between two yields.
const DOC_YIELD_INTERVAL: u32 = 256;

/// Keys post-processed between two yields.
const KEY_YIELD_INTERVAL: u32 = 4096;

#[derive(Debug, Clone)]
pub enum FilterCondition {
    Eq(Value),
    Gt(Value),
    Gte(Value),
    Lt(Value),
    Lte(Value),
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
    /// Field name → condition; multiple filters are AND-combined.
    pub filters: HashMap<String, FilterCondition>,
    pub limit: u32,
    pub offset: u32,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            filters: HashMap::new(),
            limit: DEFAULT_LIMIT,
            offset: 0,
        }
    }
}

#[derive(Debug)]
pub struct SearchResult {
    pub documents: Vec<Document>,
    /// Total matches before offset/limit (for pagination).
    pub total: u64,
    pub offset: u32,
    pub limit: u32,
}

#[derive(Debug, Clone)]
pub struct ListOptions {
    pub limit: u32,
    pub offset: u32,
    /// `true` returns only keys — no value loads, no deserialization.
    pub keys_only: bool,
}

impl Default for ListOptions {
    fn default() -> Self {
        Self { limit: DEFAULT_LIMIT, offset: 0, keys_only: false }
    }
}

#[derive(Debug)]
pub struct DocumentListResult {
    /// Loaded documents (empty when `keys_only`).
    pub documents: Vec<Document>,
    /// Document keys of the page (always filled).
    pub keys: Vec<String>,
    /// Total documents in the domain.
    pub total: u64,
    pub offset: u32,
    pub limit: u32,
}

impl JsonEngine {
    /// Executes an indexed search. Every filtered field must have an active
    /// index definition — there is no full-table-scan fallback.
    pub async fn search_documents(
        &self,
        domain: &str,
        query: SearchQuery,
    ) -> Result<SearchResult, JsonStoreError> {
        let start = std::time::Instant::now();
        let dom = self.domains.require_active(domain)?;
        if query.filters.is_empty() {
            return Err(JsonStoreError::InvalidFilter(
                "at least one filter is required".to_string(),
            ));
        }
        let limit = query.limit.min(MAX_LIMIT);
        // Every index scan and document read of this search runs against one
        // snapshot: hits, their content and `total` share one state, and
        // writes after it stay invisible to this search.
        #[cfg(test)]
        self.search_before_snapshot.pause().await;
        let snapshot_guard = self.engine.snapshot().await;
        #[cfg(test)]
        self.search_after_snapshot.pause().await;
        let snapshot = snapshot_guard.snapshot();

        // A create stores the definition after it removed the entries of an
        // earlier index, a delete removes it before the entries: a definition
        // in the snapshot fits the entries there.
        let mut filters = Vec::with_capacity(query.filters.len());
        for (field, condition) in &query.filters {
            let def = self.indexes.definition_at(&dom.name, field, snapshot).await?.ok_or_else(|| {
                JsonStoreError::IndexNotFound {
                    domain: dom.name.clone(),
                    field: field.clone(),
                }
            })?;
            filters.push((def, condition));
        }

        // Intersect per-filter matches; BTreeSet keeps pagination deterministic.
        let mut matched: Option<BTreeSet<String>> = None;
        for (def, condition) in &filters {
            let keys = self.eval_filter(&dom, def, condition, snapshot).await?;
            matched = Some(match matched {
                None => keys,
                Some(previous) => previous.intersection(&keys).cloned().collect(),
            });
            if matched.as_ref().is_some_and(|m| m.is_empty()) {
                break;
            }
        }
        let matched = matched.unwrap_or_default();
        let total = matched.len() as u64;
        #[cfg(test)]
        {
            let hook = self.search_parked.lock().take();
            if let Some(hook) = hook {
                hook.pause().await;
            }
        }

        // Only the requested page is actually fetched.
        let mut documents = Vec::new();
        let mut coop = YieldEvery::new(DOC_YIELD_INTERVAL);
        for key in matched.iter().skip(query.offset as usize).take(limit as usize) {
            coop.tick().await;
            if let Some(stored) = self.read_stored_with_snapshot(&dom, key, snapshot).await? {
                documents.push(Document {
                    key: key.clone(),
                    domain: dom.name.clone(),
                    content: stored.content,
                    version: stored.version,
                    generation: stored.generation,
                });
            }
        }
        let result = SearchResult {
            documents,
            total,
            offset: query.offset,
            limit,
        };
        self.metrics.record_engine_read(EngineKind::Json, start.elapsed().as_micros() as u64);
        Ok(result)
    }

    /// Lists documents of a domain without filters or index requirements,
    /// in natural LSM key order. Keys, documents and `total` are of one state.
    pub async fn list_documents(
        &self,
        domain: &str,
        options: ListOptions,
    ) -> Result<DocumentListResult, JsonStoreError> {
        let start = std::time::Instant::now();
        let dom = self.domains.require_active(domain)?;
        let snapshot_guard = self.engine.settled_snapshot().await;
        let snapshot = snapshot_guard.snapshot();
        let limit = options.limit.min(MAX_LIMIT);
        let lsm_keys = self
            .engine
            .scan_keys_with_snapshot(&doc_scan_prefix(&dom.system_prefix), snapshot)
            .await?;
        let mut coop = YieldEvery::new(KEY_YIELD_INTERVAL);
        let mut all_keys: Vec<String> = Vec::with_capacity(lsm_keys.len());
        for lsm_key in &lsm_keys {
            coop.tick().await;
            if let Some((_, doc_key)) = parse_doc_key(lsm_key) {
                all_keys.push(doc_key);
            }
        }
        let total = all_keys.len() as u64;
        let keys: Vec<String> = all_keys
            .into_iter()
            .skip(options.offset as usize)
            .take(limit as usize)
            .collect();
        #[cfg(test)]
        {
            let hook = self.list_parked.lock().take();
            if let Some(hook) = hook {
                hook.pause().await;
            }
        }
        let mut documents = Vec::new();
        if !options.keys_only {
            let mut coop = YieldEvery::new(DOC_YIELD_INTERVAL);
            for key in &keys {
                coop.tick().await;
                if let Some(stored) = self.read_stored_with_snapshot(&dom, key, snapshot).await? {
                    documents.push(Document {
                        key: key.clone(),
                        domain: dom.name.clone(),
                        content: stored.content,
                        version: stored.version,
                        generation: stored.generation,
                    });
                }
            }
        }
        let result = DocumentListResult { documents, keys, total, offset: options.offset, limit };
        self.metrics.record_engine_read(EngineKind::Json, start.elapsed().as_micros() as u64);
        Ok(result)
    }

    /// Counts all documents of a domain (key scan only, no value loads).
    pub async fn count_documents(&self, domain: &str) -> Result<u64, JsonStoreError> {
        let start = std::time::Instant::now();
        let dom = self.domains.require_active(domain)?;
        let keys = self
            .engine
            .scan_keys(&doc_scan_prefix(&dom.system_prefix))
            .await?;
        let count = keys.len() as u64;
        self.metrics.record_engine_read(EngineKind::Json, start.elapsed().as_micros() as u64);
        Ok(count)
    }

    /// Evaluates one filter condition to the set of matching document keys.
    async fn eval_filter(
        &self,
        dom: &JsonDomain,
        def: &IndexDefinition,
        condition: &FilterCondition,
        snapshot: &Snapshot,
    ) -> Result<BTreeSet<String>, JsonStoreError> {
        let mismatch = || {
            JsonStoreError::InvalidFilter(format!(
                "filter value for field '{}' does not match index type {:?}",
                def.field, def.field_type
            ))
        };
        match condition {
            FilterCondition::Eq(value) => {
                let encoded = encode_index_value(value, def.field_type).ok_or_else(mismatch)?;
                self.eval_eq(dom, def, &encoded, snapshot).await
            }
            FilterCondition::Gt(value)
            | FilterCondition::Gte(value)
            | FilterCondition::Lt(value)
            | FilterCondition::Lte(value) => {
                let bound = sortable_value(value, def.field_type).ok_or_else(mismatch)?;
                self.eval_range(dom, def, condition, &bound, snapshot).await
            }
        }
    }

    async fn eval_eq(
        &self,
        dom: &JsonDomain,
        def: &IndexDefinition,
        encoded: &[u8],
        snapshot: &Snapshot,
    ) -> Result<BTreeSet<String>, JsonStoreError> {
        let mut matches = BTreeSet::new();
        let prefix = index_scan_prefix(&dom.system_prefix, &def.field, encoded);
        let mut coop = YieldEvery::new(KEY_YIELD_INTERVAL);
        for lsm_key in self.engine.scan_keys_with_snapshot(&prefix, snapshot).await? {
            coop.tick().await;
            let Some((_, _, value_bytes, doc_key)) = index::parse_index_key(&lsm_key) else {
                continue;
            };
            // Exact value check: values may themselves contain ':',
            // so a prefix hit is not automatically an exact match.
            if value_bytes == encoded {
                matches.insert(doc_key);
            }
        }
        Ok(matches)
    }

    async fn eval_range(
        &self,
        dom: &JsonDomain,
        def: &IndexDefinition,
        condition: &FilterCondition,
        bound: &[u8],
        snapshot: &Snapshot,
    ) -> Result<BTreeSet<String>, JsonStoreError> {
        let mut matches = BTreeSet::new();
        let prefix = index_field_prefix(&dom.system_prefix, &def.field);
        let mut coop = YieldEvery::new(KEY_YIELD_INTERVAL);
        let mut doc_coop = YieldEvery::new(DOC_YIELD_INTERVAL);
        for lsm_key in self.engine.scan_keys_with_snapshot(&prefix, snapshot).await? {
            coop.tick().await;
            let Some((_, _, mut value, doc_key)) = index::parse_index_key(&lsm_key) else {
                continue;
            };
            // The head of a shortened value decides, unless the bound begins
            // with it: then only the document holds the rest.
            if shortened_value_head(&value).is_some_and(|head| bound.starts_with(head)) {
                doc_coop.tick().await;
                let stored = self.read_stored_with_snapshot(dom, &doc_key, snapshot).await?;
                let Some(Value::String(whole)) = stored.and_then(|s| extract_field(&s.content, &def.field)) else {
                    continue;
                };
                value = whole.into_bytes();
            }
            if range_matches(condition, &value, bound) {
                matches.insert(doc_key);
            }
        }
        Ok(matches)
    }
}

fn range_matches(condition: &FilterCondition, value: &[u8], bound: &[u8]) -> bool {
    match condition {
        FilterCondition::Gt(_) => value > bound,
        FilterCondition::Gte(_) => value >= bound,
        FilterCondition::Lt(_) => value < bound,
        FilterCondition::Lte(_) => value <= bound,
        FilterCondition::Eq(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::document::doc_key;
    use super::super::tests::{ended, Task};
    use super::super::JsonEngine;
    use super::*;
    use crate::config::{JsonLsmConfig, JsonStoreConfig};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    async fn make_engine() -> (Arc<JsonEngine>, tempfile::TempDir) {
        make_engine_lsm(JsonLsmConfig::default()).await
    }

    async fn make_engine_lsm(lsm: JsonLsmConfig) -> (Arc<JsonEngine>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let config = JsonStoreConfig {
            lsm,
            wal_path: dir.path().join("json.wal").to_string_lossy().into_owned(),
            vlog_path: dir.path().join("json.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.path().join("json_sstables").to_string_lossy().into_owned(),
            ..JsonStoreConfig::default()
        };
        let metrics = crate::metrics::MetricsStore::new(crate::metrics::MetricsConfig::default());
        let engine = JsonEngine::bootstrap(&config, metrics).await.unwrap();
        (engine, dir)
    }

    // A 5 000-document `list_documents`
    // hands the thread back, so a `get_document` spawned after it answers
    // first.
    #[test]
    fn test_list_documents_interleaves_with_get_document() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let docs = (0..5_000).map(|i| (Some(format!("d{i:05}")), json!({"n": i}))).collect();
            assert_eq!(json.bulk_load("default", docs).await.unwrap().imported, 5_000);

            let lister = Arc::clone(&json);
            let reader = Arc::clone(&json);
            let order = crate::core::coop::completion_order(
                async move {
                    let listed = lister.list_documents("default", ListOptions::default()).await.unwrap();
                    assert_eq!(listed.total, 5_000);
                },
                async move {
                    assert!(reader.get_document("default", "d00001").await.unwrap().is_some());
                },
            )
            .await;
            assert_eq!(order, ["small", "long"]);
        })
    }

    fn eq_query(pairs: &[(&str, Value)]) -> SearchQuery {
        SearchQuery {
            filters: pairs
                .iter()
                .map(|(f, v)| (f.to_string(), FilterCondition::Eq(v.clone())))
                .collect(),
            ..Default::default()
        }
    }

    // 1. Eq filter finds all matching documents.
    #[test]
    fn test_eq_filter_finds_matches() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            json.put_document("default", "b", json!({"city": "Berlin"})).await.unwrap();
            json.put_document("default", "c", json!({"city": "Essen"})).await.unwrap();
            let result = json.search_documents("default", eq_query(&[("city", json!("Essen"))])).await.unwrap();
            assert_eq!(result.total, 2);
            let keys: Vec<&str> = result.documents.iter().map(|d| d.key.as_str()).collect();
            assert_eq!(keys, vec!["a", "c"]);
            assert!(result.documents.iter().all(|d| d.content["city"] == json!("Essen")));
        })
    }

    // 2. Eq filter with no matches → empty result.
    #[test]
    fn test_eq_filter_no_matches() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            let result = json.search_documents("default", eq_query(&[("city", json!("Hamburg"))])).await.unwrap();
            assert_eq!(result.total, 0);
            assert!(result.documents.is_empty());
        })
    }

    // 3. Multiple filters are AND-combined (intersection).
    #[test]
    fn test_and_intersection() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
            json.create_index("default", "role", super::super::IndexFieldType::String).await.unwrap();
            json.put_document("default", "a", json!({"city": "Essen", "role": "admin"})).await.unwrap();
            json.put_document("default", "b", json!({"city": "Essen", "role": "user"})).await.unwrap();
            json.put_document("default", "c", json!({"city": "Berlin", "role": "admin"})).await.unwrap();
            let result = json
                .search_documents("default", eq_query(&[("city", json!("Essen")), ("role", json!("admin"))]))
                .await
                .unwrap();
            assert_eq!(result.total, 1);
            assert_eq!(result.documents[0].key, "a");
        })
    }

    // 4./7. Pagination slices the fetch and reports the full total.
    #[test]
    fn test_pagination_with_total() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "kind", super::super::IndexFieldType::String).await.unwrap();
            for i in 0..10 {
                json.put_document("default", &format!("u{i}"), json!({"kind": "x", "n": i})).await.unwrap();
            }
            let query = SearchQuery {
                filters: HashMap::from([("kind".to_string(), FilterCondition::Eq(json!("x")))]),
                limit: 3,
                offset: 2,
            };
            let result = json.search_documents("default", query).await.unwrap();
            assert_eq!(result.total, 10);
            assert_eq!(result.limit, 3);
            assert_eq!(result.offset, 2);
            let keys: Vec<&str> = result.documents.iter().map(|d| d.key.as_str()).collect();
            assert_eq!(keys, vec!["u2", "u3", "u4"]);
        })
    }

    // 5. Filter on a non-indexed field → IndexNotFound.
    #[test]
    fn test_unindexed_field_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.put_document("default", "a", json!({"city": "Essen"})).await.unwrap();
            let err = json
                .search_documents("default", eq_query(&[("city", json!("Essen"))]))
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::IndexNotFound { .. }), "got: {err}");
        })
    }

    // 6. Empty domain → empty result, no error.
    #[test]
    fn test_empty_domain_empty_result() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("empty").await.unwrap();
            json.create_index("empty", "city", super::super::IndexFieldType::String).await.unwrap();
            let result = json.search_documents("empty", eq_query(&[("city", json!("Essen"))])).await.unwrap();
            assert_eq!(result.total, 0);
            assert!(result.documents.is_empty());
        })
    }

    // 8. Filter value not matching the index type → InvalidFilter.
    #[test]
    fn test_type_mismatch_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "age", super::super::IndexFieldType::Number).await.unwrap();
            let err = json
                .search_documents("default", eq_query(&[("age", json!("not-a-number"))]))
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::InvalidFilter(_)), "got: {err}");
        })
    }

    // 9. Range filters on a Number index (sortable encoding).
    #[test]
    fn test_range_filters() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "age", super::super::IndexFieldType::Number).await.unwrap();
            for (key, age) in [("a", -5), ("b", 0), ("c", 30), ("d", 42), ("e", 100)] {
                json.put_document("default", key, json!({"age": age})).await.unwrap();
            }
            let gt = SearchQuery {
                filters: HashMap::from([("age".to_string(), FilterCondition::Gt(json!(30)))]),
                ..Default::default()
            };
            let result = json.search_documents("default", gt).await.unwrap();
            let keys: Vec<&str> = result.documents.iter().map(|d| d.key.as_str()).collect();
            assert_eq!(keys, vec!["d", "e"]);

            let lte = SearchQuery {
                filters: HashMap::from([("age".to_string(), FilterCondition::Lte(json!(0)))]),
                ..Default::default()
            };
            let result = json.search_documents("default", lte).await.unwrap();
            let keys: Vec<&str> = result.documents.iter().map(|d| d.key.as_str()).collect();
            assert_eq!(keys, vec!["a", "b"]);
        })
    }

    // 9a. Filters on a Number index tell integers beyond 2^53 apart and find
    //     equal numbers however they are written.
    #[test]
    fn exact_number_index_search_tells_large_integers_apart() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "n", super::super::IndexFieldType::Number).await.unwrap();
            for (key, n) in [
                ("d1", json!(9007199254740992u64)),
                ("d2", json!(9007199254740993u64)),
                ("d3", json!(9007199254740992.0)),
                ("d4", json!(u64::MAX)),
                ("d5", json!(18446744073709551616.0)),
                ("d6", json!(-9007199254740993i64)),
                ("d7", json!(18014398509481985u64)),
                ("d8", json!(18014398509481986u64)),
            ] {
                json.put_document("default", key, json!({"n": n})).await.unwrap();
            }
            for (condition, expected) in [
                (FilterCondition::Eq(json!(9007199254740993u64)), &["d2"][..]),
                (FilterCondition::Eq(json!(9007199254740992u64)), &["d1", "d3"]),
                (FilterCondition::Gte(json!(9007199254740993u64)), &["d2", "d4", "d5", "d7", "d8"]),
                (FilterCondition::Lt(json!(9007199254740993u64)), &["d1", "d3", "d6"]),
                (FilterCondition::Eq(json!(u64::MAX)), &["d4"]),
                (FilterCondition::Gt(json!(u64::MAX)), &["d5"]),
                (FilterCondition::Lte(json!(-9007199254740992i64)), &["d6"]),
                (FilterCondition::Eq(json!(18014398509481985u64)), &["d7"]),
                (FilterCondition::Gt(json!(18014398509481985u64)), &["d4", "d5", "d8"]),
                (FilterCondition::Lt(json!(18014398509481986u64)), &["d1", "d2", "d3", "d6", "d7"]),
            ] {
                let query =
                    SearchQuery { filters: HashMap::from([("n".to_string(), condition.clone())]), ..Default::default() };
                let result = json.search_documents("default", query).await.unwrap();
                let keys: Vec<&str> = result.documents.iter().map(|d| d.key.as_str()).collect();
                assert_eq!(keys, expected, "{condition:?}");
                assert_eq!(result.total, expected.len() as u64, "{condition:?}");
            }
        })
    }

    fn after_256_c(tail: &str) -> String {
        format!("{}{tail}", "c".repeat(256))
    }

    /// The keys of the documents in `default` whose `city` meets `condition`.
    async fn keys_by_city(json: &JsonEngine, condition: FilterCondition) -> Vec<String> {
        let query = SearchQuery { filters: HashMap::from([("city".to_string(), condition)]), ..Default::default() };
        let result = json.search_documents("default", query).await.unwrap();
        assert_eq!(result.total, result.documents.len() as u64);
        result.documents.into_iter().map(|d| d.key).collect()
    }

    // 9b. Eq on a long value finds the document with this value and none
    //     that shares its first 256 bytes.
    #[test]
    fn json_index_search_eq_finds_a_long_value_and_only_that_one() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
            let [a, b, x] = ["a", "b", "x"].map(|c| json!(after_256_c(&c.repeat(44))));
            for (key, value) in [("a", &a), ("b", &b), ("c", &json!("c"))] {
                json.put_document("default", key, json!({"city": value})).await.unwrap();
            }
            assert_eq!(keys_by_city(&json, FilterCondition::Eq(a)).await, ["a"]);
            assert_eq!(keys_by_city(&json, FilterCondition::Eq(b)).await, ["b"]);
            assert!(keys_by_city(&json, FilterCondition::Eq(x)).await.is_empty());
        })
    }

    // 9c. Range filters compare long values in full, also when they differ
    //     from the bound only after their first 256 bytes.
    #[test]
    fn json_index_search_range_compares_the_whole_long_value() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
            let long_a = json!("a".repeat(300));
            let [t1, t2] = ["a", "z"].map(|c| json!(after_256_c(&format!("{c}{}", "x".repeat(43)))));
            for (key, value) in [("s", &json!("b")), ("l", &long_a), ("t1", &t1), ("t2", &t2)] {
                json.put_document("default", key, json!({"city": value})).await.unwrap();
            }
            let between = json!(after_256_c("m"));
            for (condition, expected) in [
                (FilterCondition::Gt(between.clone()), &["t2"][..]),
                (FilterCondition::Lte(between), &["l", "s", "t1"]),
                (FilterCondition::Gt(json!("b")), &["t1", "t2"]),
                (FilterCondition::Lt(long_a), &[]),
                (FilterCondition::Gte(t1), &["t1", "t2"]),
                (FilterCondition::Lt(t2), &["l", "s", "t1"]),
            ] {
                let keys = keys_by_city(&json, condition.clone()).await;
                assert_eq!(keys, expected, "{condition:?}");
            }
        })
    }

    /// An engine whose index `city` holds one entry, written past the
    /// engine: a shortened value that goes on with `z` after 256 times `c`.
    async fn engine_with_long_entry(key: &str) -> (Arc<JsonEngine>, tempfile::TempDir, Vec<u8>) {
        let (json, dir) = make_engine_lsm(JsonLsmConfig { max_key_length: 700, ..Default::default() }).await;
        json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
        let prefix = json.get_domain("default").unwrap().system_prefix;
        let value = after_256_c(&format!("z{}", "x".repeat(43)));
        let mut encoded = value.as_bytes()[..256].to_vec();
        encoded.push(0xFF);
        encoded.extend_from_slice(&Sha256::digest(value.as_bytes()));
        json.engine().put(&index::index_key(&prefix, "city", &encoded, key), b"").await.unwrap();
        (json, dir, prefix)
    }

    /// Range search that ties with [`engine_with_long_entry`] in the first
    /// 256 bytes and loads no page.
    fn tie_query() -> SearchQuery {
        let condition = FilterCondition::Gt(json!(after_256_c("m")));
        SearchQuery { filters: HashMap::from([("city".to_string(), condition)]), limit: 0, offset: 0 }
    }

    // 9d. A tie whose document is gone is no hit; without a tie the entry
    //     decides alone.
    #[test]
    fn json_index_search_range_tie_without_its_document_is_no_hit() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir, _) = engine_with_long_entry("ghost").await;
            assert_eq!(json.search_documents("default", tie_query()).await.unwrap().total, 0);
            let no_tie = SearchQuery {
                filters: HashMap::from([("city".to_string(), FilterCondition::Gt(json!("b")))]),
                ..tie_query()
            };
            assert_eq!(json.search_documents("default", no_tie).await.unwrap().total, 1);
        })
    }

    // 9e. A tie whose document holds no string in the field is no hit.
    #[test]
    fn json_index_search_range_tie_on_a_field_that_is_no_string_is_no_hit() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir, _) = engine_with_long_entry("num").await;
            json.put_document("default", "num", json!({"city": 5})).await.unwrap();
            assert_eq!(json.search_documents("default", tie_query()).await.unwrap().total, 0);
        })
    }

    // 9f. A tie whose document is unreadable fails the search.
    #[test]
    fn json_index_search_range_tie_on_an_unreadable_document_fails() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir, prefix) = engine_with_long_entry("bad").await;
            json.engine().put(&doc_key(&prefix, "bad"), b"not a document").await.unwrap();
            let err = json.search_documents("default", tie_query()).await.unwrap_err();
            assert!(matches!(err, JsonStoreError::SerializationError(_)), "got: {err}");
        })
    }

    // 10. Empty filter map → InvalidFilter (unfiltered listing is `list_documents`).
    #[test]
    fn test_empty_filters_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            let err = json
                .search_documents("default", SearchQuery::default())
                .await
                .unwrap_err();
            assert!(matches!(err, JsonStoreError::InvalidFilter(_)), "got: {err}");
        })
    }

    /// `d` with `grp = a` under an index on `grp`.
    async fn engine_with_d() -> (Arc<JsonEngine>, tempfile::TempDir, Document) {
        let (json, dir) = make_engine().await;
        json.create_index("default", "grp", super::super::IndexFieldType::String).await.unwrap();
        let d = json.put_document("default", "d", json!({"grp": "a"})).await.unwrap();
        (json, dir, d)
    }

    /// Runs the search `grp = a`, parks it after its index scans, runs
    /// `write` meanwhile, then lets the search finish. The search holds
    /// exactly one snapshot while parked and none afterwards.
    async fn search_around(json: &Arc<JsonEngine>, write: impl std::future::Future<Output = ()>) -> SearchResult {
        let hook = Arc::new(crate::engines::lsm::engine::TestHook::default());
        *json.search_parked.lock() = Some(Arc::clone(&hook));
        let mut search = compio::runtime::spawn({
            let json = Arc::clone(json);
            async move { json.search_documents("default", eq_query(&[("grp", json!("a"))])).await }
        });
        hook.reached_by(&mut search).await;
        let registry = json.engine().snapshot_registry();
        assert_eq!(registry.active_count(), 1, "the parked search holds its snapshot");
        write.await;
        hook.release.notify_one();
        let result = search.await.unwrap().unwrap();
        assert_eq!(registry.active_count(), 0, "the search released its snapshot");
        result
    }

    // 14. An update during the search: the hit comes with the content and
    //     version it matched with.
    #[test]
    fn test_search_returns_the_matching_state_of_a_document_updated_meanwhile() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir, d) = engine_with_d().await;
            let result = search_around(&json, async {
                json.put_document("default", "d", json!({"grp": "b"})).await.unwrap();
            })
            .await;
            assert_eq!(result.total, 1);
            assert_eq!(result.documents.len(), 1);
            assert_eq!(result.documents[0].content, json!({"grp": "a"}));
            assert_eq!(result.documents[0].version, d.version);
            let now = json.get_document("default", "d").await.unwrap().unwrap();
            assert_ne!(now.version, d.version, "the update went through");
        })
    }

    // 15. A delete during the search: the hit is still delivered, the page
    //     is as long as `total` says.
    #[test]
    fn test_search_delivers_a_document_deleted_meanwhile() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir, d) = engine_with_d().await;
            let result = search_around(&json, async {
                assert!(json.delete_document("default", "d").await.unwrap());
            })
            .await;
            assert_eq!(result.total, 1);
            assert_eq!(result.documents.len(), 1);
            assert_eq!((result.documents[0].key.as_str(), result.documents[0].version), ("d", d.version));
            assert!(json.get_document("default", "d").await.unwrap().is_none(), "the delete went through");
        })
    }

    // 16. A matching document created during the search stays invisible to
    //     it; the next search finds it.
    #[test]
    fn test_search_hides_a_document_created_meanwhile_until_the_next_search() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir, _) = engine_with_d().await;
            let result = search_around(&json, async {
                json.put_document("default", "e", json!({"grp": "a"})).await.unwrap();
            })
            .await;
            let keys: Vec<&str> = result.documents.iter().map(|d| d.key.as_str()).collect();
            assert_eq!((result.total, keys), (1, vec!["d"]));

            let result = json.search_documents("default", eq_query(&[("grp", json!("a"))])).await.unwrap();
            let keys: Vec<&str> = result.documents.iter().map(|d| d.key.as_str()).collect();
            assert_eq!((result.total, keys), (2, vec!["d", "e"]));
        })
    }

    async fn seed(json: &Arc<JsonEngine>, n: usize) {
        for i in 0..n {
            json.put_document("default", &format!("l{i:02}"), json!({"n": i})).await.unwrap();
        }
    }

    // 11. Listing paginates and reports the total.
    #[test]
    fn test_list_documents_paginated() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            seed(&json, 10).await;
            let result = json
                .list_documents("default", ListOptions { limit: 5, ..Default::default() })
                .await
                .unwrap();
            assert_eq!(result.total, 10);
            assert_eq!(result.documents.len(), 5);
            assert_eq!(result.keys.len(), 5);

            let result = json
                .list_documents("default", ListOptions { limit: 5, offset: 8, ..Default::default() })
                .await
                .unwrap();
            assert_eq!(result.total, 10);
            assert_eq!(result.keys, vec!["l08", "l09"]);
            assert_eq!(result.documents.len(), 2);
        })
    }

    // 12. keys_only returns keys without loading documents.
    #[test]
    fn test_list_documents_keys_only() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            seed(&json, 4).await;
            let result = json
                .list_documents("default", ListOptions { keys_only: true, ..Default::default() })
                .await
                .unwrap();
            assert_eq!(result.keys.len(), 4);
            assert!(result.documents.is_empty());
        })
    }

    /// Key, `n` and version of each document.
    fn states(documents: &[Document]) -> Vec<(&str, i64, u64)> {
        documents.iter().map(|d| (d.key.as_str(), d.content["n"].as_i64().unwrap(), d.version)).collect()
    }

    // Writes between the key scan of a listing and its document reads do not
    // show: keys, documents and total are of one state. The next listing
    // shows them.
    #[test]
    fn json_list_snapshot_pairs_keys_and_documents_under_concurrent_writes() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            for key in ["d1", "d2", "d3"] {
                json.put_document("default", key, json!({"n": 1})).await.unwrap();
            }
            let hook = Arc::new(crate::engines::lsm::engine::TestHook::default());
            *json.list_parked.lock() = Some(Arc::clone(&hook));
            let mut list = compio::runtime::spawn({
                let json = Arc::clone(&json);
                async move { json.list_documents("default", ListOptions::default()).await }
            });
            hook.reached_by(&mut list).await;
            let registered = json.engine().snapshot_registry().active_count();
            assert!(json.delete_document("default", "d2").await.unwrap());
            json.put_document("default", "d3", json!({"n": 2})).await.unwrap();
            json.put_document("default", "d4", json!({"n": 1})).await.unwrap();
            hook.release.notify_one();

            let listed = list.await.unwrap().unwrap();
            assert_eq!(listed.keys, ["d1", "d2", "d3"]);
            assert_eq!(states(&listed.documents), [("d1", 1, 1), ("d2", 1, 1), ("d3", 1, 1)]);
            assert_eq!(listed.total, 3);
            assert_eq!(registered, 1, "the parked listing holds its snapshot");
            assert_eq!(json.engine().snapshot_registry().active_count(), 0, "it released its snapshot");

            let listed = json.list_documents("default", ListOptions::default()).await.unwrap();
            assert_eq!(listed.keys, ["d1", "d3", "d4"]);
            assert_eq!(states(&listed.documents), [("d1", 1, 1), ("d3", 2, 2), ("d4", 1, 1)]);
            assert_eq!(listed.total, 3);
        })
    }

    // A listing waits for the writes in flight when it starts and hides the
    // later ones, which do not wait for it; with and without documents.
    #[test]
    fn json_list_snapshot_waits_for_earlier_writes_and_hides_later_ones() {
        crate::core::engine_runtime::block_on(async {
            for keys_only in [false, true] {
                let (json, _dir) = make_engine().await;
                json.put_document("default", "d1", json!({"n": 1})).await.unwrap();
                let in_flight = json.engine().write_stamp_for_test().await;
                let list = compio::runtime::spawn({
                    let json = Arc::clone(&json);
                    async move { json.list_documents("default", ListOptions { keys_only, ..Default::default() }).await }
                });
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
                assert!(!list.is_finished(), "the listing must wait for the write in flight");
                // Upper bound against hanging only.
                let put = json.put_document("default", "d9", json!({"n": 9}));
                compio::time::timeout(std::time::Duration::from_secs(10), put)
                    .await
                    .expect("a write waits for the waiting listing")
                    .unwrap();
                drop(in_flight);

                let listed = list.await.unwrap().unwrap();
                assert_eq!((listed.keys, listed.total), (vec!["d1".to_string()], 1));
                assert_eq!(listed.documents.len(), usize::from(!keys_only));
            }
        })
    }

    // 13. count_documents tracks inserts and deletes; empty domain → 0.
    #[test]
    fn test_count_documents() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_domain("void").await.unwrap();
            assert_eq!(json.count_documents("void").await.unwrap(), 0);
            let empty = json.list_documents("void", ListOptions::default()).await.unwrap();
            assert_eq!(empty.total, 0);
            assert!(empty.keys.is_empty());

            seed(&json, 3).await;
            assert_eq!(json.count_documents("default").await.unwrap(), 3);
            json.delete_document("default", "l01").await.unwrap();
            assert_eq!(json.count_documents("default").await.unwrap(), 2);
        })
    }

    fn start_search(json: &Arc<JsonEngine>, condition: FilterCondition) -> Task<Result<SearchResult, JsonStoreError>> {
        let json = Arc::clone(json);
        let query = SearchQuery { filters: HashMap::from([("city".to_string(), condition)]), ..Default::default() };
        compio::runtime::spawn(async move { json.search_documents("default", query).await })
    }

    // 17. An index deleted before the snapshot of a search counts as missing,
    //     and so does one whose definition is unreadable.
    #[test]
    fn json_search_race_answers_400_for_an_index_deleted_before_its_snapshot() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
            json.put_document("default", "d", json!({"city": "Essen"})).await.unwrap();
            json.engine().put(b"__sys:index:default:bad", b"{").await.unwrap();
            let [h1, h2] = std::array::from_fn(|_| json.search_before_snapshot.push());
            let mut s1 = start_search(&json, FilterCondition::Eq(json!("Essen")));
            h1.reached_by(&mut s1).await;
            let mut s2 = start_search(&json, FilterCondition::Eq(json!("Essen")));
            h2.reached_by(&mut s2).await;
            json.delete_index("default", "city").await.unwrap();
            for (hook, search) in [(h2, s2), (h1, s1)] {
                hook.release.notify_one();
                let result = ended(search).await;
                assert!(matches!(result, Err(JsonStoreError::IndexNotFound { .. })), "got: {result:?}");
            }
            let result = json.search_documents("default", eq_query(&[("bad", json!("x"))])).await;
            assert!(matches!(result, Err(JsonStoreError::IndexNotFound { .. })), "got: {result:?}");
        })
    }

    // 18. A search reads the index type from the snapshot it reads the
    //     entries from, whether the index was replaced before or after it.
    #[test]
    fn json_search_race_reads_the_definitions_of_its_snapshot() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
            json.put_document("default", "d1", json!({"city": "Essen"})).await.unwrap();
            let before = json.search_before_snapshot.push();
            let mut s1 = start_search(&json, FilterCondition::Gte(json!("")));
            before.reached_by(&mut s1).await;
            let after = json.search_after_snapshot.push();
            let mut s2 = start_search(&json, FilterCondition::Lt(json!(0)));
            after.reached_by(&mut s2).await;
            json.delete_index("default", "city").await.unwrap();
            json.create_index("default", "city", super::super::IndexFieldType::Number).await.unwrap();
            json.put_document("default", "d2", json!({"city": -5})).await.unwrap();
            for (hook, search) in [(after, s2), (before, s1)] {
                hook.release.notify_one();
                let result = ended(search).await;
                assert!(matches!(result, Err(JsonStoreError::InvalidFilter(_))), "got: {result:?}");
            }
        })
    }

    // 19. A field without an index fails the search also when another filter
    //     matches nothing; the order of the filters is random.
    #[test]
    fn json_search_race_answers_400_whatever_the_other_filters_match() {
        crate::core::engine_runtime::block_on(async {
            let (json, _dir) = make_engine().await;
            json.create_index("default", "city", super::super::IndexFieldType::String).await.unwrap();
            for _ in 0..32 {
                let query = eq_query(&[("city", json!("Essen")), ("role", json!("admin"))]);
                let result = json.search_documents("default", query).await;
                assert!(matches!(result, Err(JsonStoreError::IndexNotFound { .. })), "got: {result:?}");
            }
        })
    }
}
