//! Index definitions and management for the JSON store.
//!
//! An index definition declares *which* field of a domain gets indexed;
//! writing the actual `IDX:` entries happens on the write path.

use super::domain::{JsonDomain, JsonDomainRegistry};
use super::error::JsonStoreError;
use super::MAX_DOCUMENT_KEY_LENGTH;
use crate::engines::lsm::domain::now_secs;
use crate::engines::lsm::engine::{BatchOp, LsmStorageEngine};
use crate::engines::lsm::reader::Snapshot;
use crate::engines::StorageEngine;
use crate::storage::{unreadable_record, JSON_ENGINE_REMEDY};
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

const SYS_INDEX_PREFIX: &[u8] = b"__sys:index:";
const MAX_FIELD_PATH_LEN: usize = 128;
/// Longest value an index key holds whole.
pub(crate) const MAX_INLINE_INDEX_VALUE_LEN: usize = 256;
/// A longer value's length in the key: its head, [`DIGEST_MARK`], its SHA-256.
const SHORTENED_VALUE_LEN: usize = MAX_INLINE_INDEX_VALUE_LEN + 1 + 32;
/// Separates head and digest; never occurs in UTF-8.
const DIGEST_MARK: u8 = 0xFF;
/// Longest index key: `IDX:`, 16-hex domain prefix, field, value and
/// document key, separated by three colons.
pub(crate) const MAX_INDEX_KEY_LEN: usize =
    IDX_PREFIX.len() + 16 + 3 + MAX_FIELD_PATH_LEN + SHORTENED_VALUE_LEN + MAX_DOCUMENT_KEY_LENGTH;
/// Tombstones per `write_batch` when the `IDX:` entries of a field are removed.
const DELETE_INDEX_BATCH: usize = 500;

fn sys_index_key(domain: &str, field: &str) -> Vec<u8> {
    let mut k = SYS_INDEX_PREFIX.to_vec();
    k.extend_from_slice(domain.as_bytes());
    k.push(b':');
    k.extend_from_slice(field.as_bytes());
    k
}

fn validate_field_path(field: &str) -> Result<(), JsonStoreError> {
    if field.is_empty() {
        return Err(JsonStoreError::InvalidIndexField(
            "field must not be empty".to_string(),
        ));
    }
    if field.len() > MAX_FIELD_PATH_LEN {
        return Err(JsonStoreError::InvalidIndexField(format!(
            "field length {} exceeds maximum of {} characters",
            field.len(),
            MAX_FIELD_PATH_LEN
        )));
    }
    if field.starts_with('.') || field.ends_with('.') || field.contains("..") {
        return Err(JsonStoreError::InvalidIndexField(format!(
            "field '{}' has empty path segments",
            field
        )));
    }
    if !field
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(JsonStoreError::InvalidIndexField(format!(
            "field '{}' contains invalid characters (only [a-zA-Z0-9._-] allowed)",
            field
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndexFieldType {
    String,
    Number,
    Boolean,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexDefinition {
    pub field: String,
    pub field_type: IndexFieldType,
    pub domain: String,
    pub created_at: u64,
    /// Tells an index from an earlier one on the same field; unique while the
    /// engine runs, neither stored nor returned to clients.
    #[serde(skip)]
    pub(super) id: u64,
}

/// Resolves `path` (dot notation) against `doc`. `None` if any segment is
/// missing or an intermediate value is not an object.
pub fn extract_field(doc: &Value, path: &str) -> Option<Value> {
    let mut current = doc;
    for segment in path.split('.') {
        current = current.as_object()?.get(segment)?;
    }
    Some(current.clone())
}

/// The form of a JSON value in an index key: [`sortable_value`], shortened
/// if it is longer than [`MAX_INLINE_INDEX_VALUE_LEN`].
pub fn encode_index_value(value: &Value, field_type: IndexFieldType) -> Option<Vec<u8>> {
    let mut encoded = sortable_value(value, field_type)?;
    if encoded.len() > MAX_INLINE_INDEX_VALUE_LEN {
        let digest = Sha256::digest(&encoded);
        encoded.truncate(MAX_INLINE_INDEX_VALUE_LEN);
        encoded.push(DIGEST_MARK);
        encoded.extend_from_slice(&digest);
    }
    Some(encoded)
}

/// The leading bytes of the value behind a shortened `encoded`; `None` if
/// `encoded` holds the value whole.
pub(crate) fn shortened_value_head(encoded: &[u8]) -> Option<&[u8]> {
    let shortened = encoded.len() == SHORTENED_VALUE_LEN && encoded[MAX_INLINE_INDEX_VALUE_LEN] == DIGEST_MARK;
    shortened.then(|| &encoded[..MAX_INLINE_INDEX_VALUE_LEN])
}

/// Encodes a JSON value into a byte representation whose lexicographic order
/// matches the natural order of the type. Returns `None` for null, arrays,
/// objects, and type mismatches — those produce no index entry.
///
/// A number takes 16 bytes: its nearest f64, then its exact distance from
/// that f64, which tells integers beyond 2^53 apart.
pub(crate) fn sortable_value(value: &Value, field_type: IndexFieldType) -> Option<Vec<u8>> {
    match (field_type, value) {
        (IndexFieldType::String, Value::String(s)) => Some(s.as_bytes().to_vec()),
        (IndexFieldType::Number, Value::Number(n)) => {
            let (f, distance) = match n.as_i128() {
                Some(i) => (i as f64, (i - i as f64 as i128) as i64),
                None => (n.as_f64()?, 0),
            };
            // Canonicalize -0.0 → +0.0: equal values must share one key,
            // queries compare the encodings byte-wise.
            let f = if f == 0.0 { 0.0 } else { f };
            // IEEE-754 total-order trick: flip all bits for negatives, flip
            // only the sign bit for positives — big-endian bytes then sort
            // like the underlying numbers.
            let bits = f.to_bits();
            let sortable = if bits & 0x8000_0000_0000_0000 != 0 {
                !bits
            } else {
                bits ^ 0x8000_0000_0000_0000
            };
            let distance = distance as u64 ^ 0x8000_0000_0000_0000;
            Some([sortable.to_be_bytes(), distance.to_be_bytes()].concat())
        }
        (IndexFieldType::Boolean, Value::Bool(b)) => Some(vec![u8::from(*b)]),
        _ => None,
    }
}

pub(crate) const IDX_PREFIX: &[u8] = b"IDX:";

/// Scan prefix for ALL index entries of a domain: `IDX:{prefix}:`.
pub fn index_domain_prefix(domain_prefix: &[u8]) -> Vec<u8> {
    let mut k = IDX_PREFIX.to_vec();
    k.extend_from_slice(domain_prefix);
    k.push(b':');
    k
}

/// Scan prefix for all entries of one indexed field: `IDX:{prefix}:{field}:`.
pub fn index_field_prefix(domain_prefix: &[u8], field: &str) -> Vec<u8> {
    let mut k = IDX_PREFIX.to_vec();
    k.extend_from_slice(domain_prefix);
    k.push(b':');
    k.extend_from_slice(field.as_bytes());
    k.push(b':');
    k
}

/// Scan prefix for one exact field value: `IDX:{prefix}:{field}:{value}:`.
pub fn index_scan_prefix(domain_prefix: &[u8], field: &str, encoded_value: &[u8]) -> Vec<u8> {
    let mut k = index_field_prefix(domain_prefix, field);
    k.extend_from_slice(encoded_value);
    k.push(b':');
    k
}

/// Full index entry key: `IDX:{prefix}:{field}:{value}:{document_key}`.
pub fn index_key(
    domain_prefix: &[u8],
    field: &str,
    encoded_value: &[u8],
    document_key: &str,
) -> Vec<u8> {
    let mut k = index_scan_prefix(domain_prefix, field, encoded_value);
    k.extend_from_slice(document_key.as_bytes());
    k
}

/// Key of the entry that a document with `content` has in the index `def`;
/// `None` if its field holds no indexable value.
pub(crate) fn document_index_key(
    domain_prefix: &[u8],
    def: &IndexDefinition,
    document_key: &str,
    content: &Value,
) -> Option<Vec<u8>> {
    let encoded = encode_index_value(&extract_field(content, &def.field)?, def.field_type)?;
    Some(index_key(domain_prefix, &def.field, &encoded, document_key))
}

/// Splits an index key into `(domain_prefix, field, value_bytes, document_key)`.
///
/// The value may contain `:` bytes (raw number encodings, string values, digests), so
/// the document key is taken from the RIGHT — it is validated colon-free.
pub fn parse_index_key(lsm_key: &[u8]) -> Option<(String, String, Vec<u8>, String)> {
    let rest = lsm_key.strip_prefix(IDX_PREFIX)?;
    let p1 = rest.iter().position(|&b| b == b':')?;
    let domain_prefix = std::str::from_utf8(&rest[..p1]).ok()?;
    let rest = &rest[p1 + 1..];
    let p2 = rest.iter().position(|&b| b == b':')?;
    let field = std::str::from_utf8(&rest[..p2]).ok()?;
    let rest = &rest[p2 + 1..];
    let p3 = rest.iter().rposition(|&b| b == b':')?;
    let value = rest[..p3].to_vec();
    let document_key = std::str::from_utf8(&rest[p3 + 1..]).ok()?;
    Some((
        domain_prefix.to_string(),
        field.to_string(),
        value,
        document_key.to_string(),
    ))
}

/// The indexes of one domain and the writes that maintain them.
#[derive(Default)]
struct DomainIndexes {
    state: SyncMutex<IndexState>,
    /// Notified whenever a write leaves `state`.
    write_ended: Notify,
    /// Serializes index DDL (create/delete/purge) of the domain —
    /// check-then-act spans an await. Never taken while holding document-write
    /// shards: its holder waits for writes that hold some.
    ddl_lock: Mutex<()>,
}

#[derive(Default)]
struct IndexState {
    defs: Vec<IndexDefinition>,
    /// Raised by every change of `defs`.
    generation: u64,
    /// Registered writes per generation whose definitions they use.
    writes: BTreeMap<u64, usize>,
}

impl DomainIndexes {
    fn has(&self, field: &str) -> bool {
        self.state.lock().defs.iter().any(|d| d.field == field)
    }

    /// Changes the definitions for every write that registers from now on.
    /// Callers hold `ddl_lock`.
    fn update(&self, change: impl FnOnce(&mut Vec<IndexDefinition>)) {
        let mut state = self.state.lock();
        change(&mut state.defs);
        state.generation += 1;
    }

    /// Registered writes that use definitions from before the last update.
    fn older_writes(&self) -> usize {
        let state = self.state.lock();
        state.writes.range(..state.generation).map(|(_, writes)| writes).sum()
    }

    /// Returns once no write uses definitions from before the last update.
    /// Callers hold `ddl_lock`.
    async fn older_writes_ended(&self) {
        loop {
            // Enabled before the check: a write that ends in between still wakes it.
            let mut ended = std::pin::pin!(self.write_ended.notified());
            ended.as_mut().enable();
            if self.older_writes() == 0 {
                return;
            }
            #[cfg(test)]
            let ended = crate::engines::lsm::engine::within_hang_limit(ended, "a registered write never ends");
            ended.await;
        }
    }
}

/// RAII guard of a write registered with [`IndexRegistry::begin_write`]. Held
/// until the write is applied; its index keys follow from `defs` alone.
pub(super) struct WriteRegistration {
    indexes: Arc<DomainIndexes>,
    generation: u64,
    pub(super) defs: Vec<IndexDefinition>,
}

impl Drop for WriteRegistration {
    fn drop(&mut self) {
        {
            let mut state = self.indexes.state.lock();
            if let Entry::Occupied(mut writes) = state.writes.entry(self.generation) {
                *writes.get_mut() -= 1;
                if *writes.get() == 0 {
                    writes.remove();
                }
            }
        }
        self.indexes.write_ended.notify_waiters();
    }
}

/// Manages index definitions per domain (in memory + LSM persistence) and
/// fences their changes against the document writes of the domain.
pub struct IndexRegistry {
    /// By domain name, from a stored definition at the start or the first
    /// write or index change of an active domain until the restart: an index
    /// change may still wait for the lock of a domain when a new one takes
    /// the name.
    domains: RwLock<HashMap<String, Arc<DomainIndexes>>>,
    engine: Arc<LsmStorageEngine>,
    /// The next [`IndexDefinition::id`].
    next_id: AtomicU64,
    /// Test-only: parks an index change, one per hook: a delete before it
    /// reads the entries of the field, a create before it stores the
    /// definition, a purge once it holds the DDL lock.
    #[cfg(test)]
    pub(super) ddl_parked: crate::engines::lsm::engine::TestHookQueue,
    /// Test-only: `created_at` of new definitions instead of the clock.
    #[cfg(test)]
    pub(super) created_at_for_test: SyncMutex<Option<u64>>,
}

impl IndexRegistry {
    /// Loads all persisted index definitions. Fails with
    /// [`crate::storage::DamagedData`] at one it cannot read: left out, the
    /// index would no longer be maintained.
    pub async fn recover(engine: Arc<LsmStorageEngine>) -> anyhow::Result<Self> {
        let registry = Self {
            domains: RwLock::default(),
            engine,
            next_id: AtomicU64::new(0),
            #[cfg(test)]
            ddl_parked: Default::default(),
            #[cfg(test)]
            created_at_for_test: Default::default(),
        };
        for key in registry.engine.scan_keys(SYS_INDEX_PREFIX).await? {
            if let Some(bytes) = registry.engine.get(&key).await? {
                let mut def: IndexDefinition = serde_json::from_slice(&bytes).map_err(|e| {
                    let path = registry.engine.sstable_dir();
                    unreadable_record(path, "JSON index definition", &key, e, JSON_ENGINE_REMEDY)
                })?;
                def.id = registry.new_id();
                registry.indexes_of(&def.domain).state.lock().defs.push(def);
            }
        }
        Ok(registry)
    }

    fn new_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// The indexes of `domain`. Requests find it active first, so an unknown
    /// name leaves no entry.
    fn indexes_of(&self, domain: &str) -> Arc<DomainIndexes> {
        if let Some(indexes) = self.domains.read().get(domain) {
            return Arc::clone(indexes);
        }
        Arc::clone(self.domains.write().entry(domain.to_string()).or_default())
    }

    /// Registers a write of `domain` with the current definitions; never
    /// waits. Callers hold their document-write shards and have found the
    /// domain active under them.
    pub(super) fn begin_write(&self, domain: &str) -> WriteRegistration {
        let indexes = self.indexes_of(domain);
        let (generation, defs) = {
            let mut state = indexes.state.lock();
            let generation = state.generation;
            *state.writes.entry(generation).or_default() += 1;
            (generation, state.defs.clone())
        };
        WriteRegistration { indexes, generation, defs }
    }

    /// The definition of the index on `field` as of `snapshot`; `None` also
    /// for an unreadable one.
    pub(super) async fn definition_at(
        &self,
        domain: &str,
        field: &str,
        snapshot: &Snapshot,
    ) -> Result<Option<IndexDefinition>, JsonStoreError> {
        let stored = self.engine.get_with_snapshot(&sys_index_key(domain, field), snapshot).await?.into_option();
        Ok(stored.and_then(|bytes| serde_json::from_slice(&bytes).ok()))
    }

    /// Tombstones all `IDX:` entries of `field`.
    async fn remove_entries(&self, dom: &JsonDomain, field: &str) -> Result<(), JsonStoreError> {
        let entries = self.engine.scan_keys(&index_field_prefix(&dom.system_prefix, field)).await?;
        for chunk in entries.chunks(DELETE_INDEX_BATCH) {
            let ops: Vec<BatchOp> = chunk
                .iter()
                .map(|key| BatchOp::Delete { key: key.clone() })
                .collect();
            self.engine.write_batch(ops).await?;
        }
        Ok(())
    }

    /// Creates an index definition. The domain state is checked under the DDL
    /// lock so a concurrent delete_domain+purge cannot leave a ghost definition.
    ///
    /// The definition is stored only once no entry of an earlier index on the
    /// field is left and no write under way can add one. Returns once every
    /// write under way maintains the index.
    pub async fn create_index(
        &self,
        domains: &JsonDomainRegistry,
        domain: &str,
        field: &str,
        field_type: IndexFieldType,
    ) -> Result<IndexDefinition, JsonStoreError> {
        validate_field_path(field)?;
        domains.require_active(domain)?;
        let indexes = self.indexes_of(domain);
        let _guard = indexes.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        if indexes.has(field) {
            return Err(JsonStoreError::IndexAlreadyExists {
                domain: domain.to_string(),
                field: field.to_string(),
            });
        }
        // A write may still use an earlier definition of the field, whose
        // delete was abandoned.
        indexes.update(|_| {});
        indexes.older_writes_ended().await;
        self.remove_entries(&dom, field).await?;
        #[cfg(test)]
        self.ddl_parked.pause().await;
        let created_at = now_secs();
        #[cfg(test)]
        let created_at = self.created_at_for_test.lock().unwrap_or(created_at);
        let def = IndexDefinition {
            field: field.to_string(),
            field_type,
            domain: domain.to_string(),
            created_at,
            id: self.new_id(),
        };
        let data = serde_json::to_vec(&def)?;
        self.engine.put(&sys_index_key(domain, field), &data).await?;
        indexes.update(|defs| defs.push(def.clone()));
        indexes.older_writes_ended().await;
        Ok(def)
    }

    /// All index definitions of a domain (fast in-memory lookup).
    pub fn get_indexes(&self, domain: &str) -> Vec<IndexDefinition> {
        self.domains.read().get(domain).map(|indexes| indexes.state.lock().defs.clone()).unwrap_or_default()
    }

    /// Removes ALL index definitions of a domain, stored and in memory. Used
    /// by the domain purger, without the document-write shards.
    pub(crate) async fn purge_domain_definitions(&self, domain: &str) -> Result<(), JsonStoreError> {
        let indexes = self.domains.read().get(domain).cloned();
        let _guard = match &indexes {
            Some(indexes) => Some(indexes.ddl_lock.lock().await),
            None => None,
        };
        #[cfg(test)]
        self.ddl_parked.pause().await;
        let mut prefix = SYS_INDEX_PREFIX.to_vec();
        prefix.extend_from_slice(domain.as_bytes());
        prefix.push(b':');
        for key in self.engine.scan_keys(&prefix).await? {
            self.engine.delete(&key).await?;
        }
        if let Some(indexes) = &indexes {
            indexes.update(Vec::clear);
        }
        Ok(())
    }

    /// Removes an index definition and tombstones all `IDX:` entries of the
    /// field, also those of the writes under way.
    pub async fn delete_index(
        &self,
        domains: &JsonDomainRegistry,
        domain: &str,
        field: &str,
    ) -> Result<(), JsonStoreError> {
        domains.require_active(domain)?;
        let indexes = self.indexes_of(domain);
        let _guard = indexes.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        if !indexes.has(field) {
            return Err(JsonStoreError::IndexNotFound {
                domain: domain.to_string(),
                field: field.to_string(),
            });
        }
        // Definition first: later writes leave the index alone, and once the
        // earlier ones have ended, no entry can follow the removal.
        self.engine.delete(&sys_index_key(domain, field)).await?;
        indexes.update(|defs| defs.retain(|d| d.field != field));
        indexes.older_writes_ended().await;
        #[cfg(test)]
        self.ddl_parked.pause().await;
        self.remove_entries(&dom, field).await
    }

    /// Registered writes of `domain`.
    #[cfg(test)]
    pub(super) fn running_writes_for_test(&self, domain: &str) -> usize {
        self.domains.read().get(domain).map_or(0, |indexes| indexes.state.lock().writes.values().sum())
    }

    /// Registered writes a create or delete of an index of `domain` waits for
    /// right now.
    #[cfg(test)]
    pub(super) fn ddl_waits_for_test(&self, domain: &str) -> usize {
        match self.domains.read().get(domain) {
            Some(indexes) if indexes.ddl_lock.try_lock().is_err() => indexes.older_writes(),
            _ => 0,
        }
    }

    /// Whether there is an entry for the name `domain`.
    #[cfg(test)]
    pub(super) fn has_domain_for_test(&self, domain: &str) -> bool {
        self.domains.read().contains_key(domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // An index-definition key at a maximal domain name and
    // a 1-byte field fits the startup lower bound of json.lsm.max_key_length.
    #[test]
    fn test_sys_index_key_at_max_domain_fits_key_limit_lower_bound() {
        use crate::engines::json::domain::min_lsm_key_length;
        for max in [50, 80] {
            let key = sys_index_key(&"d".repeat(max), "f");
            assert!(key.len() <= min_lsm_key_length(max), "{}", key.len());
        }
    }

    #[test]
    fn damaged_index_definition_stops_the_recover() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let engine = crate::control::system::open(dir.path()).await.unwrap();
            let unknown_type = br#"{"field":"city","field_type":"Date","domain":"default","created_at":1}"#;
            for value in [&unknown_type[..], b"{"] {
                engine.put(b"__sys:index:default:city", value).await.unwrap();
                let error = IndexRegistry::recover(Arc::clone(&engine)).await.err().expect("the recovery must stop");
                let damaged = error.downcast_ref::<crate::storage::DamagedData>().expect("DamagedData");
                assert_eq!(damaged.path, engine.sstable_dir());
                let text = error.to_string();
                assert!(text.contains("JSON index definition '__sys:index:default:city' cannot be read ("), "{text}");
                assert!(text.ends_with(&format!("; {JSON_ENGINE_REMEDY}")), "{text}");
            }
        })
    }

    // 1. extract_field with a top-level field.
    #[test]
    fn test_extract_top_level_field() {
        let doc = json!({"city": "Berlin", "age": 30});
        assert_eq!(extract_field(&doc, "city"), Some(json!("Berlin")));
    }

    // 2. extract_field with dot notation.
    #[test]
    fn test_extract_nested_field() {
        let doc = json!({"address": {"city": "Berlin", "geo": {"lat": 52.5}}});
        assert_eq!(extract_field(&doc, "address.city"), Some(json!("Berlin")));
        assert_eq!(extract_field(&doc, "address.geo.lat"), Some(json!(52.5)));
    }

    // 3. extract_field with missing path or non-object intermediate → None.
    #[test]
    fn test_extract_missing_path() {
        let doc = json!({"a": {"b": 1}, "s": "str"});
        assert_eq!(extract_field(&doc, "a.x"), None);
        assert_eq!(extract_field(&doc, "nope"), None);
        assert_eq!(extract_field(&doc, "s.deeper"), None);
    }

    // 4. Encoding: strings, booleans, numbers; unsupported values → None.
    #[test]
    fn test_encode_index_values() {
        assert_eq!(
            encode_index_value(&json!("abc"), IndexFieldType::String),
            Some(b"abc".to_vec())
        );
        assert_eq!(
            encode_index_value(&json!(false), IndexFieldType::Boolean),
            Some(vec![0x00])
        );
        assert_eq!(
            encode_index_value(&json!(true), IndexFieldType::Boolean),
            Some(vec![0x01])
        );
        assert_eq!(encode_index_value(&json!(null), IndexFieldType::String), None);
        assert_eq!(encode_index_value(&json!([1, 2]), IndexFieldType::Number), None);
        assert_eq!(encode_index_value(&json!({"a": 1}), IndexFieldType::String), None);
        // Type mismatch produces no entry.
        assert_eq!(encode_index_value(&json!("abc"), IndexFieldType::Number), None);
    }

    // 5. Number encoding sorts lexicographically like the numbers themselves.
    #[test]
    fn test_number_encoding_is_sortable() {
        let enc = |v: f64| encode_index_value(&json!(v), IndexFieldType::Number).unwrap();
        assert!(enc(-100.0) < enc(-1.5));
        assert!(enc(-1.5) < enc(0.0));
        assert!(enc(0.0) < enc(1.0));
        assert!(enc(1.0) < enc(1.5));
        assert!(enc(1.5) < enc(2.0));
        assert!(enc(2.0) < enc(1000.0));
    }

    // 5b. -0.0, 0 and 0.0 are numerically equal and must encode identically
    //     (regression: -0.0 got its own key → false query results around 0).
    #[test]
    fn test_negative_zero_encodes_like_zero() {
        let enc = |v: serde_json::Value| encode_index_value(&v, IndexFieldType::Number).unwrap();
        assert_eq!(enc(json!(-0.0)), enc(json!(0.0)));
        assert_eq!(enc(json!(-0.0)), enc(json!(0)));
    }

    // 5c. Every number has a 16-byte form of its own that sorts by its exact
    //     value; equal numbers share one, however they are written.
    #[test]
    fn exact_number_index_encoding_orders_and_equates_numbers() {
        let enc = |v: &serde_json::Value| encode_index_value(v, IndexFieldType::Number).unwrap();
        let ascending = [
            json!(i64::MIN),
            json!(-9007199254740993i64),
            json!(-9007199254740992.0),
            json!(-1.5),
            json!(0),
            json!(0.5),
            json!(1),
            json!(9007199254740992u64),
            json!(9007199254740993u64),
            json!(9007199254740994u64),
            json!(18014398509481984u64),
            json!(18014398509481985u64),
            json!(18014398509481986u64),
            json!(i64::MAX),
            json!(9223372036854775808u64),
            json!(u64::MAX),
            json!(18446744073709551616.0),
            json!(1e300),
        ];
        for value in &ascending {
            let encoded = enc(value);
            assert_eq!(encoded.len(), 16, "{value}");
            let key = index_key(b"00c0ffee00c0ffee", "n", &encoded, "doc-1");
            let (_, _, parsed, doc_key) = parse_index_key(&key).unwrap();
            assert_eq!((parsed, doc_key.as_str()), (encoded, "doc-1"), "{value}");
        }
        for pair in ascending.windows(2) {
            assert!(enc(&pair[0]) < enc(&pair[1]), "{} < {}", pair[0], pair[1]);
        }
        for (a, b) in [
            (json!(-0.0), json!(0)),
            (json!(1), json!(1.0)),
            (json!(9007199254740992u64), json!(9007199254740992.0)),
            (json!(9223372036854775808u64), json!(9223372036854775808.0)),
            (json!(i64::MIN), json!(-9223372036854775808.0)),
        ] {
            assert_eq!(enc(&a), enc(&b), "{a} = {b}");
        }
    }

    // 6. Index key construction and parsing roundtrip, incl. ':' in values.
    #[test]
    fn test_index_key_roundtrip() {
        let key = index_key(b"00c0ffee00c0ffee", "city", b"Ess:en", "doc-1");
        assert_eq!(key, b"IDX:00c0ffee00c0ffee:city:Ess:en:doc-1".to_vec());
        let (prefix, field, value, doc_key) = parse_index_key(&key).unwrap();
        assert_eq!(prefix, "00c0ffee00c0ffee");
        assert_eq!(field, "city");
        assert_eq!(value, b"Ess:en".to_vec());
        assert_eq!(doc_key, "doc-1");
        assert!(parse_index_key(b"DOC:x:y").is_none());
    }

    // 7. Field path validation.
    #[test]
    fn test_validate_field_path() {
        assert!(validate_field_path("city").is_ok());
        assert!(validate_field_path("address.city").is_ok());
        assert!(validate_field_path("user_name-x").is_ok());
        assert!(validate_field_path("").is_err());
        assert!(validate_field_path(".leading").is_err());
        assert!(validate_field_path("trailing.").is_err());
        assert!(validate_field_path("a..b").is_err());
        assert!(validate_field_path("a:b").is_err());
        assert!(validate_field_path("a b").is_err());
        assert!(validate_field_path(&"a".repeat(MAX_FIELD_PATH_LEN)).is_ok());
        assert!(validate_field_path(&"a".repeat(MAX_FIELD_PATH_LEN + 1)).is_err());
    }

    // 8. A string of 256 bytes stands whole in the key, one of 257 as its
    //    first 256 bytes, 0xFF and the SHA-256 of all of it.
    #[test]
    fn json_index_entry_keeps_a_256_byte_string_and_shortens_a_257_byte_string() {
        let encode = |s: &str| encode_index_value(&json!(s), IndexFieldType::String).unwrap();
        let inline = "é".repeat(128);
        assert_eq!(encode(&inline), inline.as_bytes());

        let long = format!("{}z", "c".repeat(256));
        let mut expected = vec![b'c'; 256];
        expected.push(0xFF);
        expected.extend_from_slice(&Sha256::digest(long.as_bytes()));
        assert_eq!(encode(&long), expected);
    }

    // 8b. Only 289 bytes with 0xFF after the first 256 are a shortened value.
    #[test]
    fn json_index_entry_with_a_shortened_value_is_told_by_length_and_mark() {
        let mut encoded = [b'c'; 290];
        assert_eq!(shortened_value_head(&encoded[..289]), None);
        encoded[256] = 0xFF;
        assert_eq!(shortened_value_head(&encoded[..289]), Some(&[b'c'; 256][..]));
        assert_eq!(shortened_value_head(&encoded[..288]), None);
        assert_eq!(shortened_value_head(&encoded), None);
        assert_eq!(shortened_value_head(b"c"), None);
    }

    // 9. The longest entry key and the longest definition key fit the key
    //    limit of the instance, which follows a higher config value.
    #[test]
    fn json_index_entry_keys_fit_the_engine_limit() {
        use crate::config::{BlockCacheConfig, JsonLsmConfig, JsonStoreConfig};
        let limit = |config: &JsonStoreConfig| {
            crate::engines::json::JsonEngine::lsm_options(config, BlockCacheConfig::default()).engine.max_key_length
        };
        assert_eq!(limit(&JsonStoreConfig::default()), 696);
        let lsm = JsonLsmConfig { max_key_length: 1000, ..Default::default() };
        assert_eq!(limit(&JsonStoreConfig { lsm, ..Default::default() }), 1000);

        let field = "f".repeat(128);
        let longest = index_key(&[b'0'; 16], &field, &[b'v'; 289], &"k".repeat(256));
        assert_eq!(longest.len(), 696);
        assert_eq!(MAX_INDEX_KEY_LEN, 696);
        assert!(sys_index_key(&"d".repeat(438), &field).len() <= 696);
    }
}
