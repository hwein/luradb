//! Catalog for the relational store.
//!
//! A `CAT:` entry describes a table **or** a view (shared per-domain namespace).
//! This is a purely programmatic Rust API — no SQL; the DDL frontend
//! and the write path call into it: in-memory cache + LSM persistence + one
//! `ddl_lock` for the engine. Table/index ids come from a
//! persistent, strictly monotonic per-domain counter whose bump is committed in
//! the **same** `WriteBatch` as the consuming catalog mutation (crash-safe,
//! never reused — a fresh id after `DROP`+re-`CREATE` avoids colliding with
//! orphaned `ROW:`/`IDX:` ranges not yet purged).

use super::domain::{RelDomain, RelDomainRegistry, SYSTEM_PREFIX_LEN};
use super::error::RelStoreError;
use super::types::{ColumnType, ScalarValue};
use crate::engines::lsm::domain::now_secs;
use crate::engines::lsm::engine::{BatchOp, LsmStorageEngine};
use crate::engines::lsm::reader::Snapshot;
use crate::engines::StorageEngine;
use crate::metrics::MetricsStore;
use crate::storage::{DamagedData, REL_ENGINE_REMEDY};
use parking_lot::{RwLock, RwLockWriteGuard};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::Mutex;

const CAT_PREFIX: &[u8] = b"CAT:";
const SYS_CATALOG_SEQ_PREFIX: &[u8] = b"__sys:rel_catalog_seq:";
pub(crate) const MAX_IDENTIFIER_LEN: usize = 50;

/// Normalizes (lowercases) and validates a table/view/column/index identifier:
/// `[a-z_][a-z0-9_]{0,49}`. Stricter than the domain-name rule (no `-`).
fn normalize_identifier(name: &str) -> Result<String, RelStoreError> {
    let lower = name.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENTIFIER_LEN {
        return Err(RelStoreError::InvalidIdentifier(format!(
            "'{name}' must be 1..={MAX_IDENTIFIER_LEN} characters"
        )));
    }
    let first = bytes[0];
    if first != b'_' && !first.is_ascii_lowercase() {
        return Err(RelStoreError::InvalidIdentifier(format!(
            "'{name}' must start with a letter or underscore"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b == b'_' || b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(RelStoreError::InvalidIdentifier(format!(
            "'{name}' may only contain [a-z0-9_]"
        )));
    }
    Ok(lower)
}

/// `CAT:{system_prefix}:{name}` — both parts are colon-free, so the key is
/// unambiguously parseable.
fn cat_key(system_prefix: &[u8], name: &str) -> Vec<u8> {
    let mut k = CAT_PREFIX.to_vec();
    k.extend_from_slice(system_prefix);
    k.push(b':');
    k.extend_from_slice(name.as_bytes());
    k
}

/// `__sys:rel_catalog_seq:{domain}` — the per-domain id counter (self-hosted).
fn seq_key(domain: &str) -> Vec<u8> {
    let mut k = SYS_CATALOG_SEQ_PREFIX.to_vec();
    k.extend_from_slice(domain.as_bytes());
    k
}

/// Lower bound of `rel.lsm.max_key_length` for domain names up to
/// `max_name_length`: the longest management key,
/// `__sys:rel_catalog_seq:{domain}` at a maximal name, plus 1 byte.
pub(crate) fn min_lsm_key_length(max_name_length: usize) -> usize {
    SYS_CATALOG_SEQ_PREFIX.len() + max_name_length + 1
}

/// Splits a `CAT:` key into `(system_prefix, name)`.
fn parse_cat_key(key: &[u8]) -> Option<(Vec<u8>, String)> {
    let rest = key.strip_prefix(CAT_PREFIX)?;
    let pos = rest.iter().position(|&b| b == b':')?;
    let name = std::str::from_utf8(&rest[pos + 1..]).ok()?.to_string();
    Some((rest[..pos].to_vec(), name))
}

/// `None` = no clause; `Null` = explicit `DEFAULT NULL`; `Literal` = a typed
/// constant; `CurrentTimestamp` = `CURRENT_TIMESTAMP` (Timestamp columns only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub enum DefaultValue {
    #[default]
    None,
    Null,
    Literal(ScalarValue),
    CurrentTimestamp,
}

/// A stored column definition. `col_id` is a stable handle across schema changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnDef {
    pub name: String,
    pub col_id: u16,
    pub col_type: ColumnType,
    pub nullable: bool,
    pub primary_key: bool,
    pub autoincrement: bool,
    pub unique: bool,
    pub default: DefaultValue,
    /// Target table name of a `REFERENCES` clause (rel-internal smart link).
    /// Without effect on a `KVREF`/`JSONREF` column, where older tables may hold one.
    pub references: Option<String>,
}

/// A single-column index (v1). A `UNIQUE` column produces an implicit one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexMeta {
    pub name: String,
    pub index_id: u32,
    pub column: String,
    pub unique: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub table_id: u32,
    pub schema_version: u16,
    pub columns: Vec<ColumnDef>,
    pub indexes: Vec<IndexMeta>,
    pub created_at: u64,
    /// Next `col_id` to hand out on `ADD COLUMN` — tracked separately from
    /// `columns` so a `DROP COLUMN` (which removes the entry outright) can
    /// never cause a later `ADD COLUMN` to reuse a retired id (stale
    /// `ROW:` bytes for a dropped column must never be misread as a
    /// same-numbered new column before the next row rewrite purges them).
    pub next_col_id: u16,
}

impl TableSchema {
    /// Type of the (single) primary-key column.
    pub fn primary_key_type(&self) -> Option<ColumnType> {
        self.columns.iter().find(|c| c.primary_key).map(|c| c.col_type)
    }

    /// The index a `UNIQUE` column constraint rests on: the column's first
    /// unique index, whatever its name. A primary key has none, the row key
    /// enforces it.
    fn constraint_index(&self, column: &str) -> Option<&IndexMeta> {
        if !self.columns.iter().any(|c| c.name == column && c.unique && !c.primary_key) {
            return None;
        }
        self.indexes.iter().find(|ix| ix.unique && ix.column == column)
    }

    /// Points the link columns on `from` to `to`; `true` if there was one.
    fn relink(&mut self, from: &str, to: &str) -> bool {
        let mut changed = false;
        for column in self.columns.iter_mut().filter(|c| c.links_to(from)) {
            column.references = Some(to.to_string());
            changed = true;
        }
        changed
    }
}

impl ColumnDef {
    /// Whether rows of this column are checked against table `target`: the
    /// clause of a `KVREF`/`JSONREF` column never is.
    fn links_to(&self, target: &str) -> bool {
        // Row checks look the stored name up case-insensitively.
        self.link_target().is_some_and(|r| r.to_ascii_lowercase() == target)
    }

    /// The table, as stored, whose rows this column's values are checked
    /// against.
    pub(super) fn link_target(&self) -> Option<&str> {
        match self.col_type {
            ColumnType::KvRef | ColumnType::JsonRef => None,
            _ => self.references.as_deref(),
        }
    }
}

/// `table_id` of the target of each link column, by `col_id`; a column whose
/// target is no table is absent.
pub(super) type LinkTargets = HashMap<u16, u32>;

/// The link columns on table `target` among `objects`, sorted, each with the
/// way to remove it.
fn references_to(objects: &HashMap<String, CatalogEntry>, target: &str) -> Vec<String> {
    let tables = objects.values().filter_map(|e| match e {
        CatalogEntry::Table(t) => Some(t),
        CatalogEntry::View(_) => None,
    });
    let mut places: Vec<String> = tables
        .flat_map(|table| {
            table.columns.iter().filter(|c| c.links_to(target)).map(|column| {
                let name = &table.name;
                let remedy = if column.primary_key || table.constraint_index(&column.name).is_some() {
                    format!("drop table {name}")
                } else if table.indexes.iter().any(|ix| ix.column == column.name) {
                    "drop its indexes, then the column".to_string()
                } else {
                    "drop the column".to_string()
                };
                format!("{name}.{} ({remedy})", column.name)
            })
        })
        .collect();
    places.sort();
    places
}

/// A view: only the raw SELECT text is stored here. Binding/validation/inlining
/// live in `view.rs`. A view has no `table_id` (no rows/indexes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewSchema {
    pub name: String,
    pub sql: String,
    pub created_at: u64,
}

/// A catalog object: a table or a view. They share one per-domain namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CatalogEntry {
    Table(TableSchema),
    View(ViewSchema),
}

impl CatalogEntry {
    pub fn name(&self) -> &str {
        match self {
            CatalogEntry::Table(t) => &t.name,
            CatalogEntry::View(v) => &v.name,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ColumnInput {
    pub name: String,
    pub col_type: ColumnType,
    pub nullable: bool,
    pub primary_key: bool,
    pub autoincrement: bool,
    pub unique: bool,
    pub default: DefaultValue,
    pub references: Option<String>,
}

impl ColumnInput {
    /// A nullable, non-key column with no default — tweak fields as needed.
    pub fn new(name: &str, col_type: ColumnType) -> Self {
        Self {
            name: name.to_string(),
            col_type,
            nullable: true,
            primary_key: false,
            autoincrement: false,
            unique: false,
            default: DefaultValue::None,
            references: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TableInput {
    pub name: String,
    pub columns: Vec<ColumnInput>,
}

/// An index of a table being restored, under its stored name.
#[derive(Debug, Clone)]
pub struct IndexInput {
    pub name: String,
    pub column: String,
    pub unique: bool,
}

/// Catalog limits: `max_tables_per_domain` from the `[rel]`
/// config, the other two fixed.
#[derive(Debug, Clone, Copy)]
pub struct CatalogLimits {
    pub max_columns: usize,
    pub max_indexes_per_table: usize,
    pub max_tables_per_domain: usize,
}

/// What an id is reserved for.
#[derive(Debug, Clone, Copy)]
enum Reserved {
    Table,
    /// An index on this column of this table.
    Index { table_id: u32, col_id: u16 },
}

type ReservedIds = Arc<parking_lot::Mutex<HashMap<(Vec<u8>, u32), Reserved>>>;

/// RAII cleanup for an id reserved by [`RelCatalog::create_index_reserve`] or
/// [`RelCatalog::create_table_reserve`] but not yet catalog-visible. Held
/// across the index backfill or the table import, its `Drop` frees the
/// reservation however that ends, a dropped request included, so orphaned
/// `IDX:` bytes become reapable again. `CREATE INDEX` calls
/// [`disarm`](Self::disarm) after `create_index_commit`, which already freed
/// the reservation and made the index catalog-live.
pub(crate) struct IdReservationGuard {
    reserved: ReservedIds,
    key: (Vec<u8>, u32),
    armed: bool,
}

impl IdReservationGuard {
    /// Success path: the reservation is already gone (freed by
    /// `create_index_commit`), so drop without touching the map.
    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for IdReservationGuard {
    fn drop(&mut self) {
        if self.armed {
            self.reserved.lock().remove(&self.key);
        }
    }
}

pub struct RelCatalog {
    /// system_prefix → (object name → entry). Keyed by prefix so recovery is
    /// self-contained (no registry lookup needed to rebuild it).
    entries: RwLock<HashMap<Vec<u8>, HashMap<String, CatalogEntry>>>,
    /// domain name → highest id handed out so far (0 = none).
    seq: RwLock<HashMap<String, u32>>,
    /// `(system_prefix, id)` reserved between `create_index_reserve` and
    /// `create_index_commit`, or `create_table_reserve` and
    /// `create_table_commit`: the id is already past the high-water mark but
    /// not yet catalog-live, so the orphan sweep must spare it and the bytes
    /// under it, and its domain is not finalized. Never persisted — after a
    /// crash the map is empty and the then-orphaned bytes are reaped normally.
    reserved_ids: ReservedIds,
    engine: Arc<LsmStorageEngine>,
    /// Serializes check-then-act catalog mutations.
    ddl_lock: Mutex<()>,
    limits: CatalogLimits,
    metrics: Arc<MetricsStore>,
    /// Test-only: how often [`Self::entries_mut`] locked the cache.
    #[cfg(test)]
    cache_writes: std::sync::atomic::AtomicUsize,
}

impl RelCatalog {
    /// Rebuilds the cache and the id counters by scanning the `CAT:` and
    /// `__sys:rel_catalog_seq:` prefixes. Fails with [`DamagedData`] at the
    /// first entry it cannot read: left out, its table would look dropped and
    /// the orphan sweep would delete its rows. `domains` names the domain of
    /// that entry.
    pub async fn recover(
        engine: Arc<LsmStorageEngine>,
        domains: &RelDomainRegistry,
        limits: CatalogLimits,
        metrics: Arc<MetricsStore>,
    ) -> anyhow::Result<Self> {
        let entries = scan_catalog_entries(&engine, domains).await?;
        let seq = scan_seq_counters(&engine).await?;
        Ok(Self {
            entries: RwLock::new(entries),
            seq: RwLock::new(seq),
            reserved_ids: ReservedIds::default(),
            engine,
            ddl_lock: Mutex::new(()),
            limits,
            metrics,
            #[cfg(test)]
            cache_writes: Default::default(),
        })
    }

    /// The cache for one change; everything changed under one guard becomes
    /// visible to readers at once.
    fn entries_mut(&self) -> RwLockWriteGuard<'_, HashMap<Vec<u8>, HashMap<String, CatalogEntry>>> {
        #[cfg(test)]
        self.cache_writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.entries.write()
    }

    /// Returns once the catalog change in progress, if any, ended.
    pub(super) async fn quiesce(&self) {
        drop(self.ddl_lock.lock().await);
    }

    /// Validates and creates a table, assigning `table_id` and `index_id`s from
    /// the per-domain counter; the counter bump and the `CAT:` entry are
    /// committed in one atomic `WriteBatch`.
    pub async fn create_table(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        input: TableInput,
    ) -> Result<TableSchema, RelStoreError> {
        let name = normalize_identifier(&input.name)?;
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let (schema, new_last) = self.plan_table(&dom, name, &input)?;
        let entry = CatalogEntry::Table(schema.clone());
        self.engine
            .write_batch(vec![
                BatchOp::Put {
                    key: seq_key(&dom.name),
                    value: serde_json::to_vec(&new_last)?,
                },
                BatchOp::Put {
                    key: cat_key(&dom.system_prefix, &schema.name),
                    value: serde_json::to_vec(&entry)?,
                },
            ])
            .await?;

        self.seq.write().insert(dom.name.clone(), new_last);
        self.table_created(&dom, entry);
        Ok(schema)
    }

    /// First half of creating a table together with its rows: validates it
    /// like [`Self::create_table`] and assigns its id, but writes the id
    /// counter alone. The table stays invisible until
    /// [`Self::create_table_commit`]; until the returned guard drops, the
    /// orphan sweep spares the `table_id` and the domain is not finalized.
    /// Index ids are not reserved: the input must have no UNIQUE column.
    pub(crate) async fn create_table_reserve(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        input: TableInput,
    ) -> Result<(RelDomain, TableSchema, IdReservationGuard), RelStoreError> {
        let name = normalize_identifier(&input.name)?;
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let (schema, new_last) = self.plan_table(&dom, name, &input)?;
        self.engine.put(&seq_key(&dom.name), &serde_json::to_vec(&new_last)?).await?;
        self.seq.write().insert(dom.name.clone(), new_last);
        self.reserved_ids.lock().insert((dom.system_prefix.clone(), schema.table_id), Reserved::Table);
        let reservation = self.id_reservation_guard(&dom.system_prefix, schema.table_id);
        Ok((dom, schema, reservation))
    }

    /// Second half: writes the catalog entry of a reserved table and `rows`,
    /// its row operations, in one atomic batch. The caller holds the engine
    /// write guard, which is always taken before the `ddl_lock`, so the
    /// purger finds the domain without rows or with all of these.
    pub(crate) async fn create_table_commit(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        schema: &TableSchema,
        rows: Vec<BatchOp>,
    ) -> Result<(), RelStoreError> {
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        self.check_name_free(&dom, &schema.name)?;
        self.check_object_limit(&dom)?;
        let entry = CatalogEntry::Table(schema.clone());
        let mut ops = rows;
        ops.push(BatchOp::Put {
            key: cat_key(&dom.system_prefix, &schema.name),
            value: serde_json::to_vec(&entry)?,
        });
        self.engine.write_batch(ops).await?;
        self.table_created(&dom, entry);
        Ok(())
    }

    /// Validates a table to create in `dom` under the normalized `name` and
    /// assigns `table_id` and `index_id`s. Returns it with the id counter to
    /// write.
    fn plan_table(
        &self,
        dom: &RelDomain,
        name: String,
        input: &TableInput,
    ) -> Result<(TableSchema, u32), RelStoreError> {
        let prefix = &dom.system_prefix;
        self.check_name_free(dom, &name)?;

        let (columns, unique_columns) = self.validate_columns(prefix, &dom.name, input)?;

        if columns.len() > self.limits.max_columns {
            return Err(RelStoreError::LimitExceeded {
                which: "max_columns".to_string(),
                max: self.limits.max_columns,
            });
        }
        if unique_columns.len() > self.limits.max_indexes_per_table {
            return Err(RelStoreError::LimitExceeded {
                which: "max_indexes_per_table".to_string(),
                max: self.limits.max_indexes_per_table,
            });
        }
        self.check_object_limit(dom)?;

        // Reserve 1 table_id + one index_id per unique column.
        let last = self.last_allocated_id(&dom.name, prefix);
        let need = 1 + unique_columns.len() as u64;
        let new_last = (last as u64)
            .checked_add(need)
            .filter(|v| *v <= u32::MAX as u64)
            .ok_or_else(|| RelStoreError::IdSpaceExhausted(dom.name.clone()))? as u32;
        let indexes: Vec<IndexMeta> = unique_columns
            .iter()
            .enumerate()
            .map(|(i, column)| IndexMeta {
                name: format!("{name}_{column}_key"),
                index_id: last + 2 + i as u32,
                column: column.clone(),
                unique: true,
            })
            .collect();

        let next_col_id = columns.len() as u16 + 1;
        let schema = TableSchema {
            name,
            table_id: last + 1,
            schema_version: 1,
            columns,
            indexes,
            created_at: now_secs(),
            next_col_id,
        };
        Ok((schema, new_last))
    }

    fn check_name_free(&self, dom: &RelDomain, name: &str) -> Result<(), RelStoreError> {
        if self.entries.read().get(&dom.system_prefix).is_some_and(|m| m.contains_key(name)) {
            return Err(RelStoreError::TableAlreadyExists {
                domain: dom.name.clone(),
                name: name.to_string(),
            });
        }
        Ok(())
    }

    fn check_object_limit(&self, dom: &RelDomain) -> Result<(), RelStoreError> {
        self.check_object_count(self.entries.read().get(&dom.system_prefix).map_or(0, |m| m.len()))
    }

    /// Fails when a domain with `count` tables and views takes no further one.
    fn check_object_count(&self, count: usize) -> Result<(), RelStoreError> {
        if count >= self.limits.max_tables_per_domain {
            return Err(RelStoreError::LimitExceeded {
                which: "max_tables_per_domain".to_string(),
                max: self.limits.max_tables_per_domain,
            });
        }
        Ok(())
    }

    /// Makes a written table visible and counts it.
    fn table_created(&self, dom: &RelDomain, entry: CatalogEntry) {
        let count = self.cache_insert(dom.system_prefix.clone(), entry.name().to_string(), entry);
        self.metrics.record_rel_ddl_create();
        self.metrics.set_rel_catalog_objects(&dom.name, count as u64);
    }

    /// Recreates a table from a backup with exactly the given columns and
    /// indexes under their stored names, after the limit, key and DEFAULT
    /// checks of [`Self::create_table`]. No implicit index is added for a
    /// UNIQUE column and no `REFERENCES` target is resolved, since a source
    /// catalog may legally hold cycles, dangling targets and renamed implicit
    /// indexes. Ids are assigned afresh.
    pub async fn restore_table(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        input: TableInput,
        indexes: Vec<IndexInput>,
    ) -> Result<TableSchema, RelStoreError> {
        let mut schema = self.check_restored_table(&input, &indexes)?;
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();
        self.check_restored_table_fits(self.entries.read().get(&prefix), &dom.name, &schema)?;

        let last = self.last_allocated_id(&dom.name, &prefix);
        let new_last = (last as u64)
            .checked_add(1 + schema.indexes.len() as u64)
            .filter(|v| *v <= u32::MAX as u64)
            .ok_or_else(|| RelStoreError::IdSpaceExhausted(dom.name.clone()))? as u32;
        schema.table_id += last;
        for ix in &mut schema.indexes {
            ix.index_id += last;
        }

        let name = schema.name.clone();
        let entry = CatalogEntry::Table(schema.clone());
        self.engine
            .write_batch(vec![
                BatchOp::Put { key: seq_key(&dom.name), value: serde_json::to_vec(&new_last)? },
                BatchOp::Put { key: cat_key(&prefix, &name), value: serde_json::to_vec(&entry)? },
            ])
            .await?;
        self.seq.write().insert(dom.name.clone(), new_last);
        let count = self.cache_insert(prefix, name, entry);
        self.metrics.record_rel_ddl_create();
        self.metrics.set_rel_catalog_objects(&dom.name, count as u64);
        Ok(schema)
    }

    /// The checks of [`Self::restore_table`] that need no catalog; returns
    /// the table with ids counted from 1.
    pub(crate) fn check_restored_table(
        &self,
        input: &TableInput,
        indexes: &[IndexInput],
    ) -> Result<TableSchema, RelStoreError> {
        let name = normalize_identifier(&input.name)?;
        // Before the loop: its duplicate-name check is quadratic.
        if input.columns.len() > self.limits.max_columns {
            return Err(RelStoreError::LimitExceeded {
                which: "max_columns".to_string(),
                max: self.limits.max_columns,
            });
        }

        let mut columns: Vec<ColumnDef> = Vec::with_capacity(input.columns.len());
        for (idx, col) in input.columns.iter().enumerate() {
            let cname = normalize_identifier(&col.name)?;
            if columns.iter().any(|c| c.name == cname) {
                return Err(RelStoreError::InvalidSchema(format!("duplicate column '{cname}'")));
            }
            Self::check_key_rules(&cname, col)?;
            Self::check_default(&cname, col.col_type, &col.default)?;
            columns.push(ColumnDef {
                name: cname,
                col_id: (idx + 1) as u16,
                col_type: col.col_type,
                nullable: !col.primary_key && col.nullable,
                primary_key: col.primary_key,
                autoincrement: col.autoincrement,
                unique: col.unique,
                default: col.default.clone(),
                references: col.references.clone(),
            });
        }
        let pk_count = columns.iter().filter(|c| c.primary_key).count();
        if pk_count != 1 {
            return Err(RelStoreError::InvalidSchema(format!(
                "table '{name}' must have exactly one primary key (has {pk_count})"
            )));
        }
        if indexes.len() > self.limits.max_indexes_per_table {
            return Err(RelStoreError::LimitExceeded {
                which: "max_indexes_per_table".to_string(),
                max: self.limits.max_indexes_per_table,
            });
        }
        let mut metas: Vec<IndexMeta> = Vec::with_capacity(indexes.len());
        for (ix, index_id) in indexes.iter().zip(2..) {
            let index_name = normalize_identifier(&ix.name)?;
            let column = ix.column.to_ascii_lowercase();
            if !columns.iter().any(|c| c.name == column) {
                return Err(RelStoreError::ColumnNotFound { table: name, name: column });
            }
            metas.push(IndexMeta { name: index_name, index_id, column, unique: ix.unique });
        }
        Ok(TableSchema {
            name,
            table_id: 1,
            schema_version: 1,
            next_col_id: columns.len() as u16 + 1,
            columns,
            indexes: metas,
            created_at: now_secs(),
        })
    }

    /// The checks of [`Self::restore_table`] against `objects`, those of
    /// `domain`, and the storage limits.
    fn check_restored_table_fits(
        &self,
        objects: Option<&HashMap<String, CatalogEntry>>,
        domain: &str,
        schema: &TableSchema,
    ) -> Result<(), RelStoreError> {
        if objects.is_some_and(|m| m.contains_key(&schema.name)) {
            return Err(RelStoreError::TableAlreadyExists { domain: domain.to_string(), name: schema.name.clone() });
        }
        self.check_object_count(objects.map_or(0, |m| m.len()))?;
        for (i, ix) in schema.indexes.iter().enumerate() {
            let taken = objects.is_some_and(|m| has_index(m, &ix.name));
            if taken || schema.indexes[..i].iter().any(|other| other.name == ix.name) {
                return Err(RelStoreError::IndexAlreadyExists { domain: domain.to_string(), name: ix.name.clone() });
            }
        }
        self.engine.validate_batch_ops(&[BatchOp::Put { key: seq_key(domain), value: Vec::new() }])?;
        self.check_entry_fits(CatalogEntry::Table(schema.clone()))
    }

    /// Fails when the storage refuses `entry` for its name or size. Counts the
    /// ids and the creation time at their longest, so the answer is the same
    /// whichever ones the entry gets when it is written.
    fn check_entry_fits(&self, mut entry: CatalogEntry) -> Result<(), RelStoreError> {
        match &mut entry {
            CatalogEntry::Table(table) => {
                table.table_id = u32::MAX;
                table.indexes.iter_mut().for_each(|ix| ix.index_id = u32::MAX);
                table.created_at = u64::MAX;
            }
            CatalogEntry::View(view) => view.created_at = u64::MAX,
        }
        let key = cat_key(&[0; SYSTEM_PREFIX_LEN], entry.name());
        Ok(self.engine.validate_batch_ops(&[BatchOp::Put { key, value: serde_json::to_vec(&entry)? }])?)
    }

    /// Adds a table of a backup to `objects`, the tables and views the backup
    /// has of `domain` before it. Fails as [`Self::restore_table`] fails in a
    /// domain that holds just these; writes nothing.
    pub(crate) fn add_restored_table(
        &self,
        objects: &mut HashMap<String, CatalogEntry>,
        domain: &str,
        input: &TableInput,
        indexes: &[IndexInput],
    ) -> Result<(), RelStoreError> {
        let schema = self.check_restored_table(input, indexes)?;
        self.check_restored_table_fits(Some(objects), domain, &schema)?;
        objects.insert(schema.name.clone(), CatalogEntry::Table(schema));
        Ok(())
    }

    /// [`Self::add_restored_table`] for a view; keeps its name alone.
    pub(crate) fn add_restored_view(
        &self,
        objects: &mut HashMap<String, CatalogEntry>,
        domain: &str,
        name: &str,
        sql: &str,
    ) -> Result<(), RelStoreError> {
        let mut view = ViewSchema { name: normalize_identifier(name)?, sql: sql.to_string(), created_at: now_secs() };
        self.check_view_fits(objects, domain, &view)?;
        view.sql = String::new();
        objects.insert(view.name.clone(), CatalogEntry::View(view));
        Ok(())
    }

    /// The checks of a view against `objects`, those of `domain`, and the
    /// storage limits. No `CREATE VIEW` reaches the size limit: a statement is
    /// far shorter.
    fn check_view_fits(
        &self,
        objects: &HashMap<String, CatalogEntry>,
        domain: &str,
        view: &ViewSchema,
    ) -> Result<(), RelStoreError> {
        if objects.contains_key(&view.name) {
            return Err(RelStoreError::ObjectAlreadyExists { domain: domain.to_string(), name: view.name.clone() });
        }
        self.check_object_count(objects.len())?;
        self.check_entry_fits(CatalogEntry::View(view.clone()))
    }

    /// The catalog objects stored under `prefix` as of `snapshot`, read from
    /// storage rather than the cache; an unreadable entry is skipped.
    pub(crate) async fn entries_at(&self, prefix: &[u8], snapshot: &Snapshot) -> Result<Vec<CatalogEntry>, RelStoreError> {
        let mut scan = CAT_PREFIX.to_vec();
        scan.extend_from_slice(prefix);
        scan.push(b':');
        let mut out = Vec::new();
        for key in self.engine.scan_keys_with_snapshot(&scan, snapshot).await? {
            let Some(bytes) = self.engine.get_with_snapshot(&key, snapshot).await?.into_option() else {
                continue;
            };
            match serde_json::from_slice::<CatalogEntry>(&bytes) {
                Ok(entry) => out.push(entry),
                Err(e) => tracing::warn!("[RelCatalog] cannot deserialize catalog entry at {:?}: {e}", key),
            }
        }
        Ok(out)
    }

    /// Stores a view's raw SELECT text unvalidated (binding → `view.rs`). Views
    /// consume no id.
    pub async fn create_view(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        name: &str,
        sql: &str,
    ) -> Result<ViewSchema, RelStoreError> {
        self.create_view_checked(domains, domain, name, sql, |_| Ok(())).await
    }

    /// Like [`create_view`], but runs `validate` against the domain's current
    /// object map under the *same* `ddl_lock` acquisition, before the
    /// collision/limit checks: CREATE VIEW's deep bind and
    /// its storage thus run in one atomic critical section — no concurrent
    /// DDL can invalidate the view between validation and storage.
    pub async fn create_view_checked(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        name: &str,
        sql: &str,
        validate: impl FnOnce(&HashMap<String, CatalogEntry>) -> Result<(), RelStoreError>,
    ) -> Result<ViewSchema, RelStoreError> {
        let name = normalize_identifier(name)?;
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let current = self.entries.read().get(&prefix).cloned().unwrap_or_default();
        validate(&current)?;

        let view = ViewSchema {
            name: name.clone(),
            sql: sql.to_string(),
            created_at: now_secs(),
        };
        self.check_view_fits(&current, &dom.name, &view)?;
        let entry = CatalogEntry::View(view.clone());
        self.engine
            .put(&cat_key(&prefix, &name), &serde_json::to_vec(&entry)?)
            .await?;

        let count = self.cache_insert(prefix, name, entry);
        self.metrics.record_rel_ddl_create();
        self.metrics.set_rel_catalog_objects(&dom.name, count as u64);
        Ok(view)
    }

    /// Fetches a table or view by name (case-insensitive). `404` if absent.
    pub fn get(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        name: &str,
    ) -> Result<CatalogEntry, RelStoreError> {
        let dom = domains.require_active(domain)?;
        let key = name.to_ascii_lowercase();
        self.entries
            .read()
            .get(&dom.system_prefix)
            .and_then(|m| m.get(&key))
            .cloned()
            .ok_or(RelStoreError::ObjectNotFound {
                domain: dom.name,
                name: key,
            })
    }

    /// The id of the table [`Self::writable_table`] returns.
    pub(super) fn writable_table_id(&self, dom: &RelDomain, name: &str) -> Result<u32, RelStoreError> {
        let cache = self.entries.read();
        Ok(find_writable(cache.get(&dom.system_prefix), &dom.name, name)?.table_id)
    }

    /// The table row statements on `name` write to and the targets of its link
    /// columns, from one look at the cache. A view is `NotWritable`.
    pub(super) fn writable_table(
        &self,
        dom: &RelDomain,
        name: &str,
    ) -> Result<(TableSchema, LinkTargets), RelStoreError> {
        let cache = self.entries.read();
        let objects = cache.get(&dom.system_prefix);
        let table = find_writable(objects, &dom.name, name)?;
        let target_id = |column: &ColumnDef| match objects?.get(&column.link_target()?.to_ascii_lowercase())? {
            CatalogEntry::Table(target) => Some((column.col_id, target.table_id)),
            CatalogEntry::View(_) => None,
        };
        let links = table.columns.iter().filter_map(target_id).collect();
        Ok((table.clone(), links))
    }

    /// Lists all catalog objects (tables + views) of the domain.
    pub fn list(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
    ) -> Result<Vec<CatalogEntry>, RelStoreError> {
        let dom = domains.require_active(domain)?;
        Ok(self
            .entries
            .read()
            .get(&dom.system_prefix)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default())
    }

    /// Removes a catalog object. Ids are **not** released (the counter only
    /// moves forward). A background purge removes its data later.
    ///
    /// Named `drop_object`, not `drop`: an inherent `drop` is shadowed by
    /// `<Arc<Self> as Drop>::drop` in method resolution (the store is held as
    /// `Arc<RelCatalog>`), which would make the method uncallable.
    pub async fn drop_object(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        name: &str,
    ) -> Result<(), RelStoreError> {
        self.drop_object_checked(domains, domain, name, |_, _| Ok(())).await
    }

    /// Like [`drop_object`], but runs `check` — under the same `ddl_lock`
    /// acquisition as the delete — with both the just-removed [`CatalogEntry`]
    /// and the *prospective* per-domain map (the current one with `name`
    /// removed). The removed entry lets `DROP TABLE`/`DROP VIEW` verify the
    /// object's *kind* atomically with the delete, closing the check-then-lock
    /// TOCTOU where a concurrent re-`CREATE` of the same name as a different
    /// kind could otherwise be dropped by mistake; the map lets a
    /// view depending on `name` be caught atomically too. After `check`, a
    /// table that a `REFERENCES` column of another table points to is refused.
    pub async fn drop_object_checked(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        name: &str,
        check: impl FnOnce(&CatalogEntry, &HashMap<String, CatalogEntry>) -> Result<(), RelStoreError>,
    ) -> Result<(), RelStoreError> {
        let key = name.to_ascii_lowercase();
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let mut prospective = self.entries.read().get(&prefix).cloned().unwrap_or_default();
        let removed = match prospective.remove(&key) {
            Some(entry) => entry,
            None => {
                return Err(RelStoreError::ObjectNotFound {
                    domain: dom.name,
                    name: key,
                })
            }
        };
        check(&removed, &prospective)?;
        if let CatalogEntry::Table(table) = &removed {
            let references = references_to(&prospective, &table.name);
            if !references.is_empty() {
                return Err(RelStoreError::TableReferenced { table: key, references });
            }
        }

        self.engine.delete(&cat_key(&prefix, &key)).await?;
        let count = {
            let mut cache = self.entries_mut();
            match cache.get_mut(&prefix) {
                Some(m) => {
                    m.remove(&key);
                    m.len()
                }
                None => 0,
            }
        };
        self.metrics.record_rel_ddl_drop();
        self.metrics.set_rel_catalog_objects(&dom.name, count as u64);
        Ok(())
    }

    /// Removes every `CAT:` entry and the id counter of a domain — called by
    /// the domain purger during finalization, after the data keys are
    /// gone. Returns `false` and removes nothing while an id of the domain is
    /// reserved: a new domain of the same name would share its key prefix and
    /// hand out the same ids, so a table import or `CREATE INDEX` still
    /// running must not outlive this one.
    pub(crate) async fn purge_domain_definitions(
        &self,
        domain: &RelDomain,
    ) -> Result<bool, RelStoreError> {
        let _guard = self.ddl_lock.lock().await;
        if self.reserved_ids.lock().keys().any(|(prefix, _)| *prefix == domain.system_prefix) {
            return Ok(false);
        }
        let mut scan = CAT_PREFIX.to_vec();
        scan.extend_from_slice(&domain.system_prefix);
        scan.push(b':');
        for key in self.engine.scan_keys(&scan).await? {
            self.engine.delete(&key).await?;
        }
        self.engine.delete(&seq_key(&domain.name)).await?;
        self.entries_mut().remove(&domain.system_prefix);
        self.seq.write().remove(&domain.name);
        self.metrics.set_rel_catalog_objects(&domain.name, 0);
        Ok(true)
    }

    /// Whether `id` belongs to a live table or index under `prefix` (for the
    /// orphan sweep). Cache-only read.
    pub(crate) fn is_id_live(&self, prefix: &[u8], id: u32) -> bool {
        self.entries.read().get(prefix).is_some_and(|m| {
            m.values().any(|entry| match entry {
                CatalogEntry::Table(t) => t.table_id == id || t.indexes.iter().any(|ix| ix.index_id == id),
                CatalogEntry::View(_) => false,
            })
        })
    }

    /// The domain's catalog id high-water mark (`__sys:rel_catalog_seq:{name}`),
    /// the upper bound of all ids ever handed out; `0` if it never allocated one.
    /// Cache-only read.
    pub(crate) fn allocated_id_high_watermark(&self, domain: &RelDomain) -> u32 {
        self.seq.read().get(&domain.name).copied().unwrap_or(0)
    }

    /// Whether `(prefix, id)` is currently reserved by an in-flight
    /// `CREATE INDEX` or table import. The orphan sweep calls this
    /// to spare a reserved-but-not-yet-catalog-live id. Lock held only
    /// for the probe.
    pub(crate) fn is_id_reserved(&self, prefix: &[u8], id: u32) -> bool {
        self.reserved_ids.lock().contains_key(&(prefix.to_vec(), id))
    }

    /// A cleanup guard for an id already reserved — see
    /// [`IdReservationGuard`]. `ddl.rs` builds one right
    /// after reserving so a backfill abort frees the reservation via `Drop`.
    pub(crate) fn id_reservation_guard(&self, prefix: &[u8], id: u32) -> IdReservationGuard {
        IdReservationGuard {
            reserved: Arc::clone(&self.reserved_ids),
            key: (prefix.to_vec(), id),
            armed: true,
        }
    }

    /// The highest live table/index id under `prefix` (`0` if none).
    fn max_live_id(&self, prefix: &[u8]) -> u32 {
        self.entries.read().get(prefix).map_or(0, |m| {
            m.values()
                .filter_map(|e| match e {
                    CatalogEntry::Table(t) => t
                        .indexes
                        .iter()
                        .map(|ix| ix.index_id)
                        .chain(std::iter::once(t.table_id))
                        .max(),
                    CatalogEntry::View(_) => None,
                })
                .max()
                .unwrap_or(0)
        })
    }

    /// The domain's last-allocated id: the persisted `__sys:rel_catalog_seq`
    /// counter, floored to [`max_live_id`](Self::max_live_id). The floor makes
    /// a lost SEQ value (which leaves the domain at `0`; an unreadable one
    /// stops the start) unable to reissue an id that a live
    /// `table_id`/`index_id` already occupies — the collision that would smear
    /// a fresh table over an existing `ROW:`/`IDX:` range.
    fn last_allocated_id(&self, domain_name: &str, prefix: &[u8]) -> u32 {
        let persisted = self.seq.read().get(domain_name).copied().unwrap_or(0);
        persisted.max(self.max_live_id(prefix))
    }

    /// Inserts into the cache and returns the domain's new object count.
    fn cache_insert(&self, prefix: Vec<u8>, name: String, entry: CatalogEntry) -> usize {
        let mut cache = self.entries_mut();
        let m = cache.entry(prefix).or_default();
        m.insert(name, entry);
        m.len()
    }

    /// The prospective per-domain map for an in-place table-schema change
    /// (`DROP COLUMN`/`RENAME COLUMN`): current entries with
    /// `schema`'s own (already-mutated, not yet persisted) form substituted in.
    fn table_prospective(&self, prefix: &[u8], schema: &TableSchema) -> HashMap<String, CatalogEntry> {
        let mut prospective = self.entries.read().get(prefix).cloned().unwrap_or_default();
        prospective.insert(schema.name.clone(), CatalogEntry::Table(schema.clone()));
        prospective
    }

    /// The `max_columns` cap, so a caller can reject an oversized schema
    /// before doing per-column work (`create_table` enforces it again).
    pub(crate) fn max_columns(&self) -> usize {
        self.limits.max_columns
    }

    /// Validates all columns and returns `(stored columns, unique column names)`.
    fn validate_columns(
        &self,
        prefix: &[u8],
        domain_name: &str,
        input: &TableInput,
    ) -> Result<(Vec<ColumnDef>, Vec<String>), RelStoreError> {
        let mut columns = Vec::with_capacity(input.columns.len());
        let mut unique_columns = Vec::new();
        let mut seen = HashSet::new();
        let mut pk_count = 0usize;

        for (idx, col) in input.columns.iter().enumerate() {
            let cname = normalize_identifier(&col.name)?;
            if !seen.insert(cname.clone()) {
                return Err(RelStoreError::InvalidSchema(format!(
                    "duplicate column '{cname}'"
                )));
            }

            let (def, is_pk) = self.build_column_def(prefix, domain_name, idx, col)?;
            if is_pk {
                pk_count += 1;
            }
            // The PK *is* the row key — a `PRIMARY KEY UNIQUE` column needs no
            // separate unique index.
            if col.unique && !is_pk {
                unique_columns.push(cname);
            }
            columns.push(def);
        }

        if pk_count != 1 {
            return Err(RelStoreError::InvalidSchema(format!(
                "table '{}' must have exactly one primary key (has {pk_count})",
                input.name
            )));
        }
        Ok((columns, unique_columns))
    }

    /// Validates one column beyond the duplicate-name check — PK type,
    /// AUTOINCREMENT, DEFAULT, REFERENCES, in that order — and builds its
    /// `ColumnDef`. Returns whether it is a primary key, for the caller's
    /// `pk_count` aggregation.
    fn build_column_def(
        &self,
        prefix: &[u8],
        domain_name: &str,
        idx: usize,
        col: &ColumnInput,
    ) -> Result<(ColumnDef, bool), RelStoreError> {
        let cname = normalize_identifier(&col.name)?;
        Self::check_key_rules(&cname, col)?;
        Self::check_default(&cname, col.col_type, &col.default)?;
        let references =
            self.resolve_references(prefix, domain_name, &cname, col.col_type, &col.references)?;

        Ok((
            ColumnDef {
                name: cname,
                col_id: (idx + 1) as u16,
                col_type: col.col_type,
                nullable: !col.primary_key && col.nullable, // PK is implicitly NOT NULL
                primary_key: col.primary_key,
                autoincrement: col.autoincrement,
                unique: col.unique,
                default: col.default.clone(),
                references,
            },
            col.primary_key,
        ))
    }

    /// PK type and AUTOINCREMENT rules of one column.
    fn check_key_rules(cname: &str, col: &ColumnInput) -> Result<(), RelStoreError> {
        if col.primary_key && !matches!(col.col_type, ColumnType::Integer | ColumnType::Text) {
            return Err(RelStoreError::InvalidSchema(format!(
                "primary key '{cname}' must be Integer or Text"
            )));
        }
        if col.autoincrement && !(col.primary_key && col.col_type == ColumnType::Integer) {
            return Err(RelStoreError::InvalidSchema(format!(
                "AUTOINCREMENT requires an Integer primary key ('{cname}')"
            )));
        }
        Ok(())
    }

    /// Checks a `DEFAULT` clause against its column's type — shared by
    /// `CREATE TABLE` (`validate_columns`) and `ALTER TABLE ADD COLUMN`.
    fn check_default(
        cname: &str,
        col_type: ColumnType,
        default: &DefaultValue,
    ) -> Result<(), RelStoreError> {
        match default {
            DefaultValue::None | DefaultValue::Null => Ok(()),
            DefaultValue::Literal(v) => {
                if v.matches_type(col_type) {
                    Ok(())
                } else {
                    Err(RelStoreError::TypeMismatch {
                        context: format!("DEFAULT of column '{cname}'"),
                        expected: format!("{col_type:?}"),
                        actual: scalar_kind(v).to_string(),
                    })
                }
            }
            DefaultValue::CurrentTimestamp => {
                if col_type == ColumnType::Timestamp {
                    Ok(())
                } else {
                    Err(RelStoreError::InvalidSchema(format!(
                        "CURRENT_TIMESTAMP default requires a Timestamp column ('{cname}')"
                    )))
                }
            }
        }
    }

    /// Resolves and type-checks a `REFERENCES` target — shared by `CREATE
    /// TABLE` and `ALTER TABLE ADD COLUMN`.
    /// `KVREF`/`JSONREF` columns take none: they point to a key or a document.
    fn resolve_references(
        &self,
        prefix: &[u8],
        domain_name: &str,
        cname: &str,
        col_type: ColumnType,
        references: &Option<String>,
    ) -> Result<Option<String>, RelStoreError> {
        let Some(target) = references else {
            return Ok(None);
        };
        let link = match col_type {
            ColumnType::KvRef => Some(("KVREF", "a key-value entry")),
            ColumnType::JsonRef => Some(("JSONREF", "a JSON document")),
            _ => None,
        };
        if let Some((type_name, linked)) = link {
            return Err(RelStoreError::InvalidSchema(format!(
                "column '{cname}' is a {type_name} and points to {linked}, not to a table row; leave out \
                 REFERENCES, or link the table from a second column of its primary key's type, INTEGER or TEXT"
            )));
        }
        let target = target.to_ascii_lowercase();
        match self.entries.read().get(prefix).and_then(|m| m.get(&target)) {
            None => Err(RelStoreError::TableNotFound {
                domain: domain_name.to_string(),
                name: target,
            }),
            Some(CatalogEntry::View(_)) => Err(RelStoreError::InvalidSchema(format!(
                "REFERENCES target '{target}' is a view, not a table"
            ))),
            Some(CatalogEntry::Table(t)) => {
                let pk_type = t.primary_key_type().ok_or_else(|| {
                    RelStoreError::InvalidSchema(format!(
                        "REFERENCES target '{target}' has no primary key"
                    ))
                })?;
                if col_type.physical_type() == pk_type.physical_type() {
                    Ok(Some(target))
                } else {
                    Err(RelStoreError::TypeMismatch {
                        context: format!("column '{cname}' REFERENCES '{target}'"),
                        expected: format!("{pk_type:?}"),
                        actual: format!("{col_type:?}"),
                    })
                }
            }
        }
    }

    /// Looks up a table (not a view) by name, ready for `ALTER`/`CREATE INDEX`
    /// mutation. Rejects a same-named view exactly like a missing table —
    /// from the SQL DDL's point of view there is no *table* by that name.
    fn require_table(
        &self,
        prefix: &[u8],
        domain_name: &str,
        name: &str,
    ) -> Result<TableSchema, RelStoreError> {
        match self.entries.read().get(prefix).and_then(|m| m.get(name)) {
            Some(CatalogEntry::Table(t)) => Ok(t.clone()),
            Some(CatalogEntry::View(_)) | None => Err(RelStoreError::TableNotFound {
                domain: domain_name.to_string(),
                name: name.to_string(),
            }),
        }
    }

    /// Persists an updated `TableSchema` (one `Put`, no id/seq change) and
    /// refreshes the in-memory cache. Used by every `ALTER`/index primitive.
    async fn persist_table(&self, prefix: &[u8], schema: &TableSchema) -> Result<(), RelStoreError> {
        let entry = CatalogEntry::Table(schema.clone());
        self.engine
            .put(&cat_key(prefix, &schema.name), &serde_json::to_vec(&entry)?)
            .await?;
        self.entries_mut()
            .entry(prefix.to_vec())
            .or_default()
            .insert(schema.name.clone(), entry);
        Ok(())
    }

    /// True if any table in the domain already has an index of this name
    /// (index names share one domain-wide namespace, addressed by `DROP
    /// INDEX name` alone — no table qualifier).
    fn index_name_taken(&self, prefix: &[u8], name: &str) -> bool {
        self.entries.read().get(prefix).is_some_and(|m| has_index(m, name))
    }

    /// Finds the table owning a domain-wide-unique index name.
    fn find_index_owner(&self, prefix: &[u8], name: &str) -> Option<TableSchema> {
        self.entries.read().get(prefix).and_then(|m| {
            m.values().find_map(|e| match e {
                CatalogEntry::Table(t) if t.indexes.iter().any(|ix| ix.name == name) => {
                    Some(t.clone())
                }
                _ => None,
            })
        })
    }

    // The DDL primitives beyond CREATE TABLE are each self-validating and
    // atomic under `ddl_lock`, mirroring `create_table`'s established shape:
    // resolve the domain, re-check everything from a consistent cache
    // snapshot, mutate, persist, update the cache. `schema_version` only
    // moves on ADD/DROP COLUMN.

    /// `ALTER TABLE ... ADD COLUMN` — appends one column. Rejects
    /// `PRIMARY KEY`/`AUTOINCREMENT`/`UNIQUE` (v1: a unique column is added
    /// via a subsequent `CREATE UNIQUE INDEX`) and a `NOT NULL` column
    /// without a literal `DEFAULT` (existing rows would read back `NULL`).
    pub async fn add_column(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        column: ColumnInput,
    ) -> Result<TableSchema, RelStoreError> {
        let table_name = normalize_identifier(table)?;
        let col_name = normalize_identifier(&column.name)?;
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let mut schema = self.require_table(&prefix, &dom.name, &table_name)?;
        if schema.columns.iter().any(|c| c.name == col_name) {
            return Err(RelStoreError::ColumnAlreadyExists {
                table: table_name,
                name: col_name,
            });
        }
        if schema.columns.len() >= self.limits.max_columns {
            return Err(RelStoreError::LimitExceeded {
                which: "max_columns".to_string(),
                max: self.limits.max_columns,
            });
        }
        if column.primary_key || column.autoincrement || column.unique {
            return Err(RelStoreError::InvalidSchema(
                "ADD COLUMN does not support PRIMARY KEY/AUTOINCREMENT/UNIQUE in v1; \
                 add a UNIQUE index with CREATE UNIQUE INDEX instead"
                    .to_string(),
            ));
        }
        if column.nullable {
            // nullable: any DEFAULT (or none) is fine.
        } else if !matches!(column.default, DefaultValue::Literal(_)) {
            return Err(RelStoreError::InvalidSchema(format!(
                "ADD COLUMN '{col_name}' NOT NULL requires a literal DEFAULT \
                 (DEFAULT NULL / DEFAULT CURRENT_TIMESTAMP do not satisfy it)"
            )));
        }
        Self::check_default(&col_name, column.col_type, &column.default)?;
        let references = self.resolve_references(
            &prefix,
            &dom.name,
            &col_name,
            column.col_type,
            &column.references,
        )?;

        let col_id = schema.next_col_id;
        schema.next_col_id = schema.next_col_id.checked_add(1).ok_or_else(|| {
            RelStoreError::IdSpaceExhausted(format!("table '{table_name}' column ids"))
        })?;
        schema.schema_version += 1;
        schema.columns.push(ColumnDef {
            name: col_name,
            col_id,
            col_type: column.col_type,
            nullable: column.nullable,
            primary_key: false,
            autoincrement: false,
            unique: false,
            default: column.default,
            references,
        });

        self.persist_table(&prefix, &schema).await?;
        self.metrics.record_rel_ddl_create();
        Ok(schema)
    }

    /// `ALTER TABLE ... DROP COLUMN` — the column must be neither the primary
    /// key nor indexed (drop the index first). Orphaned row bytes are only
    /// reclaimed on the next row rewrite, not here.
    pub async fn drop_column(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        column: &str,
    ) -> Result<TableSchema, RelStoreError> {
        self.drop_column_checked(domains, domain, table, column, |_| Ok(())).await
    }

    /// Like [`drop_column`], but runs `check` against the prospective
    /// per-domain map (the column already dropped from the table's schema)
    /// under the same `ddl_lock` acquisition as the mutation.
    pub async fn drop_column_checked(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        column: &str,
        check: impl FnOnce(&HashMap<String, CatalogEntry>) -> Result<(), RelStoreError>,
    ) -> Result<TableSchema, RelStoreError> {
        let table_name = normalize_identifier(table)?;
        let col_name = column.to_ascii_lowercase();
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let mut schema = self.require_table(&prefix, &dom.name, &table_name)?;
        let col = schema
            .columns
            .iter()
            .find(|c| c.name == col_name)
            .ok_or_else(|| RelStoreError::ColumnNotFound {
                table: table_name.clone(),
                name: col_name.clone(),
            })?;
        if col.primary_key || schema.indexes.iter().any(|ix| ix.column == col_name) {
            return Err(RelStoreError::ColumnIndexedOrPrimaryKey {
                table: table_name,
                column: col_name,
            });
        }

        schema.columns.retain(|c| c.name != col_name);
        schema.schema_version += 1;
        check(&self.table_prospective(&prefix, &schema))?;
        self.persist_table(&prefix, &schema).await?;
        self.metrics.record_rel_ddl_drop();
        Ok(schema)
    }

    /// `ALTER TABLE ... RENAME COLUMN`. A PK/indexed column may be renamed —
    /// data keys are addressed by `col_id`, not by name.
    pub async fn rename_column(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        from: &str,
        to: &str,
    ) -> Result<TableSchema, RelStoreError> {
        self.rename_column_checked(domains, domain, table, from, to, |_| Ok(())).await
    }

    /// Like [`rename_column`], but runs `check` against the prospective
    /// per-domain map (the column already renamed) under the same `ddl_lock`
    /// acquisition as the mutation.
    pub async fn rename_column_checked(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        from: &str,
        to: &str,
        check: impl FnOnce(&HashMap<String, CatalogEntry>) -> Result<(), RelStoreError>,
    ) -> Result<TableSchema, RelStoreError> {
        let table_name = normalize_identifier(table)?;
        let from_name = from.to_ascii_lowercase();
        let to_name = normalize_identifier(to)?;
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let mut schema = self.require_table(&prefix, &dom.name, &table_name)?;
        if !schema.columns.iter().any(|c| c.name == from_name) {
            return Err(RelStoreError::ColumnNotFound {
                table: table_name,
                name: from_name,
            });
        }
        if from_name != to_name && schema.columns.iter().any(|c| c.name == to_name) {
            return Err(RelStoreError::ColumnAlreadyExists {
                table: table_name,
                name: to_name,
            });
        }

        for c in schema.columns.iter_mut() {
            if c.name == from_name {
                c.name = to_name.clone();
            }
        }
        // `references` stays untouched: it holds *table* names, which a
        // column rename never affects.
        for ix in schema.indexes.iter_mut() {
            if ix.column == from_name {
                ix.column = to_name.clone();
            }
        }
        check(&self.table_prospective(&prefix, &schema))?;
        self.persist_table(&prefix, &schema).await?;
        Ok(schema)
    }

    /// `ALTER TABLE ... RENAME TO` — `table_id` is stable; the name (and its
    /// `CAT:` key) changes, and the `REFERENCES` columns of the domain that
    /// point to the table follow it.
    pub async fn rename_table(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        to: &str,
    ) -> Result<TableSchema, RelStoreError> {
        self.rename_table_checked(domains, domain, table, to, |_| Ok(())).await
    }

    /// Like [`rename_table`], but runs `check` against the prospective
    /// per-domain map (the table already renamed, references included) under
    /// the same `ddl_lock` acquisition as the mutation.
    pub async fn rename_table_checked(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        to: &str,
        check: impl FnOnce(&HashMap<String, CatalogEntry>) -> Result<(), RelStoreError>,
    ) -> Result<TableSchema, RelStoreError> {
        let table_name = normalize_identifier(table)?;
        let to_name = normalize_identifier(to)?;
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let mut schema = self.require_table(&prefix, &dom.name, &table_name)?;
        if to_name != table_name
            && self
                .entries
                .read()
                .get(&prefix)
                .is_some_and(|m| m.contains_key(&to_name))
        {
            return Err(RelStoreError::TableAlreadyExists {
                domain: dom.name.clone(),
                name: to_name,
            });
        }

        let mut prospective = self.entries.read().get(&prefix).cloned().unwrap_or_default();
        prospective.remove(&table_name);
        // The objects to store: the renamed table and every other one whose
        // references moved.
        let mut changed = vec![to_name.clone()];
        if to_name != table_name {
            schema.relink(&table_name, &to_name);
            for (name, entry) in prospective.iter_mut() {
                if let CatalogEntry::Table(other) = entry {
                    if other.relink(&table_name, &to_name) {
                        changed.push(name.clone());
                    }
                }
            }
        }
        schema.name = to_name.clone();
        prospective.insert(to_name, CatalogEntry::Table(schema.clone()));
        check(&prospective)?;

        let mut ops = vec![BatchOp::Delete {
            key: cat_key(&prefix, &table_name),
        }];
        for name in &changed {
            ops.push(BatchOp::Put {
                key: cat_key(&prefix, name),
                value: serde_json::to_vec(&prospective[name])?,
            });
        }
        self.engine.write_batch(ops).await?;
        {
            let mut cache = self.entries_mut();
            let m = cache.entry(prefix).or_default();
            m.remove(&table_name);
            m.extend(changed.into_iter().filter_map(|name| prospective.remove_entry(&name)));
        }
        Ok(schema)
    }

    /// Reserve phase of the backfill-aware `CREATE INDEX`:
    /// validates the index, assigns its `index_id`, and **durably commits the
    /// id counter first** — before any `IDX:` entry is backfilled — so a crash
    /// during backfill can only burn the id (harmless orphan bytes the purger
    /// reaps), never let it be reissued to poison the new index. The
    /// `IndexMeta` becomes catalog-visible only in `create_index_commit`.
    pub async fn create_index_reserve(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        name: &str,
        column: &str,
        unique: bool,
    ) -> Result<(RelDomain, TableSchema, IndexMeta), RelStoreError> {
        let table_name = normalize_identifier(table)?;
        let index_name = normalize_identifier(name)?;
        let col_name = column.to_ascii_lowercase();
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let schema = self.require_table(&prefix, &dom.name, &table_name)?;
        let Some(col_id) = schema.columns.iter().find(|c| c.name == col_name).map(|c| c.col_id) else {
            return Err(RelStoreError::ColumnNotFound { table: table_name, name: col_name });
        };
        if self.index_name_taken(&prefix, &index_name) {
            return Err(RelStoreError::IndexAlreadyExists {
                domain: dom.name.clone(),
                name: index_name,
            });
        }
        if schema.indexes.len() >= self.limits.max_indexes_per_table {
            return Err(RelStoreError::LimitExceeded {
                which: "max_indexes_per_table".to_string(),
                max: self.limits.max_indexes_per_table,
            });
        }

        let last = self.last_allocated_id(&dom.name, &prefix);
        let new_last = last
            .checked_add(1)
            .ok_or_else(|| RelStoreError::IdSpaceExhausted(dom.name.clone()))?;
        let meta = IndexMeta { name: index_name, index_id: new_last, column: col_name, unique };

        self.engine
            .write_batch(vec![BatchOp::Put {
                key: seq_key(&dom.name),
                value: serde_json::to_vec(&new_last)?,
            }])
            .await?;
        self.seq.write().insert(dom.name.clone(), new_last);
        // Reserve the id so the orphan sweep spares its soon-to-be
        // backfilled IDX bytes until create_index_commit makes the index live.
        // Inserted only after the seq bump succeeds, so a failed
        // reserve leaks nothing; ddl.rs owns cleanup via the reservation guard.
        let reserved = Reserved::Index { table_id: schema.table_id, col_id };
        self.reserved_ids.lock().insert((prefix.clone(), new_last), reserved);
        Ok((dom, schema, meta))
    }

    /// Commit phase of the backfill-aware `CREATE INDEX`: makes
    /// the index catalog-visible **after** its entries are durably backfilled
    /// — never a visible index with missing entries — and only on the table
    /// and column it was reserved for.
    pub async fn create_index_commit(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        table: &str,
        meta: IndexMeta,
    ) -> Result<TableSchema, RelStoreError> {
        let table_name = normalize_identifier(table)?;
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let mut schema = self.require_table(&prefix, &dom.name, &table_name)?;
        // Re-checks under ddl_lock: the lock was free during the backfill, so
        // the table may have been replaced or the column dropped or renamed,
        // and a same-named index (or the last free slot) may have been
        // committed in between. Without its reservation the sweep may have
        // reaped entries. The backfilled IDX bytes then become orphans — the
        // same purger-fodder pattern as a crash between reserve and commit.
        let reserved = self.reserved_ids.lock().get(&(prefix.clone(), meta.index_id)).copied();
        let unchanged = match reserved {
            Some(Reserved::Index { table_id, col_id }) => {
                schema.table_id == table_id
                    && schema.columns.iter().any(|c| c.col_id == col_id && c.name == meta.column)
            }
            _ => false,
        };
        if !unchanged {
            return Err(RelStoreError::IndexBuildConflict { table: table_name, index: meta.name });
        }
        if self.index_name_taken(&prefix, &meta.name) {
            return Err(RelStoreError::IndexAlreadyExists {
                domain: dom.name.clone(),
                name: meta.name,
            });
        }
        if schema.indexes.len() >= self.limits.max_indexes_per_table {
            return Err(RelStoreError::LimitExceeded {
                which: "max_indexes_per_table".to_string(),
                max: self.limits.max_indexes_per_table,
            });
        }
        let index_id = meta.index_id;
        schema.indexes.push(meta);
        self.persist_table(&prefix, &schema).await?;
        // The index is catalog-live now (is_id_live covers it), so free
        // its reservation.
        self.reserved_ids.lock().remove(&(prefix, index_id));
        self.metrics.record_rel_ddl_create();
        Ok(schema)
    }

    /// `DROP INDEX` — addressed by name alone (domain-wide namespace).
    /// The index backing a `UNIQUE` column constraint (the column's first
    /// unique index, none on a primary key) cannot be dropped (v1): it is tied
    /// to the constraint, not freestanding.
    pub async fn drop_index(
        &self,
        domains: &RelDomainRegistry,
        domain: &str,
        name: &str,
    ) -> Result<(), RelStoreError> {
        let index_name = name.to_ascii_lowercase();
        let _guard = self.ddl_lock.lock().await;
        let dom = domains.require_active(domain)?;
        let prefix = dom.system_prefix.clone();

        let mut schema = self.find_index_owner(&prefix, &index_name).ok_or_else(|| {
            RelStoreError::IndexNotFound {
                domain: dom.name.clone(),
                name: index_name.clone(),
            }
        })?;
        let ix = schema
            .indexes
            .iter()
            .find(|ix| ix.name == index_name)
            .expect("find_index_owner guarantees the index exists");
        // Only the column's first unique index carries the constraint, under any
        // name; a later UNIQUE index on the same column is droppable.
        if schema.constraint_index(&ix.column).is_some_and(|c| c.index_id == ix.index_id) {
            return Err(RelStoreError::InvalidSchema(format!(
                "index '{index_name}' backs the UNIQUE constraint on column '{}' and cannot be dropped (v1)",
                ix.column
            )));
        }
        schema.indexes.retain(|ix| ix.name != index_name);
        self.persist_table(&prefix, &schema).await?;
        self.metrics.record_rel_ddl_drop();
        Ok(())
    }
}

fn has_index(objects: &HashMap<String, CatalogEntry>, name: &str) -> bool {
    objects.values().any(|e| match e {
        CatalogEntry::Table(t) => t.indexes.iter().any(|ix| ix.name == name),
        CatalogEntry::View(_) => false,
    })
}

/// Looks `name` up (case-insensitively) among the objects of `domain` as the
/// target of a row statement.
pub(crate) fn find_writable<'a>(
    objects: Option<&'a HashMap<String, CatalogEntry>>,
    domain: &str,
    name: &str,
) -> Result<&'a TableSchema, RelStoreError> {
    let key = name.to_ascii_lowercase();
    match objects.and_then(|m| m.get(&key)) {
        Some(CatalogEntry::Table(t)) => Ok(t),
        Some(CatalogEntry::View(_)) => Err(RelStoreError::NotWritable { name: name.to_string() }),
        None => Err(RelStoreError::TableNotFound { domain: domain.to_string(), name: key }),
    }
}

/// Stops the start over the unusable record `what` of `engine`.
fn damaged_catalog(engine: &LsmStorageEngine, what: String) -> anyhow::Error {
    DamagedData { path: engine.sstable_dir().to_path_buf(), what, remedy: REL_ENGINE_REMEDY.to_string() }.into()
}

/// Scans the `CAT:` prefix into `system_prefix → (name → entry)` for
/// [`RelCatalog::recover`]. Fails with [`DamagedData`] at a key that doesn't
/// split into `(prefix, name)` and at a value that isn't a `CatalogEntry`.
async fn scan_catalog_entries(
    engine: &LsmStorageEngine,
    domains: &RelDomainRegistry,
) -> anyhow::Result<HashMap<Vec<u8>, HashMap<String, CatalogEntry>>> {
    let mut entries: HashMap<Vec<u8>, HashMap<String, CatalogEntry>> = HashMap::new();
    for key in engine.scan_keys(CAT_PREFIX).await? {
        let Some((prefix, name)) = parse_cat_key(&key) else {
            let what = format!("relational catalog key '{}' cannot be split into domain and name", key.escape_ascii());
            return Err(damaged_catalog(engine, what));
        };
        let Some(bytes) = engine.get(&key).await? else {
            continue;
        };
        let entry = serde_json::from_slice::<CatalogEntry>(&bytes).map_err(|e| {
            let owner = match domains.list_domains().into_iter().find(|domain| domain.system_prefix == prefix) {
                Some(domain) => format!("of domain '{}'", domain.name),
                None => "of an unknown domain".to_string(),
            };
            let key = key.escape_ascii();
            damaged_catalog(engine, format!("relational catalog entry '{name}' {owner} (key '{key}') cannot be read ({e})"))
        })?;
        entries.entry(prefix).or_default().insert(name, entry);
    }
    Ok(entries)
}

/// Scans the `__sys:rel_catalog_seq:` prefix into `domain name → counter` for
/// [`RelCatalog::recover`]. Fails with [`DamagedData`] at an entry
/// [`parse_seq_entry`] refuses.
async fn scan_seq_counters(engine: &LsmStorageEngine) -> anyhow::Result<HashMap<String, u32>> {
    let mut seq = HashMap::new();
    for key in engine.scan_keys(SYS_CATALOG_SEQ_PREFIX).await? {
        let Some(bytes) = engine.get(&key).await? else {
            continue;
        };
        let (name, last) = parse_seq_entry(&key, &bytes).map_err(|what| damaged_catalog(engine, what))?;
        seq.insert(name, last);
    }
    Ok(seq)
}

/// Parses one `__sys:rel_catalog_seq:{name}` entry into `(name, counter)`.
/// The error says what is wrong: a non-UTF8 name or a non-`u32` value.
fn parse_seq_entry(key: &[u8], bytes: &[u8]) -> Result<(String, u32), String> {
    let name = key
        .strip_prefix(SYS_CATALOG_SEQ_PREFIX)
        .and_then(|n| std::str::from_utf8(n).ok())
        .ok_or_else(|| format!("relational id counter key '{}' names no domain", key.escape_ascii()))?;
    let last = serde_json::from_slice::<u32>(bytes)
        .map_err(|e| format!("relational id counter of domain '{name}' cannot be read ({e})"))?;
    Ok((name.to_string(), last))
}

/// Debug-style type name of a scalar value, for `TypeMismatch` error messages.
fn scalar_kind(v: &ScalarValue) -> &'static str {
    match v {
        ScalarValue::Integer(_) => "Integer",
        ScalarValue::Real(_) => "Real",
        ScalarValue::Text(_) => "Text",
        ScalarValue::Boolean(_) => "Boolean",
        ScalarValue::Timestamp(_) => "Timestamp",
        ScalarValue::Null => "Null",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::wal::WriteAheadLog;
    use crate::metrics::MetricsConfig;
    use crate::storage::file_manager::FileManager;
    use crate::storage::manifest::ManifestManager;
    use crate::storage::vlog::VLog;

    fn default_limits() -> CatalogLimits {
        CatalogLimits {
            max_columns: 128,
            max_indexes_per_table: 16,
            max_tables_per_domain: 256,
        }
    }

    // The id counter key at a maximal domain name, the CAT
    // key at a maximal identifier and the AUTOINCREMENT key fit the startup
    // lower bound of rel.lsm.max_key_length.
    #[test]
    fn test_management_keys_at_max_names_fit_key_limit_lower_bound() {
        let bound = min_lsm_key_length(50);
        let system_prefix = [b'f'; 16];
        let seq = seq_key(&"d".repeat(50));
        assert!(seq.len() < bound, "{}", seq.len());
        let cat = cat_key(&system_prefix, &"t".repeat(MAX_IDENTIFIER_LEN));
        assert!(cat.len() < bound, "{}", cat.len());
        let autoincrement = crate::engines::rel::keys::seq_key(&system_prefix, u32::MAX);
        assert!(autoincrement.len() < bound, "{}", autoincrement.len());
    }

    async fn make_engine(dir: &std::path::Path) -> Arc<LsmStorageEngine> {
        let wal_path = dir.join("wal.log");
        let wal = Arc::new(WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = dir.join("vlog.log");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let fm = Arc::new(FileManager::new(dir).await.unwrap());
        let mm = Arc::new(ManifestManager::new(dir));
        Arc::new(
            LsmStorageEngine::new(
                wal,
                wal_path,
                vlog,
                vlog_path,
                fm,
                mm,
                crate::engines::lsm::engine::LsmEngineOptions::default(),
            )
            .await
            .unwrap(),
        )
    }

    async fn make_catalog_with(
        limits: CatalogLimits,
    ) -> (
        Arc<LsmStorageEngine>,
        Arc<RelDomainRegistry>,
        Arc<RelCatalog>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::TempDir::new().unwrap();
        let engine = make_engine(dir.path()).await;
        let domains = Arc::new(RelDomainRegistry::recover_with_default(Arc::clone(&engine)).await.unwrap());
        let metrics = MetricsStore::new(MetricsConfig::default());
        let catalog = Arc::new(
            RelCatalog::recover(Arc::clone(&engine), &domains, limits, metrics)
                .await
                .unwrap(),
        );
        (engine, domains, catalog, dir)
    }

    async fn make_catalog() -> (
        Arc<LsmStorageEngine>,
        Arc<RelDomainRegistry>,
        Arc<RelCatalog>,
        tempfile::TempDir,
    ) {
        make_catalog_with(default_limits()).await
    }

    fn pk_int(name: &str) -> ColumnInput {
        let mut c = ColumnInput::new(name, ColumnType::Integer);
        c.primary_key = true;
        c
    }
    fn pk_text(name: &str) -> ColumnInput {
        let mut c = ColumnInput::new(name, ColumnType::Text);
        c.primary_key = true;
        c
    }
    fn col(name: &str) -> ColumnInput {
        ColumnInput::new(name, ColumnType::Integer)
    }
    fn uniq(name: &str) -> ColumnInput {
        let mut c = ColumnInput::new(name, ColumnType::Integer);
        c.unique = true;
        c
    }
    fn table(name: &str, columns: Vec<ColumnInput>) -> TableInput {
        TableInput {
            name: name.to_string(),
            columns,
        }
    }

    // 1. create_table -> get returns it; list contains it.
    #[test]
    fn test_create_get_list() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let schema = c
                .create_table(&d, "default", table("users", vec![pk_int("id"), col("age")]))
                .await
                .unwrap();
            assert_eq!(schema.name, "users");
            assert_eq!(schema.table_id, 1);
            assert_eq!(schema.schema_version, 1);
            assert_eq!(schema.columns[0].col_id, 1);
            assert_eq!(schema.columns[1].col_id, 2);

            let got = c.get(&d, "default", "users").unwrap();
            assert_eq!(got.name(), "users");
            assert!(matches!(got, CatalogEntry::Table(_)));
            assert_eq!(c.list(&d, "default").unwrap().len(), 1);
        })
    }

    // 2. Name collision -> 409: table vs table (case-insensitive) and table vs view.
    #[test]
    fn test_name_collision_shared_namespace() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id")]))
                .await
                .unwrap();
            let err = c
                .create_table(&d, "default", table("T", vec![pk_int("id")]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TableAlreadyExists { .. }), "got: {err}");
            let err = c.create_view(&d, "default", "t", "SELECT 1").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ObjectAlreadyExists { .. }), "got: {err}");
        })
    }

    // 3. create on unknown domain -> 404; on a Deleting domain -> 410.
    #[test]
    fn test_create_domain_states() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let err = c
                .create_table(&d, "ghost", table("t", vec![pk_int("id")]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::DomainNotFound(_)), "got: {err}");

            d.create_domain("temp").await.unwrap();
            d.delete_domain("temp").await.unwrap();
            let err = c
                .create_table(&d, "temp", table("t", vec![pk_int("id")]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::DomainDeleting(_)), "got: {err}");
        })
    }

    // 4. drop -> neither in get nor list.
    #[test]
    fn test_drop_removes_object() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("gone", vec![pk_int("id")]))
                .await
                .unwrap();
            c.drop_object(&d, "default", "gone").await.unwrap();
            let err = c.get(&d, "default", "gone").unwrap_err();
            assert!(matches!(err, RelStoreError::ObjectNotFound { .. }), "got: {err}");
            assert!(c.list(&d, "default").unwrap().is_empty());
            let err = c.drop_object(&d, "default", "gone").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ObjectNotFound { .. }), "got: {err}");
        })
    }

    // 5. Identifier validation: valid ok; uppercase lowercased; bad names rejected.
    #[test]
    fn test_identifier_validation() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("valid_name1", vec![pk_int("id")]))
                .await
                .unwrap();
            let s = c
                .create_table(&d, "default", table("MixedCase", vec![pk_int("ID")]))
                .await
                .unwrap();
            assert_eq!(s.name, "mixedcase");
            assert_eq!(s.columns[0].name, "id");

            for bad in ["1leading", "has-dash", "has space", "has:colon", &"x".repeat(51)] {
                let err = c
                    .create_table(&d, "default", table(bad, vec![pk_int("id")]))
                    .await
                    .unwrap_err();
                assert!(matches!(err, RelStoreError::InvalidIdentifier(_)), "'{bad}' got: {err}");
            }
        })
    }

    // 7. PK rules: exactly one PK; missing/multiple/wrong-type; AUTOINCREMENT.
    #[test]
    fn test_primary_key_rules() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let err = c
                .create_table(&d, "default", table("nopk", vec![col("a")]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            let err = c
                .create_table(&d, "default", table("twopk", vec![pk_int("a"), pk_int("b")]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            let mut real_pk = ColumnInput::new("a", ColumnType::Real);
            real_pk.primary_key = true;
            let err = c
                .create_table(&d, "default", table("realpk", vec![real_pk]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            let mut ai_text = pk_text("a");
            ai_text.autoincrement = true;
            let err = c
                .create_table(&d, "default", table("aitext", vec![ai_text]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            let mut ai_ok = pk_int("a");
            ai_ok.autoincrement = true;
            let ok = c
                .create_table(&d, "default", table("aiok", vec![ai_ok]))
                .await
                .unwrap();
            assert!(ok.columns[0].autoincrement);
            assert!(!ok.columns[0].nullable, "PK is implicitly NOT NULL");
        })
    }

    // 8. REFERENCES: valid + type match ok; unknown target; type mismatch;
    //    a KVREF column needs none; reference to a view rejected.
    #[test]
    fn test_references() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("parent", vec![pk_int("id")]))
                .await
                .unwrap();

            let mut fk = ColumnInput::new("parent_id", ColumnType::Integer);
            fk.references = Some("parent".to_string());
            c.create_table(&d, "default", table("child", vec![pk_int("id"), fk]))
                .await
                .unwrap();

            let mut ghost = ColumnInput::new("x", ColumnType::Integer);
            ghost.references = Some("ghost".to_string());
            let err = c
                .create_table(&d, "default", table("c2", vec![pk_int("id"), ghost]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TableNotFound { .. }), "got: {err}");

            let mut mism = ColumnInput::new("x", ColumnType::Text);
            mism.references = Some("parent".to_string());
            let err = c
                .create_table(&d, "default", table("c3", vec![pk_int("id"), mism]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TypeMismatch { .. }), "got: {err}");

            // A KVREF column needs no REFERENCES.
            c.create_table(
                &d,
                "default",
                table("c4", vec![pk_int("id"), ColumnInput::new("blob", ColumnType::KvRef)]),
            )
            .await
            .unwrap();

            c.create_view(&d, "default", "v1", "SELECT 1").await.unwrap();
            let mut ref_view = ColumnInput::new("x", ColumnType::Integer);
            ref_view.references = Some("v1".to_string());
            let err = c
                .create_table(&d, "default", table("c5", vec![pk_int("id"), ref_view]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");
        })
    }

    // 9. Limits: max_columns, max_indexes_per_table, max_tables_per_domain.
    #[test]
    fn test_limits() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog_with(CatalogLimits {
                max_columns: 2,
                max_indexes_per_table: 16,
                max_tables_per_domain: 256,
            })
            .await;
            let err = c
                .create_table(&d, "default", table("t", vec![pk_int("id"), col("a"), col("b")]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { .. }), "columns: {err}");

            let (_e, d, c, _dir) = make_catalog_with(CatalogLimits {
                max_columns: 128,
                max_indexes_per_table: 1,
                max_tables_per_domain: 256,
            })
            .await;
            let err = c
                .create_table(&d, "default", table("t", vec![pk_int("id"), uniq("a"), uniq("b")]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { .. }), "indexes: {err}");

            let (_e, d, c, _dir) = make_catalog_with(CatalogLimits {
                max_columns: 128,
                max_indexes_per_table: 16,
                max_tables_per_domain: 1,
            })
            .await;
            c.create_table(&d, "default", table("t1", vec![pk_int("id")]))
                .await
                .unwrap();
            let err = c
                .create_table(&d, "default", table("t2", vec![pk_int("id")]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { .. }), "tables: {err}");
            // A view also counts against the table limit.
            let err = c.create_view(&d, "default", "v", "SELECT 1").await.unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { .. }), "views count: {err}");
        })
    }

    // 10. Ids are monotonic and never reused; the counter survives recover.
    #[test]
    fn test_id_monotonic_and_survives_recover() {
        crate::core::engine_runtime::block_on(async {
            let (e, d, c, _dir) = make_catalog().await;
            let t1 = c
                .create_table(&d, "default", table("t", vec![pk_int("id")]))
                .await
                .unwrap();
            c.drop_object(&d, "default", "t").await.unwrap();
            let t2 = c
                .create_table(&d, "default", table("t", vec![pk_int("id")]))
                .await
                .unwrap();
            assert!(t2.table_id > t1.table_id, "re-created table must get a fresh id");

            let metrics = MetricsStore::new(MetricsConfig::default());
            let c2 = RelCatalog::recover(Arc::clone(&e), &d, default_limits(), metrics)
                .await
                .unwrap();
            let t3 = c2
                .create_table(&d, "default", table("u", vec![pk_int("id")]))
                .await
                .unwrap();
            assert!(t3.table_id > t2.table_id, "counter must continue past recover");
        })
    }

    // 17. Recovery: table + view + id counter survive a fresh recover.
    #[test]
    fn test_recovery_of_entries_and_counter() {
        crate::core::engine_runtime::block_on(async {
            let (e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("tbl", vec![pk_int("id")]))
                .await
                .unwrap();
            c.create_view(&d, "default", "vw", "SELECT * FROM tbl")
                .await
                .unwrap();

            let metrics = MetricsStore::new(MetricsConfig::default());
            let c2 = RelCatalog::recover(Arc::clone(&e), &d, default_limits(), metrics)
                .await
                .unwrap();
            assert!(matches!(c2.get(&d, "default", "tbl").unwrap(), CatalogEntry::Table(_)));
            match c2.get(&d, "default", "vw").unwrap() {
                CatalogEntry::View(v) => assert_eq!(v.sql, "SELECT * FROM tbl"),
                other => panic!("expected view, got {other:?}"),
            }
            assert_eq!(c2.list(&d, "default").unwrap().len(), 2);
            let next = c2
                .create_table(&d, "default", table("tbl2", vec![pk_int("id")]))
                .await
                .unwrap();
            assert!(next.table_id > 1, "counter must survive recover");
        })
    }

    // 18. create_view stores raw SQL; get returns the View; view vs table -> 409.
    #[test]
    fn test_create_view() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let sql = "SELECT a, b FROM t WHERE x > 1";
            let v = c.create_view(&d, "default", "myview", sql).await.unwrap();
            assert_eq!(v.sql, sql);
            match c.get(&d, "default", "myview").unwrap() {
                CatalogEntry::View(vw) => assert_eq!(vw.sql, sql),
                other => panic!("expected view, got {other:?}"),
            }

            c.create_table(&d, "default", table("shared", vec![pk_int("id")]))
                .await
                .unwrap();
            let err = c.create_view(&d, "default", "shared", "SELECT 1").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ObjectAlreadyExists { .. }), "got: {err}");
        })
    }

    // 19. add_column: col_id is "highest existing + 1", never reused after a
    //     DROP COLUMN + ADD COLUMN cycle; schema_version bumps only on
    //     ADD/DROP COLUMN (not RENAME COLUMN/RENAME TO/CREATE|DROP INDEX).
    #[test]
    fn test_add_column_col_id_and_schema_version() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let schema = c
                .create_table(&d, "default", table("t", vec![pk_int("id"), col("a")]))
                .await
                .unwrap();
            assert_eq!(schema.schema_version, 1);
            assert_eq!(schema.next_col_id, 3);

            let schema = c
                .add_column(&d, "default", "t", ColumnInput::new("b", ColumnType::Integer))
                .await
                .unwrap();
            assert_eq!(schema.schema_version, 2);
            assert_eq!(schema.columns.last().unwrap().col_id, 3);
            assert_eq!(schema.next_col_id, 4);

            let schema = c.drop_column(&d, "default", "t", "b").await.unwrap();
            assert_eq!(schema.schema_version, 3);
            assert!(!schema.columns.iter().any(|col| col.name == "b"));

            // Re-adding a column must not reuse col_id 3 (it belonged to 'b').
            let schema = c
                .add_column(&d, "default", "t", ColumnInput::new("c", ColumnType::Integer))
                .await
                .unwrap();
            assert_eq!(schema.schema_version, 4);
            assert_eq!(
                schema.columns.last().unwrap().col_id,
                4,
                "must not reuse the dropped column's col_id"
            );

            // RENAME COLUMN/RENAME TO/CREATE INDEX/DROP INDEX must not bump schema_version.
            let schema = c.rename_column(&d, "default", "t", "c", "c2").await.unwrap();
            assert_eq!(schema.schema_version, 4);
            let schema = c.rename_table(&d, "default", "t", "t2").await.unwrap();
            assert_eq!(schema.schema_version, 4);
            let (_dom, _schema, meta) = c
                .create_index_reserve(&d, "default", "t2", "t2_a_idx", "a", false)
                .await
                .unwrap();
            c.create_index_commit(&d, "default", "t2", meta.clone()).await.unwrap();
            let CatalogEntry::Table(schema) = c.get(&d, "default", "t2").unwrap() else {
                panic!("expected a table")
            };
            assert_eq!(schema.schema_version, 4);
            c.drop_index(&d, "default", &meta.name).await.unwrap();
            let CatalogEntry::Table(schema) = c.get(&d, "default", "t2").unwrap() else {
                panic!("expected a table")
            };
            assert_eq!(schema.schema_version, 4);
        })
    }

    // 20. next_col_id survives recover().
    #[test]
    fn test_next_col_id_survives_recover() {
        crate::core::engine_runtime::block_on(async {
            let (e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id")])).await.unwrap();
            c.add_column(&d, "default", "t", ColumnInput::new("a", ColumnType::Integer))
                .await
                .unwrap();

            let metrics = MetricsStore::new(MetricsConfig::default());
            let c2 = RelCatalog::recover(Arc::clone(&e), &d, default_limits(), metrics).await.unwrap();
            let schema = c2
                .add_column(&d, "default", "t", ColumnInput::new("b", ColumnType::Integer))
                .await
                .unwrap();
            // Columns so far: id(1), a(2) -> next_col_id was 3 going into recover.
            assert_eq!(schema.columns.last().unwrap().col_id, 3, "next_col_id must survive recover");
        })
    }

    // 21. add_column rejects PRIMARY KEY/AUTOINCREMENT/UNIQUE and a bare
    //     NOT NULL without a literal DEFAULT; table/column existence checks.
    #[test]
    fn test_add_column_validation() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id")])).await.unwrap();

            let err = c.add_column(&d, "default", "ghost", col("a")).await.unwrap_err();
            assert!(matches!(err, RelStoreError::TableNotFound { .. }), "got: {err}");

            let err = c.add_column(&d, "default", "t", pk_int("id")).await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnAlreadyExists { .. }), "got: {err}");

            let mut bad_pk = col("x");
            bad_pk.primary_key = true;
            let err = c.add_column(&d, "default", "t", bad_pk).await.unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            let mut not_null_no_default = ColumnInput::new("y", ColumnType::Text);
            not_null_no_default.nullable = false;
            let err = c
                .add_column(&d, "default", "t", not_null_no_default)
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            let mut not_null_with_default = ColumnInput::new("z", ColumnType::Text);
            not_null_with_default.nullable = false;
            not_null_with_default.default = DefaultValue::Literal(ScalarValue::Text("x".to_string()));
            c.add_column(&d, "default", "t", not_null_with_default).await.unwrap();
        })
    }

    // 22. drop_column: missing column -> ColumnNotFound; PK/indexed -> 409.
    #[test]
    fn test_drop_column_validation() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id"), uniq("u"), col("a")]))
                .await
                .unwrap();

            let err = c.drop_column(&d, "default", "t", "ghost").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnNotFound { .. }), "got: {err}");

            let err = c.drop_column(&d, "default", "t", "id").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnIndexedOrPrimaryKey { .. }), "got: {err}");

            // 'u' carries an implicit unique index from CREATE TABLE.
            let err = c.drop_column(&d, "default", "t", "u").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnIndexedOrPrimaryKey { .. }), "got: {err}");

            c.drop_column(&d, "default", "t", "a").await.unwrap();
        })
    }

    // 23. rename_column/rename_table: collisions -> 409; missing -> 404.
    #[test]
    fn test_rename_column_and_table_validation() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id"), col("a"), col("b")]))
                .await
                .unwrap();
            c.create_table(&d, "default", table("u", vec![pk_int("id")])).await.unwrap();

            let err = c.rename_column(&d, "default", "t", "ghost", "z").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnNotFound { .. }), "got: {err}");
            let err = c.rename_column(&d, "default", "t", "a", "b").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnAlreadyExists { .. }), "got: {err}");
            c.rename_column(&d, "default", "t", "a", "a2").await.unwrap();

            let err = c.rename_table(&d, "default", "ghost", "z").await.unwrap_err();
            assert!(matches!(err, RelStoreError::TableNotFound { .. }), "got: {err}");
            let err = c.rename_table(&d, "default", "t", "u").await.unwrap_err();
            assert!(matches!(err, RelStoreError::TableAlreadyExists { .. }), "got: {err}");
            let renamed = c.rename_table(&d, "default", "t", "t2").await.unwrap();
            assert_eq!(renamed.name, "t2");
            assert!(c.get(&d, "default", "t").is_err());
            assert!(c.get(&d, "default", "t2").is_ok());
        })
    }

    // 24. create_index_reserve/commit + drop_index: domain-wide unique names;
    //     missing table/column/index.
    #[test]
    fn test_create_and_drop_index_validation() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id"), col("a")]))
                .await
                .unwrap();

            let err = c
                .create_index_reserve(&d, "default", "ghost", "idx", "a", false)
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TableNotFound { .. }), "got: {err}");
            let err = c
                .create_index_reserve(&d, "default", "t", "idx", "ghost", false)
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnNotFound { .. }), "got: {err}");

            let (_dom, _schema, meta) = c
                .create_index_reserve(&d, "default", "t", "t_a_idx", "a", false)
                .await
                .unwrap();
            assert!(!meta.unique);
            c.create_index_commit(&d, "default", "t", meta).await.unwrap();

            let err = c
                .create_index_reserve(&d, "default", "t", "t_a_idx", "a", true)
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::IndexAlreadyExists { .. }), "got: {err}");

            let err = c.drop_index(&d, "default", "ghost_idx").await.unwrap_err();
            assert!(matches!(err, RelStoreError::IndexNotFound { .. }), "got: {err}");
            c.drop_index(&d, "default", "t_a_idx").await.unwrap();
            let err = c.drop_index(&d, "default", "t_a_idx").await.unwrap_err();
            assert!(matches!(err, RelStoreError::IndexNotFound { .. }), "got: {err}");
        })
    }

    // 24b. The reserve→commit gap re-checks the name under ddl_lock: a
    //      same-named index committed in between fails at commit instead of
    //      producing a duplicate catalog entry.
    #[test]
    fn test_create_index_commit_rechecks_name() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id"), col("a")]))
                .await
                .unwrap();

            let (_d1, _s1, m1) =
                c.create_index_reserve(&d, "default", "t", "dup", "a", false).await.unwrap();
            let (_d2, _s2, m2) =
                c.create_index_reserve(&d, "default", "t", "dup", "a", false).await.unwrap();
            c.create_index_commit(&d, "default", "t", m1).await.unwrap();

            let err = c.create_index_commit(&d, "default", "t", m2).await.unwrap_err();
            assert!(matches!(err, RelStoreError::IndexAlreadyExists { .. }), "got: {err}");
            let CatalogEntry::Table(t) = c.get(&d, "default", "t").unwrap() else {
                panic!("expected a table")
            };
            assert_eq!(t.indexes.len(), 1, "no duplicate index entry");
        })
    }

    // 25. rename_column must not rewrite REFERENCES entries: they hold *table*
    //     names, and a column may share its name with a referenced table.
    #[test]
    fn test_rename_column_keeps_references_target() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("parent", vec![pk_int("id")]))
                .await
                .unwrap();
            let mut fk = ColumnInput::new("parent", ColumnType::Integer);
            fk.references = Some("parent".to_string());
            c.create_table(&d, "default", table("child", vec![pk_int("id"), fk]))
                .await
                .unwrap();

            let schema = c
                .rename_column(&d, "default", "child", "parent", "daddy")
                .await
                .unwrap();
            let col = schema.columns.iter().find(|c| c.name == "daddy").unwrap();
            assert_eq!(
                col.references.as_deref(),
                Some("parent"),
                "REFERENCES must keep pointing at the table"
            );
        })
    }

    // 26. drop_index refuses the implicit index backing a UNIQUE column
    //     constraint (v1: tied to the constraint, not freestanding).
    #[test]
    fn test_drop_index_rejects_implicit_unique_index() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let schema = c
                .create_table(&d, "default", table("t", vec![pk_int("id"), uniq("u")]))
                .await
                .unwrap();
            let implicit = schema.indexes[0].name.clone();

            let err = c.drop_index(&d, "default", &implicit).await.unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");
            let CatalogEntry::Table(t) = c.get(&d, "default", "t").unwrap() else {
                panic!("expected a table")
            };
            assert_eq!(t.indexes.len(), 1, "the implicit index must still exist");
        })
    }

    /// A store whose default domain holds the table `t`.
    async fn store_with_a_table() -> (Arc<LsmStorageEngine>, Arc<RelDomainRegistry>, RelDomain, tempfile::TempDir) {
        let (engine, domains, catalog, dir) = make_catalog().await;
        catalog.create_table(&domains, "default", table("t", vec![pk_int("id")])).await.unwrap();
        let default = domains.require_active("default").unwrap();
        (engine, domains, default, dir)
    }

    /// The text a recovery of the store in `dir` stops with.
    async fn stop_text(engine: &Arc<LsmStorageEngine>, domains: &RelDomainRegistry, dir: &tempfile::TempDir) -> String {
        let error = try_recover(engine, domains).await.err().expect("the recovery must stop");
        let damaged = error.downcast_ref::<DamagedData>().expect("DamagedData");
        assert_eq!((damaged.path.as_path(), engine.sstable_dir()), (dir.path(), dir.path()));
        let text = error.to_string();
        assert!(text.ends_with(&format!("; {REL_ENGINE_REMEDY}")), "{text}");
        text
    }

    fn view_value() -> Vec<u8> {
        let view = ViewSchema { name: "x".to_string(), sql: "SELECT 1".to_string(), created_at: 0 };
        serde_json::to_vec(&CatalogEntry::View(view)).unwrap()
    }

    #[test]
    fn damaged_catalog_entry_of_an_unknown_kind_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, default, dir) = store_with_a_table().await;
            let value = br#"{"kind":"materialized_view","name":"t"}"#;
            engine.put(&cat_key(&default.system_prefix, "t"), value).await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            assert!(text.contains("relational catalog entry 't' of domain 'default' (key 'CAT:"), "{text}");
            assert!(text.contains("cannot be read (unknown variant"), "{text}");
        })
    }

    // Recovered without the field, the table would hand out the id of its
    // first column a second time.
    #[test]
    fn catalog_next_col_id_a_table_entry_without_it_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, default, dir) = store_with_a_table().await;
            let key = cat_key(&default.system_prefix, "t");
            let stored = engine.get(&key).await.unwrap().unwrap();
            let mut entry: serde_json::Value = serde_json::from_slice(&stored).unwrap();
            entry.as_object_mut().unwrap().remove("next_col_id").expect("the field");
            engine.put(&key, &serde_json::to_vec(&entry).unwrap()).await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            assert!(text.contains("relational catalog entry 't' of domain 'default'"), "{text}");
            assert!(text.contains("cannot be read (missing field `next_col_id`"), "{text}");
        })
    }

    #[test]
    fn damaged_catalog_entry_without_valid_json_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, default, dir) = store_with_a_table().await;
            engine.put(&cat_key(&default.system_prefix, "badentry"), b"not valid json").await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            assert!(text.contains("entry 'badentry' of domain 'default'"), "{text}");
        })
    }

    #[test]
    fn damaged_catalog_entry_without_a_domain_names_its_key() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, _, dir) = store_with_a_table().await;
            engine.put(&cat_key(b"ffffffffffffffff", "x"), b"not valid json").await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            assert!(text.contains("entry 'x' of an unknown domain (key 'CAT:ffffffffffffffff:x')"), "{text}");
        })
    }

    #[test]
    fn damaged_catalog_key_without_a_separator_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, _, dir) = store_with_a_table().await;
            engine.put(b"CAT:nocolonhere", &view_value()).await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            let what = "relational catalog key 'CAT:nocolonhere' cannot be split into domain and name";
            assert!(text.contains(what), "{text}");
        })
    }

    #[test]
    fn damaged_catalog_key_with_a_name_outside_utf8_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, default, dir) = store_with_a_table().await;
            let mut key = cat_key(&default.system_prefix, "");
            key.push(0xff);
            engine.put(&key, &view_value()).await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            assert!(text.contains(r":\xff' cannot be split"), "{text}");
        })
    }

    #[test]
    fn damaged_catalog_counter_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, _, dir) = store_with_a_table().await;
            domains.create_domain("gamma").await.unwrap();
            engine.put(&seq_key("gamma"), b"not-a-number").await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            assert!(text.contains("relational id counter of domain 'gamma' cannot be read ("), "{text}");
        })
    }

    #[test]
    fn damaged_catalog_counter_outside_its_range_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, default, dir) = store_with_a_table().await;
            for value in ["4294967296", "-1"] {
                engine.put(&seq_key("default"), value.as_bytes()).await.unwrap();
                let text = stop_text(&engine, &domains, &dir).await;
                assert!(text.contains("relational id counter of domain 'default' cannot be read ("), "{value}: {text}");
            }
            engine.put(&seq_key("default"), b"4294967295").await.unwrap();
            assert_eq!(recovered(&engine, &domains).await.allocated_id_high_watermark(&default), u32::MAX);
        })
    }

    #[test]
    fn damaged_catalog_counter_key_outside_utf8_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, _, dir) = store_with_a_table().await;
            let mut key = seq_key("");
            key.push(0xff);
            engine.put(&key, b"1").await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            let what = r"relational id counter key '__sys:rel_catalog_seq:\xff' names no domain";
            assert!(text.contains(what), "{text}");
        })
    }

    #[test]
    fn damaged_catalog_entry_of_a_deleting_domain_stops_the_recovery() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, catalog, dir) = make_catalog().await;
            let gone = domains.create_domain("gone").await.unwrap();
            catalog.create_table(&domains, "gone", table("x", vec![pk_int("id")])).await.unwrap();
            domains.delete_domain("gone").await.unwrap();
            engine.put(&cat_key(&gone.system_prefix, "x"), b"not valid json").await.unwrap();
            let text = stop_text(&engine, &domains, &dir).await;
            assert!(text.contains("entry 'x' of domain 'gone'"), "{text}");
        })
    }

    // An entry whose value lies beyond the end of the value log stops the
    // recovery as damage of that file.
    #[test]
    fn damaged_table_catalog_value_beyond_the_value_log_stops_the_recover() {
        crate::core::engine_runtime::block_on(async {
            let (engine, domains, catalog, dir) = make_catalog().await;
            let mut columns = vec![pk_int("id")];
            columns.extend((0..40).map(|n| ColumnInput::new(&format!("column_with_a_long_name_{n:02}"), ColumnType::Text)));
            catalog.create_table(&domains, "default", table("wide", columns)).await.unwrap();
            let default = domains.require_active("default").unwrap();
            let entry = engine.get(&cat_key(&default.system_prefix, "wide")).await.unwrap().unwrap();
            assert!(entry.len() > 1024, "{} bytes", entry.len());
            engine.flush_all_memtables().await.unwrap();
            let vlog_path = dir.path().join("vlog.log");
            std::fs::OpenOptions::new().write(true).open(&vlog_path).unwrap().set_len(0).unwrap();

            let err = try_recover(&engine, &domains).await.err().expect("the recovery must stop");
            let damaged = err.downcast_ref::<DamagedData>().expect("DamagedData");
            assert_eq!(damaged.path, vlog_path);
            assert!(damaged.what.contains("lies beyond the end of the value log"), "{err:#}");
        })
    }

    // 30. Two columns normalizing to the same name -> InvalidSchema("duplicate
    //     column ..."), before any other column check runs.
    #[test]
    fn test_duplicate_column_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let err = c
                .create_table(&d, "default", table("t", vec![pk_int("id"), col("dup"), col("dup")]))
                .await
                .unwrap_err();
            match &err {
                RelStoreError::InvalidSchema(msg) => {
                    assert!(msg.contains("duplicate column"), "got: {msg}")
                }
                other => panic!("expected InvalidSchema, got: {other}"),
            }
        })
    }

    // 31. check_default: a literal DEFAULT whose type does not match the
    //     column's type -> TypeMismatch.
    #[test]
    fn test_default_type_mismatch_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let mut bad_default = col("a"); // Integer column
            bad_default.default = DefaultValue::Literal(ScalarValue::Text("x".to_string()));
            let err = c
                .create_table(&d, "default", table("t", vec![pk_int("id"), bad_default]))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TypeMismatch { .. }), "got: {err}");
        })
    }

    // 32. check_default: DEFAULT CURRENT_TIMESTAMP on a non-Timestamp column
    //     -> InvalidSchema.
    #[test]
    fn test_current_timestamp_default_requires_timestamp_column() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let mut bad_default = col("a"); // Integer column
            bad_default.default = DefaultValue::CurrentTimestamp;
            let err = c
                .create_table(&d, "default", table("t", vec![pk_int("id"), bad_default]))
                .await
                .unwrap_err();
            match &err {
                RelStoreError::InvalidSchema(msg) => {
                    assert!(msg.contains("CURRENT_TIMESTAMP"), "got: {msg}")
                }
                other => panic!("expected InvalidSchema, got: {other}"),
            }
        })
    }

    // 33. An index id is reserved across create_index_reserve→commit;
    //     a backfill abort (guard drop) frees it, and so does commit — the
    //     orphan sweep queries is_id_reserved to spare the id meanwhile.
    #[test]
    fn test_index_reservation_lifecycle() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id"), col("a")]))
                .await
                .unwrap();
            let prefix = d.require_active("default").unwrap().system_prefix;

            let (_dom, _schema, meta) =
                c.create_index_reserve(&d, "default", "t", "idx", "a", false).await.unwrap();
            assert!(c.is_id_reserved(&prefix, meta.index_id), "reserved between reserve and commit");

            // A backfill abort: the ddl.rs guard's Drop frees the reservation.
            let guard = c.id_reservation_guard(&prefix, meta.index_id);
            drop(guard);
            assert!(!c.is_id_reserved(&prefix, meta.index_id), "freed after the guard drops");

            // A committed index frees its reservation even while a guard is held.
            let (_dom2, _s2, meta2) =
                c.create_index_reserve(&d, "default", "t", "idx2", "a", false).await.unwrap();
            let guard2 = c.id_reservation_guard(&prefix, meta2.index_id);
            let id2 = meta2.index_id;
            assert!(c.is_id_reserved(&prefix, id2));
            c.create_index_commit(&d, "default", "t", meta2).await.unwrap();
            assert!(!c.is_id_reserved(&prefix, id2), "commit frees the reservation");
            guard2.disarm();
        })
    }

    // 34. (TOCTOU) drop_object_checked hands `check` the removed entry, so a
    //     DROP-TABLE-style guard rejects a view atomically under the ddl_lock
    //     and the view survives — the check-then-lock race can no longer delete
    //     the wrong kind. (This test cannot compile against the pre-fix
    //     closure, which never saw the removed entry.)
    #[test]
    fn test_drop_object_checked_guards_kind_atomically() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_view(&d, "default", "v", "SELECT 1").await.unwrap();

            let err = c
                .drop_object_checked(&d, "default", "v", |removed, _| match removed {
                    CatalogEntry::Table(_) => Ok(()),
                    CatalogEntry::View(_) => Err(RelStoreError::TableNotFound {
                        domain: "default".to_string(),
                        name: "v".to_string(),
                    }),
                })
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TableNotFound { .. }), "got: {err}");
            assert!(
                matches!(c.get(&d, "default", "v").unwrap(), CatalogEntry::View(_)),
                "the view must survive a rejected kind-mismatched drop"
            );
        })
    }

    // 35. A lost SEQ value must not let recovery reissue a live id: the
    //     counter is floored to the highest live id, so the next CREATE TABLE
    //     gets a fresh id, never colliding with existing rows.
    #[test]
    fn test_seq_floor_survives_lost_seq_after_recover() {
        crate::core::engine_runtime::block_on(async {
            let (e, d, c, _dir) = make_catalog().await;
            let t1 = c.create_table(&d, "default", table("t", vec![pk_int("id")])).await.unwrap();
            assert_eq!(t1.table_id, 1);

            // Without its counter the domain starts at 0 while its table_id=1
            // loads normally.
            e.delete(&seq_key("default")).await.unwrap();

            let metrics = MetricsStore::new(MetricsConfig::default());
            let c2 = RelCatalog::recover(Arc::clone(&e), &d, default_limits(), metrics).await.unwrap();
            let t2 = c2.create_table(&d, "default", table("u", vec![pk_int("id")])).await.unwrap();
            assert!(
                t2.table_id > t1.table_id,
                "new table_id {} must exceed the live {} (no id reuse)",
                t2.table_id,
                t1.table_id
            );
        })
    }

    // 36. PRIMARY KEY UNIQUE on one column adds no redundant unique
    //     index (the PK is the row key) and consumes no extra index_id.
    #[test]
    fn test_pk_unique_creates_no_index() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let mut id = pk_int("id");
            id.unique = true;
            let schema = c.create_table(&d, "default", table("t", vec![id])).await.unwrap();
            assert!(schema.indexes.is_empty(), "PRIMARY KEY UNIQUE must not add an implicit index");
            let dom = d.require_active("default").unwrap();
            assert_eq!(
                c.allocated_id_high_watermark(&dom),
                schema.table_id,
                "only the table_id is consumed, no index_id"
            );
        })
    }

    // 37. A separately named explicit UNIQUE index on an already-UNIQUE
    //     column is droppable; only the implicit constraint index (t_e_key) is
    //     protected. Pre-fix, drop_index rejected the explicit one too.
    #[test]
    fn test_drop_explicit_unique_index_on_unique_column() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let schema = c
                .create_table(&d, "default", table("t", vec![pk_int("id"), uniq("e")]))
                .await
                .unwrap();
            let implicit = schema.indexes[0].name.clone();
            assert_eq!(implicit, "t_e_key");

            let (_dom, _s, meta) =
                c.create_index_reserve(&d, "default", "t", "extra", "e", true).await.unwrap();
            c.create_index_commit(&d, "default", "t", meta).await.unwrap();

            c.drop_index(&d, "default", "extra").await.unwrap();
            let err = c.drop_index(&d, "default", &implicit).await.unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "implicit index stays protected: {err}");
        })
    }

    fn assert_limit(err: RelStoreError, which: &str, max: usize) {
        match err {
            RelStoreError::LimitExceeded { which: w, max: m } => assert_eq!((w.as_str(), m), (which, max)),
            other => panic!("expected LimitExceeded {which}, got {other}"),
        }
    }

    fn assert_absent(c: &RelCatalog, d: &RelDomainRegistry, name: &str) {
        let err = c.get(d, "default", name).unwrap_err();
        assert!(matches!(err, RelStoreError::ObjectNotFound { .. }), "{err}");
    }

    fn index(name: &str, column: &str) -> IndexInput {
        IndexInput { name: name.to_string(), column: column.to_string(), unique: false }
    }

    #[test]
    fn restore_checks_table_with_columns_at_the_limit_passes_and_one_more_is_refused() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog_with(CatalogLimits { max_columns: 3, ..default_limits() }).await;
            let at = table("at", vec![pk_int("id"), col("a"), col("b")]);
            let schema = c.restore_table(&d, "default", at, vec![]).await.unwrap();
            assert_eq!(schema.columns.iter().map(|c| c.col_id).collect::<Vec<_>>(), [1, 2, 3]);
            assert_eq!(schema.next_col_id, 4);

            let over = table("over", vec![pk_int("id"), col("a"), col("b"), col("c")]);
            let err = c.restore_table(&d, "default", over, vec![]).await.unwrap_err();
            assert_limit(err, "max_columns", 3);
            assert_absent(&c, &d, "over");

            let twice = table("twice", vec![pk_int("id"), col("a"), col("b"), col("b")]);
            let err = c.restore_table(&d, "default", twice, vec![]).await.unwrap_err();
            assert_limit(err, "max_columns", 3);
            assert_absent(&c, &d, "twice");
        })
    }

    #[test]
    fn restore_checks_table_with_indexes_at_the_limit_passes_and_one_more_is_refused() {
        crate::core::engine_runtime::block_on(async {
            let limits = CatalogLimits { max_indexes_per_table: 1, ..default_limits() };
            let (_e, d, c, _dir) = make_catalog_with(limits).await;
            let columns = || vec![pk_int("id"), col("a"), col("b")];
            let at = c.restore_table(&d, "default", table("at", columns()), vec![index("at_a", "a")]).await.unwrap();
            assert_eq!(at.indexes.len(), 1);

            let two = vec![index("over_a", "a"), index("over_b", "b")];
            let err = c.restore_table(&d, "default", table("over", columns()), two).await.unwrap_err();
            assert_limit(err, "max_indexes_per_table", 1);
            assert_absent(&c, &d, "over");
        })
    }

    #[test]
    fn restore_checks_table_beyond_the_table_limit_is_refused_and_views_count() {
        crate::core::engine_runtime::block_on(async {
            let limits = CatalogLimits { max_tables_per_domain: 2, ..default_limits() };
            let (_e, d, c, _dir) = make_catalog_with(limits).await;
            let one = |name: &str| table(name, vec![pk_int("id")]);
            c.restore_table(&d, "default", one("a"), vec![]).await.unwrap();
            c.create_view(&d, "default", "v", "SELECT id FROM a").await.unwrap();

            let err = c.restore_table(&d, "default", one("b"), vec![]).await.unwrap_err();
            assert_limit(err, "max_tables_per_domain", 2);
            assert_absent(&c, &d, "b");

            c.drop_object(&d, "default", "v").await.unwrap();
            c.restore_table(&d, "default", one("b"), vec![]).await.unwrap();
        })
    }

    // Restored tables take their ids from the counter of the domain, one per
    // table and index, and leave it behind them.
    #[test]
    fn restore_precheck_restored_tables_get_ids_of_their_own() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let ids = |schema: &TableSchema| -> Vec<u32> {
                std::iter::once(schema.table_id).chain(schema.indexes.iter().map(|ix| ix.index_id)).collect()
            };
            let columns = || vec![pk_int("id"), col("a"), col("b")];
            let first = vec![index("first_a", "a"), index("first_b", "b")];
            let first = c.restore_table(&d, "default", table("first", columns()), first).await.unwrap();
            assert_eq!(ids(&first), [1, 2, 3]);
            let second = c.restore_table(&d, "default", table("second", columns()), vec![index("second_a", "A")]).await;
            assert_eq!(ids(&second.unwrap()), [4, 5]);
            assert_eq!(ids(&schema_of(&c, &d, "default", "second")), [4, 5]);
            assert_eq!(c.allocated_id_high_watermark(&d.require_active("default").unwrap()), 5);
            let third = c.create_table(&d, "default", table("third", vec![pk_int("id")])).await.unwrap();
            assert_eq!(ids(&third), [6]);
        })
    }

    // The checks ahead of a restore and the restore itself refuse a table for
    // the same reason.
    #[test]
    fn restore_precheck_refuses_a_table_for_the_reason_the_restore_does() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let columns = || vec![pk_int("id"), col("a")];
            let mut objects = HashMap::new();
            let taken = (table("taken", columns()), vec![index("ix", "a")]);
            c.add_restored_table(&mut objects, "default", &taken.0, &taken.1).unwrap();
            c.restore_table(&d, "default", taken.0, taken.1).await.unwrap();
            let refused = [
                (table("Taken", columns()), vec![], "table 'taken' already exists in domain 'default'"),
                (table("t", columns()), vec![index("IX", "a")], "index 'ix' already exists in domain 'default'"),
                (
                    table("t", columns()),
                    vec![index("two", "a"), index("two", "id")],
                    "index 'two' already exists in domain 'default'",
                ),
                (table("t", columns()), vec![index("i", "gone")], "column 'gone' not found on table 't'"),
                (table("t", vec![col("a")]), vec![], "invalid schema: table 't' must have exactly one primary key (has 0)"),
            ];
            for (input, indexes, reason) in refused {
                let checked = c.add_restored_table(&mut objects, "default", &input, &indexes).unwrap_err();
                assert_eq!(checked.to_string(), reason);
                let restored = c.restore_table(&d, "default", input, indexes).await.unwrap_err();
                assert_eq!(restored.to_string(), reason);
            }
            assert_eq!(objects.len(), 1);
        })
    }

    // A definition of exactly the largest value fits, and stays so under the
    // longest ids; one byte more is refused by the check and by the restore.
    #[test]
    fn restore_precheck_and_restore_agree_at_the_value_limit() {
        crate::core::engine_runtime::block_on(async {
            const LIMIT: usize = 512 * 1024;
            let (_e, d, c, _dir) = make_catalog().await;
            c.seq.write().insert("default".to_string(), u32::MAX - 2);
            let over = format!("storage error: Value length {} exceeds maximum of {LIMIT} bytes", LIMIT + 1);

            let input = |len: usize| {
                let mut text = ColumnInput::new("a", ColumnType::Text);
                text.default = DefaultValue::Literal(ScalarValue::Text("x".repeat(len)));
                (table("t", vec![pk_int("id"), text]), vec![index("ix", "a")])
            };
            let (empty, indexes) = input(0);
            let mut longest = c.check_restored_table(&empty, &indexes).unwrap();
            (longest.table_id, longest.indexes[0].index_id, longest.created_at) = (u32::MAX, u32::MAX, u64::MAX);
            let room = LIMIT - serde_json::to_vec(&CatalogEntry::Table(longest)).unwrap().len();
            let mut objects = HashMap::new();
            let (table, indexes) = input(room + 1);
            assert_eq!(c.add_restored_table(&mut objects, "default", &table, &indexes).unwrap_err().to_string(), over);
            assert_eq!(c.restore_table(&d, "default", table, indexes).await.unwrap_err().to_string(), over);
            let (table, indexes) = input(room);
            c.add_restored_table(&mut objects, "default", &table, &indexes).unwrap();
            let restored = c.restore_table(&d, "default", table, indexes).await.unwrap();
            assert_eq!((restored.table_id, restored.indexes[0].index_id), (u32::MAX - 1, u32::MAX));

            let longest = ViewSchema { name: "v".to_string(), sql: String::new(), created_at: u64::MAX };
            let room = LIMIT - serde_json::to_vec(&CatalogEntry::View(longest)).unwrap().len();
            let sql = "x".repeat(room + 1);
            assert_eq!(c.add_restored_view(&mut objects, "default", "v", &sql).unwrap_err().to_string(), over);
            assert_eq!(c.create_view(&d, "default", "v", &sql).await.unwrap_err().to_string(), over);
            c.add_restored_view(&mut objects, "default", "v", &sql[1..]).unwrap();
            c.create_view(&d, "default", "v", &sql[1..]).await.unwrap();
        })
    }

    // The longest text a statement can give a view, every character escaped,
    // stays below the value limit.
    #[test]
    fn restore_precheck_size_check_takes_every_view_of_a_statement() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let sql = "\u{1}".repeat(crate::engines::rel::MAX_STATEMENT_LEN);
            c.create_view(&d, "default", &"v".repeat(MAX_IDENTIFIER_LEN), &sql).await.unwrap();
        })
    }

    #[test]
    fn restore_checks_table_key_rules_match_create_table() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let autoincrement = |mut column: ColumnInput| {
                column.autoincrement = true;
                column
            };
            let mut real_key = ColumnInput::new("id", ColumnType::Real);
            real_key.primary_key = true;
            let refused = [
                (vec![real_key], "invalid schema: primary key 'id' must be Integer or Text"),
                (
                    vec![autoincrement(pk_text("id"))],
                    "invalid schema: AUTOINCREMENT requires an Integer primary key ('id')",
                ),
                (
                    vec![pk_int("id"), autoincrement(col("n"))],
                    "invalid schema: AUTOINCREMENT requires an Integer primary key ('n')",
                ),
            ];
            for (columns, text) in refused {
                let restored = c.restore_table(&d, "default", table("t", columns.clone()), vec![]).await;
                let created = c.create_table(&d, "default", table("t", columns)).await;
                assert_eq!(restored.unwrap_err().to_string(), text);
                assert_eq!(created.unwrap_err().to_string(), text);
                assert_absent(&c, &d, "t");
            }

            c.restore_table(&d, "default", table("text_key", vec![pk_text("id")]), vec![]).await.unwrap();
            let counting = table("counting", vec![autoincrement(pk_int("id"))]);
            let schema = c.restore_table(&d, "default", counting, vec![]).await.unwrap();
            assert!(schema.columns[0].autoincrement);
        })
    }

    /// An Integer column with a `REFERENCES` clause on `target`.
    fn link(name: &str, target: &str) -> ColumnInput {
        let mut c = col(name);
        c.references = Some(target.to_string());
        c
    }

    fn typed_link(name: &str, col_type: ColumnType, target: &str) -> ColumnInput {
        let mut c = ColumnInput::new(name, col_type);
        c.references = Some(target.to_string());
        c
    }

    fn schema_of(c: &RelCatalog, d: &RelDomainRegistry, domain: &str, name: &str) -> TableSchema {
        match c.get(d, domain, name).unwrap() {
            CatalogEntry::Table(t) => t,
            CatalogEntry::View(v) => panic!("'{}' is a view", v.name),
        }
    }

    fn target_of(c: &RelCatalog, d: &RelDomainRegistry, domain: &str, table: &str, column: &str) -> Option<String> {
        let schema = schema_of(c, d, domain, table);
        schema.columns.iter().find(|col| col.name == column).unwrap().references.clone()
    }

    async fn try_recover(engine: &Arc<LsmStorageEngine>, domains: &RelDomainRegistry) -> anyhow::Result<RelCatalog> {
        let metrics = MetricsStore::new(MetricsConfig::default());
        RelCatalog::recover(Arc::clone(engine), domains, default_limits(), metrics).await
    }

    async fn recovered(engine: &Arc<LsmStorageEngine>, domains: &RelDomainRegistry) -> RelCatalog {
        try_recover(engine, domains).await.unwrap()
    }

    async fn add_index(c: &RelCatalog, d: &RelDomainRegistry, table: &str, name: &str, column: &str, unique: bool) {
        let (_dom, _schema, meta) = c.create_index_reserve(d, "default", table, name, column, unique).await.unwrap();
        c.create_index_commit(d, "default", table, meta).await.unwrap();
    }

    fn view_conflict() -> RelStoreError {
        RelStoreError::ViewDependencyConflict { object: "parent".to_string(), views: vec!["v".to_string()] }
    }

    #[test]
    fn ddl_refs_rename_table_rewrites_every_reference_in_one_batch() {
        crate::core::engine_runtime::block_on(async {
            let (e, d, c, _dir) = make_catalog().await;
            d.create_domain("two").await.unwrap();
            let loner = vec![
                pk_int("id"),
                typed_link("k", ColumnType::KvRef, "parent"),
                typed_link("j", ColumnType::JsonRef, "parent"),
            ];
            let tables = [
                ("default", table("parent", vec![pk_int("id")])),
                ("default", table("other", vec![pk_int("id")])),
                ("default", table("child_a", vec![pk_int("id"), link("p", "parent"), link("o", "other")])),
                ("default", table("child_b", vec![pk_int("id"), link("x", "parent"), link("y", "parent")])),
                ("two", table("parent", vec![pk_int("id")])),
                ("two", table("child_a", vec![pk_int("id"), link("p", "parent")])),
            ];
            for (domain, input) in tables {
                c.create_table(&d, domain, input).await.unwrap();
            }
            c.restore_table(&d, "default", table("loner", loner), vec![]).await.unwrap();
            c.add_column(&d, "default", "parent", link("up", "parent")).await.unwrap();
            let version = |name: &str| schema_of(&c, &d, "default", name).schema_version;
            let before = [version("parent"), version("child_a"), version("child_b")];
            let lsn = e.wal_head_lsn().await.unwrap();

            c.rename_table(&d, "default", "parent", "p2").await.unwrap();

            assert_eq!(e.wal_head_lsn().await.unwrap(), lsn + 1, "one record for all entries");
            assert_eq!([version("p2"), version("child_a"), version("child_b")], before);
            for catalog in [&*c, &recovered(&e, &d).await] {
                for (table, column, target) in [
                    ("child_a", "p", "p2"),
                    ("child_b", "x", "p2"),
                    ("child_b", "y", "p2"),
                    ("p2", "up", "p2"),
                    ("child_a", "o", "other"),
                    ("loner", "k", "parent"),
                    ("loner", "j", "parent"),
                ] {
                    let got = target_of(catalog, &d, "default", table, column);
                    assert_eq!(got.as_deref(), Some(target), "{table}.{column}");
                }
                let err = catalog.get(&d, "default", "parent").unwrap_err();
                assert!(matches!(err, RelStoreError::ObjectNotFound { .. }), "{err}");
                catalog.get(&d, "two", "parent").unwrap();
                assert_eq!(target_of(catalog, &d, "two", "child_a", "p").as_deref(), Some("parent"));
            }

            c.rename_table(&d, "default", "p2", "P2").await.unwrap();
            c.get(&d, "default", "p2").unwrap();
            assert_eq!(target_of(&c, &d, "default", "child_a", "p").as_deref(), Some("p2"));
            assert_eq!(target_of(&c, &d, "default", "p2", "up").as_deref(), Some("p2"));
        })
    }

    #[test]
    fn ddl_refs_rename_table_refused_by_the_check_writes_nothing() {
        crate::core::engine_runtime::block_on(async {
            let (e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("parent", vec![pk_int("id")])).await.unwrap();
            c.create_table(&d, "default", table("child", vec![pk_int("id"), link("p", "parent")])).await.unwrap();
            let lsn = e.wal_head_lsn().await.unwrap();

            let err = c
                .rename_table_checked(&d, "default", "parent", "p2", |m| {
                    assert!(!m.contains_key("parent"));
                    let CatalogEntry::Table(child) = &m["child"] else { panic!("expected a table") };
                    assert_eq!(child.columns[1].references.as_deref(), Some("p2"));
                    Err(view_conflict())
                })
                .await
                .unwrap_err();

            assert!(matches!(err, RelStoreError::ViewDependencyConflict { .. }), "{err}");
            assert_eq!(e.wal_head_lsn().await.unwrap(), lsn);
            c.get(&d, "default", "parent").unwrap();
            assert_eq!(target_of(&c, &d, "default", "child", "p").as_deref(), Some("parent"));
        })
    }

    #[test]
    fn ddl_refs_drop_table_refused_with_the_remedy_for_each_reference() {
        crate::core::engine_runtime::block_on(async {
            let (e, d, c, _dir) = make_catalog().await;
            let mut unique = link("p", "parent");
            unique.unique = true;
            let mut own = pk_int("id");
            own.references = Some("parent".to_string());
            let loner = vec![
                pk_int("id"),
                typed_link("k", ColumnType::KvRef, "parent"),
                typed_link("j", ColumnType::JsonRef, "parent"),
            ];
            for input in [
                table("parent", vec![pk_int("id")]),
                table("plain", vec![pk_int("id"), link("p", "parent")]),
                table("idx", vec![pk_int("id"), link("p", "parent")]),
                table("uq", vec![pk_int("id"), unique]),
                table("own", vec![own]),
            ] {
                c.create_table(&d, "default", input).await.unwrap();
            }
            c.restore_table(&d, "default", table("loner", loner), vec![]).await.unwrap();
            add_index(&c, &d, "idx", "idx_p_a", "p", false).await;
            add_index(&c, &d, "idx", "idx_p_b", "p", true).await;
            let lsn = e.wal_head_lsn().await.unwrap();

            let err = c.drop_object(&d, "default", "parent").await.unwrap_err();
            assert_eq!(
                err.to_string(),
                "table 'parent' is referenced by idx.p (drop its indexes, then the column), own.id (drop table own), \
                 plain.p (drop the column), uq.p (drop table uq); remove these references first"
            );
            assert_eq!(e.wal_head_lsn().await.unwrap(), lsn);
            c.get(&d, "default", "parent").unwrap();
            recovered(&e, &d).await.get(&d, "default", "parent").unwrap();

            c.drop_column(&d, "default", "plain", "p").await.unwrap();
            let err = c.drop_column(&d, "default", "idx", "p").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnIndexedOrPrimaryKey { .. }), "{err}");
            c.drop_index(&d, "default", "idx_p_a").await.unwrap();
            c.drop_index(&d, "default", "idx_p_b").await.unwrap();
            c.drop_column(&d, "default", "idx", "p").await.unwrap();
            let err = c.drop_column(&d, "default", "uq", "p").await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnIndexedOrPrimaryKey { .. }), "{err}");
            let err = c.drop_index(&d, "default", "uq_p_key").await.unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "{err}");

            let err = c.drop_object(&d, "default", "parent").await.unwrap_err();
            assert_eq!(
                err.to_string(),
                "table 'parent' is referenced by own.id (drop table own), uq.p (drop table uq); \
                 remove these references first"
            );
            c.drop_object(&d, "default", "uq").await.unwrap();
            c.drop_object(&d, "default", "own").await.unwrap();
            c.drop_object(&d, "default", "parent").await.unwrap();
        })
    }

    #[test]
    fn ddl_refs_drop_table_is_scoped_to_its_domain_and_checks_views_first() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            d.create_domain("two").await.unwrap();
            c.create_table(&d, "default", table("t", vec![pk_int("id")])).await.unwrap();
            c.add_column(&d, "default", "t", link("up", "t")).await.unwrap();
            c.drop_object(&d, "default", "t").await.unwrap();

            c.create_table(&d, "default", table("parent", vec![pk_int("id")])).await.unwrap();
            c.create_table(&d, "two", table("parent", vec![pk_int("id")])).await.unwrap();
            c.create_table(&d, "two", table("child", vec![pk_int("id"), link("p", "parent")])).await.unwrap();
            c.drop_object(&d, "default", "parent").await.unwrap();
            let err = c.drop_object(&d, "two", "parent").await.unwrap_err();
            assert!(matches!(err, RelStoreError::TableReferenced { .. }), "{err}");
            assert!(err.to_string().contains("child.p (drop the column)"), "{err}");

            let err = c.drop_object_checked(&d, "two", "parent", |_, _| Err(view_conflict())).await.unwrap_err();
            assert!(matches!(err, RelStoreError::ViewDependencyConflict { .. }), "{err}");

            let orphan = table("orphan", vec![pk_int("id"), link("v_id", "v")]);
            c.restore_table(&d, "default", orphan, vec![]).await.unwrap();
            c.create_view(&d, "default", "v", "SELECT 1").await.unwrap();
            c.drop_object(&d, "default", "v").await.unwrap();
        })
    }

    #[test]
    fn ddl_refs_index_of_a_unique_column_stays_after_renames() {
        crate::core::engine_runtime::block_on(async {
            let (e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id"), uniq("a"), uniq("b")])).await.unwrap();
            c.rename_column(&d, "default", "t", "a", "x").await.unwrap();
            c.rename_table(&d, "default", "t", "u").await.unwrap();

            for (index, column) in [("t_a_key", "column 'x'"), ("t_b_key", "column 'b'")] {
                let err = c.drop_index(&d, "default", index).await.unwrap_err();
                assert!(matches!(err, RelStoreError::InvalidSchema(_)), "{err}");
                assert!(err.to_string().contains(column), "{err}");
            }
            for catalog in [&*c, &recovered(&e, &d).await] {
                let schema = schema_of(catalog, &d, "default", "u");
                let names: Vec<&str> = schema.indexes.iter().map(|ix| ix.name.as_str()).collect();
                assert_eq!(names, ["t_a_key", "t_b_key"]);
            }
        })
    }

    #[test]
    fn ddl_refs_index_other_indexes_stay_droppable() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id"), uniq("e"), col("c")])).await.unwrap();
            c.rename_table(&d, "default", "t", "u").await.unwrap();
            for (name, column, unique) in [("u_e_key", "e", false), ("extra", "e", true), ("c_uq", "c", true)] {
                add_index(&c, &d, "u", name, column, unique).await;
                c.drop_index(&d, "default", name).await.unwrap();
            }
            let err = c.drop_index(&d, "default", "t_e_key").await.unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "{err}");

            let indexes = vec![index("nx", "e"), IndexInput { unique: true, ..index("ux", "e") }];
            c.restore_table(&d, "default", table("r", vec![pk_int("id"), uniq("e")]), indexes).await.unwrap();
            c.drop_index(&d, "default", "nx").await.unwrap();
            let err = c.drop_index(&d, "default", "ux").await.unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "{err}");
        })
    }

    #[test]
    fn ddl_refs_index_on_a_unique_primary_key_stays_droppable() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            let mut id = pk_int("id");
            id.unique = true;
            c.create_table(&d, "default", table("t", vec![id])).await.unwrap();
            assert!(schema_of(&c, &d, "default", "t").indexes.is_empty());

            add_index(&c, &d, "t", "ux", "id", true).await;
            c.drop_index(&d, "default", "ux").await.unwrap();
            assert!(schema_of(&c, &d, "default", "t").indexes.is_empty());
        })
    }

    #[test]
    fn ddl_refs_reference_in_another_spelling_is_renamed_and_blocks_the_drop() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("parent", vec![pk_int("id")])).await.unwrap();
            let child = table("child", vec![pk_int("id"), link("p", "Parent")]);
            c.restore_table(&d, "default", child, vec![]).await.unwrap();

            let err = c.drop_object(&d, "default", "parent").await.unwrap_err();
            assert!(matches!(err, RelStoreError::TableReferenced { .. }), "{err}");
            assert!(err.to_string().contains("child.p (drop the column)"), "{err}");

            c.rename_table(&d, "default", "parent", "p2").await.unwrap();
            assert_eq!(target_of(&c, &d, "default", "child", "p").as_deref(), Some("p2"));
        })
    }

    // Without its reservation an index stays invisible: its entries may be
    // gone. That is checked before the index name.
    #[test]
    fn ddl_race_build_commit_without_its_reservation_is_refused() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("t", vec![pk_int("id"), col("a")])).await.unwrap();
            let prefix = d.require_active("default").unwrap().system_prefix;
            let reserve = async |name: &str| c.create_index_reserve(&d, "default", "t", name, "a", false).await.unwrap().2;

            let meta = reserve("idx").await;
            drop(c.id_reservation_guard(&prefix, meta.index_id));
            assert!(!c.is_id_reserved(&prefix, meta.index_id));
            let err = c.create_index_commit(&d, "default", "t", meta).await.unwrap_err();
            assert!(matches!(err, RelStoreError::IndexBuildConflict { .. }), "got: {err}");
            assert!(schema_of(&c, &d, "default", "t").indexes.is_empty());

            let (r1, r2, r3) = (reserve("dup").await, reserve("dup").await, reserve("dup").await);
            c.create_index_commit(&d, "default", "t", r1).await.unwrap();
            drop(c.id_reservation_guard(&prefix, r2.index_id));
            let err = c.create_index_commit(&d, "default", "t", r2).await.unwrap_err();
            assert!(matches!(err, RelStoreError::IndexBuildConflict { .. }), "got: {err}");
            let err = c.create_index_commit(&d, "default", "t", r3).await.unwrap_err();
            assert!(matches!(err, RelStoreError::IndexAlreadyExists { .. }), "got: {err}");
        })
    }

    // Readers see a rename with all the references it moves, or none of it.
    #[test]
    fn ddl_race_links_rename_swaps_the_cache_in_one_section() {
        crate::core::engine_runtime::block_on(async {
            let (_e, d, c, _dir) = make_catalog().await;
            c.create_table(&d, "default", table("parent", vec![pk_int("id")])).await.unwrap();
            for child in ["child", "child2"] {
                c.create_table(&d, "default", table(child, vec![pk_int("id"), link("p", "parent")])).await.unwrap();
            }
            let sections = || c.cache_writes.load(std::sync::atomic::Ordering::Relaxed);
            let before = sections();
            c.rename_table_checked(&d, "default", "parent", "p2", |_| Ok(())).await.unwrap();
            assert_eq!(sections(), before + 1);
            assert_absent(&c, &d, "parent");
            assert_eq!(schema_of(&c, &d, "default", "p2").name, "p2");
            for child in ["child", "child2"] {
                assert_eq!(target_of(&c, &d, "default", child, "p").as_deref(), Some("p2"), "{child}");
            }
        })
    }
}
