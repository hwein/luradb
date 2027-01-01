//! DML deep-binder and atomic write path. INSERT/UPDATE/DELETE run under a
//! per-table write lock (held across
//! candidate acquisition and the single `WriteBatch`), an MVCC snapshot for
//! all check-reads. They use only the schema and link targets
//! [`RelEngine::lock_table`] read under that lock, never an earlier schema.
//! Value binding, the hand-written ISO-8601 parser and
//! `now_millis` live here; the WHERE predicate is bound to a `Pred` (eval.rs).

use super::ast::{Assignment, CompareOp, Delete, Expr, Insert, Literal, Operand, Select, Statement, Update};
use super::catalog::{ColumnDef, DefaultValue, LinkTargets, TableSchema};
use super::cross_engine::{JsonResolution, KvResolution, LinkAuth};
use super::domain::{RelDomain, SYSTEM_PREFIX_LEN};
use super::error::RelStoreError;
use super::eval::{eval, Bool3, Pred, PredOperand};
use super::keys;
use super::plan::flip_op;
use super::row::{decode_row, encode_row};
use super::types::{encode_sortable, ColumnType, ScalarValue};
use super::select::ROW_YIELD_INTERVAL;
use super::{ExecOutcome, RelEngine};
use crate::core::coop::YieldEvery;
use crate::engines::lsm::engine::BatchOp;
use crate::engines::lsm::reader::{RegistrySnapshot, Snapshot};
use crate::metrics::EngineKind;
use parking_lot::Mutex;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

type LockMap = HashMap<(Vec<u8>, u32), Arc<tokio::sync::Mutex<()>>>;

/// 0000-01-01T00:00:00.000Z
const MIN_TIMESTAMP_MILLIS: i64 = -62_167_219_200_000;
/// 9999-12-31T23:59:59.999Z
const MAX_TIMESTAMP_MILLIS: i64 = 253_402_300_799_999;

/// Lazily-filled map of `(system_prefix, table_id)` → async mutex. A tokio
/// mutex (never a parking_lot guard held across `.await`) serializes
/// check-then-write races per table.
#[derive(Default)]
pub struct TableLocks {
    map: Mutex<LockMap>,
}

impl TableLocks {
    pub(super) fn get(&self, system_prefix: &[u8], table_id: u32) -> Arc<tokio::sync::Mutex<()>> {
        self.map
            .lock()
            .entry((system_prefix.to_vec(), table_id))
            .or_default()
            .clone()
    }
}

#[derive(Debug)]
pub struct DmlResult {
    pub affected: u64,
    pub last_pk: Option<ScalarValue>,
}

#[derive(Debug)]
pub struct SelectResult {
    pub columns: Vec<(String, ColumnType)>,
    pub rows: Vec<Vec<ScalarValue>>,
    /// `true` iff the effective LIMIT was reduced by `max_limit`, or more
    /// matching rows existed past OFFSET+LIMIT than were returned.
    /// Always `false` for COUNT(*).
    pub limit_applied: bool,
    /// REFERENCES target table name per output column (for `expand`),
    /// parallel to `columns`; `None` where the column isn't a projected
    /// REFERENCES/KVREF/JSONREF link (always `None` for COUNT(*)'s single
    /// column). Engine-internal wiring for `expand`, not part of any public
    /// wire format — `pub(crate)` rather than exposed on `columns` itself.
    pub(crate) column_refs: Vec<Option<String>>,
    /// Number of `LEFT JOIN` stages the statement itself used (0 outside
    /// join.rs). `expand` columns are charged against `max_join_depth` on
    /// top of this count.
    pub(crate) joins_used: usize,
    /// The registered MVCC snapshot the rows were read at
    /// (`snapshot()` + `get_with_snapshot`). `expand` resolution
    /// reads through it so referenced rows come from the same point in time as
    /// the driving SELECT; as a guard it keeps that horizon registered until
    /// the result drops. `None` for COUNT(*), which is never
    /// expand-eligible (`column_refs` is all-`None` there).
    pub(crate) snapshot: Option<RegistrySnapshot>,
}

/// A table with its write lock held, as read from the catalog under it.
pub(super) struct LockedTable {
    pub(super) dom: RelDomain,
    pub(super) schema: TableSchema,
    pub(super) links: LinkTargets,
    _lock: tokio::sync::OwnedMutexGuard<()>,
}

/// The rows an UPDATE or DELETE is for.
pub(super) enum RowSelection<'a> {
    /// The row under this primary key, found without a scan.
    Key(ScalarValue),
    Where(&'a Option<Expr>, &'a [Value]),
}

/// A row selected for UPDATE/DELETE: its ROW key plus decoded values (in
/// `schema.columns` order).
struct Candidate {
    key: Vec<u8>,
    values: Vec<ScalarValue>,
}

/// An INSERT row's resolved values plus whether the AUTOINCREMENT PK still
/// needs a sequence value (filled under the write lock).
pub(super) struct RowPlan {
    values: HashMap<u16, ScalarValue>,
    needs_auto: bool,
}

impl RowPlan {
    /// Builds an already-resolved row (no AUTOINCREMENT fill-in needed) — the
    /// shape the from-file import and a restore stage via
    /// [`RelEngine::stage_insert_row`].
    pub(super) fn new(values: HashMap<u16, ScalarValue>) -> Self {
        Self { values, needs_auto: false }
    }
}

/// Which checks [`RelEngine::stage_insert_row`] runs on a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InsertChecks {
    All,
    /// A row from a backup: its `REFERENCES` targets and cross-engine links
    /// held in the source and are not checked again.
    Restore,
}

impl RelEngine {
    /// Dispatches a bound DML/SELECT statement. Table/index DDL is handled
    /// before this point (`ddl.rs`); `CREATE`/`DROP VIEW` are intercepted even
    /// earlier, in `RelEngine::execute`, since they need the raw SQL text
    /// (`view.rs`) — they can never reach here.
    pub(super) async fn execute_dml(
        &self,
        domain: &str,
        stmt: Statement,
        params: &[Value],
        auth: LinkAuth,
    ) -> Result<ExecOutcome, RelStoreError> {
        // One op with one latency sample per call, read for
        // Select and write for Insert/Update/Delete -- DDL never reaches here.
        let is_read = matches!(stmt, Statement::Select(_));
        let start = std::time::Instant::now();
        let outcome = match stmt {
            Statement::Insert(i) => self.exec_insert(domain, i, params, auth).await.map(ExecOutcome::Dml),
            Statement::Update(u) => self.update_where(domain, u, params, auth).await.map(ExecOutcome::Dml),
            Statement::Delete(d) => self.delete_where(domain, d, params).await.map(ExecOutcome::Dml),
            Statement::Select(s) => self.exec_select(domain, s, params, auth).await,
            Statement::CreateView(_) | Statement::DropView(_) => {
                unreachable!("CREATE/DROP VIEW are dispatched in RelEngine::execute (view.rs)")
            }
            _ => unreachable!("DDL is dispatched before execute_dml"),
        };
        if outcome.is_ok() {
            let latency_us = start.elapsed().as_micros() as u64;
            if is_read {
                self.metrics.record_engine_read(EngineKind::Rel, latency_us);
            } else {
                self.metrics.record_engine_write(EngineKind::Rel, latency_us);
            }
        }
        outcome
    }

    /// Takes the write lock of the table a row statement names and reads the
    /// table under it: view → `NotWritable`, missing → `TableNotFound`,
    /// deleting/unknown domain → 410/404, both before and after the wait. If
    /// another table got the name meanwhile, releases the lock and takes the
    /// one of that table.
    pub(super) async fn lock_table(&self, domain: &str, name: &str) -> Result<LockedTable, RelStoreError> {
        #[cfg(test)]
        let mut restarts = 0..100;
        let mut dom = self.domains.require_active(domain)?;
        let mut table_id = self.catalog.writable_table_id(&dom, name)?;
        loop {
            #[cfg(test)]
            self.table_lock_parked.pause().await;
            let lock = self.table_locks.get(&dom.system_prefix, table_id).lock_owned().await;
            dom = self.domains.require_active(domain)?;
            let (schema, links) = self.catalog.writable_table(&dom, name)?;
            if schema.table_id == table_id {
                #[cfg(test)]
                self.table_read_parked.pause().await;
                return Ok(LockedTable { dom, schema, links, _lock: lock });
            }
            table_id = schema.table_id;
            #[cfg(test)]
            restarts.next().expect("the statement never settles on a table");
        }
    }

    async fn exec_insert(
        &self,
        domain: &str,
        ins: Insert,
        params: &[Value],
        auth: LinkAuth,
    ) -> Result<DmlResult, RelStoreError> {
        let table = self.lock_table(domain, &ins.table).await?;
        let (schema, prefix) = (&table.schema, &table.dom.system_prefix);

        let target_cols = resolve_insert_columns(schema, &ins)?;
        let pk_col = schema.columns.iter().find(|c| c.primary_key).expect("table has a PK");
        let now = now_millis();
        let mut rows = build_row_plans(schema, &target_cols, &ins.rows, params, now)?;

        let snapshot = self.engine.snapshot().await;
        let snap = snapshot.snapshot();

        // AUTOINCREMENT high-water: assign omitted PKs, raise for explicit ones.
        let auto = pk_col.autoincrement;
        let hw0 = if auto { self.read_seq(prefix, schema.table_id, snap).await? } else { 0 };
        let hw = if auto { assign_autoincrement(pk_col, &mut rows, hw0, &schema.name)? } else { hw0 };

        let single = rows.len() == 1;
        let mut ops: Vec<BatchOp> = Vec::new();
        let mut seen_pk: HashSet<Vec<u8>> = HashSet::new();
        let mut seen_unique: HashSet<(u32, Vec<u8>)> = HashSet::new();
        let mut last_pk = None;

        let mut coop = YieldEvery::new(ROW_YIELD_INTERVAL);
        for row in &rows {
            coop.tick().await;
            let pk_v = self
                .stage_insert_row(
                    domain,
                    schema,
                    &table.links,
                    prefix,
                    row,
                    snap,
                    &mut seen_pk,
                    &mut seen_unique,
                    &mut ops,
                    auth,
                    InsertChecks::All,
                )
                .await?;
            if single {
                last_pk = Some(pk_v);
            }
        }

        if hw != hw0 {
            ops.push(BatchOp::Put {
                key: keys::seq_key(prefix, schema.table_id),
                value: hw.to_be_bytes().to_vec(),
            });
        }

        self.commit_guarded(domain, ops).await?;
        self.metrics.record_rel_dml_statement("insert");
        Ok(DmlResult { affected: rows.len() as u64, last_pk })
    }

    /// One INSERT row's checks and batch ops: NOT NULL/text size
    /// → PK dup → row size → UNIQUE → REFERENCES → cross-engine links → index
    /// entries → row `Put`; `checks` may skip the two link checks. `links`,
    /// the targets read with `schema`, serve the REFERENCES check. Returns
    /// the row's PK, for `exec_insert`'s single-row `last_pk`. On an error
    /// `seen_pk`, `seen_unique` and `ops` are as before the call.
    pub(super) async fn stage_insert_row(
        &self,
        domain: &str,
        schema: &TableSchema,
        links: &LinkTargets,
        prefix: &[u8],
        row: &RowPlan,
        snap: &Snapshot,
        seen_pk: &mut HashSet<Vec<u8>>,
        seen_unique: &mut HashSet<(u32, Vec<u8>)>,
        ops: &mut Vec<BatchOp>,
        auth: LinkAuth,
        checks: InsertChecks,
    ) -> Result<ScalarValue, RelStoreError> {
        let pk_col = schema.columns.iter().find(|c| c.primary_key).expect("table has a PK");
        self.validate_not_null_and_text(schema, &row.values)?;
        let pk_v = row.values.get(&pk_col.col_id).cloned().unwrap_or(ScalarValue::Null);
        let pk_enc = encode_sortable(&pk_v).ok_or_else(|| RelStoreError::NotNull {
            table: schema.name.clone(),
            column: pk_col.name.clone(),
        })?;
        let row_key = keys::row_key(prefix, schema.table_id, &pk_enc);
        self.guard_key_len(&row_key)?;

        if seen_pk.contains(&pk_enc)
            || self.engine.get_with_snapshot(&row_key, snap).await?.into_option().is_some()
        {
            return Err(RelStoreError::DuplicateKey { table: schema.name.clone() });
        }

        let row_bytes = self.encode_guarded(schema, &row.values)?;

        let unique = self.check_row_unique(schema, &row.values, prefix, &pk_enc, seen_unique).await?;
        if checks == InsertChecks::All {
            self.check_row_references(schema, links, &row.values, prefix, snap).await?;
            self.check_row_cross_engine_links(domain, schema, &row.values, auth).await?;
        }

        let index_keys = row_index_keys(schema, &row.values, prefix, &pk_enc);
        for k in &index_keys {
            self.guard_key_len(k)?;
        }
        seen_pk.insert(pk_enc);
        seen_unique.extend(unique);
        ops.extend(index_keys.into_iter().map(|key| BatchOp::Put { key, value: Vec::new() }));
        ops.push(BatchOp::Put { key: row_key, value: row_bytes });
        Ok(pk_v)
    }

    async fn update_where(
        &self,
        domain: &str,
        upd: Update,
        params: &[Value],
        auth: LinkAuth,
    ) -> Result<DmlResult, RelStoreError> {
        self.exec_update(domain, &upd.table, auth, |schema| {
            let sets = bind_update_assignments(schema, &upd.assignments, params)?;
            Ok((sets, RowSelection::Where(&upd.where_clause, params)))
        })
        .await
    }

    /// Runs an UPDATE of `table`; `bind` derives the SET values and the rows
    /// from the schema read under the table lock.
    pub(super) async fn exec_update<'a>(
        &self,
        domain: &str,
        table: &str,
        auth: LinkAuth,
        bind: impl FnOnce(&TableSchema) -> Result<(Vec<(ColumnDef, ScalarValue)>, RowSelection<'a>), RelStoreError>,
    ) -> Result<DmlResult, RelStoreError> {
        let table = self.lock_table(domain, table).await?;
        let (schema, prefix) = (&table.schema, &table.dom.system_prefix);

        let (sets, selection) = bind(schema)?;
        let set_ids: HashSet<u16> = sets.iter().map(|(c, _)| c.col_id).collect();

        let snapshot = self.engine.snapshot().await;
        let snap = snapshot.snapshot();
        let candidates = self.acquire_candidates(prefix, schema, selection, snap).await?;

        let mut ops: Vec<BatchOp> = Vec::new();
        let mut seen_unique: HashSet<(u32, Vec<u8>)> = HashSet::new();
        let mut coop = YieldEvery::new(ROW_YIELD_INTERVAL);
        for cand in &candidates {
            coop.tick().await;
            let old = values_by_col_id(schema, &cand.values);
            let mut new = old.clone();
            for (c, v) in &sets {
                new.insert(c.col_id, v.clone());
            }
            self.validate_not_null_and_text(schema, &new)?;
            let pk_enc = pk_enc_of(schema, &new)?;

            let row_bytes = self.encode_guarded(schema, &new)?;
            let row_key = keys::row_key(prefix, schema.table_id, &pk_enc);
            self.guard_key_len(&row_key)?;

            self.check_updated_references(domain, &table.links, prefix, &sets, snap, auth).await?;
            self.diff_update_indexes(schema, prefix, &old, &new, &set_ids, &pk_enc, &mut seen_unique, &mut ops)
                .await?;
            ops.push(BatchOp::Put { key: row_key, value: row_bytes });
        }

        self.commit_guarded(domain, ops).await?;
        self.metrics.record_rel_dml_statement("update");
        Ok(DmlResult { affected: candidates.len() as u64, last_pk: None })
    }

    /// Re-validates every SET'd REFERENCES/KVREF/JSONREF cell against its
    /// target; unchanged link cells stay "valid enough".
    async fn check_updated_references(
        &self,
        domain: &str,
        links: &LinkTargets,
        prefix: &[u8],
        sets: &[(ColumnDef, ScalarValue)],
        snap: &Snapshot,
        auth: LinkAuth,
    ) -> Result<(), RelStoreError> {
        for (c, v) in sets {
            self.check_reference(links, prefix, c, v, snap).await?;
            if matches!(c.col_type, ColumnType::KvRef | ColumnType::JsonRef) {
                if let ScalarValue::Text(key) = v {
                    self.validate_cross_engine_link(domain, c, key, auth).await?;
                }
            }
        }
        Ok(())
    }

    /// Diffs only indexes over changed columns: UNIQUE re-check,
    /// then delete-old/put-new index entries.
    async fn diff_update_indexes(
        &self,
        schema: &TableSchema,
        prefix: &[u8],
        old: &HashMap<u16, ScalarValue>,
        new: &HashMap<u16, ScalarValue>,
        set_ids: &HashSet<u16>,
        pk_enc: &[u8],
        seen_unique: &mut HashSet<(u32, Vec<u8>)>,
        ops: &mut Vec<BatchOp>,
    ) -> Result<(), RelStoreError> {
        for ix in &schema.indexes {
            let Some(col) = schema.columns.iter().find(|c| c.name == ix.column) else {
                continue;
            };
            if !set_ids.contains(&col.col_id) {
                continue;
            }
            let new_v = new.get(&col.col_id).unwrap_or(&ScalarValue::Null);
            if ix.unique {
                if let Some(val_enc) = encode_sortable(new_v) {
                    let value = self.check_unique(prefix, ix, val_enc, pk_enc, seen_unique).await?;
                    seen_unique.insert(value);
                }
            }
            if let Some(oe) = old.get(&col.col_id).and_then(encode_sortable) {
                ops.push(BatchOp::Delete { key: keys::index_key(prefix, ix.index_id, &oe, pk_enc) });
            }
            if let Some(ne) = encode_sortable(new_v) {
                let k = keys::index_key(prefix, ix.index_id, &ne, pk_enc);
                self.guard_key_len(&k)?;
                ops.push(BatchOp::Put { key: k, value: Vec::new() });
            }
        }
        Ok(())
    }

    async fn delete_where(
        &self,
        domain: &str,
        del: Delete,
        params: &[Value],
    ) -> Result<DmlResult, RelStoreError> {
        self.exec_delete(domain, &del.table, |_| Ok(RowSelection::Where(&del.where_clause, params))).await
    }

    /// Runs a DELETE on `table`; `bind` derives the rows from the schema read
    /// under the table lock.
    pub(super) async fn exec_delete<'a>(
        &self,
        domain: &str,
        table: &str,
        bind: impl FnOnce(&TableSchema) -> Result<RowSelection<'a>, RelStoreError>,
    ) -> Result<DmlResult, RelStoreError> {
        let table = self.lock_table(domain, table).await?;
        let (schema, prefix) = (&table.schema, &table.dom.system_prefix);
        let selection = bind(schema)?;

        let snapshot = self.engine.snapshot().await;
        let snap = snapshot.snapshot();
        let candidates = self.acquire_candidates(prefix, schema, selection, snap).await?;

        let mut ops: Vec<BatchOp> = Vec::new();
        let mut coop = YieldEvery::new(ROW_YIELD_INTERVAL);
        for cand in &candidates {
            coop.tick().await;
            let values = values_by_col_id(schema, &cand.values);
            let pk_enc = pk_enc_of(schema, &values)?;
            for k in row_index_keys(schema, &values, prefix, &pk_enc) {
                ops.push(BatchOp::Delete { key: k });
            }
            ops.push(BatchOp::Delete { key: cand.key.clone() });
        }

        self.commit_guarded(domain, ops).await?;
        self.metrics.record_rel_dml_statement("delete");
        Ok(DmlResult { affected: candidates.len() as u64, last_pk: None })
    }

    async fn acquire_candidates(
        &self,
        prefix: &[u8],
        schema: &TableSchema,
        selection: RowSelection<'_>,
        snap: &Snapshot,
    ) -> Result<Vec<Candidate>, RelStoreError> {
        let quals = std::slice::from_ref(&schema.name);
        let (where_clause, params) = match selection {
            RowSelection::Key(pk_value) => return self.candidate_at(prefix, schema, &pk_value, snap).await,
            RowSelection::Where(where_clause, params) => (where_clause, params),
        };
        if let Some(expr) = where_clause {
            if let Some(pk_value) = try_pk_point(schema, expr, quals, params)? {
                return self.candidate_at(prefix, schema, &pk_value, snap).await;
            }
        }

        let pred = match where_clause {
            Some(e) => Some(bind_predicate(e, schema, quals, params)?),
            None => None,
        };
        let keys = self.engine.scan_keys(&keys::row_table_prefix(prefix, schema.table_id)).await?;
        let mut out = Vec::new();
        let mut scanned = 0u64;
        let mut coop = YieldEvery::new(ROW_YIELD_INTERVAL);
        for key in keys {
            coop.tick().await;
            let Some(bytes) = self.engine.get_with_snapshot(&key, snap).await?.into_option() else {
                continue;
            };
            scanned += 1;
            let values = decode_row(&bytes, schema);
            let keep = match &pred {
                Some(p) => matches!(eval(p, &values)?, Bool3::True),
                None => true,
            };
            if keep {
                out.push(Candidate { key, values });
            }
        }
        self.metrics.record_rel_dml_scanned_rows(scanned);
        Ok(out)
    }

    /// The row under primary key `pk_value`, if there is one.
    async fn candidate_at(
        &self,
        prefix: &[u8],
        schema: &TableSchema,
        pk_value: &ScalarValue,
        snap: &Snapshot,
    ) -> Result<Vec<Candidate>, RelStoreError> {
        let Some(pk_enc) = encode_sortable(pk_value) else {
            return Ok(Vec::new());
        };
        let key = keys::row_key(prefix, schema.table_id, &pk_enc);
        Ok(match self.engine.get_with_snapshot(&key, snap).await?.into_option() {
            Some(bytes) => vec![Candidate { values: decode_row(&bytes, schema), key }],
            None => Vec::new(),
        })
    }

    fn validate_not_null_and_text(
        &self,
        schema: &TableSchema,
        values: &HashMap<u16, ScalarValue>,
    ) -> Result<(), RelStoreError> {
        for c in &schema.columns {
            let v = values.get(&c.col_id).unwrap_or(&ScalarValue::Null);
            if matches!(v, ScalarValue::Null) && !c.nullable {
                return Err(RelStoreError::NotNull {
                    table: schema.name.clone(),
                    column: c.name.clone(),
                });
            }
            if let ScalarValue::Text(s) = v {
                if s.len() > self.max_text_len {
                    return Err(RelStoreError::TextTooLong { len: s.len(), max: self.max_text_len });
                }
            }
        }
        Ok(())
    }

    /// Checks the row's value on every unique index and returns those values
    /// for the caller to add to `seen`.
    async fn check_row_unique(
        &self,
        schema: &TableSchema,
        values: &HashMap<u16, ScalarValue>,
        prefix: &[u8],
        pk_enc: &[u8],
        seen: &HashSet<(u32, Vec<u8>)>,
    ) -> Result<Vec<(u32, Vec<u8>)>, RelStoreError> {
        let mut unique = Vec::new();
        for ix in schema.indexes.iter().filter(|ix| ix.unique) {
            let Some(col) = schema.columns.iter().find(|c| c.name == ix.column) else {
                continue;
            };
            if let Some(val_enc) = values.get(&col.col_id).and_then(encode_sortable) {
                unique.push(self.check_unique(prefix, ix, val_enc, pk_enc, seen).await?);
            }
        }
        Ok(unique)
    }

    /// A non-NULL value on a unique index must not exist under a different PK,
    /// nor be duplicated within this statement, whose earlier values are in
    /// `seen`. Returns the entry to add there.
    async fn check_unique(
        &self,
        prefix: &[u8],
        ix: &super::catalog::IndexMeta,
        val_enc: Vec<u8>,
        pk_enc: &[u8],
        seen: &HashSet<(u32, Vec<u8>)>,
    ) -> Result<(u32, Vec<u8>), RelStoreError> {
        let scan = keys::index_value_prefix(prefix, ix.index_id, &val_enc);
        let our = keys::index_key(prefix, ix.index_id, &val_enc, pk_enc);
        for k in self.engine.scan_keys(&scan).await? {
            if k != our {
                return Err(RelStoreError::UniqueViolation { index: ix.name.clone() });
            }
        }
        let value = (ix.index_id, val_enc);
        if seen.contains(&value) {
            return Err(RelStoreError::UniqueViolation { index: ix.name.clone() });
        }
        Ok(value)
    }

    async fn check_row_references(
        &self,
        schema: &TableSchema,
        links: &LinkTargets,
        values: &HashMap<u16, ScalarValue>,
        prefix: &[u8],
        snap: &Snapshot,
    ) -> Result<(), RelStoreError> {
        for c in &schema.columns {
            if let Some(v) = values.get(&c.col_id) {
                if !matches!(v, ScalarValue::Null) {
                    self.check_reference(links, prefix, c, v, snap).await?;
                }
            }
        }
        Ok(())
    }

    /// Checks `value` of a link column against the target in `links`; any
    /// other column passes.
    async fn check_reference(
        &self,
        links: &LinkTargets,
        prefix: &[u8],
        col: &ColumnDef,
        value: &ScalarValue,
        snap: &Snapshot,
    ) -> Result<(), RelStoreError> {
        let Some(target) = col.link_target() else {
            return Ok(());
        };
        let missing = || RelStoreError::LinkTargetMissing {
            column: col.name.clone(),
            target: target.to_string(),
        };
        let table_id = links.get(&col.col_id).ok_or_else(missing)?;
        let Some(pk_enc) = encode_sortable(value) else {
            return Ok(());
        };
        let key = keys::row_key(prefix, *table_id, &pk_enc);
        if self.engine.get_with_snapshot(&key, snap).await?.into_option().is_none() {
            return Err(missing());
        }
        Ok(())
    }

    /// Cross-engine link validation: every non-NULL
    /// KVREF/JSONREF cell must resolve to an existing key/document in the
    /// same-named target domain. Runs inside the DML check chain, before the
    /// `WriteBatch`, under the held table write lock — but the cross-engine
    /// read is *not* part of the rel batch (no cross-engine atomicity).
    async fn check_row_cross_engine_links(
        &self,
        domain: &str,
        schema: &TableSchema,
        values: &HashMap<u16, ScalarValue>,
        auth: LinkAuth,
    ) -> Result<(), RelStoreError> {
        for c in &schema.columns {
            if !matches!(c.col_type, ColumnType::KvRef | ColumnType::JsonRef) {
                continue;
            }
            if let Some(ScalarValue::Text(key)) = values.get(&c.col_id) {
                self.validate_cross_engine_link(domain, c, key, auth).await?;
            }
        }
        Ok(())
    }

    /// Validates one non-NULL link value against its same-named target domain
    /// (existence suffices — a null-value key *exists*). Missing read access
    /// (`auth`) is rejected first, before any existence lookup
    /// and without charging the write-validation metric — otherwise an
    /// unauthorized caller could distinguish an existing from a missing key
    /// (an existence oracle). `DomainUnavailable`
    /// (disabled/gone/`Deleting`) and `Absent` (active but missing) map to the
    /// two 409 variants.
    async fn validate_cross_engine_link(
        &self,
        domain: &str,
        col: &ColumnDef,
        key: &str,
        auth: LinkAuth,
    ) -> Result<(), RelStoreError> {
        match col.col_type {
            ColumnType::KvRef => {
                if !auth.kv_read {
                    return Err(RelStoreError::CrossEngineForbidden { engine: "kv".to_string() });
                }
                self.cross_engine.record_write_validation("kv");
                match self.cross_engine.kv_lookup(domain, key).await? {
                    KvResolution::DomainUnavailable => Err(RelStoreError::CrossEngineTargetUnavailable {
                        engine: "kv".to_string(),
                        domain: Some(domain.to_string()),
                    }),
                    KvResolution::Absent => Err(RelStoreError::CrossEngineLinkMissing {
                        column: col.name.clone(),
                        engine: "kv".to_string(),
                        target: key.to_string(),
                    }),
                    KvResolution::Present(_) | KvResolution::NullValue => Ok(()),
                }
            }
            ColumnType::JsonRef => {
                if !auth.json_read {
                    return Err(RelStoreError::CrossEngineForbidden { engine: "json".to_string() });
                }
                self.cross_engine.record_write_validation("json");
                match self.cross_engine.json_lookup(domain, key).await? {
                    JsonResolution::DomainUnavailable => Err(RelStoreError::CrossEngineTargetUnavailable {
                        engine: "json".to_string(),
                        domain: Some(domain.to_string()),
                    }),
                    JsonResolution::Absent => Err(RelStoreError::CrossEngineLinkMissing {
                        column: col.name.clone(),
                        engine: "json".to_string(),
                        target: key.to_string(),
                    }),
                    JsonResolution::Present(_) => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }

    pub(super) async fn read_seq(
        &self,
        prefix: &[u8],
        table_id: u32,
        snap: &Snapshot,
    ) -> Result<u64, RelStoreError> {
        let key = keys::seq_key(prefix, table_id);
        match self.engine.get_with_snapshot(&key, snap).await?.into_option() {
            Some(b) if b.len() == 8 => Ok(u64::from_be_bytes(b.try_into().unwrap())),
            _ => Ok(0),
        }
    }

    fn guard_key_len(&self, key: &[u8]) -> Result<(), RelStoreError> {
        if key.len() > self.max_key_length {
            return Err(RelStoreError::KeyTooLong { len: key.len(), max: self.max_key_length });
        }
        Ok(())
    }

    /// The encoded row, unless it is over the row size limit.
    fn encode_guarded(&self, schema: &TableSchema, values: &HashMap<u16, ScalarValue>) -> Result<Vec<u8>, RelStoreError> {
        let bytes = encode_row(schema, values);
        if bytes.len() > self.max_row_size {
            return Err(RelStoreError::RowTooLarge { size: bytes.len(), max: self.max_row_size });
        }
        Ok(bytes)
    }

    /// The checks of [`Self::stage_insert_row`] that need the row alone,
    /// without domain or stored data: the keys have the same length in every
    /// domain and under every id.
    pub(super) fn check_row_alone(
        &self,
        schema: &TableSchema,
        values: &HashMap<u16, ScalarValue>,
    ) -> Result<(), RelStoreError> {
        self.validate_not_null_and_text(schema, values)?;
        let pk_enc = pk_enc_of(schema, values)?;
        let prefix = [0; SYSTEM_PREFIX_LEN];
        self.guard_key_len(&keys::row_key(&prefix, schema.table_id, &pk_enc))?;
        self.encode_guarded(schema, values)?;
        row_index_keys(schema, values, &prefix, &pk_enc).iter().try_for_each(|key| self.guard_key_len(key))
    }

    /// Commits a DML `WriteBatch` under the engine-global write guard, first
    /// re-checking the domain is still active. A writer that
    /// passed `require_active` before a concurrent `delete_domain` must abort
    /// with 410/404 here rather than land keys after the purger finalized the
    /// domain — otherwise an orphan `ROW:` key could resurrect under a recreated
    /// same-name domain. The guard is the same one the purger holds around its
    /// emptiness check + finalization.
    pub(super) async fn commit_guarded(&self, domain: &str, ops: Vec<BatchOp>) -> Result<(), RelStoreError> {
        let _wg = self.write_guard.lock().await;
        self.domains.require_active(domain)?;
        self.engine.write_batch(ops).await?;
        Ok(())
    }
}

fn resolve_insert_columns(
    schema: &TableSchema,
    ins: &Insert,
) -> Result<Vec<ColumnDef>, RelStoreError> {
    match &ins.columns {
        None => Ok(schema.columns.clone()),
        Some(names) => {
            let mut seen = HashSet::new();
            let mut cols = Vec::with_capacity(names.len());
            for n in names {
                if !seen.insert(n.clone()) {
                    return Err(RelStoreError::InvalidSchema(format!(
                        "duplicate column '{n}' in INSERT column list"
                    )));
                }
                let c = schema.columns.iter().find(|c| &c.name == n).ok_or_else(|| {
                    RelStoreError::ColumnNotFound { table: schema.name.clone(), name: n.clone() }
                })?;
                cols.push(c.clone());
            }
            Ok(cols)
        }
    }
}

/// Resolves a DEFAULT for an omitted INSERT column. `None` = AUTOINCREMENT PK
/// (assigned from the sequence under the write lock); a non-nullable column
/// with no default yields `Null`, caught by the NOT NULL check.
fn resolve_default(col: &ColumnDef, now: i64) -> Option<ScalarValue> {
    match &col.default {
        DefaultValue::Literal(v) => Some(v.clone()),
        DefaultValue::CurrentTimestamp => Some(ScalarValue::Timestamp(now)),
        DefaultValue::Null => Some(ScalarValue::Null),
        DefaultValue::None if col.autoincrement => None,
        DefaultValue::None => Some(ScalarValue::Null),
    }
}

/// Binds every INSERT row's target-column operands, then fills any omitted
/// column with its DEFAULT (`needs_auto` marks an omitted AUTOINCREMENT PK,
/// filled later under the write lock).
fn build_row_plans(
    schema: &TableSchema,
    target_cols: &[ColumnDef],
    rows: &[Vec<Operand>],
    params: &[Value],
    now: i64,
) -> Result<Vec<RowPlan>, RelStoreError> {
    let mut out: Vec<RowPlan> = Vec::with_capacity(rows.len());
    for row_ops in rows {
        if row_ops.len() != target_cols.len() {
            return Err(RelStoreError::InvalidSchema(format!(
                "INSERT has {} values but {} target columns",
                row_ops.len(),
                target_cols.len()
            )));
        }
        let mut values = HashMap::new();
        for (c, op) in target_cols.iter().zip(row_ops) {
            values.insert(c.col_id, bind_value(c, op, params)?);
        }
        let mut needs_auto = false;
        for c in &schema.columns {
            if values.contains_key(&c.col_id) {
                continue;
            }
            match resolve_default(c, now) {
                Some(v) => {
                    values.insert(c.col_id, v);
                }
                None => needs_auto = true, // AUTOINCREMENT PK, filled under lock
            }
        }
        out.push(RowPlan { values, needs_auto });
    }
    Ok(out)
}

/// AUTOINCREMENT high-water: assigns the next sequence value to
/// every row still needing one, raises the high-water for explicit larger
/// PKs. Returns the new high-water for the caller's seq-key write-back.
fn assign_autoincrement(
    pk_col: &ColumnDef,
    rows: &mut [RowPlan],
    hw0: u64,
    table_name: &str,
) -> Result<u64, RelStoreError> {
    let mut hw = hw0;
    for row in rows {
        if !row.needs_auto {
            if let Some(ScalarValue::Integer(v)) = row.values.get(&pk_col.col_id) {
                if *v > 0 {
                    hw = hw.max(*v as u64);
                }
            }
            continue;
        }
        if hw >= i64::MAX as u64 {
            return Err(RelStoreError::SequenceExhausted { table: table_name.to_string() });
        }
        hw += 1;
        row.values.insert(pk_col.col_id, ScalarValue::Integer(hw as i64));
    }
    Ok(hw)
}

/// Binds every UPDATE assignment's target column and value, rejecting a SET
/// on the PK column immediately.
pub(super) fn bind_update_assignments(
    schema: &TableSchema,
    assignments: &[Assignment],
    params: &[Value],
) -> Result<Vec<(ColumnDef, ScalarValue)>, RelStoreError> {
    let mut sets = Vec::with_capacity(assignments.len());
    for a in assignments {
        let c = schema
            .columns
            .iter()
            .find(|c| c.name == a.column)
            .ok_or_else(|| RelStoreError::ColumnNotFound {
                table: schema.name.clone(),
                name: a.column.clone(),
            })?;
        if c.primary_key {
            return Err(RelStoreError::PrimaryKeyImmutable {
                table: schema.name.clone(),
                column: c.name.clone(),
            });
        }
        sets.push((c.clone(), bind_value(c, &a.value, params)?));
    }
    Ok(sets)
}

/// Binds a value to store in `col`.
fn bind_value(col: &ColumnDef, op: &Operand, params: &[Value]) -> Result<ScalarValue, RelStoreError> {
    bind_operand_value(col.col_type, op, params, &col.name)
}

fn bind_operand_value(
    t: ColumnType,
    op: &Operand,
    params: &[Value],
    ctx: &str,
) -> Result<ScalarValue, RelStoreError> {
    match op {
        Operand::Literal(l) => coerce_literal(t, l, ctx),
        Operand::Param(i) => {
            let v = params.get(*i).ok_or_else(|| {
                RelStoreError::InvalidSchema(format!("parameter ${i} out of range"))
            })?;
            coerce_json(t, v, ctx)
        }
        Operand::Column(_) => Err(type_mismatch(t, "column reference", ctx)),
    }
}

fn coerce_literal(t: ColumnType, lit: &Literal, ctx: &str) -> Result<ScalarValue, RelStoreError> {
    match lit {
        Literal::Null => Ok(ScalarValue::Null),
        Literal::Integer(x) => match t.physical_type() {
            ColumnType::Integer => Ok(ScalarValue::Integer(*x)),
            ColumnType::Real => Ok(ScalarValue::Real(*x as f64)),
            ColumnType::Timestamp if (MIN_TIMESTAMP_MILLIS..=MAX_TIMESTAMP_MILLIS).contains(x) => {
                Ok(ScalarValue::Timestamp(*x))
            }
            ColumnType::Timestamp => Err(timestamp_out_of_range(ctx, *x)),
            _ => Err(type_mismatch(t, "integer", ctx)),
        },
        Literal::Real(f) => match t.physical_type() {
            ColumnType::Real => Ok(ScalarValue::Real(*f)),
            _ => Err(type_mismatch(t, "real", ctx)),
        },
        Literal::Text(s) => match t.physical_type() {
            ColumnType::Text => Ok(ScalarValue::Text(s.clone())),
            ColumnType::Timestamp => parse_iso8601_millis(s)
                .map(ScalarValue::Timestamp)
                .ok_or_else(|| timestamp_mismatch(ctx)),
            _ => Err(type_mismatch(t, "text", ctx)),
        },
        Literal::Boolean(b) => match t.physical_type() {
            ColumnType::Boolean => Ok(ScalarValue::Boolean(*b)),
            _ => Err(type_mismatch(t, "boolean", ctx)),
        },
    }
}

pub(crate) fn coerce_json(t: ColumnType, v: &Value, ctx: &str) -> Result<ScalarValue, RelStoreError> {
    match v {
        Value::Null => Ok(ScalarValue::Null),
        Value::Bool(b) => match t.physical_type() {
            ColumnType::Boolean => Ok(ScalarValue::Boolean(*b)),
            _ => Err(type_mismatch(t, "boolean", ctx)),
        },
        Value::Number(n) => match t.physical_type() {
            ColumnType::Integer => n.as_i64().map(ScalarValue::Integer).ok_or_else(|| type_mismatch(t, "integer", ctx)),
            // serde_json's `Number` cannot hold NaN/±Inf (rejected at parse and by
            // `Number::from_f64`), so `as_f64()` is always finite here; the lexer
            // rejects a non-finite REAL literal, `parse_raw_value` such a filter.
            ColumnType::Real => n.as_f64().map(ScalarValue::Real).ok_or_else(|| type_mismatch(t, "real", ctx)),
            ColumnType::Timestamp => match n.as_i64() {
                Some(ms) if (MIN_TIMESTAMP_MILLIS..=MAX_TIMESTAMP_MILLIS).contains(&ms) => {
                    Ok(ScalarValue::Timestamp(ms))
                }
                Some(ms) => Err(timestamp_out_of_range(ctx, ms)),
                // A fraction, an exponent or an integer beyond i64.
                None => match n.as_f64() {
                    Some(ms) if (MIN_TIMESTAMP_MILLIS as f64..=MAX_TIMESTAMP_MILLIS as f64).contains(&ms) => {
                        Err(type_mismatch(t, "real", ctx))
                    }
                    _ => Err(timestamp_out_of_range(ctx, n)),
                },
            },
            _ => Err(type_mismatch(t, "number", ctx)),
        },
        Value::String(s) => match t.physical_type() {
            ColumnType::Text => Ok(ScalarValue::Text(s.clone())),
            ColumnType::Timestamp => parse_iso8601_millis(s)
                .map(ScalarValue::Timestamp)
                .ok_or_else(|| timestamp_mismatch(ctx)),
            _ => Err(type_mismatch(t, "text", ctx)),
        },
        Value::Array(_) | Value::Object(_) => Err(type_mismatch(t, "array/object", ctx)),
    }
}

fn type_mismatch(expected: ColumnType, actual: &str, ctx: &str) -> RelStoreError {
    RelStoreError::TypeMismatch {
        context: format!("value for {ctx}"),
        expected: format!("{expected:?}"),
        actual: actual.to_string(),
    }
}

fn timestamp_mismatch(ctx: &str) -> RelStoreError {
    RelStoreError::TypeMismatch {
        context: format!("TIMESTAMP value for {ctx}"),
        expected: "UTC ISO-8601 or millis".to_string(),
        actual: "unparseable".to_string(),
    }
}

fn timestamp_out_of_range(ctx: &str, ms: impl std::fmt::Display) -> RelStoreError {
    RelStoreError::TypeMismatch {
        context: format!("TIMESTAMP value for {ctx}"),
        expected: "millis from -62167219200000 to 253402300799999 (years 0000 to 9999)".to_string(),
        actual: ms.to_string(),
    }
}

/// Table name plus SELECT alias — the qualifiers a column ref may carry.
///
/// `pub(super)`: reused by the SELECT executor (`select.rs`/`plan.rs`).
pub(super) fn accepted_quals(schema: &TableSchema, sel: &Select) -> Vec<String> {
    let mut q = vec![schema.name.clone()];
    if let Some(alias) = &sel.from.alias {
        q.push(alias.clone());
    }
    q
}

/// `pub(super)`: reused by the SELECT executor (`select.rs`/`plan.rs`)
/// for projection/ORDER BY binding and sargable-conjunct column resolution.
pub(super) fn resolve_column<'a>(
    cref: &super::ast::ColumnRef,
    schema: &'a TableSchema,
    quals: &[String],
) -> Result<(usize, &'a ColumnDef), RelStoreError> {
    if let Some(q) = &cref.qualifier {
        if !quals.iter().any(|a| a == q) {
            return Err(RelStoreError::ColumnNotFound {
                table: schema.name.clone(),
                name: format!("{q}.{}", cref.name),
            });
        }
    }
    let pos = schema.columns.iter().position(|c| c.name == cref.name).ok_or_else(|| {
        RelStoreError::ColumnNotFound { table: schema.name.clone(), name: cref.name.clone() }
    })?;
    Ok((pos, &schema.columns[pos]))
}

/// `pub(super)`: the SELECT executor reuses this WHERE binder
/// unchanged for its residual predicate — the evaluator/binder is not
/// duplicated.
pub(super) fn bind_predicate(
    expr: &Expr,
    schema: &TableSchema,
    quals: &[String],
    params: &[Value],
) -> Result<Pred, RelStoreError> {
    match expr {
        Expr::Paren(e) => bind_predicate(e, schema, quals, params),
        Expr::Not(e) => Ok(Pred::Not(Box::new(bind_predicate(e, schema, quals, params)?))),
        Expr::And(a, b) => Ok(Pred::And(
            Box::new(bind_predicate(a, schema, quals, params)?),
            Box::new(bind_predicate(b, schema, quals, params)?),
        )),
        Expr::Or(a, b) => Ok(Pred::Or(
            Box::new(bind_predicate(a, schema, quals, params)?),
            Box::new(bind_predicate(b, schema, quals, params)?),
        )),
        Expr::Compare { lhs, op, rhs } => bind_compare(lhs, *op, rhs, schema, quals, params),
        Expr::In { col, negated, list } => {
            let (pos, c) = resolve_column(col, schema, quals)?;
            let list = list
                .iter()
                .map(|l| bind_compared(Some(c.col_type), &Operand::Literal(l.clone()), params, &c.name))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Pred::In { col: pos, negated: *negated, list })
        }
        Expr::Like { col, negated, pattern } => {
            let (pos, c) = resolve_column(col, schema, quals)?;
            if !matches!(c.col_type.physical_type(), ColumnType::Text) {
                return Err(RelStoreError::TypeMismatch {
                    context: format!("LIKE on column '{}'", c.name),
                    expected: "Text".to_string(),
                    actual: format!("{:?}", c.col_type),
                });
            }
            Ok(Pred::Like { col: pos, negated: *negated, pattern: pattern.clone() })
        }
        Expr::IsNull { col, negated } => {
            let (pos, _) = resolve_column(col, schema, quals)?;
            Ok(Pred::IsNull { col: pos, negated: *negated })
        }
    }
}

fn bind_compare(
    lhs: &Operand,
    op: CompareOp,
    rhs: &Operand,
    schema: &TableSchema,
    quals: &[String],
    params: &[Value],
) -> Result<Pred, RelStoreError> {
    let hint = operand_column_type(lhs, schema, quals).or_else(|| operand_column_type(rhs, schema, quals));
    let bl = bind_pred_operand(lhs, schema, quals, hint, params)?;
    let br = bind_pred_operand(rhs, schema, quals, hint, params)?;
    if !comparable(effective_type(&bl, schema), effective_type(&br, schema)) {
        return Err(RelStoreError::TypeMismatch {
            context: "WHERE comparison".to_string(),
            expected: "compatible operand types".to_string(),
            actual: "incompatible".to_string(),
        });
    }
    Ok(compare_bound(hint, (lhs, bl), op, (rhs, br), params))
}

fn operand_column_type(op: &Operand, schema: &TableSchema, quals: &[String]) -> Option<ColumnType> {
    match op {
        Operand::Column(cref) => resolve_column(cref, schema, quals).ok().map(|(_, c)| c.col_type),
        _ => None,
    }
}

fn bind_pred_operand(
    op: &Operand,
    schema: &TableSchema,
    quals: &[String],
    hint: Option<ColumnType>,
    params: &[Value],
) -> Result<PredOperand, RelStoreError> {
    match op {
        Operand::Column(cref) => {
            let (pos, _) = resolve_column(cref, schema, quals)?;
            Ok(PredOperand::Column(pos))
        }
        _ => Ok(PredOperand::Value(bind_compared(hint, op, params, "WHERE comparison")?)),
    }
}

/// Binds a literal/param that is compared with a column of type `column`
/// (`None`: with no column) so that the comparison is exact: a REAL value
/// stays REAL against an INTEGER column, and an integer that no REAL equals
/// stays INTEGER against a REAL column (beyond i64, [`compare_bound`] takes
/// over). Any other value takes the type of the column. Values to store bind
/// with [`bind_value`].
///
/// `pub(super)`: reused by the multi-binding join WHERE binder
/// (`join.rs`), which mirrors this predicate binding for joined tables.
pub(super) fn bind_compared(
    column: Option<ColumnType>,
    op: &Operand,
    params: &[Value],
    ctx: &str,
) -> Result<ScalarValue, RelStoreError> {
    let natural = natural_type(op, params);
    let no_real_equals = || integer_value(op, params).is_some_and(|n| exact_real(n).is_none());
    let t = match column {
        Some(ColumnType::Integer) if natural == ColumnType::Real => ColumnType::Real,
        Some(ColumnType::Real) if natural == ColumnType::Integer && no_real_equals() => ColumnType::Integer,
        Some(column) => column,
        None => natural,
    };
    bind_operand_value(t, op, params, ctx)
}

/// The comparison `lhs op rhs` of two operands and their bound forms. An
/// integer in a [`real_gap`] gives way to the REAL values around it.
///
/// `pub(super)`: reused by the multi-binding join WHERE binder (`join.rs`).
pub(super) fn compare_bound(
    column: Option<ColumnType>,
    (lhs, bound_lhs): (&Operand, PredOperand),
    op: CompareOp,
    (rhs, bound_rhs): (&Operand, PredOperand),
    params: &[Value],
) -> Pred {
    let (col, op, (below, above)) = if let Some(gap) = real_gap(column, rhs, params) {
        (bound_lhs, op, gap)
    } else if let Some(gap) = real_gap(column, lhs, params) {
        (bound_rhs, flip_op(op), gap)
    } else {
        return Pred::Compare { lhs: bound_lhs, op, rhs: bound_rhs };
    };
    let compare = |op, real| Pred::Compare {
        lhs: col.clone(),
        op,
        rhs: PredOperand::Value(ScalarValue::Real(real)),
    };
    let (up_to_below, from_above) = (compare(CompareOp::LtEq, below), compare(CompareOp::GtEq, above));
    match op {
        CompareOp::Eq => Pred::And(
            Box::new(compare(CompareOp::Gt, below)),
            Box::new(compare(CompareOp::Lt, above)),
        ),
        CompareOp::NotEq => Pred::Or(Box::new(up_to_below), Box::new(from_above)),
        CompareOp::Lt | CompareOp::LtEq => up_to_below,
        CompareOp::Gt | CompareOp::GtEq => from_above,
    }
}

/// The adjacent REAL values around `op` if it is compared with a REAL column
/// and is an integer beyond i64 that no REAL equals.
fn real_gap(column: Option<ColumnType>, op: &Operand, params: &[Value]) -> Option<(f64, f64)> {
    if column != Some(ColumnType::Real) {
        return None;
    }
    let n = integer_value(op, params).filter(|n| i64::try_from(*n).is_err())?;
    let nearest = n as f64;
    match (nearest as i128).cmp(&n) {
        Ordering::Less => Some((nearest, nearest.next_up())),
        Ordering::Equal => None,
        Ordering::Greater => Some((nearest.next_down(), nearest)),
    }
}

/// The REAL that equals `n`, if there is one.
///
/// `pub(super)`: reused by the join probe (`join.rs`).
pub(super) fn exact_real(n: i128) -> Option<f64> {
    let real = n as f64;
    (real as i128 == n).then_some(real)
}

fn integer_value(op: &Operand, params: &[Value]) -> Option<i128> {
    match op {
        Operand::Literal(Literal::Integer(n)) => Some(i128::from(*n)),
        Operand::Param(i) => params.get(*i)?.as_number()?.as_i128(),
        _ => None,
    }
}

/// Binds a literal/param as a key of `col`. `None` if it is NULL, a REAL
/// against an INTEGER column or an integer that no REAL equals against a REAL
/// column: then the rows have to be compared.
///
/// `pub(super)`: reused by the SELECT planner (`plan.rs`).
pub(super) fn bind_key_value(
    col: &ColumnDef,
    op: &Operand,
    params: &[Value],
) -> Result<Option<ScalarValue>, RelStoreError> {
    let v = bind_compared(Some(col.col_type), op, params, &col.name)?;
    let is_key = scalar_physical_type(&v) == Some(col.col_type.physical_type())
        && real_gap(Some(col.col_type), op, params).is_none();
    Ok(is_key.then_some(v))
}

fn natural_type(op: &Operand, params: &[Value]) -> ColumnType {
    match op {
        Operand::Literal(Literal::Real(_)) => ColumnType::Real,
        Operand::Literal(Literal::Text(_)) => ColumnType::Text,
        Operand::Literal(Literal::Boolean(_)) => ColumnType::Boolean,
        Operand::Param(i) => match params.get(*i) {
            Some(Value::Bool(_)) => ColumnType::Boolean,
            Some(Value::String(_)) => ColumnType::Text,
            Some(Value::Number(n)) if n.as_i64().is_none() => ColumnType::Real,
            _ => ColumnType::Integer,
        },
        _ => ColumnType::Integer,
    }
}

fn effective_type(op: &PredOperand, schema: &TableSchema) -> Option<ColumnType> {
    match op {
        PredOperand::Column(pos) => Some(schema.columns[*pos].col_type.physical_type()),
        PredOperand::Value(v) => scalar_physical_type(v),
    }
}

/// `pub(super)`: reused by the multi-binding join WHERE binder (`join.rs`).
pub(super) fn scalar_physical_type(v: &ScalarValue) -> Option<ColumnType> {
    match v {
        ScalarValue::Integer(_) => Some(ColumnType::Integer),
        ScalarValue::Real(_) => Some(ColumnType::Real),
        ScalarValue::Text(_) => Some(ColumnType::Text),
        ScalarValue::Boolean(_) => Some(ColumnType::Boolean),
        ScalarValue::Timestamp(_) => Some(ColumnType::Timestamp),
        ScalarValue::Null => None,
    }
}

/// `pub(super)`: reused by the ON type-check and the multi-binding join
/// WHERE binder (`join.rs`).
pub(super) fn comparable(a: Option<ColumnType>, b: Option<ColumnType>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => {
            x == y
                || matches!(
                    (x, y),
                    (ColumnType::Integer, ColumnType::Real) | (ColumnType::Real, ColumnType::Integer)
                )
        }
        _ => true, // a NULL operand → runtime Unknown, not a bind-time error
    }
}

/// Recognizes `pk = literal|param` (either operand order); returns the bound PK
/// value or `None` if the shape does not match or the value is no key.
fn try_pk_point(
    schema: &TableSchema,
    expr: &Expr,
    quals: &[String],
    params: &[Value],
) -> Result<Option<ScalarValue>, RelStoreError> {
    let mut e = expr;
    while let Expr::Paren(inner) = e {
        e = inner;
    }
    let Expr::Compare { lhs, op: CompareOp::Eq, rhs } = e else {
        return Ok(None);
    };
    let pk = schema.columns.iter().find(|c| c.primary_key).expect("table has a PK");
    let value_op = if is_pk_column(lhs, pk, quals) && is_value(rhs) {
        rhs
    } else if is_pk_column(rhs, pk, quals) && is_value(lhs) {
        lhs
    } else {
        return Ok(None);
    };
    bind_key_value(pk, value_op, params)
}

fn is_pk_column(op: &Operand, pk: &ColumnDef, quals: &[String]) -> bool {
    match op {
        Operand::Column(cref) => {
            cref.name == pk.name
                && cref.qualifier.as_ref().is_none_or(|q| quals.iter().any(|a| a == q))
        }
        _ => false,
    }
}

/// `pub(super)`: reused by the SELECT planner (`plan.rs`).
pub(super) fn is_value(op: &Operand) -> bool {
    matches!(op, Operand::Literal(_) | Operand::Param(_))
}

fn values_by_col_id(schema: &TableSchema, values: &[ScalarValue]) -> HashMap<u16, ScalarValue> {
    schema.columns.iter().zip(values).map(|(c, v)| (c.col_id, v.clone())).collect()
}

fn pk_enc_of(schema: &TableSchema, values: &HashMap<u16, ScalarValue>) -> Result<Vec<u8>, RelStoreError> {
    let pk = schema.columns.iter().find(|c| c.primary_key).expect("table has a PK");
    let v = values.get(&pk.col_id).unwrap_or(&ScalarValue::Null);
    encode_sortable(v).ok_or_else(|| RelStoreError::NotNull {
        table: schema.name.clone(),
        column: pk.name.clone(),
    })
}

/// All index-entry keys for a row (skipping NULL-valued indexes).
fn row_index_keys(
    schema: &TableSchema,
    values: &HashMap<u16, ScalarValue>,
    prefix: &[u8],
    pk_enc: &[u8],
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for ix in &schema.indexes {
        if let Some(col) = schema.columns.iter().find(|c| c.name == ix.column) {
            if let Some(val_enc) = values.get(&col.col_id).and_then(encode_sortable) {
                out.push(keys::index_key(prefix, ix.index_id, &val_enc, pk_enc));
            }
        }
    }
    out
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Parses the UTC subset `YYYY-MM-DDThh:mm:ss[.fff][Z]` (also space for `T`,
/// missing `Z` = UTC) to epoch millis. Non-UTC offsets, bad format or a day its
/// month does not have → `None`.
fn parse_iso8601_millis(s: &str) -> Option<i64> {
    let s = s.trim();
    let sep = s.find(['T', ' '])?;
    let (date, rest) = (&s[..sep], &s[sep + 1..]);

    let mut dp = date.split('-');
    let y: i64 = parse_digits(dp.next()?)?;
    let mo: u32 = parse_digits(dp.next()?)?;
    let d: u32 = parse_digits(dp.next()?)?;
    // Year bounded to the plain 4-digit range (matches `format_iso8601_millis`'s
    // zero-padded output in types.rs) so `days_from_civil` below can never
    // overflow i64, however many digits `parse_digits` accepted.
    if dp.next().is_some() || !(0..=9999).contains(&y) || !(1..=12).contains(&mo) || !(1..=days_in_month(y, mo)).contains(&d) {
        return None;
    }

    let time = rest.strip_suffix('Z').unwrap_or(rest);
    if time.contains('+') || time.contains('-') || time.contains('Z') {
        return None; // any offset (or a stray Z) → not UTC / malformed
    }
    let (hms, frac) = match time.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (time, None),
    };
    let mut tp = hms.split(':');
    let hh: u32 = parse_digits(tp.next()?)?;
    let mi: u32 = parse_digits(tp.next()?)?;
    let ss: u32 = parse_digits(tp.next()?)?;
    if tp.next().is_some() || hh > 23 || mi > 59 || ss > 59 {
        return None;
    }
    let frac_ms: i64 = match frac {
        None => 0,
        Some(f) if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) => {
            let mut ms = 0i64;
            for (i, ch) in f.chars().take(3).enumerate() {
                ms += (ch as i64 - '0' as i64) * 10i64.pow(2 - i as u32);
            }
            ms
        }
        Some(_) => return None,
    };

    let days = days_from_civil(y, mo, d);
    let secs = days * 86_400 + hh as i64 * 3_600 + mi as i64 * 60 + ss as i64;
    Some(secs * 1_000 + frac_ms)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        4 | 6 | 9 | 11 => 30,
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        _ => 31,
    }
}

fn parse_digits<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp: i64 = if m > 2 { (m - 3) as i64 } else { (m + 9) as i64 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelStoreConfig;
    use crate::core::storage_thread::{TestHub, WalTarget};
    use crate::engines::lsm::engine::TestHook;
    use crate::engines::lsm::rate_limiter::DomainQuota;
    use crate::engines::rel::{CatalogEntry, ColumnInput, RelDomainPurger, TableInput};
    use crate::metrics::{MetricsConfig, MetricsStore};
    use serde_json::json;
    use std::future::Future;
    use std::path::Path;

    fn config_in(dir: &Path) -> RelStoreConfig {
        RelStoreConfig {
            wal_path: dir.join("rel.wal").to_string_lossy().into_owned(),
            vlog_path: dir.join("rel.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.join("ss").to_string_lossy().into_owned(),
            ..RelStoreConfig::default()
        }
    }

    async fn boot(config: RelStoreConfig) -> Arc<RelEngine> {
        let metrics = MetricsStore::new(MetricsConfig::default());
        let cross_engine = crate::engines::rel::CrossEngineResolver::disabled(Arc::clone(&metrics));
        RelEngine::bootstrap(&config, metrics, cross_engine).await.unwrap()
    }

    /// [`boot`]; with `on_hub` a fresh storage hub writes the WAL.
    async fn boot_on(config: RelStoreConfig, on_hub: bool) -> (Arc<RelEngine>, Option<TestHub>) {
        if !on_hub {
            return (boot(config).await, None);
        }
        let hub = TestHub::start(&[(WalTarget::Rel, Path::new(&config.wal_path))]);
        let metrics = MetricsStore::new(MetricsConfig::default());
        let cross_engine = crate::engines::rel::CrossEngineResolver::disabled(Arc::clone(&metrics));
        let wal = hub.wal(WalTarget::Rel);
        let rel = RelEngine::bootstrap_with_wal(&config, DomainQuota::default(), wal, metrics, cross_engine).await.unwrap();
        (rel, Some(hub))
    }

    async fn make() -> (Arc<RelEngine>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let rel = boot(config_in(dir.path())).await;
        (rel, dir)
    }

    /// [`make`]; with `on_hub` a running storage hub writes the WAL.
    async fn make_on(on_hub: bool) -> (Arc<RelEngine>, Option<TestHub>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let (rel, hub) = boot_on(config_in(dir.path()), on_hub).await;
        (rel, hub, dir)
    }

    async fn run(rel: &RelEngine, sql: &str, params: &[Value]) -> Result<ExecOutcome, RelStoreError> {
        rel.execute("default", sql, params).await
    }

    async fn ok(rel: &RelEngine, sql: &str) {
        run(rel, sql, &[]).await.unwrap();
    }

    async fn dml(rel: &RelEngine, sql: &str, params: &[Value]) -> DmlResult {
        match run(rel, sql, params).await.unwrap() {
            ExecOutcome::Dml(r) => r,
            o => panic!("expected DML, got {o:?}"),
        }
    }

    async fn sel(rel: &RelEngine, sql: &str, params: &[Value]) -> SelectResult {
        match run(rel, sql, params).await.unwrap() {
            ExecOutcome::Select(r) => r,
            o => panic!("expected SELECT, got {o:?}"),
        }
    }

    async fn err(rel: &RelEngine, sql: &str, params: &[Value]) -> RelStoreError {
        run(rel, sql, params).await.unwrap_err()
    }

    fn table_of(rel: &RelEngine, name: &str) -> (Vec<u8>, TableSchema) {
        let prefix = rel.get_domain("default").unwrap().system_prefix;
        match rel.get_object("default", name).unwrap() {
            CatalogEntry::Table(t) => (prefix, t),
            _ => panic!("not a table"),
        }
    }

    /// Count of raw IDX entries for the given index name of `table`.
    async fn index_count(rel: &RelEngine, table: &str, index: &str, val: ScalarValue) -> usize {
        let (prefix, schema) = table_of(rel, table);
        let ix = schema.indexes.iter().find(|i| i.name == index).expect("index exists");
        let val_enc = encode_sortable(&val).unwrap();
        let scan = keys::index_value_prefix(&prefix, ix.index_id, &val_enc);
        rel.engine().scan_keys(&scan).await.unwrap().len()
    }

    /// All raw IDX entries across the domain (used to prove nothing leaked).
    async fn all_index_entries(rel: &RelEngine) -> usize {
        let prefix = rel.get_domain("default").unwrap().system_prefix;
        let mut p = b"IDX:".to_vec();
        p.extend_from_slice(&prefix);
        p.push(b':');
        rel.engine().scan_keys(&p).await.unwrap().len()
    }

    async fn row_count(rel: &RelEngine, table: &str) -> usize {
        let (prefix, schema) = table_of(rel, table);
        let scan = keys::row_table_prefix(&prefix, schema.table_id);
        rel.engine().scan_keys(&scan).await.unwrap().len()
    }

    // 3. INSERT single row, then PK-point SELECT returns identical values,
    //    with the WAL local and on the storage hub.
    #[test]
    fn test_insert_and_pk_select() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let (rel, _hub, _d) = make_on(on_hub).await;
                ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, age INTEGER)").await;
                let r = dml(&rel, "INSERT INTO t (id, name, age) VALUES (1, 'alice', 30)", &[]).await;
                assert_eq!(r.affected, 1);
                assert_eq!(r.last_pk, Some(ScalarValue::Integer(1)));

                let s = sel(&rel, "SELECT * FROM t WHERE id = ?", &[json!(1)]).await;
                assert_eq!(s.rows.len(), 1);
                assert_eq!(
                    s.rows[0],
                    vec![
                        ScalarValue::Integer(1),
                        ScalarValue::Text("alice".into()),
                        ScalarValue::Integer(30)
                    ]
                );
            }
        })
    }

    // 4. Multi-row INSERT is atomic: one bad row (missing link) leaves none,
    //    with the WAL local and on the storage hub.
    #[test]
    fn test_multi_row_insert_atomic() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let (rel, _hub, _d) = make_on(on_hub).await;
                ok(&rel, "CREATE TABLE parent (id INTEGER PRIMARY KEY)").await;
                ok(&rel, "INSERT INTO parent VALUES (1)").await;
                ok(&rel, "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent)").await;

                let e = err(&rel, "INSERT INTO child VALUES (1, 1), (2, 999)", &[]).await;
                assert!(matches!(e, RelStoreError::LinkTargetMissing { .. }), "got: {e}");
                assert_eq!(row_count(&rel, "child").await, 0, "no row of the statement survives");
            }
        })
    }

    // 5. AUTOINCREMENT: sequential; explicit larger PK lifts the sequence;
    //    DELETE never lowers it; the high-water survives a restart -- with
    //    the WAL local and on the storage hub.
    #[test]
    fn test_autoincrement_and_recovery() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let dir = tempfile::TempDir::new().unwrap();
                let (rel, hub) = boot_on(config_in(dir.path()), on_hub).await;
                ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v INTEGER)").await;
                assert_eq!(dml(&rel, "INSERT INTO t (v) VALUES (10)", &[]).await.last_pk, Some(ScalarValue::Integer(1)));
                assert_eq!(dml(&rel, "INSERT INTO t (v) VALUES (20)", &[]).await.last_pk, Some(ScalarValue::Integer(2)));
                ok(&rel, "INSERT INTO t (id, v) VALUES (100, 30)").await; // explicit lifts hw
                assert_eq!(dml(&rel, "INSERT INTO t (v) VALUES (40)", &[]).await.last_pk, Some(ScalarValue::Integer(101)));
                ok(&rel, "DELETE FROM t WHERE id = 101").await; // does not lower the sequence
                assert_eq!(dml(&rel, "INSERT INTO t (v) VALUES (50)", &[]).await.last_pk, Some(ScalarValue::Integer(102)));

                rel.shutdown().await;
                drop(hub);
                let (rel, _hub) = boot_on(config_in(dir.path()), on_hub).await;
                assert_eq!(
                    dml(&rel, "INSERT INTO t (v) VALUES (60)", &[]).await.last_pk,
                    Some(ScalarValue::Integer(103)),
                    "the high-water must survive the restart"
                );
            }
        })
    }

    // Writes of an engine that stopped without a shutdown -- no flush, no
    // truncate -- come back from the WAL the storage hub wrote.
    #[test]
    fn test_unflushed_writes_come_back_from_the_hub_written_wal() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let (rel, hub) = boot_on(config_in(dir.path()), true).await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 'clé ✓')").await;
            rel.engine().stop_background_tasks().await;
            drop(rel);
            drop(hub);
            let wal_len = std::fs::metadata(dir.path().join("rel.wal")).unwrap().len();
            assert!(wal_len > 0, "the writes are only in the WAL");

            let (rel, _hub) = boot_on(config_in(dir.path()), true).await;
            let s = sel(&rel, "SELECT name FROM t WHERE id = 1", &[]).await;
            assert_eq!(s.rows, vec![vec![ScalarValue::Text("clé ✓".into())]]);
            rel.shutdown().await;
        })
    }

    // 6. DEFAULT: literal, CURRENT_TIMESTAMP (= insert time), DEFAULT NULL.
    #[test]
    fn test_defaults() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(
                &rel,
                "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER DEFAULT 7, \
             ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP, n TEXT DEFAULT NULL)",
            )
            .await;
            let before = now_millis();
            ok(&rel, "INSERT INTO t (id) VALUES (1)").await;
            let after = now_millis();

            let s = sel(&rel, "SELECT * FROM t WHERE id = 1", &[]).await;
            let row = &s.rows[0];
            assert_eq!(row[1], ScalarValue::Integer(7));
            match row[2] {
                ScalarValue::Timestamp(ms) => assert!(before <= ms && ms <= after, "insert-time ts"),
                ref v => panic!("expected timestamp, got {v:?}"),
            }
            assert_eq!(row[3], ScalarValue::Null);
        })
    }

    // 7. NOT NULL: omitted or explicit NULL into a NOT NULL column → NotNull.
    #[test]
    fn test_not_null() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL, note TEXT)").await;
            ok(&rel, "INSERT INTO t (id, name) VALUES (1, 'x')").await; // note → NULL ok
            assert!(matches!(err(&rel, "INSERT INTO t (id, note) VALUES (2, 'y')", &[]).await, RelStoreError::NotNull { .. }));
            assert!(matches!(err(&rel, "INSERT INTO t (id, name) VALUES (3, NULL)", &[]).await, RelStoreError::NotNull { .. }));
        })
    }

    // 8. Type check: REAL literal into INTEGER → TypeMismatch; INTEGER into
    //    REAL is widened.
    #[test]
    fn test_type_check_and_widening() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, i INTEGER, r REAL)").await;
            assert!(matches!(err(&rel, "INSERT INTO t (id, i) VALUES (1, 2.5)", &[]).await, RelStoreError::TypeMismatch { .. }));
            ok(&rel, "INSERT INTO t (id, r) VALUES (2, 3)").await;
            let s = sel(&rel, "SELECT r FROM t WHERE id = 2", &[]).await;
            assert_eq!(s.rows[0][0], ScalarValue::Real(3.0));
        })
    }

    // 9. TIMESTAMP: ISO-8601 UTC string and millis number agree; non-UTC
    //    offset / garbage → TypeMismatch.
    #[test]
    fn test_timestamp_input() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, ts TIMESTAMP)").await;
            let ms = parse_iso8601_millis("2026-01-01T00:00:00Z").unwrap();
            ok(&rel, "INSERT INTO t VALUES (1, '2026-01-01T00:00:00Z')").await;
            ok(&rel, &format!("INSERT INTO t VALUES (2, {ms})")).await;
            let a = sel(&rel, "SELECT ts FROM t WHERE id = 1", &[]).await;
            let b = sel(&rel, "SELECT ts FROM t WHERE id = 2", &[]).await;
            assert_eq!(a.rows[0][0], b.rows[0][0]);
            assert_eq!(a.rows[0][0], ScalarValue::Timestamp(ms));

            assert!(matches!(err(&rel, "INSERT INTO t VALUES (3, '2026-01-01T00:00:00+02:00')", &[]).await, RelStoreError::TypeMismatch { .. }));
            assert!(matches!(err(&rel, "INSERT INTO t VALUES (4, 'nonsense')", &[]).await, RelStoreError::TypeMismatch { .. }));
        })
    }

    // 10. PK collision: duplicate insert and within-statement duplicate → 409.
    #[test]
    fn test_pk_collision() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "INSERT INTO t VALUES (1)").await;
            assert!(matches!(err(&rel, "INSERT INTO t VALUES (1)", &[]).await, RelStoreError::DuplicateKey { .. }));
            assert!(matches!(err(&rel, "INSERT INTO t VALUES (2), (2)", &[]).await, RelStoreError::DuplicateKey { .. }));
        })
    }

    // 11. UNIQUE: collision → 409; multiple NULLs in a UNIQUE column allowed.
    #[test]
    fn test_unique_and_nulls() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, u INTEGER UNIQUE, x INTEGER)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 5, 0)").await;
            assert!(matches!(err(&rel, "INSERT INTO t VALUES (2, 5, 0)", &[]).await, RelStoreError::UniqueViolation { .. }));
            ok(&rel, "INSERT INTO t VALUES (3, NULL, 0)").await;
            ok(&rel, "INSERT INTO t VALUES (4, NULL, 0)").await; // multiple NULLs ok
        })
    }

    // 12. REFERENCES: present target ok; missing → 409; NULL link unchecked.
    //     (Cross-engine KVREF/JSONREF validation needs real target engines —
    //     covered by the tests in cross_engine.rs, not here.)
    #[test]
    fn test_references() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE parent (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "INSERT INTO parent VALUES (1)").await;
            ok(&rel, "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent)").await;
            ok(&rel, "INSERT INTO child VALUES (1, 1)").await;
            assert!(matches!(err(&rel, "INSERT INTO child VALUES (2, 999)", &[]).await, RelStoreError::LinkTargetMissing { .. }));
            ok(&rel, "INSERT INTO child VALUES (3, NULL)").await; // NULL link unchecked
        })
    }

    // 13. Size guards: TextTooLong, RowTooLarge, KeyTooLong (not an LSM-500).
    #[test]
    fn test_size_guards() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT)").await;
            let long = json!("x".repeat(64 * 1024 + 1));
            assert!(matches!(err(&rel, "INSERT INTO t VALUES (1, ?)", &[long]).await, RelStoreError::TextTooLong { max: 65_536, .. }));

            let dir2 = tempfile::TempDir::new().unwrap();
            let rel2 = boot(RelStoreConfig { max_row_size: 16, ..config_in(dir2.path()) }).await;
            ok(&rel2, "CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT)").await;
            assert!(matches!(err(&rel2, "INSERT INTO t VALUES (1, 'hello')", &[]).await, RelStoreError::RowTooLarge { .. }));

            let (rel3, _d3) = make().await;
            ok(&rel3, "CREATE TABLE t (k TEXT PRIMARY KEY)").await;
            let huge = "y".repeat(300); // ROW key > max_key_length (256)
            assert!(matches!(err(&rel3, &format!("INSERT INTO t VALUES ('{huge}')"), &[]).await, RelStoreError::KeyTooLong { .. }));
        })
    }

    // A backup row is refused ahead of the restore exactly where an INSERT
    // refuses it: by the length of its keys and by its size.
    #[test]
    fn restore_precheck_row_limits_are_those_of_an_insert() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let rel = boot(RelStoreConfig { max_row_size: 400, ..config_in(dir.path()) }).await;
            ok(&rel, "CREATE TABLE t (k TEXT PRIMARY KEY, i TEXT, s TEXT)").await;
            ok(&rel, "CREATE INDEX t_i ON t (i)").await;
            let (_, schema) = table_of(&rel, "t");
            for (column, limit, lengths) in [("k", "key", 200..300), ("i", "key", 200..300), ("s", "row", 300..400)] {
                let (mut taken, mut refused) = (0, 0);
                for len in lengths {
                    let mut row = json!({"k": format!("{column}{len}"), "i": "", "s": ""});
                    row[column] = json!("x".repeat(len));
                    let values = [row["k"].clone(), row["i"].clone(), row["s"].clone()];
                    let inserted = rel.execute("default", "INSERT INTO t VALUES (?, ?, ?)", &values).await;
                    let checked = rel.check_restored_row(&schema, row.as_object().unwrap());
                    match (inserted, checked) {
                        (Ok(_), Ok(())) => taken += 1,
                        (Err(inserted), Err(checked)) => {
                            let matches = match limit {
                                "key" => matches!(checked, RelStoreError::KeyTooLong { .. }),
                                _ => matches!(checked, RelStoreError::RowTooLarge { .. }),
                            };
                            assert!(matches, "{column}, {len}: {checked}");
                            assert_eq!(checked.to_string(), inserted.to_string());
                            refused += 1;
                        }
                        (inserted, checked) => panic!("{column}, {len}: {inserted:?}, {checked:?}"),
                    }
                }
                assert!(taken > 0 && refused > 0, "{column}: {taken} taken, {refused} refused");
            }
            ok(&rel, "DELETE FROM t").await;
            let at_the_limit = json!({"k": "a", "s": "x".repeat(400 - row_len(&schema, "a", ""))});
            assert_eq!(rel.restore_rows("default", "t", vec![at_the_limit.as_object().unwrap().clone()]).await.unwrap(), 1);
        })
    }

    /// The encoded length of a row of the table with the text columns `k`,
    /// `i` and `s`, `i` being NULL.
    fn row_len(schema: &TableSchema, k: &str, s: &str) -> usize {
        let text = |s: &str| ScalarValue::Text(s.to_string());
        encode_row(schema, &values_by_col_id(schema, &[text(k), ScalarValue::Null, text(s)])).len()
    }

    // A row whose key for the second index is too long leaves no batch
    // operation and neither its primary key nor its UNIQUE value behind; an
    // accepted row leaves all three.
    #[test]
    fn import_failed_row_leaves_nothing_staged() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, u INTEGER UNIQUE, s TEXT)").await;
            ok(&rel, "CREATE INDEX t_s ON t (s)").await;
            let (prefix, schema) = table_of(&rel, "t");
            let snapshot = rel.engine().snapshot().await;
            let row = |id: i64, u: i64, s: &str| {
                let values = [ScalarValue::Integer(id), ScalarValue::Integer(u), ScalarValue::Text(s.to_string())];
                RowPlan::new(values_by_col_id(&schema, &values))
            };
            let (mut seen_pk, mut seen_unique, mut ops) = (HashSet::new(), HashSet::new(), Vec::new());
            macro_rules! stage {
                ($row:expr) => {
                    rel.stage_insert_row(
                        "default",
                        &schema,
                        &LinkTargets::default(),
                        &prefix,
                        &$row,
                        snapshot.snapshot(),
                        &mut seen_pk,
                        &mut seen_unique,
                        &mut ops,
                        LinkAuth::full(),
                        InsertChecks::All,
                    )
                    .await
                };
            }

            let e = stage!(row(1, 7, &"x".repeat(300))).unwrap_err();
            assert!(matches!(e, RelStoreError::KeyTooLong { .. }), "got: {e}");
            assert_eq!(ops.len(), 0, "the entry of the first index is not kept");
            assert_eq!(stage!(row(1, 7, "short")).unwrap(), ScalarValue::Integer(1));
            assert_eq!(ops.len(), 3, "two index entries and the row");

            let e = stage!(row(1, 8, "same key")).unwrap_err();
            assert!(matches!(e, RelStoreError::DuplicateKey { .. }), "got: {e}");
            let e = stage!(row(2, 7, "same value")).unwrap_err();
            assert!(matches!(e, RelStoreError::UniqueViolation { .. }), "got: {e}");
            assert_eq!(ops.len(), 3);
        })
    }

    // One UPDATE cannot give two rows the same value of a UNIQUE column.
    #[test]
    fn test_update_unique_violation_within_the_statement() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, u INTEGER UNIQUE)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 5), (2, 6)").await;
            let e = err(&rel, "UPDATE t SET u = 7", &[]).await;
            assert!(matches!(e, RelStoreError::UniqueViolation { .. }), "got: {e}");
        })
    }

    // The storage value limit is the larger of
    // 512 KiB and max_row_size, so rows above 512 KiB need only max_row_size
    // and a tiny max_row_size leaves the catalog its room.
    #[test]
    fn test_value_limit_follows_max_row_size() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let rel = boot(RelStoreConfig { max_row_size: 1024 * 1024, ..config_in(dir.path()) }).await;
            // 15 x 60 KiB = 900 KiB: each value stays under the fixed 64 KiB text
            // limit, and parameters keep the statement under its fixed limit.
            let columns: Vec<String> = (0..15).map(|i| format!("c{i} TEXT")).collect();
            ok(&rel, &format!("CREATE TABLE t (id INTEGER PRIMARY KEY, {})", columns.join(", "))).await;
            let chunk = "x".repeat(60 * 1024);
            let mut params = vec![json!(1)];
            params.extend((0..15).map(|_| json!(chunk)));
            let insert = format!("INSERT INTO t VALUES ({})", vec!["?"; 16].join(", "));
            assert_eq!(dml(&rel, &insert, &params).await.affected, 1);
            let s = sel(&rel, "SELECT c14 FROM t WHERE id = 1", &[]).await;
            assert_eq!(s.rows[0][0], ScalarValue::Text(chunk));

            let dir2 = tempfile::TempDir::new().unwrap();
            let rel2 = boot(RelStoreConfig { max_row_size: 1024, ..config_in(dir2.path()) }).await;
            // 40 columns with 48-character names: a catalog entry well over 1 KiB.
            let columns: Vec<String> = (0..40).map(|i| format!("column_{i:02}_{} TEXT", "n".repeat(38))).collect();
            ok(&rel2, &format!("CREATE TABLE wide (id INTEGER PRIMARY KEY, {})", columns.join(", "))).await;
        })
    }

    // 14. UPDATE swaps the changed index entry; unchanged index survives.
    #[test]
    fn test_update_index_swap() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, b INTEGER)").await;
            ok(&rel, "CREATE INDEX idx_a ON t (a)").await;
            ok(&rel, "CREATE INDEX idx_b ON t (b)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 10, 100)").await;
            assert_eq!(index_count(&rel, "t", "idx_a", ScalarValue::Integer(10)).await, 1);

            let r = dml(&rel, "UPDATE t SET a = 20 WHERE id = 1", &[]).await;
            assert_eq!(r.affected, 1);
            assert_eq!(index_count(&rel, "t", "idx_a", ScalarValue::Integer(10)).await, 0, "old gone");
            assert_eq!(index_count(&rel, "t", "idx_a", ScalarValue::Integer(20)).await, 1, "new there");
            assert_eq!(index_count(&rel, "t", "idx_b", ScalarValue::Integer(100)).await, 1, "unchanged survives");
        })
    }

    // 15. UPDATE on the PK column → PrimaryKeyImmutable.
    #[test]
    fn test_pk_immutable() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 0)").await;
            assert!(matches!(err(&rel, "UPDATE t SET id = 5 WHERE id = 1", &[]).await, RelStoreError::PrimaryKeyImmutable { .. }));
        })
    }

    // 16. Full-scan UPDATE/DELETE: only matching rows; affected correct; no
    //     match → 0 -- with the WAL local and on the storage hub.
    #[test]
    fn test_full_scan_update_delete() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let (rel, _hub, _d) = make_on(on_hub).await;
                ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, grp INTEGER, v INTEGER)").await;
                ok(&rel, "INSERT INTO t VALUES (1, 1, 10), (2, 1, 20), (3, 2, 30)").await;

                assert_eq!(dml(&rel, "UPDATE t SET v = 0 WHERE grp = 1", &[]).await.affected, 2);
                assert_eq!(sel(&rel, "SELECT v FROM t WHERE id = 1", &[]).await.rows[0][0], ScalarValue::Integer(0));
                assert_eq!(sel(&rel, "SELECT v FROM t WHERE id = 3", &[]).await.rows[0][0], ScalarValue::Integer(30));

                assert_eq!(dml(&rel, "DELETE FROM t WHERE grp = 2", &[]).await.affected, 1);
                assert_eq!(dml(&rel, "DELETE FROM t WHERE grp = 9", &[]).await.affected, 0);
                assert_eq!(row_count(&rel, "t").await, 2);
            }
        })
    }

    // UPDATE -> UniqueViolation: a SET introduces a UNIQUE-column collision
    // with another row.
    #[test]
    fn test_update_unique_violation() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, u INTEGER UNIQUE)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 5), (2, 6)").await;
            assert!(matches!(
                err(&rel, "UPDATE t SET u = 5 WHERE id = 2", &[]).await,
                RelStoreError::UniqueViolation { .. }
            ));
        })
    }

    // UPDATE -> LinkTargetMissing: the FK re-check runs over changed
    // REFERENCES columns, not just at INSERT time.
    #[test]
    fn test_update_link_target_missing() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE parent (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "INSERT INTO parent VALUES (1)").await;
            ok(&rel, "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent)").await;
            ok(&rel, "INSERT INTO child VALUES (1, 1)").await;
            assert!(matches!(
                err(&rel, "UPDATE child SET pid = 999 WHERE id = 1", &[]).await,
                RelStoreError::LinkTargetMissing { .. }
            ));
        })
    }

    #[test]
    fn ddl_refs_dml_child_rows_validate_against_the_renamed_table() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE parent (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "CREATE TABLE child (id INTEGER PRIMARY KEY, p_id INTEGER REFERENCES parent)").await;
            ok(&rel, "INSERT INTO parent VALUES (1)").await;
            ok(&rel, "ALTER TABLE parent RENAME TO p2").await;

            dml(&rel, "INSERT INTO child VALUES (1, 1)", &[]).await;
            let missing = |e: RelStoreError| match e {
                RelStoreError::LinkTargetMissing { column, target } => (column, target),
                other => panic!("expected LinkTargetMissing, got {other}"),
            };
            let expected = ("p_id".to_string(), "p2".to_string());
            assert_eq!(missing(err(&rel, "INSERT INTO child VALUES (2, 9)", &[]).await), expected);
            ok(&rel, "CREATE TABLE parent (id INTEGER PRIMARY KEY)").await;
            dml(&rel, "INSERT INTO child VALUES (3, 1)", &[]).await;
            assert_eq!(missing(err(&rel, "UPDATE child SET p_id = 9 WHERE id = 1", &[]).await), expected);

            let e = err(&rel, "DROP TABLE p2", &[]).await;
            assert!(matches!(e, RelStoreError::TableReferenced { .. }), "got: {e}");
            assert!(e.to_string().contains("child.p_id (drop the column)"), "got: {e}");
            ok(&rel, "DROP TABLE parent").await;
        })
    }

    // UPDATE -> TextTooLong / RowTooLarge: the same size guards as INSERT
    // apply on the UPDATE path.
    #[test]
    fn test_update_size_guards() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT)").await;
            ok(&rel, "INSERT INTO t (id) VALUES (1)").await;
            let long = json!("x".repeat(64 * 1024 + 1));
            assert!(matches!(
                err(&rel, "UPDATE t SET s = ? WHERE id = 1", &[long]).await,
                RelStoreError::TextTooLong { max: 65_536, .. }
            ));

            // Row encoding is a fixed 32 bytes for this schema with `s` NULL, and
            // 37 once `s` holds "hello" (row.rs: 4B version+count + 2×2B
            // col_dir + 1B bitmap padded to slots_start=16 + 2×8B slots, +5B var).
            let dir2 = tempfile::TempDir::new().unwrap();
            let rel2 = boot(RelStoreConfig { max_row_size: 34, ..config_in(dir2.path()) }).await;
            ok(&rel2, "CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT)").await;
            ok(&rel2, "INSERT INTO t (id) VALUES (1)").await;
            assert!(matches!(
                err(&rel2, "UPDATE t SET s = 'hello' WHERE id = 1", &[]).await,
                RelStoreError::RowTooLarge { .. }
            ));
        })
    }

    // 17. DELETE removes the row and all its index entries.
    #[test]
    fn test_delete_clears_indexes() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;
            ok(&rel, "CREATE INDEX idx_a ON t (a)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 10)").await;
            ok(&rel, "DELETE FROM t WHERE id = 1").await;
            assert_eq!(row_count(&rel, "t").await, 0);
            assert_eq!(all_index_entries(&rel).await, 0, "index entries gone too");
        })
    }

    // 21. PK-point SELECT with projection: only chosen columns, in projection
    //     order; a missing row yields zero rows.
    #[test]
    fn test_pk_select_projection() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, b TEXT)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 10, 'x')").await;

            let s = sel(&rel, "SELECT b, id FROM t WHERE id = 1", &[]).await;
            assert_eq!(s.columns.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(), vec!["b", "id"]);
            assert_eq!(s.rows[0], vec![ScalarValue::Text("x".into()), ScalarValue::Integer(1)]);

            assert!(sel(&rel, "SELECT * FROM t WHERE id = 2", &[]).await.rows.is_empty());
        })
    }

    // 23. CREATE INDEX backfills existing rows; a UNIQUE backfill over a
    //     duplicate → UniqueViolation and leaves no entry and no IndexMeta.
    #[test]
    fn test_create_index_backfill() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 10), (2, 20), (3, 10)").await;
            ok(&rel, "CREATE INDEX idx_a ON t (a)").await;
            assert_eq!(index_count(&rel, "t", "idx_a", ScalarValue::Integer(10)).await, 2);
            assert_eq!(index_count(&rel, "t", "idx_a", ScalarValue::Integer(20)).await, 1);
            assert_eq!(all_index_entries(&rel).await, 3);

            let e = err(&rel, "CREATE UNIQUE INDEX uidx ON t (a)", &[]).await;
            assert!(matches!(e, RelStoreError::UniqueViolation { .. }), "got: {e}");
            assert_eq!(all_index_entries(&rel).await, 3, "no half index left behind");
            let (_p, schema) = table_of(&rel, "t");
            assert!(!schema.indexes.iter().any(|i| i.name == "uidx"), "IndexMeta not committed");
        })
    }

    // 24. DML target guards: missing table → 404; view → NotWritable (400);
    //     deleting domain → 410.
    #[test]
    fn test_dml_target_guards() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            assert!(matches!(err(&rel, "INSERT INTO ghost VALUES (1)", &[]).await, RelStoreError::TableNotFound { .. }));

            rel.create_view("default", "v", "SELECT 1").await.unwrap();
            assert!(matches!(err(&rel, "INSERT INTO v VALUES (1)", &[]).await, RelStoreError::NotWritable { .. }));

            rel.create_domain("d2").await.unwrap();
            rel.execute("d2", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            rel.delete_domain("d2").await.unwrap();
            let e = rel.execute("d2", "INSERT INTO t VALUES (1)", &[]).await.unwrap_err();
            assert!(matches!(e, RelStoreError::DomainDeleting(_)), "got: {e}");
        })
    }

    // Three-valued WHERE end-to-end: a NULL column value drops the row.
    #[test]
    fn test_where_unknown_drops_row() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;
            ok(&rel, "INSERT INTO t VALUES (1, NULL), (2, 5)").await;
            // a = 5 is Unknown for row 1 (NULL), True for row 2.
            assert_eq!(dml(&rel, "DELETE FROM t WHERE a = 5", &[]).await.affected, 1);
            assert_eq!(row_count(&rel, "t").await, 1);
        })
    }

    // A REAL literal/param/IN-element compared against an INTEGER
    // column keeps its own REAL type and compares at eval time instead of
    // being lossily forced to INTEGER and rejected.
    #[test]
    fn test_where_real_literal_widens_against_integer_column() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, i INTEGER, hit INTEGER DEFAULT 0)").await;
            ok(&rel, "INSERT INTO t (id, i) VALUES (1, 3)").await;
            ok(&rel, "INSERT INTO t (id, i) VALUES (2, 4)").await;

            // Literal: only i=4 is > 3.5 (pre-fix: TypeMismatch/400 on the bind).
            assert_eq!(dml(&rel, "UPDATE t SET hit = 1 WHERE i > 3.5", &[]).await.affected, 1);
            assert_eq!(sel(&rel, "SELECT hit FROM t WHERE id = 1", &[]).await.rows[0][0], ScalarValue::Integer(0));
            assert_eq!(sel(&rel, "SELECT hit FROM t WHERE id = 2", &[]).await.rows[0][0], ScalarValue::Integer(1));

            // A param arriving as a REAL number compares the same way.
            ok(&rel, "UPDATE t SET hit = 0 WHERE id = 2").await;
            assert_eq!(dml(&rel, "UPDATE t SET hit = 1 WHERE i > ?", &[json!(3.5)]).await.affected, 1);
            assert_eq!(sel(&rel, "SELECT hit FROM t WHERE id = 2", &[]).await.rows[0][0], ScalarValue::Integer(1));

            // IN-list with a REAL element against an INTEGER column: must bind
            // (not 400), and the REAL element must match an equal row.
            assert_eq!(dml(&rel, "UPDATE t SET hit = 2 WHERE i IN (1, 2.5)", &[]).await.affected, 0);
            assert_eq!(dml(&rel, "UPDATE t SET hit = 4 WHERE i IN (4.0, 99)", &[]).await.affected, 1);
            assert_eq!(sel(&rel, "SELECT hit FROM t WHERE id = 2", &[]).await.rows[0][0], ScalarValue::Integer(4));

            // `= 3.0` behaves sensibly: matches the Integer row i=3.
            assert_eq!(dml(&rel, "UPDATE t SET hit = 3 WHERE i = 3.0", &[]).await.affected, 1);
            assert_eq!(sel(&rel, "SELECT hit FROM t WHERE id = 1", &[]).await.rows[0][0], ScalarValue::Integer(3));

            // Genuine type errors on the same column stay 400.
            assert!(matches!(err(&rel, "UPDATE t SET hit = 9 WHERE i > 'x'", &[]).await, RelStoreError::TypeMismatch { .. }));
        })
    }

    /// The first column of the rows that `sql` returns.
    async fn ids(rel: &RelEngine, sql: &str, params: &[Value]) -> Vec<i64> {
        let first = |row: Vec<ScalarValue>| match row[0] {
            ScalarValue::Integer(id) => id,
            ref v => panic!("not an integer: {v:?}"),
        };
        sel(rel, sql, params).await.rows.into_iter().map(first).collect()
    }

    // A statement hits no row whose INTEGER differs from the REAL it is
    // compared with, whatever the position, also beyond 2^53.
    #[test]
    fn exact_int_real_cmp_where_spares_a_different_large_integer() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            let none: [i64; 0] = [];
            ok(&rel, "CREATE TABLE g (id INTEGER PRIMARY KEY, c INTEGER, hit INTEGER DEFAULT 0)").await;
            ok(&rel, "CREATE INDEX g_c ON g (c)").await;
            ok(&rel, "INSERT INTO g (id, c) VALUES (1, 9007199254740993), (2, 9007199254740992), (3, 9223372036854775807)")
                .await;

            assert_eq!(ids(&rel, "SELECT id FROM g WHERE c = 9007199254740992.0", &[]).await, [2]);
            assert_eq!(ids(&rel, "SELECT id FROM g WHERE c > 9007199254740992.0 ORDER BY id", &[]).await, [1, 3]);
            // The literal is 2^63.
            assert_eq!(ids(&rel, "SELECT id FROM g WHERE c >= 9223372036854775807.0", &[]).await, none);
            assert_eq!(ids(&rel, "SELECT id FROM g WHERE c < 9223372036854775807.0 ORDER BY id", &[]).await, [1, 2, 3]);
            assert_eq!(ids(&rel, "SELECT id FROM g WHERE c = ?", &[json!(9007199254740992.0)]).await, [2]);
            assert_eq!(ids(&rel, "SELECT id FROM g WHERE id = 2.0", &[]).await, [2]);
            assert_eq!(ids(&rel, "SELECT id FROM g WHERE id = 2.5", &[]).await, none);

            let param = [json!(9007199254740992.0)];
            for (sql, params, affected) in [
                ("UPDATE g SET hit = 1 WHERE c = 9223372036854775807.0", &[][..], 0),
                ("UPDATE g SET hit = 2 WHERE c < 9223372036854775807.0", &[], 3),
                ("UPDATE g SET hit = 3 WHERE c IN (9007199254740992.0)", &[], 1),
                ("UPDATE g SET hit = 4 WHERE c = ?", &param, 1),
                ("UPDATE g SET hit = 5 WHERE id = 3.0", &[], 1),
                ("DELETE FROM g WHERE id = 1.5", &[], 0),
            ] {
                assert_eq!(dml(&rel, sql, params).await.affected, affected, "{sql}");
            }
            assert_eq!(ids(&rel, "SELECT id FROM g WHERE c = 9007199254740992.0 OR c = 0", &[]).await, [2]);
            assert_eq!(
                rows(&rel, "SELECT id, hit FROM g ORDER BY id").await,
                [[int(1), int(2)], [int(2), int(4)], [int(3), int(5)]]
            );
            assert_eq!(dml(&rel, "DELETE FROM g WHERE c = 9007199254740992.0", &[]).await.affected, 1);
            assert_eq!(ids(&rel, "SELECT id FROM g ORDER BY id", &[]).await, [1, 3]);

            ok(&rel, "CREATE TABLE m (id INTEGER PRIMARY KEY, i INTEGER, r REAL)").await;
            ok(&rel, "INSERT INTO m VALUES (1, 9007199254740993, 9007199254740992.0), (2, 3, 3.0), (3, 3, 3.5)").await;
            assert_eq!(ids(&rel, "SELECT id FROM m WHERE i = r ORDER BY id", &[]).await, [2]);
            assert_eq!(ids(&rel, "SELECT id FROM m WHERE i > r ORDER BY id", &[]).await, [1]);
            assert_eq!(ids(&rel, "SELECT id FROM m WHERE i < r ORDER BY id", &[]).await, [3]);
        })
    }

    // An INTEGER against the primary key reads its row alone; a REAL is
    // compared with every row.
    #[test]
    fn exact_int_real_bind_only_an_integer_is_a_primary_key_point() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, hit INTEGER)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 0), (2, 0), (3, 0)").await;
            let scanned = || rel.metrics.system.rel_dml_scanned_rows_total.load(std::sync::atomic::Ordering::Relaxed);
            for (condition, rows) in [("id = 2", 0), ("2 = id", 0), ("id = 2.0", 3)] {
                let before = scanned();
                let sql = format!("UPDATE t SET hit = 1 WHERE {condition}");
                assert_eq!(dml(&rel, &sql, &[]).await.affected, 1, "{condition}");
                assert_eq!(scanned() - before, rows, "{condition}");
            }
        })
    }

    // An integer that no REAL equals finds no row by `=` and splits the rows
    // at its own value, with and without an index on the REAL column.
    #[test]
    fn exact_int_real_bind_integer_against_real_column_matches_exactly() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE r (id INTEGER PRIMARY KEY, x REAL)").await;
            ok(&rel, "CREATE TABLE rx (id INTEGER PRIMARY KEY, x REAL)").await;
            ok(&rel, "CREATE INDEX rx_x ON rx (x)").await;
            let above_i64 = [json!(9223372036854775809u64)];
            // The nearest REAL lies above this one, below the one before.
            let below_a_real = [json!(9223372036854777855u64)];
            let beyond_2_53 = [json!(9007199254740993i64)];
            let a_real = [json!(9223372036854777856u64)];
            for t in ["r", "rx"] {
                ok(
                    &rel,
                    &format!(
                        "INSERT INTO {t} VALUES (1, 9007199254740992.0), (2, 3.5), (4, 9007199254740994.0), \
                         (5, 9223372036854775808.0), (6, 9223372036854774784.0), (7, 9223372036854777856.0), (8, NULL)"
                    ),
                )
                .await;
                for (condition, params, expected) in [
                    ("x = 9007199254740993", &[][..], &[][..]),
                    ("x >= 9007199254740993", &[], &[4, 5, 6, 7]),
                    ("x < 9007199254740993", &[], &[1, 2]),
                    ("x = ?", &beyond_2_53, &[]),
                    ("x IN (9007199254740993)", &[], &[]),
                    ("x = 9007199254740992", &[], &[1]),
                    ("x = 9007199254740994", &[], &[4]),
                    ("x = 9223372036854775807", &[], &[]),
                    ("x < 9223372036854775807", &[], &[1, 2, 4, 6]),
                    ("x >= 9223372036854775807", &[], &[5, 7]),
                    ("x = ?", &above_i64, &[]),
                    ("x > ?", &above_i64, &[7]),
                    ("x >= ?", &above_i64, &[7]),
                    ("x < ?", &above_i64, &[1, 2, 4, 5, 6]),
                    ("x <= ?", &above_i64, &[1, 2, 4, 5, 6]),
                    ("? < x", &above_i64, &[7]),
                    ("x != ?", &above_i64, &[1, 2, 4, 5, 6, 7]),
                    ("NOT (x = ?)", &above_i64, &[1, 2, 4, 5, 6, 7]),
                    ("x = ?", &below_a_real, &[]),
                    ("x > ?", &below_a_real, &[7]),
                    ("x < ?", &below_a_real, &[1, 2, 4, 5, 6]),
                    ("x != ?", &below_a_real, &[1, 2, 4, 5, 6, 7]),
                    ("x = ?", &a_real, &[7]),
                ] {
                    let sql = format!("SELECT id FROM {t} WHERE {condition} ORDER BY id");
                    assert_eq!(ids(&rel, &sql, params).await, expected, "{sql} {params:?}");
                }
            }
            assert_eq!(dml(&rel, "DELETE FROM r WHERE x = 9007199254740993", &[]).await.affected, 0);

            // Storing rounds to the nearest REAL, comparing does not.
            ok(&rel, "INSERT INTO r VALUES (3, 9007199254740993)").await;
            assert_eq!(rows(&rel, "SELECT x FROM r WHERE id = 3").await, [[ScalarValue::Real(9007199254740992.0)]]);
            assert!(rows(&rel, "SELECT id FROM r WHERE x = 9007199254740993").await.is_empty());
            assert_eq!(ids(&rel, "SELECT id FROM r WHERE x = 9007199254740992 ORDER BY id", &[]).await, [1, 3]);
        })
    }

    // ISO-8601 parser corner cases.
    #[test]
    fn test_iso8601_parser() {
        assert_eq!(parse_iso8601_millis("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601_millis("1970-01-01T00:00:01Z"), Some(1000));
        assert_eq!(parse_iso8601_millis("1970-01-01 00:00:00"), Some(0)); // space, no Z = UTC
        assert_eq!(parse_iso8601_millis("1970-01-01T00:00:00.5Z"), Some(500));
        assert_eq!(parse_iso8601_millis("1970-01-01T00:00:00.250Z"), Some(250));
        assert_eq!(parse_iso8601_millis("1970-01-01T00:00:00+01:00"), None); // non-UTC
        assert_eq!(parse_iso8601_millis("2026-13-01T00:00:00Z"), None); // bad month
        assert_eq!(parse_iso8601_millis("nonsense"), None);
        assert_eq!(days_from_civil(1970, 1, 1), 0);
    }

    // An absurdly large ISO year must not overflow i64 (debug:
    // arithmetic-overflow panic ~ 500; release: wraps to a garbage
    // timestamp) — it must cleanly fail to parse instead. A normal date is
    // unaffected.
    #[test]
    fn test_iso8601_year_overflow_guard() {
        assert_eq!(parse_iso8601_millis("25000000000000001-01-01T00:00:00Z"), None);
        assert!(parse_iso8601_millis("2026-07-15T00:00:00Z").is_some(), "a normal date still parses");
    }

    #[test]
    fn test_insert_rejects_absurd_iso_year() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, ts TIMESTAMP)").await;
            assert!(matches!(
                err(&rel, "INSERT INTO t VALUES (1, '25000000000000001-01-01T00:00:00Z')", &[]).await,
                RelStoreError::TypeMismatch { .. }
            ));
        })
    }

    type Task<T> = compio::runtime::JoinHandle<Result<T, RelStoreError>>;

    /// Starts `statement` in a task of its own and returns once it parks at
    /// `hook`.
    async fn park<T: std::fmt::Debug + 'static>(
        hook: &TestHook,
        statement: impl Future<Output = Result<T, RelStoreError>> + 'static,
    ) -> Task<T> {
        let mut task = compio::runtime::spawn(statement);
        hook.reached_by(&mut task).await;
        task
    }

    /// Lets a parked statement go on and returns its result.
    async fn finish<T>(hook: &TestHook, task: Task<T>) -> Result<T, RelStoreError> {
        hook.release.notify_one();
        task.await.unwrap()
    }

    fn statement(rel: &Arc<RelEngine>, sql: &str) -> impl Future<Output = Result<ExecOutcome, RelStoreError>> + 'static {
        let (rel, sql) = (Arc::clone(rel), sql.to_string());
        async move { rel.execute("default", &sql, &[]).await }
    }

    async fn park_at_lock(rel: &Arc<RelEngine>, sql: &str) -> (Arc<TestHook>, Task<ExecOutcome>) {
        let hook = rel.park_next_table_lock();
        let task = park(&hook, statement(rel, sql)).await;
        (hook, task)
    }

    async fn park_index_build(rel: &Arc<RelEngine>, sql: &str) -> (Arc<TestHook>, Task<ExecOutcome>) {
        let hook = rel.park_next_index_commit();
        let task = park(&hook, statement(rel, sql)).await;
        (hook, task)
    }

    /// Runs `create_index`, with `changes` made between its last entry and
    /// its commit.
    async fn build_index_around(
        rel: &Arc<RelEngine>,
        create_index: &str,
        changes: &[&str],
    ) -> Result<ExecOutcome, RelStoreError> {
        let (hook, build) = park_index_build(rel, create_index).await;
        for change in changes {
            ok(rel, change).await;
        }
        finish(&hook, build).await
    }

    fn update_row(
        rel: &Arc<RelEngine>,
        table: &'static str,
        pk: &'static str,
        body: Value,
    ) -> impl Future<Output = Result<DmlResult, RelStoreError>> + 'static {
        let rel = Arc::clone(rel);
        async move { rel.update_row("default", table, pk, body.as_object().unwrap(), LinkAuth::full()).await }
    }

    fn restore_row(rel: &Arc<RelEngine>, row: Value) -> impl Future<Output = Result<u64, RelStoreError>> + 'static {
        let rel = Arc::clone(rel);
        async move { rel.restore_rows("default", "t", vec![row.as_object().unwrap().clone()]).await }
    }

    /// Lets the other tasks run until each waits for something.
    async fn yield_to_tasks() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    /// Asserts that a released statement is still running 20 yields later.
    async fn assert_waits<T>(task: &Task<T>) {
        yield_to_tasks().await;
        assert!(!task.is_finished(), "the statement must wait for the table lock");
    }

    /// Returns the result of a row statement about to run; fails, instead of
    /// waiting, unless it gets its table lock at once.
    async fn finish_unblocked<T>(rel: &RelEngine, task: Task<T>) -> Result<T, RelStoreError> {
        let read_hook = rel.park_next_table_read();
        yield_to_tasks().await;
        assert_eq!(rel.free_table_read_hooks(), 0, "the statement must find its table lock free");
        finish(&read_hook, task).await
    }

    fn affected(outcome: Result<ExecOutcome, RelStoreError>) -> u64 {
        match outcome.unwrap() {
            ExecOutcome::Dml(r) => r.affected,
            o => panic!("expected DML, got {o:?}"),
        }
    }

    fn text(s: &str) -> ScalarValue {
        ScalarValue::Text(s.to_string())
    }

    fn int(v: i64) -> ScalarValue {
        ScalarValue::Integer(v)
    }

    async fn rows(rel: &RelEngine, sql: &str) -> Vec<Vec<ScalarValue>> {
        sel(rel, sql, &[]).await.rows
    }

    // Inserts that began before a UNIQUE index became visible, one waiting
    // for the build and one finding the lock free, are checked against it and
    // write its entries.
    #[test]
    fn ddl_race_rows_inserts_that_waited_for_a_unique_index_build_are_checked_against_it() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, email TEXT)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 'a')").await;
            let (build_hook, build) = park_index_build(&rel, "CREATE UNIQUE INDEX ix ON t (email)").await;
            assert!(table_of(&rel, "t").1.indexes.is_empty());
            let (b_hook, b) = park_at_lock(&rel, "INSERT INTO t (id, email) VALUES (3, 'c')").await;
            let (a_hook, a) = park_at_lock(&rel, "INSERT INTO t VALUES (2, 'a')").await;

            a_hook.release.notify_one();
            assert_waits(&a).await;
            finish(&build_hook, build).await.unwrap();
            let e = a.await.unwrap().unwrap_err();
            assert!(matches!(&e, RelStoreError::UniqueViolation { index } if index == "ix"), "got: {e}");
            finish(&b_hook, b).await.unwrap();

            assert_eq!(index_count(&rel, "t", "ix", text("a")).await, 1);
            assert_eq!(index_count(&rel, "t", "ix", text("c")).await, 1);
            assert_eq!(row_count(&rel, "t").await, 2);
        })
    }

    #[test]
    fn ddl_race_rows_update_and_delete_that_waited_for_an_index_build_maintain_it() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, email TEXT)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')").await;
            let (build_hook, build) = park_index_build(&rel, "CREATE INDEX ix ON t (email)").await;
            let u_hook = rel.park_next_table_lock();
            let u = park(&u_hook, update_row(&rel, "t", "1", json!({"email": "x"}))).await;
            let (d_hook, d) = park_at_lock(&rel, "DELETE FROM t WHERE id = 2").await;

            finish(&build_hook, build).await.unwrap();
            assert_eq!(affected(finish(&d_hook, d).await), 1);
            assert_eq!(finish(&u_hook, u).await.unwrap().affected, 1);

            for (value, count) in [("b", 0), ("a", 0), ("x", 1)] {
                assert_eq!(index_count(&rel, "t", "ix", text(value)).await, count, "{value}");
            }
            assert_eq!(all_index_entries(&rel).await, 2);
        })
    }

    // A statement whose table was replaced, renamed away or replaced by a
    // view while it waited runs on what holds the name then, or fails.
    #[test]
    fn ddl_race_rows_a_statement_runs_on_the_table_that_holds_the_name() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)").await;
            let (a_hook, a) = park_at_lock(&rel, "INSERT INTO t (id, v) VALUES (1, 'a')").await;
            let (e_hook, mut e) = park_at_lock(&rel, "INSERT INTO t (id, v) VALUES (6, 'b')").await;
            let (c_hook, c) = park_at_lock(&rel, "UPDATE t SET v = 'z' WHERE id = 5").await;
            let (b_hook, b) = park_at_lock(&rel, "DELETE FROM t WHERE id = 5").await;
            let (d_hook, d) = park_at_lock(&rel, "INSERT INTO t (id, v) VALUES (9, 'q')").await;
            ok(&rel, "DROP TABLE t").await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER NOT NULL DEFAULT 5, v TEXT UNIQUE)").await;
            ok(&rel, "INSERT INTO t (id, v) VALUES (5, 'a')").await;

            let x_hook = rel.park_next_table_read();
            let e_read_hook = rel.park_next_table_read();
            let x = park(&x_hook, statement(&rel, "INSERT INTO t (id, v) VALUES (20, 'h')")).await;
            e_hook.release.notify_one();
            assert_waits(&e).await;
            assert_eq!(rel.free_table_read_hooks(), 1, "the statement waits for the lock of the new table");
            finish(&x_hook, x).await.unwrap();
            e_read_hook.reached_by(&mut e).await;
            finish(&e_read_hook, e).await.unwrap();
            assert_eq!(rows(&rel, "SELECT n, v FROM t WHERE id = 6").await, [[int(5), text("b")]]);

            let e = finish(&a_hook, a).await.unwrap_err();
            assert!(matches!(&e, RelStoreError::UniqueViolation { index } if index == "t_v_key"), "got: {e}");
            assert_eq!(affected(finish(&c_hook, c).await), 1);
            assert_eq!(rows(&rel, "SELECT n, v FROM t WHERE id = 5").await, [[int(5), text("z")]]);

            ok(&rel, "ALTER TABLE t RENAME TO u").await;
            let e = finish(&b_hook, b).await.unwrap_err();
            assert!(matches!(&e, RelStoreError::TableNotFound { name, .. } if name == "t"), "got: {e}");
            assert_eq!(rows(&rel, "SELECT id FROM u WHERE id < 10 ORDER BY id").await, [[int(5)], [int(6)]]);
            ok(&rel, "CREATE VIEW t AS SELECT id FROM u").await;
            let e = finish(&d_hook, d).await.unwrap_err();
            assert!(matches!(e, RelStoreError::NotWritable { .. }), "got: {e}");
        })
    }

    // A row statement takes the lock of its own table alone, and only once.
    #[test]
    fn ddl_race_rows_a_statement_takes_no_lock_but_that_of_its_table() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE first (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "CREATE TABLE other (id INTEGER PRIMARY KEY)").await;
            assert_eq!(table_of(&rel, "first").1.table_id, 1);
            let first_hook = rel.park_next_table_read();
            let first = park(&first_hook, statement(&rel, "INSERT INTO first VALUES (1)")).await;

            let (other_hook, other) = park_at_lock(&rel, "INSERT INTO other VALUES (1)").await;
            // Parks the statement if it goes for a second lock.
            rel.park_next_table_lock();
            other_hook.release.notify_one();
            assert_eq!(affected(finish_unblocked(&rel, other).await), 1);
            assert_eq!(affected(finish(&first_hook, first).await), 1);
        })
    }

    // The row routes address the row under the path key, whatever column is
    // the primary key once they hold the lock, and never scan the table.
    #[test]
    fn ddl_race_rows_row_routes_take_the_primary_key_under_the_lock() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)").await;
            let p_hook = rel.park_next_table_lock();
            let p = park(&p_hook, update_row(&rel, "t", "7", json!({"v": "x"}))).await;
            let q_hook = rel.park_next_table_lock();
            let q = park(&q_hook, {
                let rel = Arc::clone(&rel);
                async move { rel.delete_row("default", "t", "8").await }
            })
            .await;
            ok(&rel, "DROP TABLE t").await;
            ok(&rel, "CREATE TABLE t (k INTEGER PRIMARY KEY, id INTEGER, v TEXT)").await;
            ok(
                &rel,
                "INSERT INTO t VALUES (1, 7, 'a'), (2, 7, 'b'), (7, 0, 'c'), (3, 8, 'd'), (4, 8, 'e'), (8, 0, 'f')",
            )
            .await;

            assert_eq!(finish(&q_hook, q).await.unwrap().affected, 1);
            assert_eq!(row_count(&rel, "t").await, 5);
            assert_eq!(rows(&rel, "SELECT k FROM t WHERE id = 8 ORDER BY k").await, [[int(3)], [int(4)]]);
            assert_eq!(finish(&p_hook, p).await.unwrap().affected, 1);
            assert_eq!(rows(&rel, "SELECT v FROM t WHERE k = 7").await, [[text("x")]]);
            assert_eq!(rows(&rel, "SELECT v FROM t WHERE id = 7 ORDER BY k").await, [[text("a")], [text("b")]]);

            ok(&rel, "CREATE TABLE s (id INTEGER PRIMARY KEY, v TEXT)").await;
            ok(&rel, "INSERT INTO s VALUES (7, 'c'), (1, 'a'), (2, 'b')").await;
            let p_hook = rel.park_next_table_lock();
            let p = park(&p_hook, update_row(&rel, "s", "7", json!({"v": "y"}))).await;
            ok(&rel, "ALTER TABLE s RENAME COLUMN id TO k").await;
            ok(&rel, "ALTER TABLE s ADD COLUMN id INTEGER DEFAULT 7").await;
            assert_eq!(finish(&p_hook, p).await.unwrap().affected, 1);
            assert_eq!(rows(&rel, "SELECT k FROM s WHERE v = 'y'").await, [[int(7)]]);
        })
    }

    // Rows and the AUTOINCREMENT state of a restore go to the table that
    // holds the name under the lock, with its columns and indexes.
    #[test]
    fn ddl_race_restore_rows_and_sequence_use_the_table_under_the_lock() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 'a')").await;
            let (build_hook, build) = park_index_build(&rel, "CREATE INDEX ix ON t (email)").await;
            let r_hook = rel.park_next_table_lock();
            let r = park(&r_hook, restore_row(&rel, json!({"id": 2, "email": "b"}))).await;
            finish(&build_hook, build).await.unwrap();
            assert_eq!(finish(&r_hook, r).await.unwrap(), 1);
            assert_eq!(index_count(&rel, "t", "ix", text("b")).await, 1);

            let s_hook = rel.park_next_table_lock();
            let s = park(&s_hook, {
                let rel = Arc::clone(&rel);
                async move { rel.raise_autoincrement("default", "t", 40).await }
            })
            .await;
            let r_hook = rel.park_next_table_lock();
            let mut r = park(&r_hook, restore_row(&rel, json!({"id": 7, "email": "r"}))).await;
            ok(&rel, "DROP TABLE t").await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, n INTEGER, email TEXT)").await;

            let x_hook = rel.park_next_table_read();
            let r_read_hook = rel.park_next_table_read();
            let x = park(&x_hook, statement(&rel, "INSERT INTO t (id, email) VALUES (20, 'h')")).await;
            r_hook.release.notify_one();
            assert_waits(&r).await;
            assert_eq!(rel.free_table_read_hooks(), 1, "the restore waits for the lock of the new table");
            finish(&x_hook, x).await.unwrap();
            r_read_hook.reached_by(&mut r).await;
            assert_eq!(finish(&r_read_hook, r).await.unwrap(), 1);
            assert_eq!(rows(&rel, "SELECT n, email FROM t WHERE id = 7").await, [[ScalarValue::Null, text("r")]]);

            finish(&s_hook, s).await.unwrap();
            assert_eq!(dml(&rel, "INSERT INTO t (email) VALUES ('n')", &[]).await.last_pk, Some(int(41)));
        })
    }

    #[test]
    fn ddl_race_build_is_refused_after_the_column_was_dropped_renamed_or_replaced() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            for t in ["t1", "t2", "t3"] {
                ok(&rel, &format!("CREATE TABLE {t} (id INTEGER PRIMARY KEY, a INTEGER)")).await;
                ok(&rel, &format!("INSERT INTO {t} VALUES (1, 1)")).await;
            }
            let dropped = build_index_around(&rel, "CREATE INDEX i1 ON t1 (a)", &["ALTER TABLE t1 DROP COLUMN a"]).await;
            assert_eq!(
                dropped.unwrap_err().to_string(),
                "table 't1' changed while index 'i1' was being built; the index was not created"
            );
            assert!(table_of(&rel, "t1").1.indexes.is_empty());

            let renamed =
                build_index_around(&rel, "CREATE INDEX i2 ON t2 (a)", &["ALTER TABLE t2 RENAME COLUMN a TO b"]).await;
            let e = renamed.unwrap_err();
            assert!(matches!(e, RelStoreError::IndexBuildConflict { .. }), "got: {e}");
            assert!(table_of(&rel, "t2").1.indexes.is_empty());
            ok(&rel, "CREATE INDEX i2 ON t2 (b)").await;
            assert_eq!(index_count(&rel, "t2", "i2", int(1)).await, 1);

            let changes = ["ALTER TABLE t3 DROP COLUMN a", "ALTER TABLE t3 ADD COLUMN a INTEGER"];
            let e = build_index_around(&rel, "CREATE INDEX i3 ON t3 (a)", &changes).await.unwrap_err();
            assert!(matches!(e, RelStoreError::IndexBuildConflict { .. }), "got: {e}");
            assert!(table_of(&rel, "t3").1.indexes.is_empty());

            let domain = rel.get_domain("default").unwrap();
            for id in 1..=rel.catalog().allocated_id_high_watermark(&domain) {
                assert!(!rel.catalog().is_id_reserved(&domain.system_prefix, id), "id {id}");
            }
            RelDomainPurger::new(Arc::clone(&rel), 100).purge_tick().await.unwrap();
            assert_eq!(all_index_entries(&rel).await, 1, "only the entry of i2 is left");
        })
    }

    #[test]
    fn ddl_race_build_is_refused_after_the_table_was_replaced() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            let create = "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)";
            ok(&rel, create).await;
            ok(&rel, "INSERT INTO t VALUES (1, 1)").await;
            let (hook, build) = park_index_build(&rel, "CREATE INDEX ix ON t (a)").await;
            ok(&rel, "DROP TABLE t").await;
            ok(&rel, create).await;
            let insert = compio::runtime::spawn(statement(&rel, "INSERT INTO t VALUES (5, 5)"));
            finish_unblocked(&rel, insert).await.unwrap();
            let e = finish(&hook, build).await.unwrap_err();
            assert!(
                matches!(&e, RelStoreError::IndexBuildConflict { table, index } if table == "t" && index == "ix"),
                "got: {e}"
            );
            assert!(table_of(&rel, "t").1.indexes.is_empty());
            ok(&rel, "CREATE INDEX ix ON t (a)").await;
            assert_eq!(index_count(&rel, "t", "ix", int(5)).await, 1);

            ok(&rel, "CREATE TABLE u (id INTEGER PRIMARY KEY, a INTEGER)").await;
            let renamed = build_index_around(&rel, "CREATE INDEX iu ON u (a)", &["ALTER TABLE u RENAME TO w"]).await;
            let e = renamed.unwrap_err();
            assert!(matches!(e, RelStoreError::TableNotFound { .. }), "got: {e}");
            assert!(table_of(&rel, "w").1.indexes.is_empty());
        })
    }

    // The target of a REFERENCES column is the table that had the name when
    // the statement read its own table.
    #[test]
    fn ddl_race_links_a_renamed_target_does_not_fail_a_running_statement() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE parent (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "INSERT INTO parent VALUES (1)").await;
            ok(&rel, "CREATE TABLE child (id INTEGER PRIMARY KEY, p_id INTEGER REFERENCES parent)").await;
            ok(&rel, "CREATE TABLE child2 (id INTEGER PRIMARY KEY, p_id INTEGER REFERENCES parent)").await;
            ok(&rel, "INSERT INTO child2 VALUES (1, NULL)").await;
            let i_hook = rel.park_next_table_read();
            let i = park(&i_hook, statement(&rel, "INSERT INTO child VALUES (1, 1)")).await;
            let u_hook = rel.park_next_table_read();
            let u = park(&u_hook, statement(&rel, "UPDATE child2 SET p_id = 1 WHERE id = 1")).await;
            ok(&rel, "ALTER TABLE parent RENAME TO p2").await;
            assert_eq!(affected(finish(&u_hook, u).await), 1);
            finish(&i_hook, i).await.unwrap();

            let link_table = |name: &str, column: &str, target: &str| {
                let mut id = ColumnInput::new("id", ColumnType::Integer);
                id.primary_key = true;
                let mut link = ColumnInput::new(column, ColumnType::Integer);
                link.references = Some(target.to_string());
                TableInput { name: name.to_string(), columns: vec![id, link] }
            };
            rel.restore_table("default", link_table("dangling", "gone_id", "gone"), vec![]).await.unwrap();
            rel.restore_table("default", link_table("mixed", "p_id", "P2"), vec![]).await.unwrap();
            for (insert, missing) in [
                ("INSERT INTO child VALUES (2, 9)", Some(("p_id", "p2"))),
                ("INSERT INTO dangling VALUES (1, 4)", Some(("gone_id", "gone"))),
                ("INSERT INTO dangling VALUES (2, NULL)", None),
                ("INSERT INTO mixed VALUES (1, 1)", None),
                ("INSERT INTO mixed VALUES (2, 9)", Some(("p_id", "P2"))),
            ] {
                match (run(&rel, insert, &[]).await, missing) {
                    (Ok(_), None) => {}
                    (Err(RelStoreError::LinkTargetMissing { column, target }), Some(expected)) => {
                        assert_eq!((column.as_str(), target.as_str()), expected, "{insert}");
                    }
                    (outcome, _) => panic!("{insert}: {outcome:?}"),
                }
            }
        })
    }

    #[test]
    fn calendar_date_parser_rejects_days_beyond_the_month() {
        for day in [
            "2026-02-29", "2026-02-30", "2026-02-31", "2025-02-29", "1900-02-29", "2100-02-29",
            "2026-04-31", "2026-06-31", "2026-09-31", "2026-11-31", "2026-01-00", "2026-01-01-01",
        ] {
            assert_eq!(parse_iso8601_millis(&format!("{day}T00:00:00Z")), None, "{day}");
        }
        for (day, ms) in [
            ("2026-02-28", 1_772_236_800_000),
            ("2024-02-29", 1_709_164_800_000),
            ("2000-02-29", 951_782_400_000),
            ("0000-02-29", -62_162_121_600_000),
            ("2026-04-30", 1_777_507_200_000),
            ("2026-01-31", 1_769_817_600_000),
            ("2026-12-31", 1_798_675_200_000),
        ] {
            assert_eq!(parse_iso8601_millis(&format!("{day}T00:00:00Z")), Some(ms), "{day}");
        }
        for month in [3, 5, 7, 8, 10] {
            assert!(parse_iso8601_millis(&format!("2026-{month:02}-31T00:00:00Z")).is_some(), "month {month}");
        }
    }

    #[test]
    fn calendar_date_sql_rejects_invalid_dates_and_stores_nothing() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, ts TIMESTAMP)").await;
            ok(&rel, "INSERT INTO t VALUES (1, '2026-03-03T00:00:00Z')").await;

            let text = "type mismatch in TIMESTAMP value for ts: expected UTC ISO-8601 or millis, got unparseable";
            for (sql, params) in [
                ("INSERT INTO t VALUES (2, '2026-02-31T00:00:00Z')", vec![]),
                ("INSERT INTO t VALUES (?, ?)", vec![json!(3), json!("2025-02-29T00:00:00Z")]),
                ("UPDATE t SET ts = '2026-04-31T00:00:00Z' WHERE id = 1", vec![]),
            ] {
                assert_eq!(err(&rel, sql, &params).await.to_string(), text, "{sql}");
            }
            for sql in [
                "SELECT id FROM t WHERE ts = '2026-02-31T00:00:00Z'",
                "SELECT id FROM t WHERE ts IN ('2026-02-31T00:00:00Z')",
            ] {
                match err(&rel, sql, &[]).await {
                    RelStoreError::TypeMismatch { expected, .. } => assert_eq!(expected, "UTC ISO-8601 or millis"),
                    other => panic!("{sql}: {other}"),
                }
            }
            let stored = sel(&rel, "SELECT id, ts FROM t", &[]).await.rows;
            assert_eq!(stored, [[ScalarValue::Integer(1), ScalarValue::Timestamp(1_772_496_000_000)]]);

            ok(&rel, "INSERT INTO t VALUES (4, '2024-02-29T00:00:00Z')").await;
            let leap = sel(&rel, "SELECT ts FROM t WHERE id = 4", &[]).await.rows;
            assert_eq!(leap, [[ScalarValue::Timestamp(1_709_164_800_000)]]);
        })
    }

    #[test]
    fn timestamp_range_sql_and_params_reject_millis_outside_years_0000_to_9999() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, ts TIMESTAMP)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 253402300799999)").await;
            ok(&rel, "INSERT INTO t VALUES (2, -62167219200000)").await;

            let range = "millis from -62167219200000 to 253402300799999 (years 0000 to 9999)";
            let over = format!("type mismatch in TIMESTAMP value for ts: expected {range}, got 253402300800000");
            let under = format!("type mismatch in TIMESTAMP value for ts: expected {range}, got -62167219200001");
            let out_of_range = |got| format!("type mismatch in TIMESTAMP value for ts: expected {range}, got {got}");
            let (beyond_i64, large, small) = (out_of_range("9223372036854775808"), out_of_range("1e+18"), out_of_range("-1e+19"));
            let real = "type mismatch in value for ts: expected Timestamp, got real".to_string();
            for (sql, params, text) in [
                ("INSERT INTO t VALUES (3, 253402300800000)", vec![], &over),
                ("INSERT INTO t VALUES (4, -62167219200001)", vec![], &under),
                ("INSERT INTO t VALUES (?, ?)", vec![json!(5), json!(253_402_300_800_000i64)], &over),
                ("INSERT INTO t VALUES (?, ?)", vec![json!(5), json!(1u64 << 63)], &beyond_i64),
                ("INSERT INTO t VALUES (?, ?)", vec![json!(5), json!(1e18)], &large),
                ("INSERT INTO t VALUES (?, ?)", vec![json!(5), json!(-1e19)], &small),
                ("INSERT INTO t VALUES (?, ?)", vec![json!(5), json!(1.5)], &real),
                ("UPDATE t SET ts = 253402300800000 WHERE id = 1", vec![], &over),
            ] {
                assert_eq!(&err(&rel, sql, &params).await.to_string(), text, "{sql}");
            }
            match err(&rel, "SELECT id FROM t WHERE ts < 253402300800000", &[]).await {
                RelStoreError::TypeMismatch { expected, .. } => assert_eq!(expected, range),
                other => panic!("{other}"),
            }

            let stored = sel(&rel, "SELECT id, ts FROM t ORDER BY id", &[]).await.rows;
            assert_eq!(
                stored,
                [
                    [ScalarValue::Integer(1), ScalarValue::Timestamp(253_402_300_799_999)],
                    [ScalarValue::Integer(2), ScalarValue::Timestamp(-62_167_219_200_000)],
                ]
            );
            for (row, text) in [(0, "9999-12-31T23:59:59.999Z"), (1, "0000-01-01T00:00:00Z")] {
                assert_eq!(crate::engines::rel::scalar_to_json(&stored[row][1]), json!(text));
                assert_eq!(ScalarValue::Timestamp(parse_iso8601_millis(text).unwrap()), stored[row][1]);
            }
        })
    }
}
