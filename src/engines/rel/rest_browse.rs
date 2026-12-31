//! Row-Browse engine entry points: `?col=` filters
//! and the path PK compile to the same bound `Statement::Select`
//! `/sql` would use for the equivalent `SELECT * FROM t WHERE … LIMIT …` —
//! no second query path. Expand reuses the `/sql` resolver unchanged.

use super::ast::{ColumnRef, CompareOp, Expr, Limit, Operand, Select, SelectItem, TableRef};
use super::catalog::{CatalogEntry, TableSchema};
use super::cross_engine::LinkAuth;
use super::dml::SelectResult;
use super::error::RelStoreError;
use super::plan;
use super::rest_exec::ExpandedBlock;
use super::select::resolve_candidate_keys;
use super::types::ColumnType;
use super::{ExecOutcome, RelEngine};
use crate::metrics::EngineKind;
use serde_json::Value;
use std::collections::HashMap;

impl RelEngine {
    /// Read-side table resolution for the browse endpoints: a view is simply
    /// "no such table" (404, matching `GET tables/{t}`) — not the
    /// write path's `NotWritable` (400), which would be nonsense on a GET.
    /// Views have no `/rows` resource in v1.
    fn browse_table(&self, domain: &str, name: &str) -> Result<TableSchema, RelStoreError> {
        match self.catalog.get(&self.domains, domain, name) {
            Ok(CatalogEntry::Table(t)) => Ok(t),
            Ok(CatalogEntry::View(_)) => Err(RelStoreError::TableNotFound {
                domain: domain.to_string(),
                name: name.to_string(),
            }),
            Err(RelStoreError::ObjectNotFound { domain, name }) => {
                Err(RelStoreError::TableNotFound { domain, name })
            }
            Err(e) => Err(e),
        }
    }
    /// Compiles `filters` (already stripped of `expand`/`limit`/`offset`) and
    /// `limit`/`offset` into a bound `*`-SELECT and runs it through the
    /// SELECT executor, then resolves `expand` against the same
    /// result. Returns the applied `(limit, offset)` alongside the result —
    /// `SelectResult` itself only carries whether the limit was capped, not
    /// the numeric values the REST response echoes.
    pub(crate) async fn browse_rows(
        &self,
        domain: &str,
        table: &str,
        filters: &HashMap<String, String>,
        expand: &[String],
        limit: Option<i64>,
        offset: Option<i64>,
        auth: LinkAuth,
    ) -> Result<(SelectResult, Option<ExpandedBlock>, u64, u64), RelStoreError> {
        let start = std::time::Instant::now();
        let schema = self.browse_table(domain, table)?;

        let mut params: Vec<Value> = Vec::with_capacity(filters.len());
        let mut where_clause: Option<Expr> = None;
        // Sorted so the synthesized AND-chain (and any param-order-dependent
        // behavior) is deterministic across requests with the same filters.
        let mut names: Vec<&String> = filters.keys().collect();
        names.sort();
        for name in names {
            // Normalize to the lexer's column casing so
            // `?Amount=` resolves like the equivalent `/sql` WHERE clause.
            let lower = name.to_ascii_lowercase();
            let col = schema.columns.iter().find(|c| c.name == lower).ok_or_else(|| {
                RelStoreError::InvalidSchema(format!("unknown filter column '{name}'"))
            })?;
            let value = parse_raw_value(col.col_type, &filters[name])?;
            let cmp = Expr::Compare {
                lhs: Operand::Column(ColumnRef { qualifier: None, name: col.name.clone() }),
                op: CompareOp::Eq,
                rhs: Operand::Param(params.len()),
            };
            params.push(value);
            where_clause = Some(match where_clause {
                None => cmp,
                Some(existing) => Expr::And(Box::new(existing), Box::new(cmp)),
            });
        }

        // Without an explicit `limit`, `default_limit` must apply even if
        // `offset` alone was given — `Limit` (grammar: LIMIT required, OFFSET
        // optional) has no "offset-only" shape, so that case still needs an
        // explicit limit value.
        let limit_clause = match (limit, offset) {
            (None, None) => None,
            (Some(l), o) => Some(Limit { limit: l, offset: o }),
            (None, Some(o)) => Some(Limit { limit: self.default_limit as i64, offset: Some(o) }),
        };

        let sel = Select {
            items: vec![SelectItem::Star],
            from: TableRef { name: table.to_string(), alias: None },
            joins: Vec::new(),
            where_clause,
            order_by: Vec::new(),
            limit: limit_clause,
        };

        let ExecOutcome::Select(result) = self.exec_select(domain, sel, &params, auth).await? else {
            unreachable!("a Select statement always yields ExecOutcome::Select")
        };
        self.metrics.record_engine_read(EngineKind::Rel, start.elapsed().as_micros() as u64);

        let expanded = if expand.is_empty() {
            None
        } else {
            let resolved = self.resolve_expand(domain, &result, expand).await?;
            (!resolved.is_empty()).then_some(resolved)
        };

        let applied_offset = offset.unwrap_or(0).max(0) as u64;
        let applied_limit = match limit {
            Some(l) => (l.max(0) as u64).min(self.max_limit as u64),
            None => (self.default_limit as u64).min(self.max_limit as u64),
        };
        Ok((result, expanded, applied_limit, applied_offset))
    }

    /// PK-point SELECT + expand: `None` when no row matches
    /// (handler maps that to 404); the SELECT itself never errors on a
    /// missing key, it just returns zero rows.
    pub(crate) async fn get_row(
        &self,
        domain: &str,
        table: &str,
        pk_raw: &str,
        expand: &[String],
        auth: LinkAuth,
    ) -> Result<Option<(SelectResult, Option<ExpandedBlock>)>, RelStoreError> {
        let start = std::time::Instant::now();
        let schema = self.browse_table(domain, table)?;
        let pk_col = schema.columns.iter().find(|c| c.primary_key).expect("table has a PK");
        let pk_value = parse_raw_value(pk_col.col_type, pk_raw)?;

        let sel = Select {
            items: vec![SelectItem::Star],
            from: TableRef { name: table.to_string(), alias: None },
            joins: Vec::new(),
            where_clause: Some(Expr::Compare {
                lhs: Operand::Column(ColumnRef { qualifier: None, name: pk_col.name.clone() }),
                op: CompareOp::Eq,
                rhs: Operand::Param(0),
            }),
            order_by: Vec::new(),
            limit: None,
        };

        let ExecOutcome::Select(result) = self.exec_select(domain, sel, &[pk_value], auth).await? else {
            unreachable!("a Select statement always yields ExecOutcome::Select")
        };
        self.metrics.record_engine_read(EngineKind::Rel, start.elapsed().as_micros() as u64);
        if result.rows.is_empty() {
            return Ok(None);
        }

        let expanded = if expand.is_empty() {
            None
        } else {
            let resolved = self.resolve_expand(domain, &result, expand).await?;
            (!resolved.is_empty()).then_some(resolved)
        };
        Ok(Some((result, expanded)))
    }

    /// Row count for `table`: the residual-free branch
    /// of `exec_count` (`select.rs`) — no WHERE clause, so the planner always
    /// picks `AccessPath::FullScan` with no residual, making this a pure key
    /// count with no row decode. A view resolves via `browse_table` like the
    /// other Browse reads, so it 404s here instead of the write path's 400.
    pub(crate) async fn count_rows(
        &self,
        domain: &str,
        table: &str,
        auth: LinkAuth,
    ) -> Result<u64, RelStoreError> {
        let schema = self.browse_table(domain, table)?;
        let dom = self.domains.require_active(domain)?;
        let mask = self.compute_link_mask(domain, &[&schema], auth).await?;
        let plan = plan::plan_access(&schema, &None, &[], &[], &[], mask)?;
        // Registered before the key scan (`exec_count` pattern): a
        // point-in-time count, not a live key count.
        let snapshot_guard = self.engine.snapshot().await;
        let snap = snapshot_guard.snapshot().clone();
        let (row_keys, _scanned) = resolve_candidate_keys(
            &self.engine,
            &schema,
            &dom.system_prefix,
            &plan.access,
            &snap,
            None,
        )
        .await?;
        Ok(row_keys.len() as u64)
    }
}

/// Parses a raw HTTP string (a `?col=` filter value, or a path PK) into the
/// JSON shape [`super::dml::coerce_json`] expects for `col_type` — query
/// strings and path segments are always textual, so INTEGER/REAL/BOOLEAN need
/// an upfront shape fix-up (a bare numeric/bool string isn't valid JSON
/// number/bool syntax by itself once quoted). TEXT/KVREF/JSONREF pass through
/// raw; TIMESTAMP tries millis first, then falls back to a string so
/// `coerce_json`'s ISO-8601 parser can take over — same rule set as
/// `/sql`'s `params` binding, just fed from a string instead of a JSON body.
/// REAL rejects NaN and the infinities, which JSON cannot carry.
pub(super) fn parse_raw_value(col_type: ColumnType, raw: &str) -> Result<Value, RelStoreError> {
    let mismatch = || RelStoreError::TypeMismatch {
        context: "REST path/query value".to_string(),
        expected: format!("{col_type:?}"),
        actual: raw.to_string(),
    };
    Ok(match col_type.physical_type() {
        ColumnType::Integer => Value::from(raw.parse::<i64>().map_err(|_| mismatch())?),
        ColumnType::Real => Value::from(raw.parse::<f64>().ok().filter(|f| f.is_finite()).ok_or_else(mismatch)?),
        ColumnType::Boolean => match raw {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => return Err(mismatch()),
        },
        ColumnType::Text => Value::String(raw.to_string()),
        ColumnType::Timestamp => match raw.parse::<i64>() {
            Ok(millis) => Value::from(millis),
            Err(_) => Value::String(raw.to_string()),
        },
        ColumnType::KvRef | ColumnType::JsonRef => unreachable!("physical_type collapses to Text"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelStoreConfig;
    use crate::engines::rel::{ColumnInput, ScalarValue, TableInput};
    use crate::metrics::{MetricsConfig, MetricsStore};
    use serde_json::json;
    use std::sync::Arc;

    async fn make_engine() -> (Arc<RelEngine>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let config = RelStoreConfig {
            wal_path: dir.path().join("rel.wal").to_string_lossy().into_owned(),
            vlog_path: dir.path().join("rel.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.path().join("rel_sstables").to_string_lossy().into_owned(),
            ..RelStoreConfig::default()
        };
        let metrics = MetricsStore::new(MetricsConfig::default());
        let cross_engine = crate::engines::rel::CrossEngineResolver::disabled(Arc::clone(&metrics));
        let engine = RelEngine::bootstrap(&config, metrics, cross_engine).await.unwrap();
        (engine, dir)
    }

    fn mk_body(v: Value) -> serde_json::Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    async fn make_orders_with_rows(rel: &RelEngine) {
        let mut id_col = ColumnInput::new("id", ColumnType::Integer);
        id_col.primary_key = true;
        let amount_col = ColumnInput::new("amount", ColumnType::Integer);
        rel.create_table("default", TableInput { name: "orders".to_string(), columns: vec![id_col, amount_col] })
            .await
            .unwrap();
        rel.insert_row("default", "orders", &mk_body(json!({"id": 1, "amount": 50})), LinkAuth::full()).await.unwrap();
        rel.insert_row("default", "orders", &mk_body(json!({"id": 2, "amount": 99})), LinkAuth::full()).await.unwrap();
    }

    // A mixed-case `?col=` filter name must resolve against the
    // (always-lowercase) catalog column, same as the equivalent /sql WHERE.
    // Pre-fix: "Amount" != "amount" -> InvalidSchema("unknown filter column").
    #[test]
    fn test_browse_rows_filter_normalizes_mixed_case_column() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            make_orders_with_rows(&rel).await;

            let mut filters = HashMap::new();
            filters.insert("Amount".to_string(), "50".to_string());
            let (result, _, _, _) =
                rel.browse_rows("default", "orders", &filters, &[], None, None, LinkAuth::full()).await.unwrap();

            assert_eq!(result.rows.len(), 1, "exactly the row with amount=50 must match");
            let idx = result.columns.iter().position(|(n, _)| n.as_str() == "id").unwrap();
            assert_eq!(result.rows[0][idx], ScalarValue::Integer(1));
        })
    }

    /// The `id` of every row `browse_rows` returns for `?column=raw`.
    async fn filtered_ids(rel: &RelEngine, table: &str, column: &str, raw: &str) -> Result<Vec<ScalarValue>, RelStoreError> {
        let filters = HashMap::from([(column.to_string(), raw.to_string())]);
        let (result, ..) = rel.browse_rows("default", table, &filters, &[], None, None, LinkAuth::full()).await?;
        let id = result.columns.iter().position(|(n, _)| n == "id").unwrap();
        Ok(result.rows.iter().map(|row| row[id].clone()).collect())
    }

    #[test]
    fn browse_value_engine_rejects_non_finite_real_filters() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE p (id INTEGER PRIMARY KEY, price REAL)", &[]).await.unwrap();
            rel.execute("default", "INSERT INTO p VALUES (1, 1.5), (2, 1e308)", &[]).await.unwrap();

            for raw in ["NaN", "nan", "inf", "-inf", "+inf", "infinity", "-Infinity", "1e999", "-1e999"] {
                let e = filtered_ids(&rel, "p", "price", raw).await.expect_err(raw);
                assert_eq!(e.to_string(), format!("type mismatch in REST path/query value: expected Real, got {raw}"));
            }
            assert_eq!(filtered_ids(&rel, "p", "price", "1.5").await.unwrap(), [ScalarValue::Integer(1)]);
            assert_eq!(filtered_ids(&rel, "p", "price", "1e308").await.unwrap(), [ScalarValue::Integer(2)]);
        })
    }

    #[test]
    fn browse_value_engine_rejects_invalid_calendar_date_filters() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE e (id INTEGER PRIMARY KEY, ts TIMESTAMP)", &[]).await.unwrap();
            let insert = "INSERT INTO e VALUES (1, '2026-03-03T00:00:00Z'), (2, '2024-02-29T00:00:00Z')";
            rel.execute("default", insert, &[]).await.unwrap();

            match filtered_ids(&rel, "e", "ts", "2026-02-31T00:00:00Z").await {
                Err(RelStoreError::TypeMismatch { expected, .. }) => assert_eq!(expected, "UTC ISO-8601 or millis"),
                other => panic!("{other:?}"),
            }
            let leap = filtered_ids(&rel, "e", "ts", "2024-02-29T00:00:00Z").await.unwrap();
            assert_eq!(leap, [ScalarValue::Integer(2)]);
            let millis = filtered_ids(&rel, "e", "ts", "1772496000000").await.unwrap();
            assert_eq!(millis, [ScalarValue::Integer(1)]);
        })
    }
}
