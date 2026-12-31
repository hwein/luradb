//! Views: `CREATE`/`DROP VIEW` execution, the AST-inlining
//! pre-stage for `FROM`/`JOIN` view references, and the DDL dependency check.
//!
//! No new executor operator: a SELECT touching a view is rewritten into a
//! flat statement over base tables only (`inline`/`expand`), then handed
//! unchanged to the existing SELECT/JOIN planner/executor. `CREATE VIEW`
//! validates by building (and discarding) that same flat plan — reusing the
//! SELECT/JOIN binder (`select::bind_projection`, `dml::bind_predicate`,
//! `join::{check_unique_aliases, resolve_join_on, bind_flat_predicate,
//! bind_join_projection}`, `RelEngine::build_join_probe`) rather than
//! duplicating it. The DDL dependency check reuses the same binder
//! again, but against catalog maps (before and after the change) instead of
//! the live catalog, and deliberately skips the join index requirement (an
//! execution-time concern) and stops needing `RelEngine` entirely.

use super::ast::{
    ColumnRef, CreateView, DropView, Expr, Join, Operand, OrderItem, Select, SelectItem, Statement,
    TableRef,
};
use super::catalog::{CatalogEntry, RelCatalog, ViewSchema};
use super::ddl::DdlOutcome;
use super::dml;
use super::domain::RelDomainRegistry;
use super::error::RelStoreError;
use super::join::{self, BindingInfo};
use super::lexer;
use super::parser;
use super::select::{self, ProjectedColumn};
use super::RelEngine;
use crate::engines::lsm::reader::Snapshot;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

/// View-over-view depth limit: `depth(view) = 1 + max(depth of the
/// referenced views)`, a view referencing only tables has depth 1. A plain
/// constant, not a config knob — and,
/// since an already-stored view's own depth is guaranteed valid by
/// construction (no cycles, no forward references), it doubles as
/// the defensive recursion cap against manual catalog corruption.
const MAX_VIEW_DEPTH: usize = 3;

/// Executes `CREATE VIEW`: validates the subset, then binds
/// and stores the *raw* SELECT text atomically under the catalog's
/// `ddl_lock` (via `create_view_checked`'s `validate` closure) — so no
/// concurrent DDL can invalidate the view between validation and storage.
pub(super) async fn execute_create_view(
    engine: &RelEngine,
    domain: &str,
    cv: CreateView,
    sql: &str,
) -> Result<DdlOutcome, RelStoreError> {
    engine.domains.require_active(domain)?;
    validate_view_subset(&cv.select)?;
    let raw_sql = extract_view_sql(sql, cv.select_offset);
    let snapshot_guard = engine.engine().snapshot().await;

    let view = engine
        .catalog
        .create_view_checked(&engine.domains, domain, &cv.name, &raw_sql, |current| {
            let lookup = map_lookup(current);
            let (flat, _substitutions) = inline(&lookup, &cv.select, 1)?;
            validate_flat_select_full(engine, domain, &flat, snapshot_guard.snapshot())
        })
        .await?;
    engine.metrics.record_rel_ddl_view_op("create_view");
    Ok(DdlOutcome::ViewCreated(view))
}

/// Executes `DROP VIEW`: the dependency check and the delete run
/// atomically under the same `ddl_lock` acquisition (`drop_object_checked`).
pub(super) async fn execute_drop_view(
    engine: &RelEngine,
    domain: &str,
    dv: DropView,
) -> Result<DdlOutcome, RelStoreError> {
    engine
        .catalog
        .drop_object_checked(&engine.domains, domain, &dv.name, |removed, m| match removed {
            // Blocked only by views that bind now and would not without this one.
            CatalogEntry::View(_) => {
                let current = current_objects(&engine.catalog, &engine.domains, domain)?;
                check_view_dependents(&current, m, &dv.name, domain)
            }
            // A concurrent re-CREATE turned the name into a table before the
            // lock: from DROP VIEW's point of view there is no view by that
            // name — checked atomically here so the race cannot drop the table.
            CatalogEntry::Table(_) => Err(RelStoreError::ObjectNotFound {
                domain: domain.to_string(),
                name: dv.name.clone(),
            }),
        })
        .await?;
    engine.metrics.record_rel_ddl_view_op("drop_view");
    Ok(DdlOutcome::ViewDropped { name: dv.name })
}

/// Rejects the disallowed view-body shapes: `?`
/// parameters, `ORDER BY`, `LIMIT`/`OFFSET`, a bare `COUNT(*)` projection, and
/// duplicate *explicit* output names. `*`-driven duplicates can only be
/// detected once the projection is actually resolved against the catalog —
/// that half of the check lives in `check_no_duplicate_names`, run as part
/// of the deep bind.
fn validate_view_subset(sel: &Select) -> Result<(), RelStoreError> {
    if !sel.order_by.is_empty() {
        return Err(RelStoreError::InvalidSchema(
            "a view body must not contain ORDER BY — apply it to the outer query instead".to_string(),
        ));
    }
    if sel.limit.is_some() {
        return Err(RelStoreError::InvalidSchema(
            "a view body must not contain LIMIT/OFFSET — apply it to the outer query instead".to_string(),
        ));
    }
    if matches!(sel.items.as_slice(), [SelectItem::CountStar]) {
        return Err(RelStoreError::InvalidSchema(
            "a view body must not be COUNT(*) — a view yields rows, not a scalar".to_string(),
        ));
    }
    if sel.where_clause.as_ref().is_some_and(expr_has_param) {
        return Err(RelStoreError::InvalidSchema(
            "a view body must not contain '?' parameters — a view is parameterless".to_string(),
        ));
    }
    let mut seen = HashSet::new();
    for item in &sel.items {
        if let SelectItem::Column { col, alias } = item {
            let out = alias.clone().unwrap_or_else(|| col.name.clone());
            if !seen.insert(out.clone()) {
                return Err(RelStoreError::InvalidSchema(format!(
                    "duplicate output column name '{out}' in view definition"
                )));
            }
        }
    }
    Ok(())
}

fn expr_has_param(expr: &Expr) -> bool {
    match expr {
        Expr::Compare { lhs, rhs, .. } => operand_has_param(lhs) || operand_has_param(rhs),
        Expr::And(a, b) | Expr::Or(a, b) => expr_has_param(a) || expr_has_param(b),
        Expr::Not(e) | Expr::Paren(e) => expr_has_param(e),
        // Grammar: `IN`'s list is literals only, `LIKE`'s pattern is a bare
        // string, `IS [NOT] NULL` has no RHS at all — `?` cannot occur here.
        Expr::In { .. } | Expr::Like { .. } | Expr::IsNull { .. } => false,
    }
}

fn operand_has_param(op: &Operand) -> bool {
    matches!(op, Operand::Param(_))
}

/// Slices the raw, unparsed view SELECT text out of the original SQL string
/// (the stored `sql` must be byte-identical to what the client
/// submitted, not a re-serialized AST): from `offset` (the first token past
/// `AS`, set by the parser) to end of statement, trimming trailing
/// whitespace and the one optional statement-terminating `;`.
fn extract_view_sql(sql: &str, offset: usize) -> String {
    let body = sql.get(offset..).unwrap_or("").trim_end();
    match body.strip_suffix(';') {
        Some(rest) => rest.trim_end().to_string(),
        None => body.to_string(),
    }
}

type Lookup<'a> = dyn Fn(&str) -> Result<CatalogEntry, RelStoreError> + 'a;

/// Looks up against the live catalog (SELECT-time inlining, CREATE VIEW's
/// deep bind).
fn live_lookup<'a>(engine: &'a RelEngine, domain: &'a str) -> impl Fn(&str) -> Result<CatalogEntry, RelStoreError> + 'a {
    move |name| engine.catalog.get(&engine.domains, domain, name)
}

/// Looks up against a per-domain map, current or prospective (the DDL
/// dependency check) — same error shape as `RelCatalog::get`, so
/// downstream `ObjectNotFound` → `TableNotFound` mapping works unchanged.
fn map_lookup(map: &HashMap<String, CatalogEntry>) -> impl Fn(&str) -> Result<CatalogEntry, RelStoreError> + '_ {
    move |name| {
        map.get(name).cloned().ok_or_else(|| RelStoreError::ObjectNotFound {
            domain: String::new(),
            name: name.to_string(),
        })
    }
}

/// `ObjectNotFound` → `TableNotFound`, matching the convention used
/// everywhere else a `FROM`/`JOIN` target is resolved (select.rs/join.rs/dml.rs).
fn require_entry(lookup: &Lookup, name: &str) -> Result<CatalogEntry, RelStoreError> {
    match lookup(name) {
        Err(RelStoreError::ObjectNotFound { domain, name }) => Err(RelStoreError::TableNotFound { domain, name }),
        other => other,
    }
}

/// Re-parses a stored view body (on every use; a cache would be an
/// optional optimization). A restore stores the text unchecked, so the rules
/// of `CREATE VIEW` apply here too. `usize::MAX`: a stored text is not bound
/// by `max_statement_len`.
fn parse_view_sql(view: &ViewSchema) -> Result<Select, RelStoreError> {
    let tokens = lexer::tokenize(&view.sql, usize::MAX)?;
    match parser::parse(&tokens)? {
        Statement::Select(sel) if validate_view_subset(&sel).is_ok() => Ok(sel),
        _ => Err(RelStoreError::InvalidSchema(format!(
            "stored definition of view '{}' is not a valid view body; drop the view and create it again",
            view.name
        ))),
    }
}

/// Per-source output-name map: `output name -> the flat, fully-qualified
/// ColumnRef it resolves to`. A plain table source gets the
/// identity map (every catalog column, qualified by the source's own kept
/// alias); a view source maps each of its *projected* output names onto the
/// underlying (already recursively flattened and freshly re-aliased) base column.
struct SourceMap(Vec<(String, ColumnRef)>);

impl SourceMap {
    fn resolve(&self, name: &str) -> Option<ColumnRef> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, c)| c.clone())
    }
}

fn identity_source_map(schema: &super::catalog::TableSchema, alias: &str) -> SourceMap {
    SourceMap(
        schema
            .columns
            .iter()
            .map(|c| (c.name.clone(), ColumnRef { qualifier: Some(alias.to_string()), name: c.name.clone() }))
            .collect(),
    )
}

/// A flattened select's own projection is always fully resolved to explicit
/// `Column` items by `rewrite_projection` (never `Star`/`CountStar`)
/// — this turns that resolved list back into a `SourceMap` for the
/// *next* level up, once this select is itself substituted as a view.
fn view_projection_map(items: &[SelectItem]) -> SourceMap {
    SourceMap(
        items
            .iter()
            .map(|item| match item {
                SelectItem::Column { col, alias } => (alias.clone().unwrap_or_else(|| col.name.clone()), col.clone()),
                SelectItem::Star | SelectItem::CountStar => {
                    unreachable!("a flattened select's projection is always resolved to explicit columns")
                }
            })
            .collect(),
    )
}

/// Threaded through one whole top-level `inline` call (all recursion levels):
/// the counter of internal aliases, which no table name or alias of a query
/// can equal, and the running view-substitution counter.
struct InlineCtx<'a> {
    lookup: &'a Lookup<'a>,
    next_fresh: u32,
    substitutions: u32,
}

impl InlineCtx<'_> {
    /// A new internal alias. `#` is valid in neither an identifier of a query
    /// nor a catalog name.
    fn fresh_alias(&mut self) -> String {
        let alias = format!("#v{}", self.next_fresh);
        self.next_fresh += 1;
        alias
    }
}

/// SELECT-time entry point, called from `select::exec_select`
/// before the SELECT/JOIN planner ever sees the statement. A select touching
/// no view returns `sel` unchanged at no cost.
pub(super) fn inline_views(engine: &RelEngine, domain: &str, sel: Select) -> Result<Select, RelStoreError> {
    let lookup = live_lookup(engine, domain);
    let (flat, substitutions) = inline(&lookup, &sel, 0)?;
    if substitutions > 0 {
        engine.metrics.record_rel_view_inlinings(substitutions as u64);
    }
    Ok(flat)
}

/// Whether any `FROM`/`JOIN` target of `sel` resolves to a view. Lenient on
/// lookup errors (treats them as "not a view") — a genuinely missing table
/// is correctly reported later, by the normal (non-inlining) execution path,
/// without this pre-check having to replicate that error handling itself.
fn touches_any_view(lookup: &Lookup, sel: &Select) -> bool {
    let is_view = |name: &str| matches!(lookup(name), Ok(CatalogEntry::View(_)));
    is_view(&sel.from.name) || sel.joins.iter().any(|j| is_view(&j.table.name))
}

/// Recursively expands every view reference in `sel`'s `FROM`/`JOIN` chain.
/// `depth` is `sel`'s own assumed view-nesting depth, were it
/// registered as a view right now (1 for CREATE VIEW's own body, 0 for an
/// ad-hoc query) — `MAX_VIEW_DEPTH` is enforced against it before recursing
/// into any further view.
pub(super) fn inline(lookup: &Lookup, sel: &Select, depth: usize) -> Result<(Select, u32), RelStoreError> {
    if !touches_any_view(lookup, sel) {
        return Ok((sel.clone(), 0));
    }
    let mut ctx = InlineCtx { lookup, next_fresh: 0, substitutions: 0 };
    let flat = expand(&mut ctx, sel, depth)?;
    Ok((flat, ctx.substitutions))
}

fn expand(ctx: &mut InlineCtx, sel: &Select, depth: usize) -> Result<Select, RelStoreError> {
    let from_outer_alias = sel.from.alias.clone().unwrap_or_else(|| sel.from.name.clone());
    let from_entry = require_entry(ctx.lookup, &sel.from.name)?;

    let (flat_from, mut flat_joins, from_where, from_map) = match from_entry {
        CatalogEntry::Table(t) => {
            let map = identity_source_map(&t, &from_outer_alias);
            let flat_from = TableRef { name: t.name.clone(), alias: Some(from_outer_alias.clone()) };
            (flat_from, Vec::new(), None, map)
        }
        CatalogEntry::View(v) => {
            let child_depth = depth + 1;
            if child_depth > MAX_VIEW_DEPTH {
                return Err(view_depth_exceeded());
            }
            let inner_sel = parse_view_sql(&v)?;
            let inner_flat = expand(ctx, &inner_sel, child_depth)?;
            ctx.substitutions += 1;
            let (renamed_from, renamed_joins, rename) = realias(ctx, &inner_flat);
            let renamed_where = inner_flat.where_clause.as_ref().map(|w| rewrite_expr(w, &rename));
            let renamed_items = rewrite_items_via_rename(&inner_flat.items, &rename);
            (renamed_from, renamed_joins, renamed_where, view_projection_map(&renamed_items))
        }
    };

    let mut sources: Vec<(String, SourceMap)> = vec![(from_outer_alias, from_map)];

    for j in &sel.joins {
        let outer_alias = j.table.alias.clone().unwrap_or_else(|| j.table.name.clone());
        let entry = require_entry(ctx.lookup, &j.table.name)?;
        match entry {
            CatalogEntry::Table(t) => {
                let map = identity_source_map(&t, &outer_alias);
                let (left, right) = rewrite_on_against_new_source(&j.left, &j.right, &sources, &map, &outer_alias)?;
                flat_joins.push(Join {
                    table: TableRef { name: t.name.clone(), alias: Some(outer_alias.clone()) },
                    left,
                    right,
                });
                sources.push((outer_alias, map));
            }
            CatalogEntry::View(v) => {
                let child_depth = depth + 1;
                if child_depth > MAX_VIEW_DEPTH {
                    return Err(view_depth_exceeded());
                }
                let inner_sel = parse_view_sql(&v)?;
                let inner_flat = expand(ctx, &inner_sel, child_depth)?;
                if inner_flat.where_clause.is_some() {
                    return Err(RelStoreError::InvalidSchema(format!(
                        "view '{}' has a WHERE clause and cannot be used in JOIN position; use it in FROM position instead",
                        j.table.name
                    )));
                }
                ctx.substitutions += 1;
                let (renamed_from, renamed_joins, rename) = realias(ctx, &inner_flat);
                let renamed_items = rewrite_items_via_rename(&inner_flat.items, &rename);
                let map = view_projection_map(&renamed_items);

                let (left, right) = rewrite_on_against_new_source(&j.left, &j.right, &sources, &map, &outer_alias)?;
                flat_joins.push(Join { table: renamed_from, left, right });
                flat_joins.extend(renamed_joins);
                sources.push((outer_alias, map));
            }
        }
    }

    let outer_where = sel.where_clause.as_ref().map(|w| rewrite_where(w, &sources)).transpose()?;
    let where_clause = and_opt(from_where, outer_where);
    let items = rewrite_projection(&sel.items, &sources)?;
    let order_by = rewrite_order_by(&sel.order_by, &sources)?;

    Ok(Select { items, from: flat_from, joins: flat_joins, where_clause, order_by, limit: sel.limit.clone() })
}

fn view_depth_exceeded() -> RelStoreError {
    RelStoreError::LimitExceeded { which: "view_depth".to_string(), max: MAX_VIEW_DEPTH }
}

/// Alias hygiene: renames *all* of an already-fully-flattened
/// view body's own `FROM`/`JOIN` aliases to fresh internal names —
/// unconditionally, regardless of whether they were already internal (from a
/// deeper substitution) or literal table names (a view with no further
/// nested views). Internal aliases can equal no table name and no alias of a
/// query. Returns the renamed `(from, joins)` plus the
/// old-alias → new-alias map used to rewrite this view's own WHERE/projection.
fn realias(ctx: &mut InlineCtx, inner: &Select) -> (TableRef, Vec<Join>, HashMap<String, String>) {
    let mut rename: HashMap<String, String> = HashMap::new();
    let from_old = inner.from.alias.clone().unwrap_or_else(|| inner.from.name.clone());
    let from_new = ctx.fresh_alias();
    rename.insert(from_old, from_new.clone());
    let new_from = TableRef { name: inner.from.name.clone(), alias: Some(from_new) };

    let mut new_joins = Vec::with_capacity(inner.joins.len());
    for j in &inner.joins {
        let old = j.table.alias.clone().unwrap_or_else(|| j.table.name.clone());
        let new = ctx.fresh_alias();
        // ON operands may reference the join's own (about-to-be-renamed)
        // table, so `old` must already be in `rename` before rewriting them.
        rename.insert(old, new.clone());
        new_joins.push(Join {
            table: TableRef { name: j.table.name.clone(), alias: Some(new) },
            left: rename_colref(&j.left, &rename),
            right: rename_colref(&j.right, &rename),
        });
    }
    (new_from, new_joins, rename)
}

fn rename_colref(cref: &ColumnRef, rename: &HashMap<String, String>) -> ColumnRef {
    match &cref.qualifier {
        // `expand`'s own output always fully qualifies ON/WHERE/projection
        // column refs (every ref is produced via a `SourceMap` lookup, which
        // always attaches a qualifier) — the `None` arm is an unreached
        // defensive fallback, not a real case.
        Some(q) => ColumnRef { qualifier: Some(rename.get(q).cloned().unwrap_or_else(|| q.clone())), name: cref.name.clone() },
        None => cref.clone(),
    }
}

/// Rewrites a fully-flattened inner select's own WHERE by remapping its
/// column refs' qualifiers through `rename` — every ref is
/// already fully qualified (an `expand()` output invariant), so only the
/// qualifier string changes, never the resolution itself.
fn rewrite_expr(expr: &Expr, rename: &HashMap<String, String>) -> Expr {
    match expr {
        Expr::Compare { lhs, op, rhs } => {
            Expr::Compare { lhs: rewrite_operand_via_rename(lhs, rename), op: *op, rhs: rewrite_operand_via_rename(rhs, rename) }
        }
        Expr::In { col, negated, list } => Expr::In { col: rename_colref(col, rename), negated: *negated, list: list.clone() },
        Expr::Like { col, negated, pattern } => {
            Expr::Like { col: rename_colref(col, rename), negated: *negated, pattern: pattern.clone() }
        }
        Expr::IsNull { col, negated } => Expr::IsNull { col: rename_colref(col, rename), negated: *negated },
        Expr::And(a, b) => Expr::And(Box::new(rewrite_expr(a, rename)), Box::new(rewrite_expr(b, rename))),
        Expr::Or(a, b) => Expr::Or(Box::new(rewrite_expr(a, rename)), Box::new(rewrite_expr(b, rename))),
        Expr::Not(e) => Expr::Not(Box::new(rewrite_expr(e, rename))),
        Expr::Paren(e) => Expr::Paren(Box::new(rewrite_expr(e, rename))),
    }
}

fn rewrite_operand_via_rename(op: &Operand, rename: &HashMap<String, String>) -> Operand {
    match op {
        Operand::Column(c) => Operand::Column(rename_colref(c, rename)),
        other => other.clone(),
    }
}

fn rewrite_items_via_rename(items: &[SelectItem], rename: &HashMap<String, String>) -> Vec<SelectItem> {
    items
        .iter()
        .map(|item| match item {
            SelectItem::Column { col, alias } => SelectItem::Column { col: rename_colref(col, rename), alias: alias.clone() },
            other => other.clone(),
        })
        .collect()
}

/// Resolves one ON operand of the join stage currently substituting `new_map`
/// (the source not yet appended to `known`): if it qualifies into (or, when
/// unqualified, uniquely matches) the new source, resolve through its own
/// map; otherwise it must resolve against an already-known source
/// (mirroring join.rs at the pre-flattening level).
fn rewrite_on_against_new_source(
    left: &ColumnRef,
    right: &ColumnRef,
    known: &[(String, SourceMap)],
    new_map: &SourceMap,
    new_alias: &str,
) -> Result<(ColumnRef, ColumnRef), RelStoreError> {
    Ok((
        resolve_on_operand(left, known, new_map, new_alias)?,
        resolve_on_operand(right, known, new_map, new_alias)?,
    ))
}

fn resolve_on_operand(
    cref: &ColumnRef,
    known: &[(String, SourceMap)],
    new_map: &SourceMap,
    new_alias: &str,
) -> Result<ColumnRef, RelStoreError> {
    let matches_new = cref.qualifier.as_deref() == Some(new_alias)
        || (cref.qualifier.is_none() && new_map.resolve(&cref.name).is_some());
    if matches_new {
        new_map.resolve(&cref.name).ok_or_else(|| RelStoreError::ColumnNotFound {
            table: new_alias.to_string(),
            name: cref.name.clone(),
        })
    } else {
        resolve_via_sources(cref, known)
    }
}

/// Qualified/unqualified/ambiguous resolution against the declared outer
/// sources (mirroring join.rs at the pre-flattening level): each source
/// contributes its *output* name list (a view's projection, or a table's
/// catalog columns) rather than a `TableSchema` directly.
fn resolve_via_sources(cref: &ColumnRef, sources: &[(String, SourceMap)]) -> Result<ColumnRef, RelStoreError> {
    if let Some(q) = &cref.qualifier {
        let Some((_, map)) = sources.iter().find(|(alias, _)| alias == q) else {
            return Err(RelStoreError::InvalidSchema(format!("unknown alias/table name '{q}'")));
        };
        return map
            .resolve(&cref.name)
            .ok_or_else(|| RelStoreError::ColumnNotFound { table: q.clone(), name: cref.name.clone() });
    }
    let mut hit = None;
    for (_, map) in sources {
        if let Some(target) = map.resolve(&cref.name) {
            if hit.is_some() {
                return Err(RelStoreError::AmbiguousColumn { name: cref.name.clone() });
            }
            hit = Some(target);
        }
    }
    hit.ok_or_else(|| RelStoreError::ColumnNotFound { table: "<view>".to_string(), name: cref.name.clone() })
}

fn rewrite_where(expr: &Expr, sources: &[(String, SourceMap)]) -> Result<Expr, RelStoreError> {
    Ok(match expr {
        Expr::Compare { lhs, op, rhs } => Expr::Compare {
            lhs: rewrite_operand(lhs, sources)?,
            op: *op,
            rhs: rewrite_operand(rhs, sources)?,
        },
        Expr::In { col, negated, list } => {
            Expr::In { col: resolve_via_sources(col, sources)?, negated: *negated, list: list.clone() }
        }
        Expr::Like { col, negated, pattern } => {
            Expr::Like { col: resolve_via_sources(col, sources)?, negated: *negated, pattern: pattern.clone() }
        }
        Expr::IsNull { col, negated } => Expr::IsNull { col: resolve_via_sources(col, sources)?, negated: *negated },
        Expr::And(a, b) => Expr::And(Box::new(rewrite_where(a, sources)?), Box::new(rewrite_where(b, sources)?)),
        Expr::Or(a, b) => Expr::Or(Box::new(rewrite_where(a, sources)?), Box::new(rewrite_where(b, sources)?)),
        Expr::Not(e) => Expr::Not(Box::new(rewrite_where(e, sources)?)),
        Expr::Paren(e) => Expr::Paren(Box::new(rewrite_where(e, sources)?)),
    })
}

fn rewrite_operand(op: &Operand, sources: &[(String, SourceMap)]) -> Result<Operand, RelStoreError> {
    Ok(match op {
        Operand::Column(c) => Operand::Column(resolve_via_sources(c, sources)?),
        other => other.clone(),
    })
}

/// Projection rewriting: `*` expands per source in
/// declaration order (a view source → its own projection, a table source →
/// its catalog columns); an explicit item is resolved via
/// `resolve_via_sources` — the output name is *always* pinned to an explicit
/// alias (the original `AS`, or else the reference's own bare name) so
/// rewriting the underlying qualifier never silently changes the wire name a
/// view exposes.
fn rewrite_projection(items: &[SelectItem], sources: &[(String, SourceMap)]) -> Result<Vec<SelectItem>, RelStoreError> {
    if let [SelectItem::CountStar] = items {
        return Ok(vec![SelectItem::CountStar]);
    }
    if let [SelectItem::Star] = items {
        let mut out = Vec::new();
        for (_, map) in sources {
            for (name, target) in &map.0 {
                out.push(SelectItem::Column { col: target.clone(), alias: Some(name.clone()) });
            }
        }
        return Ok(out);
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let SelectItem::Column { col, alias } = item else {
            unreachable!("grammar: Star/CountStar are only ever alone")
        };
        let target = resolve_via_sources(col, sources)?;
        let out_alias = Some(alias.clone().unwrap_or_else(|| col.name.clone()));
        out.push(SelectItem::Column { col: target, alias: out_alias });
    }
    Ok(out)
}

fn rewrite_order_by(items: &[OrderItem], sources: &[(String, SourceMap)]) -> Result<Vec<OrderItem>, RelStoreError> {
    items
        .iter()
        .map(|o| Ok(OrderItem { col: resolve_via_sources(&o.col, sources)?, desc: o.desc }))
        .collect()
}

fn and_opt(a: Option<Expr>, b: Option<Expr>) -> Option<Expr> {
    match (a, b) {
        (Some(a), Some(b)) => Some(Expr::And(Box::new(a), Box::new(b))),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Builds (and discards) the flat plan for an already-inlined `flat` select,
/// reusing the exact binder SELECT/JOIN execution would use
/// (building performs all checks) — including, for joins, the
/// index requirement and `max_join_depth`. No engine I/O: no
/// snapshot read ever happens, `build_join_probe`'s `JoinProbe` is built on
/// `snap` and immediately dropped.
fn validate_flat_select_full(
    engine: &RelEngine,
    domain: &str,
    flat: &Select,
    snap: &Snapshot,
) -> Result<(), RelStoreError> {
    join::check_join_depth(flat.joins.len(), 0, engine.max_join_depth)?;

    if flat.joins.is_empty() {
        let schema = require_table_schema(engine, domain, &flat.from.name)?;
        let quals = dml::accepted_quals(&schema, flat);
        let proj = select::bind_projection(&flat.items, &schema, &quals)?;
        check_no_duplicate_names(&proj)?;
        if let Some(w) = &flat.where_clause {
            dml::bind_predicate(w, &schema, &quals, &[])?;
        }
        return Ok(());
    }

    let bindings = flat_bindings(engine, domain, flat)?;
    join::check_unique_aliases(&bindings)?;
    let offsets = join::flat_offsets(&bindings);

    let prefix = engine.domains.require_active(domain)?.system_prefix;
    let fallback_budget = Arc::new(AtomicU64::new(0));
    // CREATE-time structural bind only (no execution) — masking is a
    // read-time concern, so the default (no-op) mask is correct here.
    let env = join::ProbeEnv {
        prefix: &prefix,
        snap,
        fallback_budget: &fallback_budget,
        mask: super::cross_engine::LinkMask::default(),
    };
    for (k, j) in flat.joins.iter().enumerate() {
        let known = &bindings[0..=k];
        let new_binding = &bindings[k + 1];
        engine.build_join_probe(j, known, new_binding, &env)?;
    }

    if let Some(w) = &flat.where_clause {
        join::bind_flat_predicate(w, &bindings, &offsets, &[])?;
    }
    let proj = join::bind_join_projection(&flat.items, &bindings, &offsets)?;
    check_no_duplicate_names(&proj)?;
    Ok(())
}

fn flat_bindings(engine: &RelEngine, domain: &str, flat: &Select) -> Result<Vec<BindingInfo>, RelStoreError> {
    let mut bindings = Vec::with_capacity(flat.joins.len() + 1);
    let base_schema = require_table_schema(engine, domain, &flat.from.name)?;
    let base_alias = flat.from.alias.clone().unwrap_or_else(|| base_schema.name.clone());
    bindings.push(BindingInfo { alias: base_alias, schema: Arc::new(base_schema) });
    for j in &flat.joins {
        let schema = require_table_schema(engine, domain, &j.table.name)?;
        let alias = j.table.alias.clone().unwrap_or_else(|| schema.name.clone());
        bindings.push(BindingInfo { alias, schema: Arc::new(schema) });
    }
    Ok(bindings)
}

fn require_table_schema(engine: &RelEngine, domain: &str, name: &str) -> Result<super::catalog::TableSchema, RelStoreError> {
    match engine.catalog.get(&engine.domains, domain, name) {
        Ok(CatalogEntry::Table(t)) => Ok(t),
        Ok(CatalogEntry::View(_)) => unreachable!("inline() must never leave a view in a flattened statement"),
        Err(RelStoreError::ObjectNotFound { domain, name }) => Err(RelStoreError::TableNotFound { domain, name }),
        Err(e) => Err(e),
    }
}

fn check_no_duplicate_names(proj: &[ProjectedColumn]) -> Result<(), RelStoreError> {
    let mut seen = HashSet::new();
    for p in proj {
        if !seen.insert(p.name.as_str()) {
            return Err(RelStoreError::InvalidSchema(format!(
                "duplicate output column name '{}' in view definition",
                p.name
            )));
        }
    }
    Ok(())
}

/// The domain's catalog as it is before a DDL statement. Called from inside a
/// `*_checked` closure, i.e. under the schema lock.
pub(super) fn current_objects(
    catalog: &RelCatalog,
    domains: &RelDomainRegistry,
    domain: &str,
) -> Result<HashMap<String, CatalogEntry>, RelStoreError> {
    Ok(catalog.list(domains, domain)?.into_iter().map(|entry| (entry.name().to_string(), entry)).collect())
}

/// The `check` guard `ddl.rs`'s DROP TABLE / DROP COLUMN / RENAME COLUMN /
/// RENAME TABLE arms and this module's own `DROP VIEW` pass to the catalog's
/// `*_checked` primitives. A view depends on `object` when it binds against
/// `current` but no longer against `prospective`; one that did not bind before
/// (invalid text, missing table) blocks nothing. Brute-force (KISS: up to
/// `max_tables_per_domain` small re-binds are cheap enough — no
/// reverse-dependency index).
pub(super) fn check_view_dependents(
    current: &HashMap<String, CatalogEntry>,
    prospective: &HashMap<String, CatalogEntry>,
    object: &str,
    domain: &str,
) -> Result<(), RelStoreError> {
    let mut dependents = Vec::new();
    for entry in prospective.values() {
        if let CatalogEntry::View(v) = entry {
            if rebind_structural(domain, prospective, v).is_err() && rebind_structural(domain, current, v).is_ok() {
                dependents.push(v.name.clone());
            }
        }
    }
    if dependents.is_empty() {
        return Ok(());
    }
    dependents.sort();
    Err(RelStoreError::ViewDependencyConflict { object: object.to_string(), views: dependents })
}

fn rebind_structural(domain: &str, map: &HashMap<String, CatalogEntry>, view: &ViewSchema) -> Result<(), RelStoreError> {
    let sel = parse_view_sql(view)?;
    let lookup = map_lookup(map);
    let (flat, _substitutions) = inline(&lookup, &sel, 1)?;
    validate_flat_select_structural(domain, map, &flat)
}

/// Structural-only counterpart of `validate_flat_select_full`: name/type
/// resolution (columns, ON operands) with no engine access — deliberately
/// skips the join index requirement and `max_join_depth` (those are
/// execution-time concerns; a dropped index alone must not block an
/// unrelated `DROP COLUMN`).
fn validate_flat_select_structural(
    domain: &str,
    prospective: &HashMap<String, CatalogEntry>,
    flat: &Select,
) -> Result<(), RelStoreError> {
    if flat.joins.is_empty() {
        let schema = require_table_schema_from_map(domain, prospective, &flat.from.name)?;
        let quals = dml::accepted_quals(&schema, flat);
        select::bind_projection(&flat.items, &schema, &quals)?;
        if let Some(w) = &flat.where_clause {
            dml::bind_predicate(w, &schema, &quals, &[])?;
        }
        return Ok(());
    }

    let mut bindings = Vec::with_capacity(flat.joins.len() + 1);
    let base_schema = require_table_schema_from_map(domain, prospective, &flat.from.name)?;
    let base_alias = flat.from.alias.clone().unwrap_or_else(|| base_schema.name.clone());
    bindings.push(BindingInfo { alias: base_alias, schema: Arc::new(base_schema) });
    for j in &flat.joins {
        let schema = require_table_schema_from_map(domain, prospective, &j.table.name)?;
        let alias = j.table.alias.clone().unwrap_or_else(|| schema.name.clone());
        bindings.push(BindingInfo { alias, schema: Arc::new(schema) });
    }
    join::check_unique_aliases(&bindings)?;
    let offsets = join::flat_offsets(&bindings);
    for (k, j) in flat.joins.iter().enumerate() {
        join::resolve_join_on(j, &bindings[0..=k], &bindings[k + 1])?;
    }
    if let Some(w) = &flat.where_clause {
        join::bind_flat_predicate(w, &bindings, &offsets, &[])?;
    }
    join::bind_join_projection(&flat.items, &bindings, &offsets)?;
    Ok(())
}

fn require_table_schema_from_map(
    domain: &str,
    map: &HashMap<String, CatalogEntry>,
    name: &str,
) -> Result<super::catalog::TableSchema, RelStoreError> {
    match map.get(name) {
        Some(CatalogEntry::Table(t)) => Ok(t.clone()),
        _ => Err(RelStoreError::TableNotFound { domain: domain.to_string(), name: name.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelStoreConfig;
    use crate::engines::rel::ScalarValue;
    use crate::metrics::{MetricsConfig, MetricsStore};
    use serde_json::json;
    use std::sync::atomic::Ordering;

    fn config_in(dir: &std::path::Path) -> RelStoreConfig {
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

    async fn make() -> (Arc<RelEngine>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let rel = boot(config_in(dir.path())).await;
        (rel, dir)
    }

    async fn run(rel: &RelEngine, sql: &str, params: &[serde_json::Value]) -> Result<super::super::ExecOutcome, RelStoreError> {
        rel.execute("default", sql, params).await
    }

    async fn ok(rel: &RelEngine, sql: &str) {
        run(rel, sql, &[]).await.unwrap();
    }

    async fn sel(rel: &RelEngine, sql: &str) -> super::super::dml::SelectResult {
        match run(rel, sql, &[]).await.unwrap() {
            super::super::ExecOutcome::Select(r) => r,
            o => panic!("expected SELECT, got {o:?}"),
        }
    }

    async fn err(rel: &RelEngine, sql: &str) -> RelStoreError {
        run(rel, sql, &[]).await.unwrap_err()
    }

    fn ints(rows: &[Vec<ScalarValue>], col: usize) -> Vec<i64> {
        rows.iter()
            .map(|r| match &r[col] {
                ScalarValue::Integer(i) => *i,
                v => panic!("not an integer: {v:?}"),
            })
            .collect()
    }

    fn scanned_keys(rel: &RelEngine) -> u64 {
        rel.metrics.system.rel_select_scanned_keys_total.load(Ordering::Relaxed)
    }

    fn inlinings(rel: &RelEngine) -> u64 {
        rel.metrics.system.rel_view_inlinings_total.load(Ordering::Relaxed)
    }

    fn create_view_ops(rel: &RelEngine) -> u64 {
        rel.metrics.system.rel_ddl_view_ops_create_view_total.load(Ordering::Relaxed)
    }

    fn drop_view_ops(rel: &RelEngine) -> u64 {
        rel.metrics.system.rel_ddl_view_ops_drop_view_total.load(Ordering::Relaxed)
    }

    // 1. CREATE VIEW binds/validates, stores the raw text; get()/list() see it.
    #[test]
    fn test_create_view_binds_and_stores_raw_text() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, b TEXT)").await;
            ok(&rel, "CREATE VIEW v AS SELECT a, b FROM t WHERE a > 1").await;

            match rel.get_object("default", "v").unwrap() {
                CatalogEntry::View(vw) => assert_eq!(vw.sql, "SELECT a, b FROM t WHERE a > 1"),
                other => panic!("expected view, got {other:?}"),
            }
            assert_eq!(rel.list_objects("default").unwrap().len(), 2);
        })
    }

    // 1b. Views count against max_tables_per_domain (catalog invariant,
    // confirmed through the SQL/execute() path).
    #[test]
    fn test_create_view_counts_against_max_tables_per_domain() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let rel = boot(RelStoreConfig { max_tables_per_domain: 1, ..config_in(dir.path()) }).await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            let e = err(&rel, "CREATE VIEW v AS SELECT * FROM t").await;
            assert!(matches!(e, RelStoreError::LimitExceeded { .. }), "got: {e}");
        })
    }

    // 2. `?` in the view body -> InvalidSchema, even with a matching params list.
    #[test]
    fn test_create_view_rejects_params_even_with_matching_bind_list() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;

            let e = run(&rel, "CREATE VIEW v AS SELECT * FROM t WHERE a = ?", &[json!(1)])
                .await
                .unwrap_err();
            assert!(matches!(e, RelStoreError::InvalidSchema(_)), "got: {e}");
        })
    }

    // 3. ORDER BY / LIMIT / OFFSET / COUNT(*) / duplicate output name -> InvalidSchema.
    #[test]
    fn test_create_view_subset_violations() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, b INTEGER)").await;

            let e = err(&rel, "CREATE VIEW v1 AS SELECT * FROM t ORDER BY a").await;
            assert!(matches!(e, RelStoreError::InvalidSchema(_)), "ORDER BY: got {e}");

            let e = err(&rel, "CREATE VIEW v2 AS SELECT * FROM t LIMIT 10").await;
            assert!(matches!(e, RelStoreError::InvalidSchema(_)), "LIMIT: got {e}");

            let e = err(&rel, "CREATE VIEW v3 AS SELECT * FROM t LIMIT 10 OFFSET 5").await;
            assert!(matches!(e, RelStoreError::InvalidSchema(_)), "LIMIT OFFSET: got {e}");

            let e = err(&rel, "CREATE VIEW v4 AS SELECT COUNT(*) FROM t").await;
            assert!(matches!(e, RelStoreError::InvalidSchema(_)), "COUNT(*): got {e}");

            let e = err(&rel, "CREATE VIEW v5 AS SELECT a, b AS a FROM t").await;
            assert!(matches!(e, RelStoreError::InvalidSchema(_)), "duplicate output name: got {e}");
        })
    }

    // 4. Missing table/column, WHERE type mismatch -> 404/404/400 (full bind at CREATE).
    #[test]
    fn test_create_view_full_bind_errors() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;

            let e = err(&rel, "CREATE VIEW v1 AS SELECT * FROM ghost").await;
            assert!(matches!(e, RelStoreError::TableNotFound { .. }), "got: {e}");

            let e = err(&rel, "CREATE VIEW v2 AS SELECT ghost_col FROM t").await;
            assert!(matches!(e, RelStoreError::ColumnNotFound { .. }), "got: {e}");

            let e = err(&rel, "CREATE VIEW v3 AS SELECT * FROM t WHERE a = 'x'").await;
            assert!(matches!(e, RelStoreError::TypeMismatch { .. }), "got: {e}");
        })
    }

    // 5. Name collision view-vs-table and view-vs-view -> 409 (via create_view).
    #[test]
    fn test_create_view_name_collisions() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "CREATE VIEW v AS SELECT * FROM t").await;

            let e = err(&rel, "CREATE VIEW t AS SELECT * FROM t").await;
            assert!(matches!(e, RelStoreError::ObjectAlreadyExists { .. }), "view vs table: got {e}");

            let e = err(&rel, "CREATE VIEW v AS SELECT * FROM t").await;
            assert!(matches!(e, RelStoreError::ObjectAlreadyExists { .. }), "view vs view: got {e}");
        })
    }

    // 6. SELECT * FROM v (simple 1-table view): identical rows to the direct
    // SELECT; output names = the view's own projection names; +1 inlining.
    #[test]
    fn test_select_star_from_simple_view_matches_direct_select() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, b TEXT)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 10, 'x'), (2, 20, 'y')").await;
            ok(&rel, "CREATE VIEW v AS SELECT id, a AS aa, b FROM t").await;

            let direct = sel(&rel, "SELECT id, a AS aa, b FROM t").await;
            let before = inlinings(&rel);
            let via_view = sel(&rel, "SELECT * FROM v").await;
            assert_eq!(inlinings(&rel) - before, 1, "one view reference substituted");

            assert_eq!(
                via_view.columns.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                vec!["id".to_string(), "aa".to_string(), "b".to_string()]
            );
            assert_eq!(via_view.rows, direct.rows);
        })
    }

    // 7. Outer WHERE AND-ed with the view's own WHERE; `pk = ?` still reaches
    // the PK-point access path through a view (optimizability preserved).
    #[test]
    fn test_select_from_view_merges_where_and_keeps_pk_point_path() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 5), (2, 15), (3, 25)").await;
            ok(&rel, "CREATE VIEW v AS SELECT id, a FROM t WHERE a > 10").await;

            let s = sel(&rel, "SELECT id FROM v WHERE a < 20").await;
            assert_eq!(ints(&s.rows, 0), vec![2]);

            let before = scanned_keys(&rel);
            let s = sel(&rel, "SELECT id FROM v WHERE id = 2").await;
            let after = scanned_keys(&rel);
            assert_eq!(ints(&s.rows, 0), vec![2]);
            assert_eq!(after - before, 1, "pk = ? through a view must still drive the PK-point access path");
        })
    }

    // 8. View with an internal LEFT JOIN in FROM position: an outer filter on
    // the joined (right) column works; a dangling link yields NULL.
    #[test]
    fn test_view_with_internal_join_in_from_position() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER)").await;
            ok(&rel, "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT)").await;
            ok(&rel, "INSERT INTO customers VALUES (1, 'alice')").await;
            ok(&rel, "INSERT INTO orders VALUES (100, 1), (101, 999)").await;
            ok(
                &rel,
                "CREATE VIEW order_customer AS SELECT orders.id AS order_id, customers.name AS customer_name \
             FROM orders LEFT JOIN customers ON orders.customer_id = customers.id",
            )
            .await;

            let s = sel(&rel, "SELECT order_id FROM order_customer WHERE customer_name = 'alice'").await;
            assert_eq!(ints(&s.rows, 0), vec![100]);

            let s = sel(&rel, "SELECT order_id, customer_name FROM order_customer ORDER BY order_id").await;
            assert_eq!(s.rows[0], vec![ScalarValue::Integer(100), ScalarValue::Text("alice".into())]);
            assert_eq!(s.rows[1], vec![ScalarValue::Integer(101), ScalarValue::Null], "dangling link -> NULL");
        })
    }

    // 9. View in JOIN position (no WHERE): works; the view's own output maps
    // onto the base table's PK, so it is probeable.
    #[test]
    fn test_view_in_join_position_without_where() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER)").await;
            ok(&rel, "CREATE TABLE names (id INTEGER PRIMARY KEY, name TEXT)").await;
            ok(&rel, "INSERT INTO names VALUES (1, 'alice'), (2, 'bob')").await;
            ok(&rel, "INSERT INTO t VALUES (10, 1), (11, 2), (12, 99)").await;
            ok(&rel, "CREATE VIEW customer_names AS SELECT id AS pk, name FROM names").await;

            let s = sel(
                &rel,
                "SELECT t.id, customer_names.name FROM t LEFT JOIN customer_names ON t.x = customer_names.pk ORDER BY t.id",
            )
            .await;
            assert_eq!(s.rows[0], vec![ScalarValue::Integer(10), ScalarValue::Text("alice".into())]);
            assert_eq!(s.rows[1], vec![ScalarValue::Integer(11), ScalarValue::Text("bob".into())]);
            assert_eq!(s.rows[2], vec![ScalarValue::Integer(12), ScalarValue::Null]);
        })
    }

    // 10. A view with its own WHERE used in JOIN position -> InvalidSchema.
    #[test]
    fn test_view_with_where_in_join_position_rejected() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER)").await;
            ok(&rel, "CREATE TABLE names (id INTEGER PRIMARY KEY, name TEXT, active BOOLEAN)").await;
            ok(&rel, "CREATE VIEW active_names AS SELECT id, name FROM names WHERE active = TRUE").await;

            let e = err(&rel, "SELECT t.id FROM t LEFT JOIN active_names ON t.x = active_names.id").await;
            assert!(matches!(e, RelStoreError::InvalidSchema(_)), "got: {e}");
        })
    }

    // 11. View-over-view depth 3 resolves correctly; depth 4 -> LimitExceeded
    // (view_depth) at CREATE time.
    #[test]
    fn test_view_over_view_depth_limit() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "INSERT INTO t VALUES (1), (2)").await;
            ok(&rel, "CREATE VIEW v1 AS SELECT * FROM t").await;
            ok(&rel, "CREATE VIEW v2 AS SELECT * FROM v1").await;
            ok(&rel, "CREATE VIEW v3 AS SELECT * FROM v2").await;

            let s = sel(&rel, "SELECT * FROM v3").await;
            assert_eq!(s.rows.len(), 2);

            let e = err(&rel, "CREATE VIEW v4 AS SELECT * FROM v3").await;
            match &e {
                RelStoreError::LimitExceeded { which, max } => {
                    assert_eq!(which, "view_depth");
                    assert_eq!(*max, 3);
                }
                other => panic!("expected LimitExceeded(view_depth), got {other}"),
            }
        })
    }

    // 12. Self-reference -> TableNotFound (documents the cycle-unconstructibility
    // argument: `v` isn't in the catalog yet while its own body is bound).
    #[test]
    fn test_self_reference_view_fails_as_table_not_found() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;

            let e = err(&rel, "CREATE VIEW v AS SELECT * FROM v").await;
            assert!(matches!(e, RelStoreError::TableNotFound { .. }), "got: {e}");
        })
    }

    // 13. `max_join_depth` over the *combined* chain: an outer join pushing a
    // view's own chain over the limit fails at execution time; a view whose
    // own expansion alone already exceeds it fails at CREATE time.
    #[test]
    fn test_max_join_depth_over_combined_chain() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let mut rel = boot(config_in(dir.path())).await;
            Arc::get_mut(&mut rel).unwrap().set_max_join_depth(1);
            ok(&rel, "CREATE TABLE a (id INTEGER PRIMARY KEY, b_id INTEGER)").await;
            ok(&rel, "CREATE TABLE b (id INTEGER PRIMARY KEY, c_id INTEGER)").await;
            ok(&rel, "CREATE TABLE c (id INTEGER PRIMARY KEY)").await;

            let e = err(
                &rel,
                "CREATE VIEW v_wide AS SELECT a.id FROM a LEFT JOIN b ON a.b_id = b.id LEFT JOIN c ON b.c_id = c.id",
            )
            .await;
            assert!(matches!(e, RelStoreError::JoinDepthExceeded { .. }), "own expansion alone: got {e}");

            ok(&rel, "CREATE VIEW v1 AS SELECT a.id AS id, b.id AS bid FROM a LEFT JOIN b ON a.b_id = b.id").await;
            ok(&rel, "CREATE TABLE d (id INTEGER PRIMARY KEY)").await;

            let e = err(&rel, "SELECT v1.id FROM v1 LEFT JOIN d ON v1.bid = d.id").await;
            assert!(matches!(e, RelStoreError::JoinDepthExceeded { .. }), "combined chain at execution time: got {e}");
        })
    }

    // 14. Dependency — DROP TABLE: a referenced table is blocked with the
    // view list; an unreferenced one drops fine.
    #[test]
    fn test_dependency_drop_table() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "CREATE TABLE unrelated (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "CREATE VIEW v AS SELECT * FROM t").await;

            let e = err(&rel, "DROP TABLE t").await;
            match &e {
                RelStoreError::ViewDependencyConflict { object, views } => {
                    assert_eq!(object, "t");
                    assert_eq!(views, &vec!["v".to_string()]);
                }
                other => panic!("expected ViewDependencyConflict, got {other}"),
            }
            assert!(rel.get_object("default", "t").is_ok(), "the drop must have been blocked");

            ok(&rel, "DROP TABLE unrelated").await;
        })
    }

    // 15. Dependency — DROP COLUMN: an explicitly named referenced column blocks
    // (transitively through a `SELECT *` view too); a column only covered by
    // `SELECT *` (never named) does not block it directly.
    #[test]
    fn test_dependency_drop_column() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, b INTEGER)").await;
            ok(&rel, "CREATE VIEW v_named AS SELECT a FROM t").await;
            ok(&rel, "CREATE VIEW v_star AS SELECT * FROM t").await;
            ok(&rel, "CREATE VIEW v_over_star AS SELECT a FROM v_star").await;

            let e = err(&rel, "ALTER TABLE t DROP COLUMN a").await;
            match &e {
                RelStoreError::ViewDependencyConflict { views, .. } => {
                    let mut v = views.clone();
                    v.sort();
                    assert_eq!(v, vec!["v_named".to_string(), "v_over_star".to_string()]);
                }
                other => panic!("expected ViewDependencyConflict, got {other}"),
            }

            ok(&rel, "ALTER TABLE t DROP COLUMN b").await;
        })
    }

    // 16. Dependency — RENAME COLUMN / RENAME TO: referenced -> 409.
    #[test]
    fn test_dependency_rename_column_and_table() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;
            ok(&rel, "CREATE VIEW v AS SELECT a FROM t").await;

            let e = err(&rel, "ALTER TABLE t RENAME COLUMN a TO a2").await;
            assert!(matches!(e, RelStoreError::ViewDependencyConflict { .. }), "rename column: got {e}");

            let e = err(&rel, "ALTER TABLE t RENAME TO t2").await;
            assert!(matches!(e, RelStoreError::ViewDependencyConflict { .. }), "rename table: got {e}");
        })
    }

    // 17. Dependency — DROP VIEW: referenced by another view -> 409;
    // unreferenced -> ok (then neither get() nor list() see it).
    #[test]
    fn test_dependency_drop_view() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "CREATE VIEW base AS SELECT * FROM t").await;
            ok(&rel, "CREATE VIEW derived AS SELECT * FROM base").await;

            let e = err(&rel, "DROP VIEW base").await;
            match &e {
                RelStoreError::ViewDependencyConflict { object, views } => {
                    assert_eq!(object, "base");
                    assert_eq!(views, &vec!["derived".to_string()]);
                }
                other => panic!("expected ViewDependencyConflict, got {other}"),
            }

            ok(&rel, "DROP VIEW derived").await;
            ok(&rel, "DROP VIEW base").await;
            assert!(rel.get_object("default", "base").is_err());
            assert!(rel.list_objects("default").unwrap().iter().all(|o| o.name() != "base"));
        })
    }

    // 18. DROP INDEX is never blocked by a view; a subsequent SELECT through
    // that view then fails at *execution* time with the join index
    // requirement message, not at DROP time.
    #[test]
    fn test_drop_index_not_blocked_but_join_fails_at_execution_time() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE a (id INTEGER PRIMARY KEY, k INTEGER)").await;
            ok(&rel, "CREATE TABLE b (id INTEGER PRIMARY KEY, k INTEGER)").await;
            ok(&rel, "CREATE INDEX idx_b_k ON b (k)").await;
            ok(&rel, "CREATE VIEW v AS SELECT a.id AS aid, b.id AS bid FROM a LEFT JOIN b ON a.k = b.k").await;
            ok(&rel, "INSERT INTO a VALUES (1, 5)").await;
            ok(&rel, "INSERT INTO b VALUES (1, 5)").await;

            ok(&rel, "SELECT * FROM v").await;
            ok(&rel, "DROP INDEX idx_b_k").await;

            let e = err(&rel, "SELECT * FROM v").await;
            assert!(matches!(e, RelStoreError::UnindexedJoin { .. }), "got: {e}");
        })
    }

    // 19. DML on a view -> NotWritable (existing DML guard; test only).
    #[test]
    fn test_dml_on_view_not_writable() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "CREATE VIEW v AS SELECT * FROM t").await;

            let e = err(&rel, "INSERT INTO v VALUES (1)").await;
            assert!(matches!(e, RelStoreError::NotWritable { .. }), "insert: got {e}");
            let e = err(&rel, "UPDATE v SET id = 1").await;
            assert!(matches!(e, RelStoreError::NotWritable { .. }), "update: got {e}");
            let e = err(&rel, "DELETE FROM v").await;
            assert!(matches!(e, RelStoreError::NotWritable { .. }), "delete: got {e}");
        })
    }

    // 20. Raw-text fidelity (incl. a trimmed trailing ';') & re-parse: stored
    // `sql` == the submitted text; repeated execution re-parses consistently.
    #[test]
    fn test_raw_text_fidelity_and_reparse() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;
            let submitted = "SELECT   id,  a   FROM t   WHERE  a > 1";
            ok(&rel, &format!("CREATE VIEW v AS {submitted}")).await;
            match rel.get_object("default", "v").unwrap() {
                CatalogEntry::View(vw) => assert_eq!(vw.sql, submitted),
                other => panic!("expected view, got {other:?}"),
            }

            ok(&rel, "CREATE VIEW v2 AS SELECT * FROM t;").await;
            match rel.get_object("default", "v2").unwrap() {
                CatalogEntry::View(vw) => assert_eq!(vw.sql, "SELECT * FROM t"),
                other => panic!("expected view, got {other:?}"),
            }

            ok(&rel, "INSERT INTO t VALUES (1, 5), (2, 0)").await;
            let s1 = sel(&rel, "SELECT id FROM v").await;
            let s2 = sel(&rel, "SELECT id FROM v").await;
            assert_eq!(s1.rows, s2.rows);
            assert_eq!(ints(&s1.rows, 0), vec![1]);
        })
    }

    // 21. Metrics: `rel_view_inlinings_total` counts every substituted (incl.
    // recursive) view reference; `rel_ddl_view_ops_total{create_view|drop_view}`
    // increments as expected.
    #[test]
    fn test_view_metrics() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "INSERT INTO t VALUES (1)").await;
            ok(&rel, "CREATE VIEW v1 AS SELECT * FROM t").await;
            ok(&rel, "CREATE VIEW v2 AS SELECT * FROM v1").await;

            let create_before = create_view_ops(&rel);
            ok(&rel, "CREATE VIEW v3 AS SELECT * FROM v2").await;
            assert_eq!(create_view_ops(&rel) - create_before, 1);

            let inlinings_before = inlinings(&rel);
            ok(&rel, "SELECT * FROM v3").await;
            assert_eq!(inlinings(&rel) - inlinings_before, 3, "v3 -> v2 -> v1 -> t: 3 substitutions");

            let drop_before = drop_view_ops(&rel);
            ok(&rel, "DROP VIEW v3").await;
            assert_eq!(drop_view_ops(&rel) - drop_before, 1);
        })
    }

    // 22. (004 TOCTOU) DROP VIEW on a table name is rejected — the kind is now
    // checked atomically under the ddl_lock on the removed entry, not by a
    // pre-lock probe a concurrent re-CREATE could race — and the table survives.
    #[test]
    fn test_drop_view_on_table_rejected_and_table_survives() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;

            let e = err(&rel, "DROP VIEW t").await;
            assert!(matches!(e, RelStoreError::ObjectNotFound { .. }), "got: {e}");
            assert!(
                matches!(rel.get_object("default", "t").unwrap(), CatalogEntry::Table(_)),
                "the table must survive a rejected DROP VIEW"
            );
        })
    }

    /// Stores a view body unchecked, the way a restore does.
    async fn store_view(rel: &RelEngine, domain: &str, name: &str, body: &str) {
        rel.create_view(domain, name, body).await.unwrap();
    }

    fn invalid_view(name: &str) -> String {
        format!(
            "invalid schema: stored definition of view '{name}' is not a valid view body; drop the view and create it again"
        )
    }

    #[test]
    fn view_body_engine_non_select_fails_with_an_error_on_every_use() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 5)").await;
            ok(&rel, "CREATE TABLE t2 (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "CREATE VIEW good AS SELECT id FROM t").await;
            store_view(&rel, "default", "v", "DELETE FROM t").await;

            for sql in [
                "SELECT * FROM v",
                "SELECT t2.id FROM t2 LEFT JOIN v ON t2.id = v.id",
                "CREATE VIEW x AS SELECT * FROM v",
            ] {
                assert_eq!(err(&rel, sql).await.to_string(), invalid_view("v"), "{sql}");
            }
            assert_eq!(ints(&sel(&rel, "SELECT * FROM good").await.rows, 0), vec![1]);
            assert!(rel.get_object("default", "x").is_err());
            ok(&rel, "DROP TABLE t2").await;
        })
    }

    #[test]
    fn view_body_engine_invalid_shapes_fail_on_select() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)").await;
            ok(&rel, "INSERT INTO t VALUES (1, 5), (2, 6)").await;
            for (name, body) in [
                ("c1", "SELECT COUNT(*) FROM t"),
                ("o1", "SELECT id FROM t ORDER BY id"),
                ("l1", "SELECT id FROM t LIMIT 1"),
                ("p1", "SELECT id FROM t WHERE a = ?"),
                ("d1", "SELECT id, a AS id FROM t"),
            ] {
                store_view(&rel, "default", name, body).await;
            }

            for name in ["c1", "o1", "l1", "d1"] {
                let e = err(&rel, &format!("SELECT * FROM {name}")).await;
                assert_eq!(e.to_string(), invalid_view(name));
            }
            let e = run(&rel, "SELECT * FROM p1 WHERE id = ?", &[json!(1)]).await.unwrap_err();
            assert_eq!(e.to_string(), invalid_view("p1"));
        })
    }

    #[test]
    fn view_body_engine_view_over_an_invalid_view_fails_too() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "INSERT INTO t VALUES (1)").await;
            store_view(&rel, "default", "o1", "SELECT id FROM t ORDER BY id").await;
            store_view(&rel, "default", "g", "SELECT id FROM o1").await;

            for sql in ["SELECT * FROM g", "CREATE VIEW g2 AS SELECT id FROM o1"] {
                assert_eq!(err(&rel, sql).await.to_string(), invalid_view("o1"), "{sql}");
            }
            assert!(rel.get_object("default", "g2").is_err());
        })
    }

    #[test]
    fn view_body_engine_invalid_views_drop_in_any_order() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            rel.create_domain("d2").await.unwrap();
            for domain in ["default", "d2"] {
                rel.execute(domain, "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
                store_view(&rel, domain, "v1", "DELETE FROM t").await;
                store_view(&rel, domain, "v2", "SELECT id FROM ghost").await;
            }
            ok(&rel, "DROP VIEW v1").await;
            ok(&rel, "DROP VIEW v2").await;
            rel.execute("d2", "DROP VIEW v2", &[]).await.unwrap();
            rel.execute("d2", "DROP VIEW v1", &[]).await.unwrap();

            for domain in ["default", "d2"] {
                store_view(&rel, domain, "o", "SELECT id FROM t ORDER BY id").await;
                store_view(&rel, domain, "g", "SELECT id FROM o").await;
            }
            ok(&rel, "DROP VIEW o").await;
            ok(&rel, "DROP VIEW g").await;
            rel.execute("d2", "DROP VIEW g", &[]).await.unwrap();
            rel.execute("d2", "DROP VIEW o", &[]).await.unwrap();
        })
    }

    #[test]
    fn view_body_engine_invalid_views_do_not_block_schema_changes() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, b INTEGER, c INTEGER, e INTEGER, f INTEGER)")
                .await;
            ok(&rel, "INSERT INTO t VALUES (1, 1, 1, 1, 1, 1)").await;
            for (name, body) in [
                ("o1", "SELECT id, a FROM t ORDER BY id"),
                ("l1", "SELECT id, b FROM t LIMIT 1"),
                ("p1", "SELECT id FROM t WHERE c = ?"),
                ("d1", "SELECT id, e, e FROM t"),
            ] {
                store_view(&rel, "default", name, body).await;
            }
            ok(&rel, "CREATE VIEW good AS SELECT id, f FROM t").await;

            ok(&rel, "ALTER TABLE t DROP COLUMN a").await;
            ok(&rel, "ALTER TABLE t DROP COLUMN b").await;
            ok(&rel, "ALTER TABLE t RENAME COLUMN c TO c2").await;
            ok(&rel, "ALTER TABLE t DROP COLUMN e").await;
            for name in ["o1", "l1", "d1"] {
                let e = err(&rel, &format!("SELECT * FROM {name}")).await;
                assert_eq!(e.to_string(), invalid_view(name));
            }
            let e = run(&rel, "SELECT * FROM p1 WHERE id = ?", &[json!(1)]).await.unwrap_err();
            assert_eq!(e.to_string(), invalid_view("p1"));

            match err(&rel, "ALTER TABLE t DROP COLUMN f").await {
                RelStoreError::ViewDependencyConflict { object, views } => {
                    assert_eq!(object, "t.f");
                    assert_eq!(views, vec!["good".to_string()]);
                }
                other => panic!("expected ViewDependencyConflict, got {other}"),
            }
            match rel.get_object("default", "t").unwrap() {
                CatalogEntry::Table(t) => assert!(t.columns.iter().any(|c| c.name == "f")),
                other => panic!("expected table, got {other:?}"),
            }
        })
    }

    async fn make_alias_tables() -> (Arc<RelEngine>, tempfile::TempDir) {
        let (rel, dir) = make().await;
        ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, k INTEGER, a TEXT)").await;
        ok(&rel, "CREATE TABLE u (id INTEGER PRIMARY KEY, k INTEGER, a TEXT)").await;
        ok(&rel, "INSERT INTO t VALUES (1, 10, 'from_t')").await;
        ok(&rel, "INSERT INTO u VALUES (10, 1, 'from_u')").await;
        ok(&rel, "CREATE VIEW v AS SELECT id, k, a FROM t").await;
        (rel, dir)
    }

    fn text_row(values: &[&str]) -> Vec<Vec<ScalarValue>> {
        vec![values.iter().map(|v| ScalarValue::Text(v.to_string())).collect()]
    }

    const TABLE_NAME_AS_ALIAS_IN_FROM: &str =
        "CREATE VIEW w AS SELECT v.a AS ta, t.a AS ua FROM v LEFT JOIN u AS t ON v.k = t.id";

    #[test]
    fn view_alias_table_name_as_alias_next_to_a_view_in_from() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make_alias_tables().await;
            ok(&rel, TABLE_NAME_AS_ALIAS_IN_FROM).await;

            let s = sel(&rel, "SELECT * FROM w").await;
            assert_eq!(s.columns.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), vec!["ta", "ua"]);
            assert_eq!(s.rows, text_row(&["from_t", "from_u"]));
        })
    }

    #[test]
    fn view_alias_table_name_as_alias_next_to_a_view_in_join() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make_alias_tables().await;
            ok(&rel, "CREATE VIEW w2 AS SELECT t.a AS ua, v.a AS ta FROM u AS t LEFT JOIN v ON t.k = v.id").await;

            assert_eq!(sel(&rel, "SELECT * FROM w2").await.rows, text_row(&["from_u", "from_t"]));
        })
    }

    #[test]
    fn view_alias_same_alias_on_two_levels() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make_alias_tables().await;
            ok(&rel, "CREATE VIEW v2 AS SELECT x.id AS id, x.k AS k, x.a AS a FROM t AS x").await;
            ok(&rel, "CREATE VIEW w3 AS SELECT v2.a AS ta, x.a AS ua FROM v2 LEFT JOIN u AS x ON v2.k = x.id").await;

            assert_eq!(sel(&rel, "SELECT * FROM w3").await.rows, text_row(&["from_t", "from_u"]));
        })
    }

    #[test]
    fn view_alias_collision_two_levels_down() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make_alias_tables().await;
            ok(&rel, TABLE_NAME_AS_ALIAS_IN_FROM).await;
            ok(&rel, "CREATE VIEW x AS SELECT * FROM w").await;

            assert_eq!(sel(&rel, "SELECT * FROM x").await.rows, text_row(&["from_t", "from_u"]));
            ok(&rel, "CREATE TABLE z (id INTEGER PRIMARY KEY)").await;
            ok(&rel, "DROP TABLE z").await;
        })
    }

    // `#` occurs in no identifier, so no query and no table can use the alias.
    #[test]
    fn view_alias_in_an_error_message_is_one_no_query_can_use() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make_alias_tables().await;
            match err(&rel, "SELECT v.id FROM v LEFT JOIN u ON v.a = u.id").await {
                RelStoreError::TypeMismatch { context, .. } => assert_eq!(context, "ON #v0.a = u.id"),
                other => panic!("expected TypeMismatch, got {other}"),
            }
            let e = err(&rel, "SELECT #v0.id FROM v").await;
            assert!(matches!(e, RelStoreError::Syntax { .. }), "got: {e}");
        })
    }

    #[test]
    fn calendar_date_view_with_an_invalid_timestamp_fails_and_can_be_replaced() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make().await;
            ok(&rel, "CREATE TABLE t (id INTEGER PRIMARY KEY, ts TIMESTAMP)").await;
            ok(&rel, "INSERT INTO t VALUES (1, '2026-03-03T00:00:00Z')").await;
            ok(&rel, "CREATE TABLE t2 (id INTEGER PRIMARY KEY)").await;

            match err(&rel, "CREATE VIEW bad AS SELECT id FROM t WHERE ts = '2026-02-31T00:00:00Z'").await {
                RelStoreError::TypeMismatch { expected, .. } => assert_eq!(expected, "UTC ISO-8601 or millis"),
                other => panic!("{other}"),
            }
            match err(&rel, "CREATE VIEW far AS SELECT id FROM t WHERE ts < 253402300800000").await {
                RelStoreError::TypeMismatch { expected, .. } => {
                    assert!(expected.starts_with("millis from"), "{expected}")
                }
                other => panic!("{other}"),
            }
            assert!(rel.get_object("default", "bad").is_err());
            assert!(rel.get_object("default", "far").is_err());

            for (name, body) in [
                ("v1", "SELECT id FROM t WHERE ts = '2026-02-31T00:00:00Z'"),
                ("v2", "SELECT id FROM t WHERE ts IN ('2025-02-29T00:00:00Z')"),
                ("v3", "SELECT id FROM t WHERE ts < 253402300800000"),
                ("w", "SELECT id FROM v1"),
            ] {
                store_view(&rel, "default", name, body).await;
            }
            for name in ["v1", "v2", "v3", "w"] {
                let e = err(&rel, &format!("SELECT * FROM {name}")).await;
                assert!(matches!(e, RelStoreError::TypeMismatch { .. }), "{name}: {e}");
            }
            ok(&rel, "DROP TABLE t2").await;
            for name in ["w", "v1", "v2", "v3"] {
                ok(&rel, &format!("DROP VIEW {name}")).await;
            }
            ok(&rel, "CREATE VIEW v1 AS SELECT id FROM t WHERE ts = '2026-03-03T00:00:00Z'").await;
            assert_eq!(ints(&sel(&rel, "SELECT * FROM v1").await.rows, 0), vec![1]);
        })
    }
}
