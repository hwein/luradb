//! Relational engine — runs on its own dedicated LSM instance so relational
//! workloads (bulk imports, compaction) never impact KV/JSON performance.

pub mod archive;
pub mod ast;
pub mod binder;
pub mod catalog;
pub mod cross_engine;
pub mod ddl;
pub mod dml;
pub mod domain;
pub mod error;
pub mod eval;
pub mod expand;
pub mod from_file;
pub mod join;
pub mod keys;
pub mod lexer;
pub mod parser;
pub mod plan;
pub mod purger;
pub mod rest_browse;
pub mod rest_exec;
pub mod rest_write;
pub mod row;
pub mod select;
pub mod types;
pub mod view;

pub use archive::RowScan;
pub use ast::StatementClass;
pub use binder::DdlPlan;
pub use catalog::{
    CatalogEntry, CatalogLimits, ColumnDef, ColumnInput, DefaultValue, IndexInput, IndexMeta, RelCatalog,
    TableInput, TableSchema, ViewSchema,
};
pub use cross_engine::{CrossEngineResolver, LinkAuth};
pub use ddl::DdlOutcome;
pub use dml::{DmlResult, SelectResult};
pub use domain::{RelDomain, RelDomainState};
pub use error::RelStoreError;
pub use from_file::{CreateFromFileResult, FileFormat, ImportColumn, ImportRowError};
pub use purger::RelDomainPurger;
pub use rest_exec::{ExpandedBlock, SqlOutcome};
pub use types::{encode_sortable, scalar_to_json, ColumnType, ScalarValue};

/// The result of `RelEngine::execute`, tagged by statement class.
#[derive(Debug)]
pub enum ExecOutcome {
    Ddl(DdlOutcome),
    Dml(DmlResult),
    Select(SelectResult),
}

use crate::config::{BlockCacheConfig, RelStoreConfig};
use crate::control::{ControlPlane, Engine};
#[cfg(test)]
use crate::core::wal::WriteAheadLog;
use crate::engines::lsm::compaction::CompactionConfig;
use crate::engines::lsm::engine::{LsmEngineConfig, LsmEngineOptions, LsmStorageEngine};
use crate::engines::lsm::janitor::JanitorConfig;
use crate::engines::lsm::rate_limiter::{DomainQuota, RateLimiter};
use crate::metrics::MetricsStore;
#[cfg(test)]
use crate::storage::{file_manager::FileManager, manifest::ManifestManager, vlog::VLog};
use anyhow::Result;
use domain::RelDomainRegistry;
use parking_lot::RwLock;
use std::collections::HashMap;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

/// The storage value limit is the larger of this and `rel.max_row_size`:
/// catalog entries keep their room, and rows may grow past it.
const LSM_MIN_VALUE_SIZE_LIMIT: usize = 512 * 1024;

/// Catalog limits.
const MAX_COLUMNS: usize = 128;
const MAX_INDEXES_PER_TABLE: usize = 16;
/// Statements longer than this many bytes are rejected before lexing.
pub(crate) const MAX_STATEMENT_LEN: usize = 64 * 1024;
/// Max bytes per TEXT/KVREF/JSONREF value.
const MAX_TEXT_LEN: usize = 64 * 1024;
/// Applied when a SELECT has no explicit LIMIT.
const DEFAULT_LIMIT: usize = 1_000;
/// Max `LEFT JOIN` stages plus expand columns per statement.
const MAX_JOIN_DEPTH: usize = 8;
/// The REST handlers reject a larger serialized response with 413.
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Central entry point for all relational-store operations: wraps the
/// dedicated LSM instance, domain management, the catalog and the SQL
/// frontend.
pub struct RelEngine {
    engine: Arc<LsmStorageEngine>,
    domains: Arc<RelDomainRegistry>,
    catalog: Arc<RelCatalog>,
    metrics: Arc<MetricsStore>,
    /// Bridge to the same-named KV/JSON domains. Fixed at
    /// bootstrap, never hot-swapped; the sole holder of kv/json handles.
    cross_engine: Arc<CrossEngineResolver>,
    /// SQL frontend guard: rejects longer statements
    /// before lexing even starts.
    max_statement_len: usize,
    /// Per-table write locks for the atomic DML path.
    table_locks: dml::TableLocks,
    /// Engine-global write serialization for the domain finalization guard:
    /// DML has only per-table locks, so the DML-commit path holds this around
    /// its `write_batch` + a domain re-check, and the purger holds it around
    /// its emptiness check + finalization — no in-flight row write can land
    /// after a domain is finalized (which would orphan a `ROW:` key into a
    /// recreated same-name domain sharing the FNV `system_prefix`).
    write_guard: tokio::sync::Mutex<()>,
    /// DML write-path guards.
    max_text_len: usize,
    max_row_size: usize,
    max_key_length: usize,
    /// SELECT executor limits.
    default_limit: usize,
    max_limit: usize,
    max_sort_rows: usize,
    /// JOIN governance.
    max_join_depth: usize,
    allow_unindexed_joins: bool,
    /// REST response cap: checked handler-side, after
    /// serialization, so it stays a plain getter here.
    max_response_bytes: usize,
    /// Body-size cap for `POST .../tables/from-file`,
    /// applied by the handler as a route-level `DefaultBodyLimit`.
    import_body_limit_bytes: usize,
    /// Lazily-filled per-domain rate limiters — mirrors the
    /// KV `DomainRegistry`'s `runtimes` map: a separate, name-keyed structure,
    /// not a field of the serialized `RelDomain` (its persisted format stays
    /// unchanged). `parking_lot::RwLock`: sync-only critical sections, never
    /// held across an `.await`.
    rate_limiters: RwLock<HashMap<String, Arc<RateLimiter>>>,
    /// Quota every lazily-created limiter is built with.
    domain_quota: DomainQuota,
    /// Publishes the DDL events of `execute_checked` and finishes purges.
    /// Unset for a standalone engine, which then publishes nothing.
    control: OnceLock<Arc<ControlPlane>>,
    /// Test-only: parks the next `create_table_from_file` between building
    /// its rows and writing them.
    #[cfg(test)]
    import_parked: parking_lot::Mutex<Option<Arc<crate::engines::lsm::engine::TestHook>>>,
    /// Test-only: parks the next orphan sweep of a domain after it read the
    /// id counter.
    #[cfg(test)]
    sweep_parked: parking_lot::Mutex<Option<Arc<crate::engines::lsm::engine::TestHook>>>,
    /// Test-only: parks row statements, one per hook, between resolving their
    /// table name and waiting for the table lock.
    #[cfg(test)]
    table_lock_parked: TestHookQueue,
    /// Test-only: parks row statements, one per hook, once they read their
    /// table under its lock.
    #[cfg(test)]
    table_read_parked: TestHookQueue,
    /// Test-only: parks the next `CREATE INDEX` between writing its entries
    /// and making the index visible.
    #[cfg(test)]
    index_commit_parked: parking_lot::Mutex<Option<Arc<crate::engines::lsm::engine::TestHook>>>,
}

/// Test-only: hooks taken front to back.
#[cfg(test)]
#[derive(Default)]
struct TestHookQueue(parking_lot::Mutex<std::collections::VecDeque<Arc<crate::engines::lsm::engine::TestHook>>>);

#[cfg(test)]
impl TestHookQueue {
    fn push(&self) -> Arc<crate::engines::lsm::engine::TestHook> {
        let hook = Arc::new(crate::engines::lsm::engine::TestHook::default());
        self.0.lock().push_back(Arc::clone(&hook));
        hook
    }

    /// Parks at the front hook; passes without one.
    async fn pause(&self) {
        let hook = self.0.lock().pop_front();
        if let Some(hook) = hook {
            hook.pause().await;
        }
    }
}

impl RelEngine {
    /// Tests only: [`Self::bootstrap_with_wal`] on a local WAL committer
    /// instead of the storage hub, with the default domain quota.
    #[cfg(test)]
    pub async fn bootstrap(
        config: &RelStoreConfig,
        metrics: Arc<MetricsStore>,
        cross_engine: Arc<CrossEngineResolver>,
    ) -> Result<Arc<Self>> {
        let wal = WriteAheadLog::new(&config.wal_path).await?;
        Self::bootstrap_with_wal(config, DomainQuota::default(), wal, metrics, cross_engine).await
    }

    /// Tests only: creates the dedicated relational LSM instance from
    /// `config`, with `wal` as the log at `config.wal_path`, starts its
    /// background tasks, recovers the domain registry and the catalog and
    /// creates the default domain if it is missing, as a start does. `quota`
    /// is the rate limit of every domain.
    #[cfg(test)]
    pub async fn bootstrap_with_wal(
        config: &RelStoreConfig,
        quota: DomainQuota,
        wal: WriteAheadLog,
        metrics: Arc<MetricsStore>,
        cross_engine: Arc<CrossEngineResolver>,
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
        let rel = Self::open(config, quota, engine, metrics, cross_engine).await?;
        if rel.get_domain_any(domain::DEFAULT_DOMAIN).is_none() {
            rel.create_domain(domain::DEFAULT_DOMAIN).await?;
        }
        Ok(rel)
    }

    /// Options of the relational engine's LSM instances, with `block_cache`.
    pub fn lsm_options(config: &RelStoreConfig, block_cache: BlockCacheConfig) -> LsmEngineOptions {
        LsmEngineOptions {
            engine: LsmEngineConfig {
                max_key_length: config.lsm.max_key_length,
                max_value_size: LSM_MIN_VALUE_SIZE_LIMIT.max(config.max_row_size),
                watch_replay_buffer_size: 0, // no watch endpoint on the relational engine
                ..LsmEngineConfig::default()
            },
            compaction: CompactionConfig::default(),
            janitor: JanitorConfig::default(),
            block_cache,
            ..LsmEngineOptions::default()
        }
    }

    /// The relational engine on `engine`, a recovered instance whose
    /// background tasks run: recovers the domain registry and the catalog.
    /// `quota` is the rate limit of every domain.
    pub async fn open(
        config: &RelStoreConfig,
        quota: DomainQuota,
        engine: Arc<LsmStorageEngine>,
        metrics: Arc<MetricsStore>,
        cross_engine: Arc<CrossEngineResolver>,
    ) -> Result<Arc<Self>> {
        let domains = Arc::new(RelDomainRegistry::recover(Arc::clone(&engine)).await?);
        let limits = CatalogLimits {
            max_columns: MAX_COLUMNS,
            max_indexes_per_table: MAX_INDEXES_PER_TABLE,
            max_tables_per_domain: config.max_tables_per_domain,
        };
        let catalog = Arc::new(RelCatalog::recover(Arc::clone(&engine), limits, Arc::clone(&metrics)).await?);
        Ok(Arc::new(Self {
            engine,
            domains,
            catalog,
            metrics,
            cross_engine,
            max_statement_len: MAX_STATEMENT_LEN,
            table_locks: dml::TableLocks::default(),
            write_guard: tokio::sync::Mutex::new(()),
            max_text_len: MAX_TEXT_LEN,
            max_row_size: config.max_row_size,
            max_key_length: config.lsm.max_key_length,
            default_limit: DEFAULT_LIMIT,
            max_limit: config.max_limit,
            max_sort_rows: config.max_sort_rows,
            max_join_depth: MAX_JOIN_DEPTH,
            allow_unindexed_joins: config.allow_unindexed_joins,
            max_response_bytes: MAX_RESPONSE_BYTES,
            import_body_limit_bytes: config.import_body_limit_bytes,
            rate_limiters: RwLock::new(HashMap::new()),
            domain_quota: quota,
            control: OnceLock::new(),
            #[cfg(test)]
            import_parked: parking_lot::Mutex::new(None),
            #[cfg(test)]
            sweep_parked: parking_lot::Mutex::new(None),
            #[cfg(test)]
            table_lock_parked: TestHookQueue::default(),
            #[cfg(test)]
            table_read_parked: TestHookQueue::default(),
            #[cfg(test)]
            index_commit_parked: parking_lot::Mutex::new(None),
        }))
    }

    /// The dedicated relational LSM instance.
    pub fn engine(&self) -> &Arc<LsmStorageEngine> {
        &self.engine
    }

    /// Set once at startup, before the purger runs.
    pub(crate) fn attach_control_plane(&self, control: Arc<ControlPlane>) {
        let _ = self.control.set(control);
    }

    /// Gracefully shuts down the underlying LSM instance.
    pub async fn shutdown(&self) {
        self.engine.shutdown().await;
    }

    /// Creates a new rel domain.
    pub(crate) async fn create_domain(&self, name: &str) -> Result<RelDomain, RelStoreError> {
        self.domains.create_domain(name).await
    }

    /// Looks up an active rel domain.
    pub fn get_domain(&self, name: &str) -> Option<RelDomain> {
        self.domains.get_domain(name)
    }

    /// Looks up a rel domain regardless of its state: the
    /// REST detail handler's 410-vs-404 distinction needs `Deleting` domains
    /// too, unlike `get_domain`. Mirrors `JsonEngine::get_domain_any`.
    pub fn get_domain_any(&self, name: &str) -> Option<RelDomain> {
        self.domains.get_domain_any(name)
    }

    /// Lists all rel domains, `Deleting` ones included (each with its
    /// `state`); `get_domain`/`require_active` stay active-only.
    pub fn list_domains(&self) -> Vec<RelDomain> {
        self.domains.list_domains()
    }

    /// Marks a rel domain as deleting; the purger cleans up later.
    pub(crate) async fn delete_domain(&self, name: &str) -> Result<(), RelStoreError> {
        self.domains.delete_domain(name).await
    }

    /// Removes a purged domain's metadata for good.
    pub(crate) async fn finalize_deletion(&self, name: &str) -> Result<(), RelStoreError> {
        self.domains.finalize_deletion(name).await
    }

    /// Removes a purged domain — through the control plane once attached.
    async fn finish_purge(&self, name: &str) -> Result<()> {
        match self.control.get() {
            Some(control) => control.finalize_deletion(Engine::Rel, name).await,
            None => Ok(self.finalize_deletion(name).await?),
        }
    }

    /// Returns once every row commit and catalog change in progress ended;
    /// later ones see the current domain state. Neither lock is held while
    /// taking the other.
    pub(crate) async fn quiesce_writes(&self) {
        drop(self.write_guard.lock().await);
        self.catalog.quiesce().await;
    }

    #[cfg(test)]
    pub(crate) async fn write_guard_for_test(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.write_guard.lock().await
    }

    /// The hook at which the next `create_table_from_file` parks.
    #[cfg(test)]
    pub(crate) fn park_next_import(&self) -> Arc<crate::engines::lsm::engine::TestHook> {
        let hook = Arc::new(crate::engines::lsm::engine::TestHook::default());
        *self.import_parked.lock() = Some(Arc::clone(&hook));
        hook
    }

    /// A hook for one more row statement to park at before its table lock.
    #[cfg(test)]
    pub(crate) fn park_next_table_lock(&self) -> Arc<crate::engines::lsm::engine::TestHook> {
        self.table_lock_parked.push()
    }

    /// A hook for one more row statement to park at once it read its table
    /// under the lock.
    #[cfg(test)]
    pub(crate) fn park_next_table_read(&self) -> Arc<crate::engines::lsm::engine::TestHook> {
        self.table_read_parked.push()
    }

    /// The hooks of [`Self::park_next_table_read`] no statement took yet.
    #[cfg(test)]
    pub(crate) fn free_table_read_hooks(&self) -> usize {
        self.table_read_parked.0.lock().len()
    }

    /// The hook at which the next `CREATE INDEX` parks.
    #[cfg(test)]
    pub(crate) fn park_next_index_commit(&self) -> Arc<crate::engines::lsm::engine::TestHook> {
        let hook = Arc::new(crate::engines::lsm::engine::TestHook::default());
        *self.index_commit_parked.lock() = Some(Arc::clone(&hook));
        hook
    }

    /// Programmatic catalog API for the DDL/REST layers.
    pub fn catalog(&self) -> &Arc<RelCatalog> {
        &self.catalog
    }

    /// Creates a table in `domain` from a validated `input`.
    pub async fn create_table(
        &self,
        domain: &str,
        input: TableInput,
    ) -> Result<TableSchema, RelStoreError> {
        self.catalog.create_table(&self.domains, domain, input).await
    }

    /// Creates a view storing its raw SELECT text (unvalidated; `view.rs` binds).
    pub async fn create_view(
        &self,
        domain: &str,
        name: &str,
        sql: &str,
    ) -> Result<ViewSchema, RelStoreError> {
        self.catalog.create_view(&self.domains, domain, name, sql).await
    }

    /// Fetches a table or view by name.
    pub fn get_object(&self, domain: &str, name: &str) -> Result<CatalogEntry, RelStoreError> {
        self.catalog.get(&self.domains, domain, name)
    }

    /// Lists all catalog objects (tables + views) of a domain.
    pub fn list_objects(&self, domain: &str) -> Result<Vec<CatalogEntry>, RelStoreError> {
        self.catalog.list(&self.domains, domain)
    }

    /// Drops a table or view (a pure catalog delete; ids are not reused).
    pub async fn drop_object(&self, domain: &str, name: &str) -> Result<(), RelStoreError> {
        self.catalog.drop_object(&self.domains, domain, name).await
    }

    /// `max_response_bytes` getter: the `/sql` handler checks the
    /// serialized response length against this after building it.
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// `import_body_limit_bytes` getter: the from-file
    /// route applies this as a `DefaultBodyLimit` layer, mirroring
    /// `JsonEngine::bulk_body_limit_bytes`.
    pub fn import_body_limit_bytes(&self) -> usize {
        self.import_body_limit_bytes
    }

    /// Drops a domain's lazily-created rate limiter. The
    /// domain purger calls this once a domain is finalized, mirroring the KV
    /// registry's `runtimes` cleanup: a recreated same-name domain then starts
    /// with a fresh bucket instead of inheriting the old (possibly drained) one.
    pub(crate) fn drop_domain_rate_limiter(&self, domain: &str) {
        self.rate_limiters.write().remove(domain);
    }

    #[cfg(test)]
    pub(crate) fn has_rate_limiter(&self, domain: &str) -> bool {
        self.rate_limiters.read().contains_key(domain)
    }

    // Overrides of fixed limits, for tests that need a small one.
    #[cfg(test)]
    pub(crate) fn set_default_limit(&mut self, limit: usize) {
        self.default_limit = limit;
    }

    #[cfg(test)]
    pub(crate) fn set_max_join_depth(&mut self, depth: usize) {
        self.max_join_depth = depth;
    }

    #[cfg(test)]
    pub(crate) fn set_max_response_bytes(&mut self, bytes: usize) {
        self.max_response_bytes = bytes;
    }

    /// DDL engine-enabled check: a `KVREF`/`JSONREF` column may only
    /// be created when its target engine is enabled (the domain may still be
    /// absent — that first fails at the DML value check). `domain` = `None`
    /// since DDL is domain-agnostic here.
    fn check_ddl_link_engines(&self, plan: &DdlPlan) -> Result<(), RelStoreError> {
        let types: &[ColumnType] = match plan {
            DdlPlan::CreateTable(input) => {
                return input.columns.iter().try_for_each(|c| self.check_link_engine(c.col_type));
            }
            DdlPlan::AddColumn { column, .. } => std::slice::from_ref(&column.col_type),
            _ => return Ok(()),
        };
        types.iter().try_for_each(|t| self.check_link_engine(*t))
    }

    fn check_link_engine(&self, ct: ColumnType) -> Result<(), RelStoreError> {
        let engine = match ct {
            ColumnType::KvRef if !self.cross_engine.kv_enabled() => "kv",
            ColumnType::JsonRef if !self.cross_engine.json_enabled() => "json",
            _ => return Ok(()),
        };
        Err(RelStoreError::CrossEngineTargetUnavailable { engine: engine.to_string(), domain: None })
    }

    /// Runs one LuraSQL statement end to end: `max_statement_len` guard →
    /// lex → parse → bind (front-end guards for every class; full AST →
    /// catalog-input translation for DDL) → execute. Table/index DDL,
    /// `CREATE`/`DROP VIEW` (`view.rs`, needs the raw SQL text so is
    /// intercepted here rather than in `execute_dml`), INSERT/UPDATE/DELETE,
    /// and SELECT (incl. `LEFT JOIN` and view-inlining) all execute for real.
    pub async fn execute(
        &self,
        domain: &str,
        sql: &str,
        params: &[serde_json::Value],
    ) -> Result<ExecOutcome, RelStoreError> {
        self.execute_checked(domain, sql, params, LinkAuth::full(), |_class| Ok(())).await
    }

    /// Shared core of [`Self::execute`] and the REST-edge
    /// [`Self::execute_sql`] (`rest_exec.rs`): identical lex/parse/
    /// bind/dispatch, with one seam — `mid` runs right after classification,
    /// before binding/dispatch ever touches the engine, so a caller can gate
    /// the statement (rate limit, `expand` validity)
    /// without a second parse. `execute` passes a no-op `mid`
    /// and `LinkAuth::full()`, so its behavior/signature are unchanged.
    /// `auth` flows into `execute_dml` for cross-engine link masking/
    /// validation.
    pub(crate) async fn execute_checked(
        &self,
        domain: &str,
        sql: &str,
        params: &[serde_json::Value],
        auth: LinkAuth,
        mid: impl FnOnce(StatementClass) -> Result<(), RelStoreError> + Send,
    ) -> Result<ExecOutcome, RelStoreError> {
        let tokens = lexer::tokenize(sql, self.max_statement_len).inspect_err(|_| {
            self.metrics.record_rel_frontend_parse_error();
        })?;
        let param_count = lexer::count_params(&tokens);
        let stmt = parser::parse(&tokens).inspect_err(|_| {
            self.metrics.record_rel_frontend_parse_error();
        })?;
        let class = stmt.class();

        self.metrics.record_rel_frontend_statement(match class {
            StatementClass::Read => "read",
            StatementClass::Write => "write",
            StatementClass::Ddl => "ddl",
        });

        mid(class)?;

        // The whole dispatch is captured before returning so every DDL
        // event gets published: `ExecOutcome::Ddl` arises at three separate arms
        // below, so binding the match's value here — rather than a `?` on
        // each arm feeding straight into an early return — is the only way a
        // later fourth arm can't slip past the event publish.
        let outcome = match binder::bind(stmt, param_count, params)? {
            // CREATE INDEX runs the backfill-aware path.
            binder::BoundStatement::Ddl(DdlPlan::CreateIndex { table, name, column, unique }) => {
                ddl::execute_create_index(self, domain, &table, &name, &column, unique).await.map(ExecOutcome::Ddl)?
            }
            binder::BoundStatement::Ddl(plan) => {
                self.check_ddl_link_engines(&plan)?;
                ddl::execute(&self.catalog, &self.domains, &self.metrics, domain, plan)
                    .await
                    .map(ExecOutcome::Ddl)?
            }
            // CREATE/DROP VIEW need the raw `sql` text (the stored
            // view body is the *raw* SELECT substring, not a re-serialized
            // AST) — routed here rather than into `execute_dml`, which only
            // sees the bound `Statement`, not the original source string.
            binder::BoundStatement::Pending { stmt, .. } => {
                let leading_distinct = starts_with_distinct_alias(&stmt);
                let result = match stmt {
                    ast::Statement::CreateView(cv) => {
                        view::execute_create_view(self, domain, cv, sql).await.map(ExecOutcome::Ddl)
                    }
                    ast::Statement::DropView(dv) => {
                        view::execute_drop_view(self, domain, dv).await.map(ExecOutcome::Ddl)
                    }
                    other => self.execute_dml(domain, other, params, auth).await,
                };
                result.map_err(|e| if leading_distinct { distinct_not_a_column(e) } else { e })?
            }
        };
        if let ExecOutcome::Ddl(ddl_outcome) = &outcome {
            self.publish_ddl_event(domain, ddl_outcome);
        }
        Ok(outcome)
    }

    /// Maps a successfully executed `DdlOutcome` to its global-event-stream
    /// `kind`/`object` and publishes it. A `RENAME TABLE` (`TableAltered`
    /// with `renamed_from: Some(old)`) publishes two adjacent events instead
    /// of one: `table_dropped` for the name that no longer exists,
    /// `table_created` for the one that now does — correct for every client
    /// without new field knowledge.
    fn publish_ddl_event(&self, domain: &str, outcome: &DdlOutcome) {
        let Some(control) = self.control.get() else { return };
        let publish = |kind, object: &str| control.publish_global(Engine::Rel, kind, domain, Some(object.to_string()));
        match outcome {
            DdlOutcome::TableCreated(schema) => publish("table_created", &schema.name),
            DdlOutcome::TableAltered { schema, renamed_from: Some(old) } => control.publish_global_many(
                Engine::Rel,
                domain,
                &[("table_dropped", Some(old.clone())), ("table_created", Some(schema.name.clone()))],
            ),
            DdlOutcome::TableAltered { schema, renamed_from: None } => publish("table_altered", &schema.name),
            DdlOutcome::TableDropped { name } => publish("table_dropped", name),
            DdlOutcome::IndexCreated(meta) => publish("index_created", &meta.name),
            DdlOutcome::IndexDropped { name } => publish("index_dropped", name),
            DdlOutcome::ViewCreated(view) => publish("view_created", &view.name),
            DdlOutcome::ViewDropped { name } => publish("view_dropped", name),
        }
    }
}

/// True for `SELECT distinct <alias> …`: the parser reads it as a column named
/// `distinct` (valid when the table has one), which is also how
/// `SELECT DISTINCT a FROM …` and `SELECT DISTINCT a, …` parse.
fn starts_with_distinct_alias(stmt: &ast::Statement) -> bool {
    let select = match stmt {
        ast::Statement::Select(sel) => sel,
        ast::Statement::CreateView(cv) => &*cv.select,
        _ => return false,
    };
    matches!(
        select.items.first(),
        Some(ast::SelectItem::Column { col, alias: Some(_) }) if col.qualifier.is_none() && col.name == "distinct"
    )
}

/// The `distinct` column does not exist, so the statement was a DISTINCT query.
fn distinct_not_a_column(err: RelStoreError) -> RelStoreError {
    match err {
        RelStoreError::ColumnNotFound { name, .. } if name == "distinct" => RelStoreError::Syntax {
            pos: 0,
            msg: parser::DISTINCT_UNSUPPORTED.to_string(),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn make_engine() -> (Arc<RelEngine>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let config = RelStoreConfig {
            wal_path: dir.path().join("rel.wal").to_string_lossy().into_owned(),
            vlog_path: dir.path().join("rel.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.path().join("rel_sstables").to_string_lossy().into_owned(),
            ..RelStoreConfig::default()
        };
        let metrics = MetricsStore::new(crate::metrics::MetricsConfig::default());
        let cross_engine = CrossEngineResolver::disabled(Arc::clone(&metrics));
        let engine = RelEngine::bootstrap(&config, metrics, cross_engine).await.unwrap();
        (engine, dir)
    }

    // 5. Bootstrap creates a working third LSM instance (put/get roundtrip).
    #[test]
    fn test_bootstrap_put_get_roundtrip() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.engine().put(b"row:1", b"{}").await.unwrap();
            let snap = rel.engine().snapshot().await;
            let got = rel
                .engine()
                .get_with_snapshot(b"row:1", snap.snapshot())
                .await
                .unwrap()
                .into_option();
            assert_eq!(got, Some(b"{}".to_vec()));
            rel.shutdown().await;
        })
    }

    // 6. Bootstrap creates the sstable directory if it does not exist (nested).
    #[test]
    fn test_bootstrap_creates_sstable_dir() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let sstable_dir = dir.path().join("nested").join("sstables");
            let config = RelStoreConfig {
                wal_path: dir.path().join("rel.wal").to_string_lossy().into_owned(),
                vlog_path: dir.path().join("rel.vlog").to_string_lossy().into_owned(),
                sstable_dir: sstable_dir.to_string_lossy().into_owned(),
                ..RelStoreConfig::default()
            };
            let metrics = MetricsStore::new(crate::metrics::MetricsConfig::default());
            let cross_engine = CrossEngineResolver::disabled(Arc::clone(&metrics));
            let rel = RelEngine::bootstrap(&config, metrics, cross_engine).await.unwrap();
            assert!(sstable_dir.is_dir());
            rel.shutdown().await;
        })
    }

    // 7. shutdown() after bootstrap runs cleanly.
    #[test]
    fn test_shutdown_after_bootstrap() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.shutdown().await;
        })
    }

    // With rel.lsm.max_key_length at its startup
    // lower bound, a domain with a maximal name, a table and a row with a
    // 1-byte key work.
    #[test]
    fn test_key_limit_at_lower_bound_still_works() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let config = RelStoreConfig {
                wal_path: dir.path().join("rel.wal").to_string_lossy().into_owned(),
                vlog_path: dir.path().join("rel.vlog").to_string_lossy().into_owned(),
                sstable_dir: dir.path().join("rel_sstables").to_string_lossy().into_owned(),
                lsm: crate::config::RelLsmConfig { max_key_length: catalog::min_lsm_key_length(50) },
                ..RelStoreConfig::default()
            };
            config.validate().unwrap();
            let metrics = MetricsStore::new(crate::metrics::MetricsConfig::default());
            let cross_engine = CrossEngineResolver::disabled(Arc::clone(&metrics));
            let rel = RelEngine::bootstrap(&config, metrics, cross_engine).await.unwrap();

            let domain = "d".repeat(50);
            rel.create_domain(&domain).await.unwrap();
            rel.execute(&domain, "CREATE TABLE t (k TEXT PRIMARY KEY)", &[]).await.unwrap();
            rel.execute(&domain, "INSERT INTO t VALUES ('a')", &[]).await.unwrap();
            match rel.execute(&domain, "SELECT k FROM t", &[]).await.unwrap() {
                ExecOutcome::Select(s) => assert_eq!(s.rows, vec![vec![ScalarValue::Text("a".to_string())]]),
                o => panic!("expected SELECT, got {o:?}"),
            }
            rel.shutdown().await;
        })
    }

    // 8. Domain management wires through RelEngine's public API:
    //    the default domain exists right after bootstrap, and
    //    create/get/list/delete all delegate to the registry.
    #[test]
    fn test_engine_delegates_domain_management() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            assert!(rel.get_domain("default").is_some());

            let created = rel.create_domain("tenant-a").await.unwrap();
            assert_eq!(created.system_prefix.len(), 16);
            assert!(rel.list_domains().iter().any(|d| d.name == "tenant-a"));

            rel.delete_domain("tenant-a").await.unwrap();
            assert!(rel.get_domain("tenant-a").is_none());
            rel.shutdown().await;
        })
    }

    // 9. Catalog wires through RelEngine's public API.
    #[test]
    fn test_engine_delegates_catalog() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let mut pk = ColumnInput::new("id", ColumnType::Integer);
            pk.primary_key = true;
            let input = TableInput {
                name: "items".to_string(),
                columns: vec![pk],
            };
            let schema = rel.create_table("default", input).await.unwrap();
            assert_eq!(schema.table_id, 1);

            rel.create_view("default", "v", "SELECT * FROM items").await.unwrap();
            assert_eq!(rel.list_objects("default").unwrap().len(), 2);
            assert!(matches!(rel.get_object("default", "items").unwrap(), CatalogEntry::Table(_)));

            rel.drop_object("default", "items").await.unwrap();
            assert!(rel.get_object("default", "items").is_err());
            rel.shutdown().await;
        })
    }

    // 2. max_statement_len guard fires end-to-end, before lexing.
    #[test]
    fn test_execute_statement_too_long() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let sql = format!("SELECT * FROM t{}", " ".repeat(64 * 1024));
            let err = rel.execute("default", &sql, &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::StatementTooLong { max: 65_536, .. }), "got: {err}");
            rel.shutdown().await;
        })
    }

    // 3. Empty input -> EmptyStatement; two statements -> MultipleStatements;
    //    a single trailing ';' is fine.
    #[test]
    fn test_execute_statement_boundaries() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let err = rel.execute("default", "", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::EmptyStatement), "got: {err}");

            let err = rel
                .execute(
                    "default",
                    "CREATE TABLE a (id INTEGER PRIMARY KEY); CREATE TABLE b (id INTEGER PRIMARY KEY)",
                    &[],
                )
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::MultipleStatements), "got: {err}");

            rel.execute("default", "CREATE TABLE a (id INTEGER PRIMARY KEY);", &[])
                .await
                .unwrap();
            rel.shutdown().await;
        })
    }

    // 8+9+10 (wiring sanity): the NULL-bind guard and parameter-count check
    // fire through the real `execute` entry point, before dispatch ever picks
    // an execution path (SELECT itself is never executed).
    #[test]
    fn test_execute_null_guard_and_param_count_wiring() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;

            let err = rel.execute("default", "SELECT * FROM t WHERE id = NULL", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::NullComparison { .. }), "got: {err}");

            let err = rel
                .execute("default", "SELECT * FROM t WHERE id = ?", &[serde_json::Value::Null])
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::NullComparison { .. }), "got: {err}");

            let err = rel.execute("default", "SELECT * FROM t WHERE id = ?", &[]).await.unwrap_err();
            assert!(
                matches!(err, RelStoreError::ParameterCountMismatch { expected: 1, actual: 0 }),
                "got: {err}"
            );
            rel.shutdown().await;
        })
    }

    // 11. CREATE TABLE without a PK, or with two -> InvalidSchema.
    #[test]
    fn test_execute_create_table_pk_rules() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let err = rel.execute("default", "CREATE TABLE t (a INTEGER)", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            let err = rel
                .execute("default", "CREATE TABLE t (a INTEGER PRIMARY KEY, b INTEGER PRIMARY KEY)", &[])
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");
            rel.shutdown().await;
        })
    }

    // 12. AUTOINCREMENT on a TEXT PK -> InvalidSchema; on an INTEGER PK -> ok.
    #[test]
    fn test_execute_autoincrement_rules() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let err = rel
                .execute("default", "CREATE TABLE t (a TEXT PRIMARY KEY AUTOINCREMENT)", &[])
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            rel.execute("default", "CREATE TABLE t (a INTEGER PRIMARY KEY AUTOINCREMENT)", &[])
                .await
                .unwrap();
            rel.shutdown().await;
        })
    }

    // 13. REFERENCES: matching PK type ok; mismatch -> TypeMismatch; missing
    //     target table -> TableNotFound.
    #[test]
    fn test_execute_references_rules() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE parent (id INTEGER PRIMARY KEY)", &[])
                .await
                .unwrap();
            rel.execute(
                "default",
                "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent)",
                &[],
            )
            .await
            .unwrap();

            let err = rel
                .execute(
                    "default",
                    "CREATE TABLE bad (id INTEGER PRIMARY KEY, parent_id TEXT REFERENCES parent)",
                    &[],
                )
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TypeMismatch { .. }), "got: {err}");

            let err = rel
                .execute("default", "CREATE TABLE bad2 (id INTEGER PRIMARY KEY, x INTEGER REFERENCES ghost)", &[])
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TableNotFound { .. }), "got: {err}");
            rel.shutdown().await;
        })
    }

    // 14. CREATE TABLE on a name already used by a table or a view ->
    //     TableAlreadyExists; more than max_columns columns -> LimitExceeded.
    #[test]
    fn test_execute_create_table_collision_and_column_limit() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            let err = rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::TableAlreadyExists { .. }), "got: {err}");

            rel.create_view("default", "v", "SELECT 1").await.unwrap();
            let err = rel.execute("default", "CREATE TABLE v (id INTEGER PRIMARY KEY)", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::TableAlreadyExists { .. }), "got: {err}");
            rel.shutdown().await;

            let (rel2, _dir2) = make_engine().await;
            let columns: Vec<String> = (0..128).map(|i| format!("c{i} INTEGER")).collect();
            let sql = format!("CREATE TABLE t (id INTEGER PRIMARY KEY, {})", columns.join(", "));
            let err = rel2.execute("default", &sql, &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { max: 128, .. }), "got: {err}");
            rel2.shutdown().await;
        })
    }

    // 15. ADD COLUMN ... NOT NULL without DEFAULT -> InvalidSchema; with a
    //     literal DEFAULT -> ok.
    #[test]
    fn test_execute_add_column_not_null_requires_default() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();

            let err = rel
                .execute("default", "ALTER TABLE t ADD COLUMN name TEXT NOT NULL", &[])
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");

            rel.execute("default", "ALTER TABLE t ADD COLUMN name TEXT NOT NULL DEFAULT 'x'", &[])
                .await
                .unwrap();
            rel.shutdown().await;
        })
    }

    // 16. DROP COLUMN on the PK or an indexed column -> ColumnIndexedOrPrimaryKey
    //     (409); a plain column drops fine.
    #[test]
    fn test_execute_drop_column_pk_or_indexed() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY, tag TEXT, note TEXT)", &[])
                .await
                .unwrap();
            rel.execute("default", "CREATE INDEX t_tag_idx ON t (tag)", &[]).await.unwrap();

            let err = rel.execute("default", "ALTER TABLE t DROP COLUMN id", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnIndexedOrPrimaryKey { .. }), "got: {err}");
            let err = rel.execute("default", "ALTER TABLE t DROP COLUMN tag", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnIndexedOrPrimaryKey { .. }), "got: {err}");

            rel.execute("default", "ALTER TABLE t DROP COLUMN note", &[]).await.unwrap();
            rel.shutdown().await;
        })
    }

    // 17. RENAME COLUMN / RENAME TO; name collisions -> 409; PK/indexed
    //     columns may be renamed.
    #[test]
    fn test_execute_rename_column_and_table() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY, tag TEXT, other TEXT)", &[])
                .await
                .unwrap();
            rel.execute("default", "CREATE INDEX t_tag_idx ON t (tag)", &[]).await.unwrap();

            rel.execute("default", "ALTER TABLE t RENAME COLUMN id TO pk", &[]).await.unwrap();
            rel.execute("default", "ALTER TABLE t RENAME COLUMN tag TO label", &[]).await.unwrap();

            let err = rel
                .execute("default", "ALTER TABLE t RENAME COLUMN other TO label", &[])
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnAlreadyExists { .. }), "got: {err}");

            rel.execute("default", "CREATE TABLE u (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            let err = rel.execute("default", "ALTER TABLE t RENAME TO u", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::TableAlreadyExists { .. }), "got: {err}");

            rel.execute("default", "ALTER TABLE t RENAME TO t2", &[]).await.unwrap();
            rel.shutdown().await;
        })
    }

    // 18. CREATE INDEX over max_indexes_per_table -> LimitExceeded; duplicate
    //     name -> IndexAlreadyExists; missing column -> ColumnNotFound; DROP
    //     INDEX on a missing name -> IndexNotFound.
    #[test]
    fn test_execute_index_limits_and_errors() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let columns: Vec<String> = (0..17).map(|i| format!("c{i} INTEGER")).collect();
            let sql = format!("CREATE TABLE t (id INTEGER PRIMARY KEY, {})", columns.join(", "));
            rel.execute("default", &sql, &[]).await.unwrap();
            for i in 0..16 {
                rel.execute("default", &format!("CREATE INDEX idx_{i} ON t (c{i})"), &[]).await.unwrap();
            }

            let err = rel.execute("default", "CREATE INDEX idx_16 ON t (c16)", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { max: 16, .. }), "got: {err}");

            let err = rel.execute("default", "CREATE INDEX idx_0 ON t (c16)", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::IndexAlreadyExists { .. }), "got: {err}");

            let err = rel.execute("default", "CREATE INDEX idx_c ON t (ghost)", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::ColumnNotFound { .. }), "got: {err}");

            let err = rel.execute("default", "DROP INDEX ghost_idx", &[]).await.unwrap_err();
            assert!(matches!(err, RelStoreError::IndexNotFound { .. }), "got: {err}");

            rel.execute("default", "DROP INDEX idx_0", &[]).await.unwrap();
            rel.shutdown().await;
        })
    }

    // 19: full-table scan/COUNT(*)/ORDER BY/non-PK
    // WHERE, LEFT JOIN, and CREATE/DROP VIEW + SELECT-through-a-view all
    // execute for real (see select.rs/join.rs/view.rs for dedicated coverage);
    // this is just a wiring smoke test through the real `execute()` entry point.
    #[test]
    fn test_execute_join_and_view_now_execute() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            rel.execute("default", "CREATE TABLE u (id INTEGER PRIMARY KEY)", &[]).await.unwrap();

            // LEFT JOIN on a PK executes for real.
            rel.execute("default", "SELECT * FROM t LEFT JOIN u ON t.id = u.id", &[]).await.unwrap();

            // CREATE VIEW binds/validates and stores the raw text.
            rel.execute("default", "CREATE VIEW v AS SELECT * FROM t", &[]).await.unwrap();

            // SELECT through a view inlines to the base table.
            rel.execute("default", "SELECT * FROM v", &[]).await.unwrap();

            // DROP VIEW removes it.
            rel.execute("default", "DROP VIEW v", &[]).await.unwrap();
            assert!(rel.get_object("default", "v").is_err());
            rel.shutdown().await;
        })
    }

    async fn make_engine_with_bus() -> (Arc<RelEngine>, Arc<crate::core::events::GlobalEventBus>, tempfile::TempDir) {
        let (rel, dir) = make_engine().await;
        let bus = Arc::new(crate::core::events::GlobalEventBus::new(64, 64));
        let kv = crate::control::testing::kv_registry(dir.path()).await;
        crate::control::testing::start(dir.path(), kv, None, Some(Arc::clone(&rel)), Arc::clone(&bus)).await;
        (rel, bus, dir)
    }

    // Test 3: CREATE TABLE, ALTER TABLE (add/rename column), CREATE INDEX,
    // DROP INDEX, CREATE VIEW, DROP VIEW, DROP TABLE -> one event each with
    // the right kind/object.
    #[test]
    fn test_rel_ddl_publishes_one_event_per_statement_with_matching_kind_and_object() {
        crate::core::engine_runtime::block_on(async {
            let (rel, bus, _dir) = make_engine_with_bus().await;
            let mut rx = bus.subscribe();

            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)", &[]).await.unwrap();
            rel.execute("default", "ALTER TABLE t ADD COLUMN b INTEGER", &[]).await.unwrap();
            rel.execute("default", "ALTER TABLE t RENAME COLUMN b TO c", &[]).await.unwrap();
            rel.execute("default", "CREATE INDEX t_a_idx ON t (a)", &[]).await.unwrap();
            rel.execute("default", "DROP INDEX t_a_idx", &[]).await.unwrap();
            rel.execute("default", "CREATE VIEW v AS SELECT * FROM t", &[]).await.unwrap();
            rel.execute("default", "DROP VIEW v", &[]).await.unwrap();
            rel.execute("default", "DROP TABLE t", &[]).await.unwrap();

            let expected = [
                ("table_created", Some("t")),
                ("table_altered", Some("t")),
                ("table_altered", Some("t")),
                ("index_created", Some("t_a_idx")),
                ("index_dropped", Some("t_a_idx")),
                ("view_created", Some("v")),
                ("view_dropped", Some("v")),
                ("table_dropped", Some("t")),
            ];
            for (kind, object) in expected {
                let event = rx.try_recv().unwrap();
                assert_eq!(event.engine, Some("rel"));
                assert_eq!(event.kind, kind);
                assert_eq!(event.object.as_deref(), object, "kind {kind}");
                assert_eq!(event.domain, "default");
            }
            assert!(rx.try_recv().is_err(), "no extra events expected");
        })
    }

    // Test 3a: RENAME TABLE publishes exactly two events -- table_dropped
    // (old name) immediately followed by table_created (new name), with
    // consecutive sequences.
    #[test]
    fn test_rename_table_publishes_two_consecutive_events() {
        crate::core::engine_runtime::block_on(async {
            let (rel, bus, _dir) = make_engine_with_bus().await;
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            let mut rx = bus.subscribe();

            rel.execute("default", "ALTER TABLE t RENAME TO t2", &[]).await.unwrap();

            let dropped = rx.try_recv().unwrap();
            let created = rx.try_recv().unwrap();
            assert_eq!(dropped.kind, "table_dropped");
            assert_eq!(dropped.object.as_deref(), Some("t"));
            assert_eq!(created.kind, "table_created");
            assert_eq!(created.object.as_deref(), Some("t2"));
            assert_eq!(created.seq, dropped.seq + 1, "must be consecutive sequences");
            assert!(rx.try_recv().is_err(), "exactly two events, nothing else");
        })
    }

    // Test 4: a failed DDL (table already exists, view with a dependency,
    // duplicate domain name) publishes no event; a following successful
    // statement still publishes normally.
    #[test]
    fn test_failed_ddl_publishes_no_event() {
        crate::core::engine_runtime::block_on(async {
            let (rel, bus, _dir) = make_engine_with_bus().await;
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER)", &[]).await.unwrap();
            rel.execute("default", "CREATE VIEW v AS SELECT a FROM t", &[]).await.unwrap();
            let mut rx = bus.subscribe();

            // Table already exists.
            assert!(rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.is_err());
            // DROP COLUMN on a column `v` explicitly depends on.
            assert!(rel.execute("default", "ALTER TABLE t DROP COLUMN a", &[]).await.is_err());
            // Duplicate domain name.
            assert!(rel.create_domain("default").await.is_err());

            assert!(rx.try_recv().is_err(), "a failed DDL must publish nothing");

            // A subsequent successful statement still works and publishes normally.
            rel.execute("default", "CREATE TABLE u (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            let event = rx.try_recv().unwrap();
            assert_eq!(event.kind, "table_created");
            assert_eq!(event.object.as_deref(), Some("u"));
        })
    }

    // DDL without a control plane succeeds unchanged, no panic.
    #[test]
    fn test_rel_ddl_without_control_plane_succeeds_without_panic() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await; // no control plane attached
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            rel.execute("default", "ALTER TABLE t ADD COLUMN a INTEGER", &[]).await.unwrap();
            rel.execute("default", "DROP TABLE t", &[]).await.unwrap();
        })
    }
}
