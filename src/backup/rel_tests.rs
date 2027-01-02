//! Backup and restore of relational domains, end to end: archives written
//! by `writer` from servers of one or more data shards, restored by
//! `restore` into fresh servers and compared through SQL and the catalog.

use super::journal::{next_steps, read_interrupted_restores, RestoreFailed};
use super::restore::tests::{body_of, line_with, longest_line_of};
use super::restore::{run_restore, RestoreMode, RestoreOutcome, RestoreParams};
use super::writer::{create_part, resolve_scope, run_backup, BackupParams};
use super::{
    archive_line_limit, log_interrupted_restores, BackupError, BackupManager, BackupScope, JobStop, RestoreState,
    RestoreStatus, RESTORE_BATCH_BYTES,
};
use crate::config::{BackupConfig, BlockCacheConfig, JsonStoreConfig, LuraConfig, RelLsmConfig, RelStoreConfig};
use crate::control::{slots, testing, ControlPlane, Engine, Lifecycle, ShardOwners};
use crate::core::wal::WriteAheadLog;
use crate::engines::json::{IndexFieldType, JsonDomainPurger, JsonEngine};
use crate::engines::lsm::domain::{DomainConfig, DomainPurger, DomainRegistry};
use crate::engines::lsm::engine::{LsmEngineConfig, LsmEngineOptions, LsmStorageEngine, TestHook};
use crate::engines::lsm::key::Timestamp;
use crate::engines::lsm::memtable;
use crate::engines::lsm::rate_limiter::DomainQuota;
use crate::engines::lsm::reader::GetResult;
use crate::engines::rel::{
    CatalogEntry, CrossEngineResolver, ExecOutcome, FileFormat, LinkAuth, RelDomainPurger, RelEngine,
    RelStoreError, ScalarValue, SqlOutcome,
};
use crate::engines::StorageEngine;
use crate::metrics::{MetricsConfig, MetricsStore};
use crate::storage::file_manager::FileManager;
use crate::storage::manifest::ManifestManager;
use crate::storage::vlog::VLog;
use futures::future::{select, Either};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

/// An LSM instance of its own under `dir`.
async fn lsm(dir: &Path, options: LsmEngineOptions) -> Arc<LsmStorageEngine> {
    let fm = Arc::new(FileManager::new(dir).await.unwrap());
    let mm = Arc::new(ManifestManager::new(dir));
    let (wal_path, vlog_path) = (dir.join("wal"), dir.join("vlog"));
    let wal = Arc::new(WriteAheadLog::new(&wal_path).await.unwrap());
    let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
    Arc::new(LsmStorageEngine::new(wal, wal_path, vlog, vlog_path, fm, mm, options).await.unwrap())
}

/// A server in a temp dir: `shards` data shards, each with a key-value
/// engine and, when asked for, a JSON and a relational engine whose links
/// reach the engines of its shard.
struct Server {
    control: Arc<ControlPlane>,
    owners: Vec<ShardOwners>,
    stop: JobStop,
    _dir: tempfile::TempDir,
}

async fn server(shards: u16, json: bool, rel: bool) -> Server {
    let dir = tempfile::TempDir::new().unwrap();
    let rel_root = rel.then(|| dir.path().join("rel"));
    server_on(dir, rel_root.as_deref(), shards, json).await
}

/// [`server`] whose relational engines keep their data under `rel_root`,
/// when given, so a later server can reopen it.
async fn server_on(dir: tempfile::TempDir, rel_root: Option<&Path>, shards: u16, json: bool) -> Server {
    let kv = LsmEngineConfig::default();
    server_limited(dir, rel_root, shards, json, kv, RelStoreConfig::default()).await
}

/// [`server_on`] with the limits of `kv` and `config`.
async fn server_limited(
    dir: tempfile::TempDir,
    rel_root: Option<&Path>,
    shards: u16,
    json: bool,
    kv: LsmEngineConfig,
    config: RelStoreConfig,
) -> Server {
    let metrics = MetricsStore::new(MetricsConfig::default());
    let mut owners = Vec::new();
    for k in 0..shards {
        let at = dir.path().join(format!("shard-{k}"));
        let kv_engine = lsm(&at.join("kv"), LsmEngineOptions { engine: kv.clone(), ..Default::default() }).await;
        let kv = Arc::new(DomainRegistry::recover(kv_engine, DomainConfig::default(), Arc::clone(&metrics)).await.unwrap());
        let json = match json {
            true => {
                let engine = lsm(&at.join("json"), LsmEngineOptions::default()).await;
                engine.start_background_tasks();
                let config = JsonStoreConfig::default();
                Some(JsonEngine::open(&config, engine, Arc::clone(&metrics)).await.unwrap())
            }
            false => None,
        };
        let rel = match rel_root {
            Some(root) => {
                let options = RelEngine::lsm_options(&config, BlockCacheConfig::default());
                let engine = lsm(&root.join(format!("shard-{k}")), options).await;
                engine.start_background_tasks();
                let resolver = CrossEngineResolver::new(Some(Arc::clone(&kv)), json.clone(), Arc::clone(&metrics));
                let quota = DomainQuota::default();
                Some(RelEngine::open(&config, quota, engine, Arc::clone(&metrics), resolver).await.unwrap())
            }
            None => None,
        };
        owners.push(ShardOwners { kv, json, rel });
    }
    let bus = Arc::new(crate::core::events::GlobalEventBus::new(64, 64));
    let (control, _) = testing::start_shards(dir.path(), owners.clone(), bus).await;
    Server { control, owners, stop: JobStop::default(), _dir: dir }
}

impl Server {
    async fn create(&self, name: &str) {
        self.control.create_domain(name, Default::default()).await.unwrap();
    }

    fn rel(&self, domain: &str) -> &Arc<RelEngine> {
        self.control.owners_of(domain).rel.as_ref().unwrap()
    }

    fn json(&self, domain: &str) -> &Arc<JsonEngine> {
        self.control.owners_of(domain).json.as_ref().unwrap()
    }

    async fn sql(&self, domain: &str, sql: &str, params: &[Value]) -> ExecOutcome {
        self.rel(domain).execute(domain, sql, params).await.unwrap_or_else(|e| panic!("{sql}: {e}"))
    }

    async fn rows(&self, domain: &str, sql: &str) -> Vec<Vec<ScalarValue>> {
        match self.sql(domain, sql, &[]).await {
            ExecOutcome::Select(result) => result.rows,
            other => panic!("{sql}: expected rows, got {other:?}"),
        }
    }

    /// The tables and views of `domain` without the ids and stamps a restore
    /// assigns afresh, by name.
    fn catalog(&self, domain: &str) -> Vec<Value> {
        let mut entries: Vec<Value> = self
            .rel(domain)
            .list_objects(domain)
            .unwrap()
            .iter()
            .map(|entry| {
                let mut value = serde_json::to_value(entry).unwrap();
                let object = value.as_object_mut().unwrap();
                for field in ["table_id", "schema_version", "created_at", "next_col_id"] {
                    object.remove(field);
                }
                for (list, id) in [("columns", "col_id"), ("indexes", "index_id")] {
                    for item in object.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
                        item.as_object_mut().unwrap().remove(id);
                    }
                }
                value
            })
            .collect();
        entries.sort_by_key(|entry| entry["name"].as_str().unwrap().to_string());
        entries
    }

    /// Backs `scope` up into `out` as `id`, unthrottled; the archive's path.
    async fn backup(&self, out: &Path, id: &str, scope: BackupScope) -> PathBuf {
        let resolved = resolve_scope(&scope, &self.control).unwrap();
        let params = BackupParams {
            dir: out,
            id,
            part: create_part(out, id).unwrap(),
            scope: &scope,
            include_auth: false,
            schedule: None,
            resolved: &resolved,
            control: &self.control,
            stop: &self.stop,
            scan_batch_size: 7,
            scan_pause_ms: 0,
            line_limit: archive_line_limit(&LuraConfig::default()),
        };
        run_backup(params).await.unwrap();
        out.join(format!("{id}.ndjson"))
    }

    async fn restore(
        &self,
        out: &Path,
        id: &str,
        mode: RestoreMode,
        into_domain: Option<&str>,
    ) -> anyhow::Result<RestoreOutcome> {
        run_bounded(RestoreParams { into_domain, ..self.params(out, id, mode) }).await
    }

    fn params<'a>(&'a self, out: &'a Path, id: &'a str, mode: RestoreMode) -> RestoreParams<'a> {
        RestoreParams {
            dir: out,
            backup_id: id,
            mode,
            into_domain: None,
            include_auth: false,
            control: &self.control,
            stop: &self.stop,
            scan_batch_size: 7,
            scan_pause_ms: 0,
            line_limit: archive_line_limit(&LuraConfig::default()),
            batch_bytes: RESTORE_BATCH_BYTES,
            journal: None,
            prepare_parked: None,
            step_parked: None,
            apply_parked: None,
            refill_parked: None,
        }
    }

    /// Runs the purgers of every engine of every shard until the handle drops.
    fn purging(&self) -> compio::runtime::JoinHandle<()> {
        let kv: Vec<_> =
            self.owners.iter().map(|o| DomainPurger::new(Arc::clone(o.kv.engine()), Arc::clone(&o.kv), 100)).collect();
        let json: Vec<_> = self.owners.iter().filter_map(|o| o.json.clone()).map(|j| JsonDomainPurger::new(j, 100)).collect();
        let rel: Vec<_> = self.owners.iter().filter_map(|o| o.rel.clone()).map(|r| RelDomainPurger::new(r, 100)).collect();
        compio::runtime::spawn(async move {
            loop {
                for purger in &kv {
                    let _ = purger.purge_tick().await;
                }
                for purger in &json {
                    let _ = purger.purge_tick().await;
                }
                for purger in &rel {
                    let _ = purger.purge_tick().await;
                }
                compio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }
}

/// The error of a restore that read something else than it verified.
pub(super) const ARCHIVE_CHANGED: &str = "invalid_backup_file: the archive file changed during the restore; put back an \
                                          unchanged copy of the backup and restore again";

/// Runs a restore, bounded against hanging only: a stalled purge holds one for minutes.
pub(super) async fn run_bounded(params: RestoreParams<'_>) -> anyhow::Result<RestoreOutcome> {
    if params.mode == RestoreMode::Replace {
        // It waits for a purge, which never ends when deletes are lost.
        let engine = params.control.owners_of("default").kv.engine();
        engine.put(b"probe", b"v").await.unwrap();
        engine.delete(b"probe").await.unwrap();
        assert_eq!(engine.get(b"probe").await.unwrap(), None, "a delete is lost");
    }
    compio::time::timeout(Duration::from_secs(10), run_restore(params)).await.expect("the restore never ends")
}

/// [`run_bounded`] with `change` running between the two passes over the archive.
pub(super) async fn restore_during(
    mut params: RestoreParams<'_>,
    change: impl FnOnce(),
) -> anyhow::Result<RestoreOutcome> {
    let hook = Arc::new(TestHook::default());
    params.apply_parked = Some(Arc::clone(&hook));
    while_parked(run_bounded(params), &hook, change).await
}

/// Runs `restore` to its end, `change` when it first parks at `hook`; every
/// park is released. Panics if it never parks.
pub(super) async fn while_parked<T>(restore: impl Future<Output = T>, hook: &TestHook, change: impl FnOnce()) -> T {
    let mut change = Some(change);
    let ended = {
        let releasing = async {
            loop {
                hook.reached.notified().await;
                if let Some(change) = change.take() {
                    change();
                }
                hook.release.notify_one();
            }
        };
        match select(pin!(restore), pin!(releasing)).await {
            Either::Left((ended, _)) => ended,
            Either::Right(((), _)) => unreachable!("releasing never ends"),
        }
    };
    assert!(change.is_none(), "the restore ended before it parked");
    ended
}

/// The parsed lines of an archive.
fn archive_lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

/// The `rel-domain` names of an archive, in order.
fn rel_domains_of(path: &Path) -> Vec<String> {
    archive_lines(path)
        .into_iter()
        .filter(|line| line["t"] == "rel-domain")
        .map(|line| line["name"].as_str().unwrap().to_string())
        .collect()
}

fn has_rel_lines(path: &Path) -> bool {
    archive_lines(path).iter().any(|line| line["t"].as_str().unwrap().starts_with("rel-"))
}

/// Rewrites `path` from `body` plus a matching checksum line.
fn reseal(path: &Path, body: &[String]) {
    let mut hasher = Sha256::new();
    for line in body {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    let checksum = json!({"t": "checksum", "sha256": hex::encode(hasher.finalize()), "lines": body.len() as u64});
    let mut content = body.join("\n");
    content.push('\n');
    content.push_str(&checksum.to_string());
    content.push('\n');
    std::fs::write(path, content).unwrap();
}

fn backup_error(err: &anyhow::Error) -> Option<&BackupError> {
    err.downcast_ref::<BackupError>()
}

/// The last primary key an insert handed out.
fn last_pk(outcome: ExecOutcome) -> Option<ScalarValue> {
    match outcome {
        ExecOutcome::Dml(result) => result.last_pk,
        other => panic!("expected DML, got {other:?}"),
    }
}

/// Builds the domain `shop` on `src`.
async fn build_shop(src: &Server) {
    src.create("shop").await;
    let ddl = [
        "CREATE TABLE parent (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE, ratio REAL DEFAULT 1.5, \
         note TEXT DEFAULT 'it''s', missing TEXT DEFAULT NULL, stamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, \
         flag BOOLEAN NOT NULL)",
        "CREATE TABLE child (name TEXT PRIMARY KEY, parent_id INTEGER REFERENCES parent, score REAL, \
         born TIMESTAMP, label TEXT)",
        "CREATE INDEX child_score_idx ON child (score)",
        "CREATE UNIQUE INDEX child_label_uniq ON child (label)",
        "CREATE TABLE old_name (id INTEGER PRIMARY KEY, email TEXT UNIQUE)",
        "ALTER TABLE old_name RENAME TO renamed",
        "CREATE VIEW v_parent AS SELECT id, code, ratio FROM parent",
        "CREATE VIEW v_top AS SELECT id, code FROM v_parent",
    ];
    for sql in ddl {
        src.sql("shop", sql, &[]).await;
    }

    // Timestamps before 1970 and at the end of the year 9999, REAL with a
    // fraction and at 1e300, multi-byte text, NULLs.
    for i in 1..=25i64 {
        let ratio = if i == 3 { 1e300 } else { i as f64 * 0.25 + 0.125 };
        let stamp = match i {
            1 => json!(-12_345_678_901i64),
            2 => json!(253_402_300_799_999i64),
            _ => json!(1_700_000_000_000i64 + i),
        };
        let sql = if i % 4 == 0 {
            "INSERT INTO parent (code, ratio, flag) VALUES (?, ?, ?)"
        } else {
            "INSERT INTO parent (code, ratio, flag, stamp) VALUES (?, ?, ?, ?)"
        };
        let mut params = vec![json!(format!("p{i}-clé-🦀")), json!(ratio), json!(i % 2 == 0)];
        if i % 4 != 0 {
            params.push(stamp);
        }
        src.sql("shop", sql, &params).await;
    }
    for i in 1..=15i64 {
        let parent = if i % 5 == 0 { Value::Null } else { json!(i) };
        let label = if i % 3 == 0 { Value::Null } else { json!(format!("ünïque-{i}")) };
        let born = json!(-86_400_000i64 * 400 * i);
        src.sql(
            "shop",
            "INSERT INTO child (name, parent_id, score, born, label) VALUES (?, ?, ?, ?, ?)",
            &[json!(format!("c{i:02}")), parent, json!(i as f64 / 3.0), born, label],
        )
        .await;
        if i == 10 {
            src.sql("shop", "ALTER TABLE child ADD COLUMN extra TEXT DEFAULT 'filler'", &[]).await;
            src.sql("shop", "ALTER TABLE child ADD COLUMN gone INTEGER", &[]).await;
        }
    }
    src.sql("shop", "ALTER TABLE child DROP COLUMN gone", &[]).await;
    src.sql("shop", "INSERT INTO renamed VALUES (1, 'a@example.com'), (2, NULL)", &[]).await;
    src.rel("shop")
        .create_table_from_file("shop", "imported", FileFormat::Csv, true, None, "key,order\nalpha,1\nbeta,2\n".into())
        .await
        .unwrap();
    // The high-water mark stays above every key that is left.
    src.sql("shop", "DELETE FROM parent WHERE id = 25", &[]).await;
}

const SHOP_QUERIES: [&str; 6] = [
    "SELECT * FROM parent ORDER BY id",
    "SELECT * FROM child ORDER BY name",
    "SELECT * FROM renamed ORDER BY id",
    "SELECT * FROM imported ORDER BY _row",
    "SELECT * FROM v_parent ORDER BY id",
    "SELECT * FROM v_top ORDER BY id",
];

// A relational domain restores into a fresh server as it was: rows of
// every table and view, the catalog, the behavior of implicit indexes
// and the next AUTOINCREMENT key.
#[test]
fn a_relational_domain_round_trips_with_schema_and_rows() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        build_shop(&src).await;

        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_shop", BackupScope::Domain("shop".to_string())).await;
        let dst = server(1, false, true).await;
        let outcome = dst.restore(out.path(), "bk_shop", RestoreMode::FailIfExists, None).await.unwrap();
        assert_eq!((outcome.imported, outcome.failed), (24 + 15 + 2 + 2, 0));

        for query in SHOP_QUERIES {
            let rows = src.rows("shop", query).await;
            assert!(!rows.is_empty(), "{query}");
            assert_eq!(dst.rows("shop", query).await, rows, "{query}");
        }
        assert_eq!(dst.catalog("shop"), src.catalog("shop"));

        // The index behind a UNIQUE column stays undroppable, renamed table or not.
        for sql in ["DROP INDEX parent_code_key", "DROP INDEX old_name_email_key"] {
            let (in_src, in_dst) = (src.rel("shop").execute("shop", sql, &[]).await, dst.rel("shop").execute("shop", sql, &[]).await);
            assert!(in_src.is_err() && in_dst.is_err(), "{sql}");
        }

        let insert = "INSERT INTO parent (code, flag) VALUES ('next', true)";
        assert_eq!(last_pk(src.sql("shop", insert, &[]).await), Some(ScalarValue::Integer(26)));
        assert_eq!(last_pk(dst.sql("shop", insert, &[]).await), Some(ScalarValue::Integer(26)));
    })
}

// The archive form of a table: SQL type names, defaults by kind, every
// index under its stored name, TIMESTAMP as integer milliseconds, NULL
// explicit, and the high-water mark after the rows of its table.
#[test]
fn the_archive_holds_tables_rows_and_high_water_marks_in_their_own_form() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        build_shop(&src).await;
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_form", BackupScope::RelDomain("shop".to_string())).await;
        let lines = archive_lines(&path);
        let kinds: Vec<&str> = lines.iter().map(|l| l["t"].as_str().unwrap()).collect();

        let parent = lines.iter().find(|l| l["t"] == "rel-table" && l["name"] == "parent").unwrap();
        assert_eq!(parent["columns"][0], json!({"name": "id", "type": "INTEGER", "nullable": false,
            "primary_key": true, "autoincrement": true, "unique": false}));
        assert_eq!(parent["columns"][2]["default"], json!({"kind": "literal", "value": 1.5}));
        assert_eq!(parent["columns"][3]["default"], json!({"kind": "literal", "value": "it's"}));
        assert_eq!(parent["columns"][4]["default"], json!({"kind": "null"}));
        assert_eq!(parent["columns"][5]["default"], json!({"kind": "current_timestamp"}));
        assert_eq!(parent["indexes"], json!([{"name": "parent_code_key", "column": "code", "unique": true}]));
        let renamed = lines.iter().find(|l| l["t"] == "rel-table" && l["name"] == "renamed").unwrap();
        assert_eq!(renamed["indexes"][0]["name"], "old_name_email_key");

        let first = lines.iter().find(|l| l["t"] == "rel-row" && l["table"] == "parent").unwrap();
        assert_eq!(first["row"]["stamp"], json!(-12_345_678_901i64));
        assert_eq!(first["row"]["missing"], Value::Null);
        let seq = lines.iter().find(|l| l["t"] == "rel-seq").unwrap();
        assert_eq!((seq["table"].as_str(), seq["hw"].as_u64()), (Some("parent"), Some(25)));

        let pos = |t: &str| kinds.iter().position(|k| *k == t).unwrap();
        let last = |t: &str| kinds.iter().rposition(|k| *k == t).unwrap();
        assert!(pos("rel-domain") < pos("rel-table") && last("rel-table") < pos("rel-view"));
        assert!(last("rel-view") < pos("rel-row") && pos("rel-seq") < last("rel-row"));
        assert_eq!(kinds.last(), Some(&"checksum"));
    })
}

// Catalog states that DDL never builds in one go restore as they were: a
// REFERENCES cycle, a view over a join whose index was dropped since, and
// a REFERENCES to a table the archive does not hold.
#[test]
fn cycles_dangling_references_and_unbindable_views_restore() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("edge").await;
        for sql in [
            "CREATE TABLE b (id INTEGER PRIMARY KEY, code INTEGER)",
            "CREATE TABLE a (id INTEGER PRIMARY KEY, b_id INTEGER REFERENCES b, code INTEGER)",
            "ALTER TABLE b ADD COLUMN a_id INTEGER REFERENCES a",
            "CREATE TABLE gone (id INTEGER PRIMARY KEY)",
            "CREATE TABLE dangling (id INTEGER PRIMARY KEY, gone_id INTEGER REFERENCES gone)",
            "INSERT INTO gone VALUES (1)",
            "INSERT INTO dangling VALUES (1, 1)",
            "CREATE INDEX b_code_idx ON b (code)",
            "CREATE VIEW joined AS SELECT a.id, b.code FROM a LEFT JOIN b ON a.code = b.code",
            "DROP INDEX b_code_idx",
            "INSERT INTO b VALUES (1, 7, NULL)",
            "INSERT INTO a VALUES (1, 1, 7)",
            "UPDATE b SET a_id = 1 WHERE id = 1",
        ] {
            src.sql("edge", sql, &[]).await;
        }

        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_edge", BackupScope::RelDomain("edge".to_string())).await;
        let body: Vec<String> = archive_lines(&path)
            .into_iter()
            .filter(|line| line["t"] != "checksum")
            .filter(|line| !(line["t"] == "rel-table" && line["name"] == "gone") && line["table"] != "gone")
            .map(|line| line.to_string())
            .collect();
        reseal(&path, &body);
        let dst = server(1, false, true).await;
        dst.restore(out.path(), "bk_edge", RestoreMode::FailIfExists, None).await.unwrap();

        let mut expected = src.catalog("edge");
        expected.retain(|entry| entry["name"] != "gone");
        assert_eq!(dst.catalog("edge"), expected);
        assert!(dst.rel("edge").get_object("edge", "gone").is_err());
        for query in ["SELECT * FROM a ORDER BY id", "SELECT * FROM b ORDER BY id", "SELECT * FROM dangling ORDER BY id"] {
            assert_eq!(dst.rows("edge", query).await, src.rows("edge", query).await, "{query}");
        }

        dst.sql("edge", "CREATE TABLE gone (id INTEGER PRIMARY KEY)", &[]).await;
        let err = dst.rel("edge").execute("edge", "DROP TABLE gone", &[]).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "table 'gone' is referenced by dangling.gone_id (drop the column); remove these references first"
        );
    })
}

// Which scopes carry relational domains.
#[test]
fn scopes_select_relational_domains() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        for name in ["d1", "d2"] {
            src.create(name).await;
            src.sql(name, "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
            src.sql(name, "INSERT INTO t VALUES (1)", &[]).await;
        }
        let out = tempfile::TempDir::new().unwrap();

        let all = src.backup(out.path(), "bk_all", BackupScope::All).await;
        assert_eq!(rel_domains_of(&all), ["d1", "d2", "default"]);
        assert!(archive_lines(&all).iter().any(|l| l["t"] == "rel-row"));
        let domain = src.backup(out.path(), "bk_domain", BackupScope::Domain("d1".to_string())).await;
        assert_eq!(rel_domains_of(&domain), ["d1"]);
        assert!(archive_lines(&domain).iter().any(|l| l["t"] == "kv-domain" && l["name"] == "d1"));
        let rel = src.backup(out.path(), "bk_rel", BackupScope::Rel).await;
        assert_eq!(rel_domains_of(&rel), ["d1", "d2", "default"]);
        assert!(!archive_lines(&rel).iter().any(|l| l["t"] == "kv-domain" || l["t"] == "json-domain"));
        let one = src.backup(out.path(), "bk_one", BackupScope::RelDomain("d2".to_string())).await;
        assert_eq!(rel_domains_of(&one), ["d2"]);
        assert!(archive_lines(&one).iter().filter(|l| l["t"] == "rel-row").all(|l| l["domain"] == "d2"));
        for (id, scope) in [("bk_kv", BackupScope::Kv), ("bk_json", BackupScope::Json)] {
            assert!(!has_rel_lines(&src.backup(out.path(), id, scope).await), "{id}");
        }
        let err = resolve_scope(&BackupScope::RelDomain("nope".to_string()), &src.control).unwrap_err();
        assert!(matches!(err, BackupError::DomainNotFound(_)), "{err}");

        let off = server(1, false, false).await;
        for scope in [BackupScope::Rel, BackupScope::RelDomain("d1".to_string())] {
            let err = resolve_scope(&scope, &off.control).unwrap_err();
            assert!(matches!(err, BackupError::RelEngineDisabled), "{err}");
        }
        assert!(!has_rel_lines(&off.backup(out.path(), "bk_off", BackupScope::All).await));
    })
}

/// The `(domain, id)` of every relational row of an archive.
fn rel_rows(path: &Path) -> std::collections::HashSet<(String, i64)> {
    archive_lines(path)
        .into_iter()
        .filter(|line| line["t"] == "rel-row")
        .map(|line| (line["domain"].as_str().unwrap().to_string(), line["row"]["id"].as_i64().unwrap()))
        .collect()
}

// Round after round, a writer confirms an insert into a domain of shard
// 0 and then makes one into a domain of shard 1 while a backup runs: an
// archive that holds the second insert holds the first. Round 0 backs up
// between the two inserts, round 1 after both, the rest after a varying
// number of yields from a fixed seed.
#[test]
fn an_archive_with_a_later_relational_write_holds_every_one_confirmed_before_it() {
    crate::core::engine_runtime::block_on(async {
        const ROUNDS: i64 = 40;
        let src = server(2, false, true).await;
        let [a, b] = [0, 1].map(|shard| slots::domain_name_for_shard(shard, 2, 23));
        for name in [&a, &b] {
            src.create(name).await;
            src.sql(name, "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
        }
        let rels = Arc::new([Arc::clone(src.rel(&a)), Arc::clone(src.rel(&b))]);
        let names = Arc::new([a.clone(), b.clone()]);

        let out = tempfile::TempDir::new().unwrap();
        let (mut a_only, mut both) = (0, 0);
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for i in 0..ROUNDS {
            let id = format!("bk_cut_{i}");
            let (a_done, a_confirmed) = tokio::sync::oneshot::channel();
            let (go, gate) = tokio::sync::oneshot::channel::<()>();
            let mut writer = Some(compio::runtime::spawn({
                let (rels, names) = (Arc::clone(&rels), Arc::clone(&names));
                async move {
                    rels[0].execute(&names[0], "INSERT INTO t VALUES (?)", &[json!(i)]).await.unwrap();
                    let _ = a_done.send(());
                    gate.await.unwrap();
                    rels[1].execute(&names[1], "INSERT INTO t VALUES (?)", &[json!(i)]).await.unwrap();
                }
            }));
            let path = match i {
                0 => {
                    a_confirmed.await.unwrap();
                    let path = src.backup(out.path(), &id, BackupScope::Rel).await;
                    go.send(()).unwrap();
                    path
                }
                1 => {
                    go.send(()).unwrap();
                    writer.take().unwrap().await.unwrap();
                    src.backup(out.path(), &id, BackupScope::Rel).await
                }
                _ => {
                    go.send(()).unwrap();
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    for _ in 0..state % 16 {
                        tokio::task::yield_now().await;
                    }
                    src.backup(out.path(), &id, BackupScope::Rel).await
                }
            };
            if let Some(writer) = writer {
                writer.await.unwrap();
            }

            let rows = rel_rows(&path);
            let (has_a, has_b) = (rows.contains(&(a.clone(), i)), rows.contains(&(b.clone(), i)));
            assert!(has_a || !has_b, "round {i}: the insert into {b} without the one into {a}");
            a_only += usize::from(has_a && !has_b);
            both += usize::from(has_a && has_b);
        }
        assert!(a_only > 0, "no backup fell between the two inserts");
        assert!(both > 0, "no backup held both inserts");
    })
}

// An archive of two data shards restores into one and into three: every
// relational domain lands on the shard that owns it there, with its rows.
#[test]
fn relational_domains_restore_into_another_shard_count() {
    crate::core::engine_runtime::block_on(async {
        let src = server(2, false, true).await;
        // Only the domains of this test go into the archive.
        src.control.delete_domain("default").await.unwrap();
        let names: Vec<String> = (0..6).map(|i| slots::domain_name_for_shard(i % 2, 2, 50 + u64::from(i))).collect();
        for name in &names {
            src.create(name).await;
            src.sql(name, "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)", &[]).await;
            src.sql(name, "INSERT INTO t (v) VALUES (?), (?), (?)", &[json!(name), json!("x"), json!("é")]).await;
        }
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_shards", BackupScope::Rel).await;

        for n in [1u16, 3] {
            let dst = server(n, false, true).await;
            dst.restore(out.path(), "bk_shards", RestoreMode::FailIfExists, None).await.unwrap();
            for name in &names {
                let owner = usize::from(slots::shard_of_domain(name, n));
                for (k, owners) in dst.owners.iter().enumerate() {
                    let has = owners.rel.as_ref().unwrap().get_domain(name).is_some();
                    assert_eq!(has, k == owner, "{name} on shard {k} of {n}");
                }
                let query = "SELECT * FROM t ORDER BY id";
                assert_eq!(dst.rows(name, query).await, src.rows(name, query).await, "{name} into {n} shards");
            }
        }
    })
}

/// The `expand` objects of `column` for `SELECT * FROM <table> ORDER BY id`.
async fn expanded(server: &Server, domain: &str, table: &str, column: &str) -> Vec<Value> {
    let sql = format!("SELECT * FROM {table} ORDER BY id");
    let outcome =
        server.rel(domain).execute_sql(domain, &sql, &[], &[column.to_string()], LinkAuth::full()).await.unwrap();
    match outcome {
        SqlOutcome::Select { expanded: Some(block), .. } => block.into_iter().next().unwrap().1,
        other => panic!("expected an expanded SELECT, got {other:?}"),
    }
}

/// Domain `d` with key `k1` and document `doc1`.
async fn link_targets(server: &Server) {
    server.create("d").await;
    server.owners_kv("d").store("d").await.unwrap().put(b"k1", b"v1").await.unwrap();
    server.json("d").put_document("d", "doc1", json!({"n": 1})).await.unwrap();
}

impl Server {
    fn owners_kv(&self, domain: &str) -> &Arc<DomainRegistry> {
        &self.control.owners_of(domain).kv
    }
}

// Links of a relational table to the KV and JSON domain of its name
// resolve again after `domain:<name>` restores all three.
#[test]
fn links_resolve_after_restoring_every_engine_of_a_domain() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        link_targets(&src).await;
        src.sql("d", "CREATE TABLE links (id INTEGER PRIMARY KEY, kv KVREF, doc JSONREF)", &[]).await;
        src.sql("d", "INSERT INTO links VALUES (1, 'k1', 'doc1')", &[]).await;

        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_links", BackupScope::Domain("d".to_string())).await;
        let dst = server(1, true, true).await;
        dst.restore(out.path(), "bk_links", RestoreMode::FailIfExists, None).await.unwrap();

        assert_eq!(expanded(&dst, "d", "links", "kv").await, [json!({"exists": true, "value": "v1", "encoding": "utf8"})]);
        assert_eq!(expanded(&dst, "d", "links", "doc").await, [json!({"exists": true, "document": {"n": 1}})]);
    })
}

// A server running with the JSON engine off still backs links up as
// stored, and they resolve where the JSON domain exists.
#[test]
fn links_to_a_disabled_engine_are_backed_up_as_stored() {
    crate::core::engine_runtime::block_on(async {
        let rel_root = tempfile::TempDir::new().unwrap();
        let before = server_on(tempfile::TempDir::new().unwrap(), Some(rel_root.path()), 1, true).await;
        before.create("d").await;
        before.json("d").put_document("d", "doc1", json!({"n": 1})).await.unwrap();
        before.sql("d", "CREATE TABLE jl (id INTEGER PRIMARY KEY, doc JSONREF)", &[]).await;
        before.sql("d", "INSERT INTO jl VALUES (1, 'doc1')", &[]).await;
        before.rel("d").shutdown().await;

        let after = server_on(tempfile::TempDir::new().unwrap(), Some(rel_root.path()), 1, false).await;
        assert_eq!(after.rows("d", "SELECT * FROM jl").await, [[ScalarValue::Integer(1), ScalarValue::Null]]);
        let out = tempfile::TempDir::new().unwrap();
        let path = after.backup(out.path(), "bk_raw", BackupScope::RelDomain("d".to_string())).await;
        let row = archive_lines(&path).into_iter().find(|l| l["t"] == "rel-row").unwrap();
        assert_eq!(row["row"]["doc"], "doc1");

        let dst = server(1, true, true).await;
        dst.create("d").await;
        dst.json("d").put_document("d", "doc1", json!({"n": 2})).await.unwrap();
        let purging = dst.purging();
        dst.restore(out.path(), "bk_raw", RestoreMode::Replace, None).await.unwrap();
        drop(purging);
        assert_eq!(expanded(&dst, "d", "jl", "doc").await, [json!({"exists": true, "document": {"n": 2}})]);
    })
}

// Restoring only the relational part of a domain into a server without the
// domain creates it with empty key-value and JSON parts; its links keep
// their values and expand to missing targets.
#[test]
fn links_without_their_targets_expand_as_missing_after_a_restore() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        link_targets(&src).await;
        src.sql("d", "CREATE TABLE links (id INTEGER PRIMARY KEY, kv KVREF, doc JSONREF)", &[]).await;
        src.sql("d", "INSERT INTO links VALUES (1, 'k1', 'doc1')", &[]).await;

        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_rel_only", BackupScope::RelDomain("d".to_string())).await;
        let dst = server(1, true, true).await;
        dst.restore(out.path(), "bk_rel_only", RestoreMode::FailIfExists, None).await.unwrap();
        let stored = [ScalarValue::Integer(1), ScalarValue::Text("k1".to_string()), ScalarValue::Text("doc1".to_string())];
        assert_eq!(dst.rows("d", "SELECT * FROM links").await, [stored]);
        for column in ["kv", "doc"] {
            assert_eq!(expanded(&dst, "d", "links", column).await[0]["exists"], json!(false), "{column}");
        }
    })
}

// A restore that replaces only the key-value part of a domain leaves the
// links of its relational tables stored, and they resolve to the restored key.
#[test]
fn a_key_value_replace_restore_keeps_the_links_of_relational_tables() {
    crate::core::engine_runtime::block_on(async {
        let server = server(1, false, true).await;
        server.create("d").await;
        server.owners_kv("d").store("d").await.unwrap().put(b"k1", b"v1").await.unwrap();
        server.sql("d", "CREATE TABLE kl (id INTEGER PRIMARY KEY, k KVREF)", &[]).await;
        server.sql("d", "INSERT INTO kl VALUES (1, 'k1')", &[]).await;
        let out = tempfile::TempDir::new().unwrap();
        server.backup(out.path(), "bk_kv", BackupScope::KvDomain("d".to_string())).await;

        let purging = server.purging();
        server.restore(out.path(), "bk_kv", RestoreMode::Replace, None).await.unwrap();
        drop(purging);
        let row = [ScalarValue::Integer(1), ScalarValue::Text("k1".to_string())];
        assert_eq!(server.rows("d", "SELECT * FROM kl").await, [row]);
        assert_eq!(expanded(&server, "d", "kl", "k").await, [json!({"exists": true, "value": "v1", "encoding": "utf8"})]);
    })
}

/// Domain `m` with table `t` holding `rows` rows.
async fn table_m(server: &Server, table: &str, rows: i64) {
    server.create("m").await;
    server.sql("m", &format!("CREATE TABLE {table} (id INTEGER PRIMARY KEY)"), &[]).await;
    for i in 1..=rows {
        server.sql("m", &format!("INSERT INTO {table} VALUES (?)"), &[json!(i)]).await;
    }
}

// Restore modes for a relational domain: fail_if_exists leaves an
// existing one alone, replace swaps it, into_domain renames it, and a
// server without the relational engine refuses the archive untouched.
#[test]
fn restore_modes_apply_to_relational_domains() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        table_m(&src, "fresh", 3).await;
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_m", BackupScope::Domain("m".to_string())).await;
        let rows = src.rows("m", "SELECT * FROM fresh ORDER BY id").await;

        let dst = server(1, false, true).await;
        table_m(&dst, "stale", 2).await;
        let err = dst.restore(out.path(), "bk_m", RestoreMode::FailIfExists, None).await.unwrap_err();
        assert!(matches!(backup_error(&err), Some(BackupError::DomainExists(_))), "{err}");
        assert_eq!(dst.rows("m", "SELECT * FROM stale").await.len(), 2);
        assert!(dst.rel("m").get_object("m", "fresh").is_err(), "nothing applied");

        let purging = dst.purging();
        dst.restore(out.path(), "bk_m", RestoreMode::Replace, None).await.unwrap();
        drop(purging);
        assert!(dst.rel("m").get_object("m", "stale").is_err(), "replace drops the old tables");
        assert_eq!(dst.rows("m", "SELECT * FROM fresh ORDER BY id").await, rows);

        dst.restore(out.path(), "bk_m", RestoreMode::FailIfExists, Some("m2")).await.unwrap();
        assert_eq!(dst.rows("m2", "SELECT * FROM fresh ORDER BY id").await, rows);

        let off = server(1, false, false).await;
        let err = off.restore(out.path(), "bk_m", RestoreMode::FailIfExists, None).await.unwrap_err();
        assert!(matches!(backup_error(&err), Some(BackupError::RelEngineDisabled)), "{err}");
        assert!(off.owners_kv("m").get_domain("m").await.unwrap().is_none(), "nothing applied");
    })
}

// Archives without relational lines, of format version 1 and 2,
// restore as before on a server with the relational engine.
#[test]
fn archives_without_relational_lines_restore_as_before() {
    crate::core::engine_runtime::block_on(async {
        let out = tempfile::TempDir::new().unwrap();
        let v1 = json!({
            "t": "manifest", "format_version": 1, "id": "bk_v1", "created_at": 1_700_000_000u64,
            "luradb_version": "0.4.0", "scope": "kv:shop", "include_auth": false, "kv_snapshot_ts": 1,
            "json_snapshot_ts": 0, "encoding": "hex", "schedule": null,
        });
        let v2 = json!({
            "t": "manifest", "format_version": 2, "id": "bk_v2", "created_at": 1_700_000_000u64,
            "luradb_version": "0.5.0", "scope": "kv:shop", "include_auth": false, "kv_snapshot_ts": 1,
            "json_snapshot_ts": 0, "encoding": "hex", "schedule": null, "shards": 2,
            "lsn_cut": {"kv": 4, "json": 0},
        });
        let domain = json!({"t": "kv-domain", "name": "shop", "created_at": 1_700_000_000u64});
        let entry = json!({"t": "kv", "domain": "shop", "k": hex::encode(b"k"), "v": hex::encode(b"v"), "expires_at": 0});
        for (id, manifest) in [("bk_v1", v1), ("bk_v2", v2)] {
            let body = [manifest.to_string(), domain.to_string(), entry.to_string()];
            reseal(&out.path().join(format!("{id}.ndjson")), &body);
            let dst = server(1, true, true).await;
            let outcome = dst.restore(out.path(), id, RestoreMode::FailIfExists, None).await.unwrap();
            assert_eq!((outcome.imported, outcome.failed), (1, 0), "{id}");
            let store = dst.owners_kv("shop").store("shop").await.unwrap();
            assert_eq!(store.get(b"k").await.unwrap(), GetResult::Present(b"v".to_vec()), "{id}");
        }
    })
}

// A relational row the engine refuses fails the whole restore job,
// naming domain and table, and the restore no longer counts as running.
#[test]
fn a_refused_relational_row_fails_the_restore_job() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL)", &[]).await;
        src.sql("f", "INSERT INTO t VALUES (1, 'ok'), (2, 'fine')", &[]).await;
        let dir = tempfile::TempDir::new().unwrap();
        let path = src.backup(dir.path(), "bk_bad_row", BackupScope::RelDomain("f".to_string())).await;
        let body: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .take_while(|line| !line.contains("\"t\":\"checksum\""))
            .map(|line| line.replace("\"name\":\"fine\"", "\"name\":null"))
            .collect();
        reseal(&path, &body);

        let dst = server(1, false, true).await;
        let manager = manager_over(&dst, dir.path());
        let (id, job) = manager.start_restore("bk_bad_row", RestoreMode::FailIfExists, None, false).await.unwrap();
        job.await.unwrap();

        let status = manager.get_restore_status(&id).unwrap();
        assert_eq!(status.state, RestoreState::Failed);
        let (_, message) = status.errors.last().unwrap();
        assert!(message.contains("'f'") && message.contains("'t'"), "{message}");
    })
}

/// The lines of an archive without its checksum, each passed through `edit`.
fn edited_body(path: &Path, edit: impl Fn(&mut Value)) -> Vec<String> {
    archive_lines(path)
        .into_iter()
        .filter(|line| line["t"] != "checksum")
        .map(|mut line| {
            edit(&mut line);
            line.to_string()
        })
        .collect()
}

#[test]
fn restore_checks_archive_with_a_refused_table_fails_the_job_naming_domain_and_table() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER)", &[]).await;
        src.sql("f", "INSERT INTO t VALUES (1, 2)", &[]).await;
        let dir = tempfile::TempDir::new().unwrap();
        let path = src.backup(dir.path(), "bk_bad_table", BackupScope::RelDomain("f".to_string())).await;
        let body = edited_body(&path, |line| {
            if line["t"] == "rel-table" {
                line["columns"][0]["type"] = json!("REAL");
            }
        });
        reseal(&path, &body);

        let dst = server(1, false, true).await;
        let manager = manager_over(&dst, dir.path());
        let (id, job) = manager.start_restore("bk_bad_table", RestoreMode::FailIfExists, None, false).await.unwrap();
        compio::time::timeout(Duration::from_secs(10), job).await.expect("the job never ends").unwrap();

        let status = manager.get_restore_status(&id).unwrap();
        assert_eq!(status.state, RestoreState::Failed);
        assert_eq!((status.imported, status.skipped, status.failed), (0, 0, 0));
        let reason = "relational domain 'f', table 't': invalid schema: primary key 'id' must be Integer or Text";
        assert_eq!(status.errors, [("_restore_".to_string(), reason.to_string())]);
        assert!(dst.control.directory().get("f").is_none());
    })
}

#[test]
fn restore_checks_seq_out_of_range_or_without_autoincrement_fails_the_restore_and_keeps_the_state() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v INTEGER)", &[]).await;
        src.sql("f", "CREATE TABLE u (id INTEGER PRIMARY KEY, v INTEGER)", &[]).await;
        let dir = tempfile::TempDir::new().unwrap();
        let path = src.backup(dir.path(), "bk_seq", BackupScope::RelDomain("f".to_string())).await;
        let with_hw = |id: &str, hw: u64| {
            let body = edited_body(&path, |line| {
                if line["t"] == "rel-seq" {
                    line["hw"] = json!(hw);
                }
            });
            reseal(&dir.path().join(format!("{id}.ndjson")), &body);
        };
        let max = i64::MAX as u64;

        with_hw("bk_over", max + 1);
        let dst = server(1, false, true).await;
        let err = dst.restore(dir.path(), "bk_over", RestoreMode::FailIfExists, None).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "relational domain 'f', table 't': invalid schema: AUTOINCREMENT state 9223372036854775808 exceeds \
             9223372036854775807"
        );
        assert!(dst.control.directory().get("f").is_none());

        with_hw("bk_max", max);
        let restored = server(1, false, true).await;
        restored.restore(dir.path(), "bk_max", RestoreMode::FailIfExists, None).await.unwrap();
        let again = restored.backup(dir.path(), "bk_again", BackupScope::RelDomain("f".to_string())).await;
        let seq = archive_lines(&again).into_iter().find(|line| line["t"] == "rel-seq").unwrap();
        assert_eq!((seq["table"].as_str(), seq["hw"].as_u64()), (Some("t"), Some(max)));

        let mut body = edited_body(&path, |_| {});
        body.push(json!({"t": "rel-seq", "domain": "f", "table": "u", "hw": 5}).to_string());
        reseal(&dir.path().join("bk_extra.ndjson"), &body);
        let dst = server(1, false, true).await;
        let err = dst.restore(dir.path(), "bk_extra", RestoreMode::FailIfExists, None).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "relational domain 'f', table 'u': invalid schema: table 'u' has no AUTOINCREMENT column"
        );
        assert!(dst.control.directory().get("f").is_none());

        // The engine itself refuses both and keeps the state.
        let states = async || {
            let cut = restored.control.consistent_cut(Engine::Rel).await.unwrap();
            let snapshot = cut.read_of(restored.control.shard_of("f"));
            let mut states = Vec::new();
            for table in ["t", "u"] {
                let CatalogEntry::Table(table) = restored.rel("f").get_object("f", table).unwrap() else {
                    panic!("{table} is no table")
                };
                states.push(restored.rel("f").autoincrement_hw_at("f", table.table_id, snapshot).await.unwrap());
            }
            states
        };
        assert_eq!(states().await, [max, 0]);
        let err = restored.rel("f").raise_autoincrement("f", "t", max + 1).await.unwrap_err();
        let over = "invalid schema: AUTOINCREMENT state 9223372036854775808 exceeds 9223372036854775807";
        assert_eq!(err.to_string(), over);
        let err = restored.rel("f").raise_autoincrement("f", "u", 5).await.unwrap_err();
        assert_eq!(err.to_string(), "invalid schema: table 'u' has no AUTOINCREMENT column");
        assert_eq!(states().await, [max, 0]);
    })
}

#[test]
fn restore_changed_archive_reports_the_change_instead_of_a_table_error() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        for table in ["t", "u"] {
            src.sql("f", &format!("CREATE TABLE {table} (id INTEGER PRIMARY KEY, n TEXT)"), &[]).await;
            src.sql("f", &format!("INSERT INTO {table} VALUES (1, 'x')"), &[]).await;
        }
        let dir = tempfile::TempDir::new().unwrap();
        let path = src.backup(dir.path(), "bk_src", BackupScope::RelDomain("f".to_string())).await;
        let changed = edited_body(&path, |line| {
            if line["t"] == "rel-table" && line["name"] == "t" {
                assert_eq!(line["columns"][1]["type"], "TEXT");
                line["columns"][1]["type"] = json!("TEXX");
            }
        });
        // Sealed like the change, so that both have the same size.
        reseal(&path, &edited_body(&path, |_| {}));
        let size = std::fs::metadata(&path).unwrap().len();

        let dst = server(1, false, true).await;
        dst.create("f").await;
        dst.sql("f", "CREATE TABLE old_t (id INTEGER PRIMARY KEY)", &[]).await;
        let _purging = dst.purging();
        let params = dst.params(dir.path(), "bk_src", RestoreMode::Replace);
        let err = restore_during(params, || reseal(&path, &changed)).await.unwrap_err();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), size);
        assert_eq!(err.to_string(), ARCHIVE_CHANGED);
        assert!(dst.catalog("f").is_empty());
    })
}

// Each kind of data line for an engine the archive has no domain line of
// ends the restore on the spot, although the engine would take the line.
#[test]
fn restore_changed_archive_stops_at_every_kind_of_line_for_an_engine_it_lacks() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        src.create("d").await;
        src.create("docs").await;
        let store = src.owners_kv("d").store("d").await.unwrap();
        store.put(b"a", b"1").await.unwrap();
        store.put(b"b", b"2").await.unwrap();
        // Long, so that the added line and `b` stay within the verified length.
        store.put(b"c", &[b'3'; 500]).await.unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let kv_only = src.backup(dir.path(), "bk_kv", BackupScope::KvDomain("d".to_string())).await;
        let rel_only = src.backup(dir.path(), "bk_rel", BackupScope::RelDomain("docs".to_string())).await;

        let dst = server(1, true, true).await;
        dst.create("d").await;
        dst.sql("d", "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, n INTEGER)", &[]).await;
        let _purging = dst.purging();
        let column = json!({"name": "id", "type": "INTEGER", "nullable": false, "primary_key": true,
            "autoincrement": false, "unique": false});
        let lines = [
            json!({"t": "json-index", "domain": "d", "field": "x", "field_type": "string"}),
            json!({"t": "doc", "domain": "d", "key": "j", "version": 1, "content": {"x": 1}}),
            json!({"t": "rel-table", "domain": "d", "name": "u", "columns": [column], "indexes": []}),
            json!({"t": "rel-view", "domain": "d", "name": "v", "sql": "SELECT id FROM t"}),
            json!({"t": "rel-row", "domain": "d", "table": "t", "row": {"id": 9, "n": 1}}),
            json!({"t": "rel-seq", "domain": "d", "table": "t", "hw": 9}),
        ];
        let original = std::fs::read(&kv_only).unwrap();
        for line in lines {
            std::fs::write(&kv_only, &original).unwrap();
            let mut body = edited_body(&kv_only, |_| {});
            let b = body.len() - 2;
            body.insert(b, line.to_string());
            let mut params = dst.params(dir.path(), "bk_kv", RestoreMode::Replace);
            params.scan_batch_size = 1;
            let err = restore_during(params, || reseal(&kv_only, &body)).await.unwrap_err();
            assert_eq!(err.to_string(), ARCHIVE_CHANGED, "{line}");
            let store = dst.owners_kv("d").store("d").await.unwrap();
            assert_eq!(store.get(b"a").await.unwrap(), GetResult::Present(b"1".to_vec()), "{line}");
            assert_eq!(store.get(b"b").await.unwrap(), GetResult::Absent, "{line}");
        }
        assert!(dst.json("d").get_indexes("d").unwrap().is_empty());
        assert!(dst.json("d").get_document("d", "j").await.unwrap().is_none());
        assert_eq!(dst.catalog("d").len(), 1);
        let insert = dst.sql("d", "INSERT INTO t (n) VALUES (1)", &[]).await;
        assert_eq!(last_pk(insert), Some(ScalarValue::Integer(1)));

        // The same for a key of a domain the archive has only relational data of.
        let mut body = edited_body(&rel_only, |_| {});
        body.push(json!({"t": "kv", "domain": "docs", "k": "6b", "v": "76", "expires_at": 0}).to_string());
        dst.create("docs").await;
        let params = dst.params(dir.path(), "bk_rel", RestoreMode::Replace);
        let err = restore_during(params, || reseal(&rel_only, &body)).await.unwrap_err();
        assert_eq!(err.to_string(), ARCHIVE_CHANGED);
        let store = dst.owners_kv("docs").store("docs").await.unwrap();
        assert_eq!(store.get(b"k").await.unwrap(), GetResult::Absent);
    })
}

/// A view the engine refuses, here for the name of a table, fails the
/// restore, naming domain and view.
#[test]
fn a_refused_view_fails_the_restore_naming_the_view() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
        src.sql("f", "CREATE VIEW v AS SELECT id FROM t", &[]).await;
        let dir = tempfile::TempDir::new().unwrap();
        let path = src.backup(dir.path(), "bk_bad_view", BackupScope::RelDomain("f".to_string())).await;
        let body: Vec<String> = archive_lines(&path)
            .into_iter()
            .filter(|line| line["t"] != "checksum")
            .map(|mut line| {
                if line["t"] == "rel-view" {
                    line["name"] = json!("t");
                }
                line.to_string()
            })
            .collect();
        reseal(&path, &body);

        let dst = server(1, false, true).await;
        let err = dst.restore(dir.path(), "bk_bad_view", RestoreMode::FailIfExists, None).await.unwrap_err();
        let message = err.to_string();
        assert!(message.contains("'f'") && message.contains("view 't'"), "{message}");
    })
}

/// A view body no `CREATE VIEW` accepts comes back as stored; reading it
/// fails, and it blocks neither schema changes nor its own removal.
#[test]
fn view_body_restored_from_an_archive_fails_with_an_error() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
        src.sql("f", "CREATE TABLE t2 (id INTEGER PRIMARY KEY)", &[]).await;
        src.sql("f", "CREATE VIEW v AS SELECT id FROM t", &[]).await;
        let dir = tempfile::TempDir::new().unwrap();
        let path = src.backup(dir.path(), "bk_invalid_view", BackupScope::RelDomain("f".to_string())).await;
        let body: Vec<String> = archive_lines(&path)
            .into_iter()
            .filter(|line| line["t"] != "checksum")
            .map(|mut line| {
                if line["t"] == "rel-view" {
                    line["sql"] = json!("SELECT COUNT(*) FROM t");
                }
                line.to_string()
            })
            .collect();
        reseal(&path, &body);

        let dst = server(1, false, true).await;
        dst.restore(dir.path(), "bk_invalid_view", RestoreMode::FailIfExists, None).await.unwrap();
        let err = dst.rel("f").execute("f", "SELECT * FROM v", &[]).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid schema: stored definition of view 'v' is not a valid view body; drop the view and create it again"
        );
        dst.sql("f", "DROP TABLE t2", &[]).await;
        dst.sql("f", "DROP VIEW v", &[]).await;
    })
}

/// Domain `r` with key `k` set to `value`, document `d`, table `t` with one
/// row, and a permission of `worker` on the whole domain.
async fn domain_r(server: &Server, value: &str) {
    server.create("r").await;
    server.owners_kv("r").store("r").await.unwrap().put(b"k", value.as_bytes()).await.unwrap();
    server.json("r").put_document("r", "d", json!({"v": value})).await.unwrap();
    server.sql("r", "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)", &[]).await;
    server.sql("r", "INSERT INTO t VALUES (1, ?)", &[json!(value)]).await;
    let permission = crate::control::AuthChange::SetPermission {
        username: "worker".to_string(),
        domain: "r".to_string(),
        engine: None,
        access: crate::auth::AccessLevel::Read,
    };
    server.control.change_auth(permission).await.unwrap();
}

/// The key, the document and the row of domain `r`.
async fn contents_of_r(server: &Server) -> (GetResult, Option<Value>, Vec<Vec<ScalarValue>>) {
    let key = server.owners_kv("r").store("r").await.unwrap().get(b"k").await.unwrap();
    let doc = server.json("r").get_document("r", "d").await.unwrap().map(|d| d.content);
    (key, doc, server.rows("r", "SELECT * FROM t").await)
}

// `replace` replaces the engines the archive has: `kv:r` the keys alone,
// with documents, tables and permissions staying; `domain:r` all three.
// The domain itself stays throughout, with its creation time.
#[test]
fn replace_swaps_only_the_engines_of_the_archive_and_keeps_the_domain() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        domain_r(&src, "new").await;
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_kv_r", BackupScope::KvDomain("r".to_string())).await;
        src.backup(out.path(), "bk_domain_r", BackupScope::Domain("r".to_string())).await;

        let dst = server(1, true, true).await;
        domain_r(&dst, "old").await;
        let created_at = dst.control.directory().get("r").unwrap().created_at;
        let permission = || async { dst.control.system_store().get(b"__sys:auth:perm:worker:domain:r").await.unwrap() };
        let purging = dst.purging();

        dst.restore(out.path(), "bk_kv_r", RestoreMode::Replace, None).await.unwrap();
        let (key, doc, rows) = contents_of_r(&dst).await;
        assert_eq!(key, GetResult::Present(b"new".to_vec()));
        assert_eq!(doc, Some(json!({"v": "old"})), "documents stay");
        assert_eq!(rows, [[ScalarValue::Integer(1), ScalarValue::Text("old".to_string())]], "tables stay");
        assert!(permission().await.is_some(), "permissions stay");

        dst.restore(out.path(), "bk_domain_r", RestoreMode::Replace, None).await.unwrap();
        drop(purging);
        let (key, doc, rows) = contents_of_r(&dst).await;
        assert_eq!(key, GetResult::Present(b"new".to_vec()));
        assert_eq!(doc, Some(json!({"v": "new"})));
        assert_eq!(rows, [[ScalarValue::Integer(1), ScalarValue::Text("new".to_string())]]);
        assert!(permission().await.is_some(), "permissions stay");
        let entry = dst.control.directory().get("r").cloned().unwrap();
        assert_eq!((entry.state, entry.created_at, entry.purging), (Lifecycle::Active, created_at, vec![]));
    })
}

#[test]
fn calendar_date_restore_default_with_an_invalid_day_fails_the_restore() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY, ts TIMESTAMP)", &[]).await;
        let dir = tempfile::TempDir::new().unwrap();
        let path = src.backup(dir.path(), "bk_default", BackupScope::RelDomain("f".to_string())).await;
        let with_default = |id: &str, day: &str| {
            let body = edited_body(&path, |line| {
                if line["t"] == "rel-table" {
                    assert_eq!(line["columns"][1]["name"], "ts");
                    line["columns"][1]["default"] = json!({"kind": "literal", "value": day});
                }
            });
            reseal(&dir.path().join(format!("{id}.ndjson")), &body);
        };

        with_default("bk_bad", "2026-02-31T00:00:00Z");
        let dst = server(1, false, true).await;
        let err = dst.restore(dir.path(), "bk_bad", RestoreMode::FailIfExists, None).await.unwrap_err();
        let reason = "relational domain 'f', table 't': type mismatch in TIMESTAMP value for ts: \
                      expected UTC ISO-8601 or millis, got unparseable";
        assert!(err.to_string().contains(reason), "{err}");
        assert_eq!(dst.state("f"), None);

        with_default("bk_leap", "2024-02-29T00:00:00Z");
        let dst = server(1, false, true).await;
        dst.restore(dir.path(), "bk_leap", RestoreMode::FailIfExists, None).await.unwrap();
        dst.sql("f", "INSERT INTO t (id) VALUES (1)", &[]).await;
        assert_eq!(dst.rows("f", "SELECT ts FROM t").await, [[ScalarValue::Timestamp(1_709_164_800_000)]]);
    })
}

#[test]
fn timestamp_range_restore_row_outside_the_range_fails_the_restore() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY, ts TIMESTAMP)", &[]).await;
        src.sql("f", "INSERT INTO t VALUES (1, 253402300799999)", &[]).await;
        let dir = tempfile::TempDir::new().unwrap();
        src.backup(dir.path(), "bk_edge", BackupScope::RelDomain("f".to_string())).await;
        let over = src.backup(dir.path(), "bk_over", BackupScope::RelDomain("f".to_string())).await;

        let dst = server(1, false, true).await;
        dst.restore(dir.path(), "bk_edge", RestoreMode::FailIfExists, None).await.unwrap();
        assert_eq!(dst.rows("f", "SELECT ts FROM t").await, [[ScalarValue::Timestamp(253_402_300_799_999)]]);

        let body = edited_body(&over, |line| {
            if line["t"] == "rel-row" {
                assert_eq!(line["row"]["ts"], json!(253_402_300_799_999i64));
                line["row"]["ts"] = json!(253_402_300_800_000i64);
            }
        });
        reseal(&over, &body);
        let dst = server(1, false, true).await;
        let err = dst.restore(dir.path(), "bk_over", RestoreMode::FailIfExists, None).await.unwrap_err();
        let message = err.to_string();
        let reason = "type mismatch in TIMESTAMP value for ts: expected millis from -62167219200000 to \
                      253402300799999 (years 0000 to 9999), got 253402300800000";
        assert!(message.contains("'f'") && message.contains("'t'") && message.contains(reason), "{message}");
        assert_eq!(dst.state("f"), None);
    })
}

impl Server {
    async fn put(&self, domain: &str, key: &str, value: &str) {
        self.owners_kv(domain).store(domain).await.unwrap().put(key.as_bytes(), value.as_bytes()).await.unwrap();
    }

    /// The value of `key` in `domain`; `None` without one.
    async fn value(&self, domain: &str, key: &str) -> Option<String> {
        match self.owners_kv(domain).store(domain).await.unwrap().get(key.as_bytes()).await.unwrap() {
            GetResult::Present(value) => Some(String::from_utf8(value).unwrap()),
            _ => None,
        }
    }

    fn state(&self, domain: &str) -> Option<Lifecycle> {
        self.control.directory().get(domain).map(|entry| entry.state)
    }

    /// Deletes `domain` and waits until the running purgers have removed it.
    async fn delete_for_good(&self, domain: &str) {
        self.control.delete_domain(domain).await.unwrap();
        let gone = async {
            while self.state(domain).is_some() {
                compio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        // Upper bound against hanging only.
        compio::time::timeout(Duration::from_secs(10), gone).await.expect("the domain is never purged");
    }
}

/// Domain `a` with key `k`, document `j` and table `t` holding `value`, the
/// table once per id of `ids`.
async fn domain_a(server: &Server, value: &str, ids: &[i64]) {
    server.create("a").await;
    server.put("a", "k", value).await;
    server.json("a").put_document("a", "j", json!({"v": value})).await.unwrap();
    server.sql("a", "CREATE TABLE t (id INTEGER PRIMARY KEY, f TEXT)", &[]).await;
    for id in ids {
        server.sql("a", "INSERT INTO t VALUES (?, ?)", &[json!(id), json!(value)]).await;
    }
}

/// The archive `bk_src` of the domains `a`, `default` and `z`.
async fn archived_a_and_z() -> (tempfile::TempDir, PathBuf) {
    let src = server(1, true, true).await;
    domain_a(&src, "new", &[1, 2]).await;
    src.create("z").await;
    for sql in [
        "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, f TEXT NOT NULL)",
        "INSERT INTO t VALUES (1, 'x'), (2, 'y')",
        "CREATE TABLE s (id INTEGER PRIMARY KEY, g TEXT)",
        "CREATE INDEX s_g ON s (g)",
        "CREATE VIEW v AS SELECT id FROM t",
    ] {
        src.sql("z", sql, &[]).await;
    }
    let out = tempfile::TempDir::new().unwrap();
    let path = src.backup(out.path(), "bk_src", BackupScope::All).await;
    (out, path)
}

/// A server whose domain `a` holds other data than the archive.
async fn target_with_a() -> Server {
    let dst = server(1, true, true).await;
    domain_a(&dst, "old", &[1]).await;
    dst
}

fn journals_in(dir: &Path) -> Vec<String> {
    let names = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap());
    names.filter(|name| name.ends_with(".restore")).collect()
}

/// Asserts that a restore into [`target_with_a`] left no trace.
async fn assert_nothing_changed(dst: &Server, out: &Path) {
    assert_eq!(dst.value("a", "k").await.as_deref(), Some("old"));
    assert_eq!(dst.json("a").get_document("a", "j").await.unwrap().unwrap().content, json!({"v": "old"}));
    let row = [ScalarValue::Integer(1), ScalarValue::Text("old".to_string())];
    assert_eq!(dst.rows("a", "SELECT * FROM t").await, [row]);
    assert_eq!(dst.state("z"), None);
    assert_eq!(journals_in(out), Vec::<String>::new());
}

/// Rewrites the archive at `path` with its lines as `edit` leaves them.
fn edit_archive(path: &Path, edit: impl FnOnce(&mut Vec<Value>)) {
    let mut lines = archive_lines(path);
    lines.retain(|line| line["t"] != "checksum");
    edit(&mut lines);
    reseal(path, &lines.iter().map(Value::to_string).collect::<Vec<_>>());
}

/// The last line of kind `t` of `domain` whose `field` is `name`.
fn line_of<'a>(lines: &'a mut [Value], t: &str, domain: &str, field: &str, name: &str) -> &'a mut Value {
    let found = lines.iter_mut().rfind(|line| line["t"] == t && line["domain"] == domain && line[field] == name);
    found.unwrap_or_else(|| panic!("no {t} line of {name} in {domain}"))
}

/// Restores the edited archive with `replace` over other data, which must
/// refuse it and leave everything as it was.
async fn refused_unchanged(edit: impl FnOnce(&mut Vec<Value>)) -> anyhow::Error {
    let (out, path) = archived_a_and_z().await;
    edit_archive(&path, edit);
    let dst = target_with_a().await;
    let _purging = dst.purging();
    let err = dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap_err();
    assert_nothing_changed(&dst, out.path()).await;
    err
}

#[test]
fn restore_precheck_unknown_column_type_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let bogus = |lines: &mut Vec<Value>| {
            let table = line_of(lines, "rel-table", "z", "name", "t");
            assert_eq!(table["columns"][1]["name"], "f");
            table["columns"][1]["type"] = json!("bogus");
        };
        let err = refused_unchanged(bogus).await;
        assert_eq!(err.to_string(), "relational domain 'z', table 't': unknown type 'bogus' of column 'f'");

        let (out, path) = archived_a_and_z().await;
        edit_archive(&path, bogus);
        let content = std::fs::read_to_string(&path).unwrap();
        let (new, other) = (format!("\"v\":\"{}\"", hex::encode("new")), format!("\"v\":\"{}\"", hex::encode("nex")));
        assert!(content.contains(&new));
        std::fs::write(&path, content.replace(&new, &other)).unwrap();
        let dst = target_with_a().await;
        let _purging = dst.purging();
        let err = dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap_err();
        assert_eq!(err.to_string(), "invalid_backup_file: checksum mismatch");
        assert_nothing_changed(&dst, out.path()).await;
    })
}

#[test]
fn restore_precheck_refused_primary_key_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let err = refused_unchanged(|lines| {
            let table = line_of(lines, "rel-table", "z", "name", "s");
            assert_eq!(table["columns"][0]["name"], "id");
            table["columns"][0]["type"] = json!("REAL");
        })
        .await;
        let reason = "relational domain 'z', table 's': invalid schema: primary key 'id' must be Integer or Text";
        assert_eq!(err.to_string(), reason);
    })
}

#[test]
fn restore_precheck_table_limit_is_checked_on_both_sides() {
    crate::core::engine_runtime::block_on(async {
        let with_copies = |count: usize| {
            move |lines: &mut Vec<Value>| {
                lines.retain(|line| {
                    line["domain"] != "z" || !["rel-view", "rel-row", "rel-seq"].contains(&line["t"].as_str().unwrap())
                });
                let mut copy = line_of(lines, "rel-table", "z", "name", "s").clone();
                copy["indexes"] = json!([]);
                for i in 0..count {
                    copy["name"] = json!(format!("s{i}"));
                    lines.push(copy.clone());
                }
            }
        };
        let (out, path) = archived_a_and_z().await;
        edit_archive(&path, with_copies(254));
        let dst = target_with_a().await;
        let _purging = dst.purging();
        dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap();
        assert_eq!(dst.catalog("z").len(), 256);
        assert_eq!(dst.value("a", "k").await.as_deref(), Some("new"));

        let err = refused_unchanged(with_copies(255)).await;
        let reason = "relational domain 'z', table 's254': limit exceeded: max_tables_per_domain (max 256)";
        assert_eq!(err.to_string(), reason);
    })
}

#[test]
fn restore_precheck_taken_object_or_index_name_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let err = refused_unchanged(|lines| line_of(lines, "rel-view", "z", "name", "v")["name"] = json!("t")).await;
        assert_eq!(err.to_string(), "relational domain 'z', view 't': object 't' already exists in domain 'z'");

        let err = refused_unchanged(|lines| {
            let indexes = json!([{"name": "s_g", "column": "f", "unique": false}]);
            line_of(lines, "rel-table", "z", "name", "t")["indexes"] = indexes;
        })
        .await;
        assert_eq!(err.to_string(), "relational domain 'z', table 's': index 's_g' already exists in domain 'z'");
    })
}

#[test]
fn restore_precheck_row_without_a_not_null_value_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let err =
            refused_unchanged(|lines| line_of(lines, "rel-row", "z", "table", "t")["row"]["f"] = Value::Null).await;
        assert_eq!(err.to_string(), "relational domain 'z', table 't': column 'f' of table 't' must not be NULL");
    })
}

#[test]
fn restore_precheck_row_with_an_unknown_column_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let err = refused_unchanged(|lines| line_of(lines, "rel-row", "z", "table", "t")["row"]["nope"] = json!(1)).await;
        assert_eq!(err.to_string(), "relational domain 'z', table 't': column 'nope' not found on table 't'");
    })
}

#[test]
fn restore_precheck_row_of_a_missing_table_or_a_view_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let row_of = |table: &'static str| {
            move |lines: &mut Vec<Value>| {
                lines.push(json!({"t": "rel-row", "domain": "z", "table": table, "row": {"id": 1}}));
            }
        };
        let err = refused_unchanged(row_of("ghost")).await;
        assert_eq!(err.to_string(), "relational domain 'z', table 'ghost': table 'ghost' not found in domain 'z'");
        let err = refused_unchanged(row_of("v")).await;
        assert_eq!(err.to_string(), "relational domain 'z', table 'v': 'v' is a view and is not writable");
    })
}

#[test]
fn restore_precheck_autoincrement_state_out_of_range_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let over = i64::MAX as u64 + 1;
        let err = refused_unchanged(|lines| line_of(lines, "rel-seq", "z", "table", "t")["hw"] = json!(over)).await;
        assert_eq!(
            err.to_string(),
            "relational domain 'z', table 't': invalid schema: AUTOINCREMENT state 9223372036854775808 exceeds \
             9223372036854775807"
        );
    })
}

#[test]
fn restore_precheck_malformed_row_line_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let err = refused_unchanged(|lines| {
            line_of(lines, "rel-row", "z", "table", "t").as_object_mut().unwrap().remove("row");
        })
        .await;
        assert!(matches!(backup_error(&err), Some(BackupError::InvalidBackupFile(_))), "{err}");
        assert!(err.to_string().starts_with("invalid_backup_file: malformed line in backup archive:"), "{err}");
    })
}

#[test]
fn restore_precheck_invalid_domain_name_creates_nothing() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, false).await;
        src.create("a").await;
        src.put("a", "k", "new").await;
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_src", BackupScope::KvDomain("a".to_string())).await;
        edit_archive(&path, |lines| {
            let at = lines.iter().position(|line| line["t"] == "kv-domain").unwrap();
            let mut invalid = lines[at].clone();
            invalid["name"] = json!("b.c");
            lines.insert(at + 1, invalid);
        });
        let reason = "invalid domain name 'b.c': allowed are [a-zA-Z0-9_-], 1 to 50 characters";

        let dst = server(1, false, false).await;
        let err = dst.restore(out.path(), "bk_src", RestoreMode::FailIfExists, None).await.unwrap_err();
        assert_eq!(err.to_string(), reason);
        assert_eq!(dst.state("a"), None);

        dst.create("a").await;
        dst.put("a", "k", "old").await;
        let _purging = dst.purging();
        let err = dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap_err();
        assert_eq!(err.to_string(), reason);
        assert_eq!(dst.value("a", "k").await.as_deref(), Some("old"));
    })
}

#[test]
fn restore_precheck_name_on_a_taken_prefix_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let [a, b] = testing::names_sharing_a_prefix();
        let src = server(1, false, false).await;
        for name in ["-", b] {
            src.create(name).await;
            src.put(name, "k", "new").await;
        }
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_src", BackupScope::All).await;

        let dst = server(1, false, false).await;
        dst.create(a).await;
        dst.create("-").await;
        dst.put("-", "k", "old").await;
        let _purging = dst.purging();
        let err = dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap_err();
        assert_eq!(err.to_string(), testing::collision_text(b, a));
        assert_eq!(dst.value("-", "k").await.as_deref(), Some("old"));
        assert_eq!(dst.state(b), None);
    })
}

#[test]
fn restore_precheck_refused_writes_change_nothing() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_a_and_z().await;
        let dst = target_with_a().await;
        let _purging = dst.purging();
        let resources = dst.control.resources();
        resources.block_for_test(false, false);
        let err = dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap_err();
        assert_eq!(err.to_string(), resources.check_write().unwrap_err().to_string());
        resources.unblock_for_test();
        assert_nothing_changed(&dst, out.path()).await;
    })
}

/// The archive `bk_src` of a server without the JSON engine, with `new` under
/// `k` in `a` and `x` under `k` in `b`.
async fn archived_a_and_b() -> tempfile::TempDir {
    let src = server(1, false, true).await;
    for (name, value) in [("a", "new"), ("b", "x")] {
        src.create(name).await;
        src.put(name, "k", value).await;
    }
    let out = tempfile::TempDir::new().unwrap();
    src.backup(out.path(), "bk_src", BackupScope::All).await;
    out
}

/// A server with `old` under `k` in `a` and with `b` being deleted.
async fn target_with_b_deleted(json: bool) -> Server {
    let dst = server(1, json, true).await;
    dst.create("a").await;
    dst.put("a", "k", "old").await;
    dst.create("b").await;
    dst.control.delete_domain("b").await.unwrap();
    dst
}

#[test]
fn restore_precheck_waits_for_deleted_targets_before_the_first_write() {
    crate::core::engine_runtime::block_on(async {
        let out = archived_a_and_b().await;
        let dst = target_with_b_deleted(true).await;
        let mut restore = pin!(dst.restore(out.path(), "bk_src", RestoreMode::Replace, None));
        // Nothing purges `b` yet: the restore cannot end, whatever the bound.
        let early = compio::time::timeout(Duration::from_secs(2), restore.as_mut()).await;
        assert!(early.is_err(), "the restore ended while its target was being deleted");
        assert_eq!(dst.value("a", "k").await.as_deref(), Some("old"));

        let _purging = dst.purging();
        restore.await.unwrap();
        assert_eq!(dst.value("a", "k").await.as_deref(), Some("new"));
        assert_eq!(dst.value("b", "k").await.as_deref(), Some("x"));
    })
}

#[test]
fn restore_precheck_deleted_target_waiting_for_a_switched_off_engine_fails_at_once() {
    crate::core::engine_runtime::block_on(async {
        let out = archived_a_and_b().await;
        let dst = target_with_b_deleted(false).await;
        let _purging = dst.purging();
        let restore = dst.restore(out.path(), "bk_src", RestoreMode::Replace, None);
        // Upper bound against hanging only.
        let ended = compio::time::timeout(Duration::from_secs(5), restore).await;
        assert_eq!(
            ended.expect("the restore waits for an engine that is off").unwrap_err().to_string(),
            "domain 'b' is being deleted and waits for the json engine, which is switched off; start the server with \
             that engine enabled, or restore a single-domain archive into another domain with into_domain"
        );
        assert_eq!(dst.value("a", "k").await.as_deref(), Some("old"));
    })
}

#[test]
fn restore_precheck_two_new_names_on_one_prefix_create_nothing() {
    crate::core::engine_runtime::block_on(async {
        let [a, b] = testing::names_sharing_a_prefix();
        let src = server(1, false, false).await;
        src.create(a).await;
        src.put(a, "k", "new").await;
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_src", BackupScope::KvDomain(a.to_string())).await;
        edit_archive(&path, |lines| {
            let mut copies: Vec<Value> = lines[1..].to_vec();
            for copy in &mut copies {
                let field = if copy["t"] == "kv-domain" { "name" } else { "domain" };
                assert_eq!(copy[field], a);
                copy[field] = json!(b);
            }
            lines.extend(copies);
        });

        let dst = server(1, false, false).await;
        let err = dst.restore(out.path(), "bk_src", RestoreMode::FailIfExists, None).await.unwrap_err();
        assert_eq!(err.to_string(), testing::collision_text(a.max(b), a.min(b)));
        assert_eq!((dst.state(a), dst.state(b)), (None, None));
    })
}

#[test]
fn restore_precheck_refused_row_in_a_domain_replace_empties_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let err = refused_unchanged(|lines| line_of(lines, "rel-row", "a", "table", "t")["row"]["nope"] = json!(1)).await;
        assert_eq!(err.to_string(), "relational domain 'a', table 't': column 'nope' not found on table 't'");
    })
}

#[test]
fn restore_precheck_names_the_into_domain_target() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("z").await;
        src.sql("z", "CREATE TABLE t (id INTEGER PRIMARY KEY, f TEXT NOT NULL)", &[]).await;
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_src", BackupScope::RelDomain("z".to_string())).await;
        edit_archive(&path, |lines| {
            line_of(lines, "rel-table", "z", "name", "t")["columns"][1]["type"] = json!("bogus");
        });

        let dst = server(1, false, true).await;
        let err = dst.restore(out.path(), "bk_src", RestoreMode::FailIfExists, Some("z2")).await.unwrap_err();
        assert_eq!(err.to_string(), "relational domain 'z2', table 't': unknown type 'bogus' of column 'f'");
        assert_eq!(dst.state("z2"), None);
    })
}

/// A table whose definition exceeds the largest value the storage takes: one
/// added column at a time, on a server with a higher limit.
#[test]
fn restore_precheck_table_over_the_value_limit_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let dir = tempfile::TempDir::new().unwrap();
        let rel_root = dir.path().join("rel");
        let config = RelStoreConfig { max_row_size: 2 * 1024 * 1024, ..Default::default() };
        let src = server_limited(dir, Some(&rel_root), 1, true, LsmEngineConfig::default(), config).await;
        domain_a(&src, "new", &[1, 2]).await;
        src.create("z").await;
        src.sql("z", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
        for i in 0..10 {
            let default = "x".repeat(60_000);
            src.sql("z", &format!("ALTER TABLE t ADD COLUMN c{i} TEXT DEFAULT '{default}'"), &[]).await;
        }
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_src", BackupScope::All).await;

        let dst = target_with_a().await;
        let _purging = dst.purging();
        let err = dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap_err();
        assert_over_the_value_limit(&err, "relational domain 'z', table 't'");
        assert_nothing_changed(&dst, out.path()).await;
    })
}

#[test]
fn restore_precheck_view_over_the_value_limit_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let sql = format!("SELECT id FROM t WHERE f = '{}'", "x".repeat(600_000));
        let err = refused_unchanged(|lines| line_of(lines, "rel-view", "z", "name", "v")["sql"] = json!(sql)).await;
        assert_over_the_value_limit(&err, "relational domain 'z', view 'v'");
    })
}

fn assert_over_the_value_limit(err: &anyhow::Error, object: &str) {
    let text = err.to_string();
    assert!(text.starts_with(&format!("{object}: storage error: Value length ")), "{text}");
    assert!(text.ends_with(" exceeds maximum of 524288 bytes"), "{text}");
}

/// Names whose keys the storage of the target refuses: a table and a view of
/// a domain to create, and a domain that outlived a cut of the key limit,
/// with a table in the archive and without.
#[test]
fn restore_precheck_names_over_the_key_limit_change_nothing() {
    crate::core::engine_runtime::block_on(async {
        let long = "l".repeat(30);
        let rel_root = tempfile::TempDir::new().unwrap();
        let before = server_on(tempfile::TempDir::new().unwrap(), Some(rel_root.path()), 1, true).await;
        before.create(&long).await;
        before.rel(&long).shutdown().await;
        let config = RelStoreConfig { lsm: RelLsmConfig { max_key_length: 45 }, ..Default::default() };
        let dir = tempfile::TempDir::new().unwrap();
        let dst = server_limited(dir, Some(rel_root.path()), 1, true, LsmEngineConfig::default(), config).await;
        domain_a(&dst, "old", &[1]).await;
        dst.put(&long, "k", "old").await;
        let _purging = dst.purging();

        let in_long = format!("relational domain '{long}', table 't': storage error: Key length 52");
        let cases = [
            (["z", "t"], long.as_str(), format!("relational domain 'z', table '{long}': storage error: Key length 51")),
            (["z", "v"], long.as_str(), format!("relational domain 'z', view '{long}': storage error: Key length 51")),
            ([&long, "t"], "t", in_long),
            ([&long, ""], "", "Key length 47".to_string()),
        ];
        for ([domain, object], name, reason) in cases {
            let src = server(1, true, true).await;
            domain_a(&src, "new", &[1, 2]).await;
            src.create(domain).await;
            src.put(domain, "k", "new").await;
            match object {
                "t" => drop(src.sql(domain, &format!("CREATE TABLE {name} (id INTEGER PRIMARY KEY)"), &[]).await),
                "v" => {
                    src.sql(domain, "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
                    src.sql(domain, &format!("CREATE VIEW {name} AS SELECT id FROM t"), &[]).await;
                }
                _ => {}
            }
            let out = tempfile::TempDir::new().unwrap();
            src.backup(out.path(), "bk_src", BackupScope::All).await;
            let err = dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap_err();
            assert_eq!(err.to_string(), format!("{reason} exceeds maximum of 45 bytes"));
            assert_nothing_changed(&dst, out.path()).await;
            assert_eq!(dst.value(&long, "k").await.as_deref(), Some("old"));
        }
    })
}

/// A name every engine of the target must take, although the archive has
/// nothing of the one that refuses it.
#[test]
fn restore_precheck_new_name_over_the_key_limit_of_an_engine_creates_nothing() {
    crate::core::engine_runtime::block_on(async {
        let long = "l".repeat(30);
        let src = server(1, true, true).await;
        for name in ["a", &long] {
            src.create(name).await;
            src.sql(name, "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
        }
        src.control.delete_domain("default").await.unwrap();
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_src", BackupScope::Rel).await;

        let kv = LsmEngineConfig { max_key_length: 40, ..Default::default() };
        let dir = tempfile::TempDir::new().unwrap();
        let rel_root = dir.path().join("rel");
        let dst = server_limited(dir, Some(&rel_root), 1, true, kv, RelStoreConfig::default()).await;
        let err = dst.restore(out.path(), "bk_src", RestoreMode::FailIfExists, None).await.unwrap_err();
        assert_eq!(err.to_string(), "Key length 43 exceeds maximum of 40 bytes");
        assert!(err.downcast_ref::<RestoreFailed>().is_none(), "the restore changed a domain");
        assert_eq!((dst.state("a"), dst.state(&long)), (None, None));
    })
}

/// The end of `restore`, once `act` has run beside it.
async fn beside<T>(restore: impl Future<Output = T>, act: impl Future<Output = ()>) -> T {
    match select(pin!(restore), pin!(act)).await {
        Either::Left(_) => panic!("the restore ended before the test had acted"),
        Either::Right(((), restore)) => restore.await,
    }
}

/// The affected domains and the way on that a restore aborted with.
fn aborted(err: &anyhow::Error) -> (Vec<&str>, &str) {
    let failed = err.downcast_ref::<RestoreFailed>().unwrap_or_else(|| panic!("no abort after a write: {err}"));
    (failed.affected.iter().map(String::as_str).collect(), &failed.next)
}

const D_EMPTIED: &str = "domain 'd': engines kv, json, rel were emptied and hold at most part of the archive";
const DEFAULT_EMPTIED: &str =
    "domain 'default': engines kv, json, rel were emptied and hold at most part of the archive";

/// Domain `d` with a key, a document and a table named `key`, `doc` and
/// `table`, the table with one row.
async fn domain_d(server: &Server, key: &str, doc: &str, table: &str) {
    server.create("d").await;
    server.put("d", key, "v").await;
    server.json("d").put_document("d", doc, json!({"n": 1})).await.unwrap();
    server.sql("d", &format!("CREATE TABLE {table} (id INTEGER PRIMARY KEY)"), &[]).await;
    server.sql("d", &format!("INSERT INTO {table} VALUES (1)"), &[]).await;
}

/// The archive `bk_src` of `d` as [`domain_d`] builds it and, for the scope
/// `all`, of `default` and of `y` with the key `ky`.
async fn archived_d(scope: BackupScope) -> (tempfile::TempDir, PathBuf) {
    let src = server(1, true, true).await;
    domain_d(&src, "k1", "j1", "t").await;
    src.create("y").await;
    src.put("y", "ky", "v").await;
    let out = tempfile::TempDir::new().unwrap();
    let path = src.backup(out.path(), "bk_src", scope).await;
    (out, path)
}

/// Asserts that `d` holds what the archive has of it and nothing older.
async fn assert_d_restored(dst: &Server) {
    assert_eq!(dst.value("d", "k1").await.as_deref(), Some("v"));
    assert_eq!(dst.value("d", "old").await, None);
    assert!(dst.json("d").get_document("d", "j1").await.unwrap().is_some());
    assert!(dst.json("d").get_document("d", "j2").await.unwrap().is_none());
    assert_eq!(dst.rows("d", "SELECT id FROM t").await, [[ScalarValue::Integer(1)]]);
    assert!(dst.rel("d").get_object("d", "u").is_err());
}

#[test]
fn restore_abort_after_a_change_in_place_lists_the_domains_and_a_second_replace_completes() {
    crate::core::engine_runtime::block_on(async {
        let (out, path) = archived_d(BackupScope::All).await;
        let dst = server(1, true, true).await;
        domain_d(&dst, "old", "j2", "u").await;
        let _purging = dst.purging();
        let original = std::fs::read(&path).unwrap();
        let change = || {
            edit_archive(&path, |lines| {
                let k1 = lines.iter_mut().find(|line| line["t"] == "kv" && line["k"] == hex::encode("k1")).unwrap();
                k1["v"] = json!(hex::encode("w"));
            })
        };
        let err = restore_during(dst.params(out.path(), "bk_src", RestoreMode::Replace), change).await.unwrap_err();
        assert_eq!(err.to_string(), ARCHIVE_CHANGED);
        let y = "domain 'y': created by the restore and is being deleted, together with its permissions";
        assert_eq!(aborted(&err), (vec![D_EMPTIED, DEFAULT_EMPTIED, y], next_steps("bk_src", None).as_str()));
        assert_ne!(dst.state("y"), Some(Lifecycle::Active));

        std::fs::write(&path, original).unwrap();
        dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap();
        assert_d_restored(&dst).await;
        assert_eq!(dst.state("y"), Some(Lifecycle::Active));
        assert_eq!(dst.value("y", "ky").await.as_deref(), Some("v"));
    })
}

#[test]
fn restore_abort_in_preparation_deletes_the_domains_it_created() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, false).await;
        for name in ["a", "c"] {
            src.create(name).await;
            src.put(name, "k", name).await;
        }
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_src", BackupScope::All).await;

        // With every engine on: a deletion ends only once each one has purged.
        let dst = server(1, true, true).await;
        let _purging = dst.purging();
        dst.delete_for_good("default").await;

        let hook = Arc::new(TestHook::default());
        let params = RestoreParams {
            prepare_parked: Some(Arc::clone(&hook)),
            ..dst.params(out.path(), "bk_src", RestoreMode::FailIfExists)
        };
        let act = async {
            hook.reached.notified().await;
            assert_eq!(dst.state("a"), None);
            dst.create("c").await;
            hook.release.notify_one();
        };
        let err = beside(run_bounded(params), act).await.unwrap_err();
        assert_eq!(err.to_string(), "domain_exists: c");
        let a = "domain 'a': created by the restore and is being deleted, together with its permissions";
        assert_eq!(aborted(&err).0, [a]);
        assert_ne!(dst.state("a"), Some(Lifecycle::Active));
        assert_eq!((dst.state("c"), dst.value("c", "k").await), (Some(Lifecycle::Active), None));
        assert_eq!(dst.state("default"), None);

        dst.restore(out.path(), "bk_src", RestoreMode::Replace, None).await.unwrap();
        for name in ["a", "c"] {
            assert_eq!(dst.value(name, "k").await.as_deref(), Some(name));
        }
    })
}

#[test]
fn restore_abort_lists_a_created_domain_it_could_not_delete() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        src.create("d").await;
        src.put("d", "k1", "v").await;
        src.create("y").await;
        src.sql("y", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
        src.sql("y", "INSERT INTO t VALUES (1)", &[]).await;
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_src", BackupScope::All).await;

        let dst = server(1, true, true).await;
        dst.create("d").await;
        dst.put("d", "old", "v").await;
        let purging = dst.purging();
        let hook = Arc::new(TestHook::default());
        let params = RestoreParams {
            apply_parked: Some(Arc::clone(&hook)),
            ..dst.params(out.path(), "bk_src", RestoreMode::Replace)
        };
        let act = async {
            hook.reached.notified().await;
            // `y` stays in deletion.
            drop(purging);
            dst.control.delete_domain("y").await.unwrap();
            hook.release.notify_one();
        };
        let err = beside(run_bounded(params), act).await.unwrap_err();
        assert!(err.to_string().starts_with("relational domain 'y', table 't': "), "{err}");
        let y = "domain 'y': created by the restore and holds at most part of the archive; deleting it failed: domain \
                 'y' is being deleted";
        assert_eq!(aborted(&err).0, [D_EMPTIED, DEFAULT_EMPTIED, y]);
    })
}

fn manager_over(dst: &Server, dir: &Path) -> Arc<BackupManager> {
    let config = BackupConfig { enabled: true, dir: dir.to_string_lossy().into_owned(), schedule: Vec::new() };
    BackupManager::new(&config, Arc::clone(&dst.control), archive_line_limit(&LuraConfig::default())).unwrap()
}

/// The status of a restore of `backup` through `manager` once it ended.
async fn restored_by(manager: &Arc<BackupManager>, backup: &str, mode: RestoreMode) -> RestoreStatus {
    let (id, job) = manager.start_restore(backup, mode, None, false).await.unwrap();
    // Upper bound against hanging only.
    compio::time::timeout(Duration::from_secs(10), job).await.expect("the job never ends").unwrap();
    manager.get_restore_status(&id).unwrap()
}

fn entries(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected.iter().map(|(key, text)| (key.to_string(), text.to_string())).collect()
}

fn counts(status: &RestoreStatus) -> (u64, u64, u64) {
    (status.imported, status.skipped, status.failed)
}

/// Writes the archive `id` of domain `f`, whose table `t` has two rows, with
/// `row` in place of the second.
async fn archive_f(dir: &Path, id: &str, row: Value) {
    let src = server(1, false, true).await;
    src.create("f").await;
    src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY, n TEXT NOT NULL)", &[]).await;
    src.sql("f", "INSERT INTO t VALUES (1, 'one'), (2, 'two')", &[]).await;
    let path = src.backup(dir, id, BackupScope::RelDomain("f".to_string())).await;
    edit_archive(&path, |lines| line_of(lines, "rel-row", "f", "table", "t")["row"] = row);
}

#[test]
fn restore_abort_job_lists_the_affected_domains() {
    crate::core::engine_runtime::block_on(async {
        let out = tempfile::TempDir::new().unwrap();
        archive_f(out.path(), "bk_twice", json!({"id": 1, "n": "two"})).await;
        let dst = server(1, false, true).await;
        let status = restored_by(&manager_over(&dst, out.path()), "bk_twice", RestoreMode::FailIfExists).await;

        assert_eq!((status.state, counts(&status)), (RestoreState::Failed, (0, 0, 0)));
        let expected = entries(&[
            ("_restore_", "relational domain 'f', table 't': duplicate primary key in table 't'"),
            ("_affected_", "domain 'f': created by the restore and is being deleted, together with its permissions"),
            ("_next_", &next_steps("bk_twice", None)),
        ]);
        assert_eq!(status.errors, expected);
        assert_ne!(dst.state("f"), Some(Lifecycle::Active));
        assert_eq!(journals_in(out.path()), Vec::<String>::new());
    })
}

const INTERRUPTED: &str =
    "the server stopped while this restore was running or just after it ended; the domains below may be affected";

#[test]
fn restore_abort_after_a_restart_reports_without_deleting() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::All).await;
        let dst = server(1, true, true).await;
        domain_d(&dst, "old", "j2", "u").await;
        let _purging = dst.purging();
        let mut manager = manager_over(&dst, out.path());
        let hook = Arc::new(TestHook::default());
        Arc::get_mut(&mut manager).unwrap().set_step_parked(Arc::clone(&hook));
        let (id, job) = manager.start_restore("bk_src", RestoreMode::Replace, None, false).await.unwrap();
        let journal = out.path().join(format!("{id}.restore"));
        let until_y = async {
            loop {
                hook.reached.notified().await;
                if std::fs::read_to_string(&journal).unwrap().contains(r#"{"create":"y"}"#) {
                    break;
                }
                hook.release.notify_one();
            }
        };
        match select(pin!(job), pin!(until_y)).await {
            Either::Left(_) => panic!("the job ended before it was to create y"),
            // The crash: the job is dropped with this statement.
            Either::Right(_) => {}
        }
        drop(manager);

        let restarted = manager_over(&dst, out.path());
        let status = restarted.get_restore_status(&id).unwrap();
        assert_eq!((status.state, counts(&status)), (RestoreState::Failed, (0, 0, 0)));
        let may_be_emptied = |name: &str| {
            format!("domain '{name}': engines kv, json, rel may have been emptied and may hold only part of the archive")
        };
        let y = "domain 'y': may have been created by the restore and may hold only part of the archive; it was not \
                 deleted";
        let expected = entries(&[
            ("_restore_", INTERRUPTED),
            ("_affected_", &may_be_emptied("d")),
            ("_affected_", &may_be_emptied("default")),
            ("_affected_", y),
            ("_next_", &next_steps("bk_src", None)),
        ]);
        assert_eq!(status.errors, expected);
        assert_eq!((dst.state("d"), dst.state("y")), (Some(Lifecycle::Active), None));
        assert_eq!(journals_in(out.path()), Vec::<String>::new());

        let status = restored_by(&restarted, "bk_src", RestoreMode::Replace).await;
        assert_eq!(status.state, RestoreState::Complete, "{:?}", status.errors);
        assert_d_restored(&dst).await;
        assert_eq!(dst.value("y", "ky").await.as_deref(), Some("v"));
    })
}

/// A restart ahead of the first step finds no job. One at it finds the job
/// with its number, its start and the domain it was to restore into.
#[test]
fn restore_abort_after_a_restart_reports_a_job_from_its_first_step_on() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::Domain("d".to_string())).await;
        let dst = server(1, true, true).await;
        let mut manager = manager_over(&dst, out.path());
        let [ready, step] = std::array::from_fn(|_| Arc::new(TestHook::default()));
        let hooks = Arc::get_mut(&mut manager).unwrap();
        hooks.set_prepare_parked(Arc::clone(&ready));
        hooks.set_step_parked(Arc::clone(&step));
        let into = Some("t2".to_string());
        let (id, mut job) = manager.start_restore("bk_src", RestoreMode::FailIfExists, into, false).await.unwrap();
        ready.reached_by(&mut job).await;
        assert_eq!(log_interrupted_restores(out.path()), Vec::<String>::new());
        assert_unknown_after_a_restart(&dst, out.path(), &id);

        ready.release.notify_one();
        step.reached_by(&mut job).await;
        drop(job);

        let messages = log_interrupted_restores(out.path());
        let create = "may have been interrupted by a server stop; affected: domain 't2': create; fix the cause first;";
        assert!(messages.len() == 1 && messages[0].contains(create), "{messages:?}");

        let status = manager_over(&dst, out.path()).get_restore_status(&id).unwrap();
        let next = next_steps("bk_src", Some("t2"));
        let t2 = "domain 't2': may have been created by the restore and may hold only part of the archive; it was not \
                  deleted";
        assert_eq!(status.errors, entries(&[("_restore_", INTERRUPTED), ("_affected_", t2), ("_next_", &next)]));
        let started_at = manager.get_restore_status(&id).unwrap().started_at;
        assert!(status.started_at >= started_at && Some(status.started_at) <= status.finished_at, "{status:?}");
        assert_eq!((status.restore_id, status.backup_id), (id, "bk_src".to_string()));
        assert_eq!(dst.state("t2"), None);
    })
}

#[test]
fn restore_abort_journal_is_removed_when_the_job_ends() {
    crate::core::engine_runtime::block_on(async {
        let out = tempfile::TempDir::new().unwrap();
        archive_f(out.path(), "bk_good", json!({"id": 2, "n": "two"})).await;
        archive_f(out.path(), "bk_null", json!({"id": 2, "n": null})).await;
        archive_f(out.path(), "bk_twice", json!({"id": 1, "n": "two"})).await;
        let jobs = [
            ("bk_good", RestoreState::Complete, 0),
            ("bk_null", RestoreState::Failed, 1),
            ("bk_twice", RestoreState::Failed, 3),
        ];
        let mut ids = Vec::new();
        for (backup, state, errors) in jobs {
            let dst = server(1, false, true).await;
            let manager = manager_over(&dst, out.path());
            let status = restored_by(&manager, backup, RestoreMode::FailIfExists).await;
            assert_eq!((status.state, status.errors.len()), (state, errors), "{backup}: {:?}", status.errors);
            assert_eq!(journals_in(out.path()), Vec::<String>::new(), "{backup}");
            let mut listed: Vec<String> = manager.list_backups().unwrap().into_iter().map(|b| b.id).collect();
            listed.sort();
            assert_eq!(listed, ["bk_good", "bk_null", "bk_twice"]);
            ids.push(status.restore_id);
        }
        let restarted = manager_over(&server(1, false, true).await, out.path());
        for id in ids {
            assert!(restarted.get_restore_status(&id).is_none(), "{id}");
        }
    })
}

#[test]
fn restore_abort_start_reads_a_torn_journal_and_keeps_the_domains() {
    crate::core::engine_runtime::block_on(async {
        let dst = server(1, false, false).await;
        dst.create("y").await;
        dst.put("y", "ky", "v").await;
        let out = tempfile::TempDir::new().unwrap();
        let path = out.path().join("rs_x.restore");
        let header = json!({"restore_id": "rs_x", "backup_id": "bk_a", "into_domain": null, "started_at": 7});
        let journal = |lines: &str| std::fs::write(&path, format!("{header}\n{lines}")).unwrap();
        let affected = || {
            let status = manager_over(&dst, out.path()).get_restore_status("rs_x").unwrap();
            assert_eq!((status.state, status.started_at), (RestoreState::Failed, 7));
            let affected = status.errors.into_iter().filter(|(key, _)| key == "_affected_");
            affected.map(|(_, text)| text).collect::<Vec<_>>()
        };

        let torn = "{\"create\":\"y\"}\n{\"empty\":\"d\",\"eng";
        journal(torn);
        let y = "domain 'y': may have been created by the restore and may hold only part of the archive; it was not \
                 deleted";
        assert_eq!(affected(), [y]);
        assert_eq!(dst.state("y"), Some(Lifecycle::Active));
        assert_eq!(dst.value("y", "ky").await.as_deref(), Some("v"));
        assert!(!path.exists());

        journal(torn);
        let messages = log_interrupted_restores(out.path());
        let start = "[Restore] job 'rs_x' (archive 'bk_a') may have been interrupted by a server stop; affected: \
                     domain 'y': create;";
        assert!(messages.len() == 1 && messages[0].starts_with(start), "{messages:?}");
        assert!(messages[0].ends_with(&next_steps("bk_a", None)), "{messages:?}");
        assert!(path.exists());

        // Cut within its first step.
        journal("{\"create\":\"y");
        let messages = log_interrupted_restores(out.path());
        let none = "may have been interrupted by a server stop; affected: none; fix the cause first;";
        assert!(messages.len() == 1 && messages[0].contains(none), "{messages:?}");
        assert_eq!(affected(), Vec::<String>::new());

        journal("{\"create\":\"y\"}\n{\"delete\":\"y\"}\n");
        let deleting = "domain 'y': created by the restore; deleting it had begun, so it may be in deletion or gone";
        assert_eq!(affected(), [deleting]);

        let missing = out.path().join("missing");
        assert_eq!(log_interrupted_restores(&missing), Vec::<String>::new());
        assert!(!missing.exists());
    })
}

#[test]
fn restore_abort_start_reports_unreadable_journals_without_failing() {
    crate::core::engine_runtime::block_on(async {
        let out = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(out.path().join("rs_bad.restore")).unwrap();
        for name in ["rs_empty.restore", "rs_other.txt", "other.restore"] {
            std::fs::write(out.path().join(name), "").unwrap();
        }
        let (restores, messages) = read_interrupted_restores(out.path());
        assert!(restores.is_empty());
        assert_eq!(messages.len(), 2, "{messages:?}");
        for (message, name) in messages.iter().zip(["rs_bad.restore", "rs_empty.restore"]) {
            assert!(message.starts_with(&format!("[Restore] cannot read restore journal '{name}': ")), "{message}");
            assert!(message.ends_with("; it stays in place"), "{message}");
        }

        manager_over(&server(1, false, false).await, out.path());
        assert!(out.path().join("rs_bad.restore").is_dir());
        assert!(out.path().join("rs_empty.restore").is_file());

        let messages = log_interrupted_restores(out.path().join("rs_empty.restore"));
        let start = "[Restore] cannot look for restore journals in '";
        assert!(messages.len() == 1 && messages[0].starts_with(start), "{messages:?}");
    })
}

#[test]
fn restore_abort_journal_that_cannot_be_created_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        domain_a(&src, "new", &[1, 2]).await;
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_src", BackupScope::Domain("a".to_string())).await;
        let dst = target_with_a().await;
        let _purging = dst.purging();
        let journal = Some(out.path().join("missing").join("x.restore"));
        let params = RestoreParams { journal, ..dst.params(out.path(), "bk_src", RestoreMode::Replace) };
        let err = run_bounded(params).await.unwrap_err();
        assert!(err.to_string().starts_with("cannot write restore journal '"), "{err}");
        assert_nothing_changed(&dst, out.path()).await;
    })
}

#[test]
fn restore_abort_journal_line_that_cannot_be_written_stops_before_its_step() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::Domain("d".to_string())).await;
        let dst = server(1, true, true).await;
        domain_d(&dst, "old", "j2", "u").await;
        let _purging = dst.purging();
        let (journal, hook) = (out.path().join("rs_x.restore"), Arc::new(TestHook::default()));
        let params = RestoreParams {
            journal: Some(journal.clone()),
            step_parked: Some(Arc::clone(&hook)),
            ..dst.params(out.path(), "bk_src", RestoreMode::Replace)
        };
        let act = async {
            hook.reached.notified().await;
            hook.release.notify_one();
            hook.reached.notified().await;
            std::fs::remove_file(&journal).unwrap();
            std::fs::create_dir(&journal).unwrap();
            hook.release.notify_one();
        };
        let err = beside(run_bounded(params), act).await.unwrap_err();
        assert!(err.to_string().starts_with("cannot write restore journal '"), "{err}");
        let d = "domain 'd': engines kv, json were emptied and hold at most part of the archive";
        assert_eq!(aborted(&err).0, [d]);
        assert!(dst.rel("d").get_object("d", "u").is_ok());
    })
}

/// Once one engine is cleared, a clear that fails names its engine as well.
#[test]
fn restore_abort_names_an_engine_whose_clear_failed_as_maybe_emptied() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::Domain("d".to_string())).await;
        let dst = server(1, true, true).await;
        domain_d(&dst, "old", "j2", "u").await;
        let hook = Arc::new(TestHook::default());
        let params = RestoreParams {
            step_parked: Some(Arc::clone(&hook)),
            ..dst.params(out.path(), "bk_src", RestoreMode::Replace)
        };
        let act = async {
            hook.reached.notified().await;
            hook.release.notify_one();
            hook.reached.notified().await;
            dst.control.delete_domain("d").await.unwrap();
            hook.release.notify_one();
        };
        let err = beside(run_bounded(params), act).await.unwrap_err();
        assert_eq!(err.to_string(), "domain 'd' is being deleted");
        let d = "domain 'd': engines kv, json may have been emptied and may hold only part of the archive";
        assert_eq!(aborted(&err).0, [d]);
    })
}

/// A domain a client creates just ahead of the restore is not the restore's
/// to delete.
#[test]
fn restore_abort_keeps_a_domain_a_client_created_first() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::KvDomain("y".to_string())).await;
        let dst = server(1, false, false).await;
        let hook = Arc::new(TestHook::default());
        let params = RestoreParams {
            step_parked: Some(Arc::clone(&hook)),
            ..dst.params(out.path(), "bk_src", RestoreMode::FailIfExists)
        };
        let act = async {
            hook.reached.notified().await;
            dst.create("y").await;
            dst.put("y", "own", "v").await;
            hook.release.notify_one();
        };
        let err = beside(run_bounded(params), act).await.unwrap_err();
        assert_eq!(err.to_string(), "domain 'y' already exists");
        assert!(err.downcast_ref::<RestoreFailed>().is_none(), "the restore changed nothing");
        assert_eq!(dst.value("y", "own").await.as_deref(), Some("v"));
    })
}

/// Nor is one a client created in place of the restore's own.
#[test]
fn restore_abort_keeps_a_domain_a_client_created_after_deleting_the_restored_one() {
    crate::core::engine_runtime::block_on(async {
        let (out, path) = archived_d(BackupScope::KvDomain("y".to_string())).await;
        let dst = server(1, true, true).await;
        let _purging = dst.purging();
        let hook = Arc::new(TestHook::default());
        let params = RestoreParams {
            apply_parked: Some(Arc::clone(&hook)),
            ..dst.params(out.path(), "bk_src", RestoreMode::FailIfExists)
        };
        let act = async {
            hook.reached.notified().await;
            dst.delete_for_good("y").await;
            dst.create("y").await;
            dst.put("y", "own", "v").await;
            std::fs::write(&path, "cut").unwrap();
            hook.release.notify_one();
        };
        let err = beside(run_bounded(params), act).await.unwrap_err();
        assert_eq!(err.to_string(), ARCHIVE_CHANGED);
        let y = "domain 'y': created by the restore and holds at most part of the archive; deleting it failed: domain \
                 'y' was deleted and created again since; the new one stays";
        assert_eq!(aborted(&err).0, [y]);
        assert_eq!(dst.state("y"), Some(Lifecycle::Active));
        assert_eq!(dst.value("y", "own").await.as_deref(), Some("v"));
    })
}

const Y_RECREATED: &str = "domain 'y' was deleted and created again since; the new one stays";

/// With `replace`, too, a client that creates or deletes a target after the
/// checks, or both, ends the restore: it empties only the domain it found
/// there and names none it did not change.
#[test]
fn restore_abort_on_a_target_a_client_created_or_deleted_after_the_checks() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::KvDomain("y".to_string())).await;
        // Without purgers a deleted domain stays in deletion.
        for (delete, purge, create, reason, state) in [
            (true, true, true, Y_RECREATED, Some(Lifecycle::Active)),
            (false, true, true, "domain_exists: y", Some(Lifecycle::Active)),
            (true, true, false, "domain 'y' not found", None),
            (true, false, false, "domain 'y' is being deleted", Some(Lifecycle::Deleting)),
        ] {
            let dst = server(1, true, true).await;
            let _purging = purge.then(|| dst.purging());
            if delete {
                dst.create("y").await;
            }
            let hook = Arc::new(TestHook::default());
            let params = RestoreParams {
                prepare_parked: Some(Arc::clone(&hook)),
                ..dst.params(out.path(), "bk_src", RestoreMode::Replace)
            };
            let act = async {
                hook.reached.notified().await;
                match (delete, purge) {
                    (true, true) => dst.delete_for_good("y").await,
                    (true, false) => dst.control.delete_domain("y").await.unwrap(),
                    (false, _) => {}
                }
                if create {
                    dst.create("y").await;
                    dst.put("y", "own", "v").await;
                }
                hook.release.notify_one();
            };
            let err = beside(run_bounded(params), act).await.expect_err(reason);
            assert_eq!(err.to_string(), reason);
            assert!(err.downcast_ref::<RestoreFailed>().is_none(), "{reason}: the restore changed nothing");
            assert_eq!(dst.state("y"), state, "{reason}");
            if create {
                assert_eq!(dst.value("y", "own").await.as_deref(), Some("v"), "{reason}");
            }
        }
    })
}

/// A domain created in place of the target between two clears keeps every
/// engine.
#[test]
fn restore_abort_keeps_a_target_a_client_created_again_between_two_clears() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::Domain("d".to_string())).await;
        for (cleared, begun) in [(1, "kv, json"), (2, "kv, json, rel")] {
            let dst = server(1, true, true).await;
            domain_d(&dst, "old", "j2", "u").await;
            let _purging = dst.purging();
            let hook = Arc::new(TestHook::default());
            let params = RestoreParams {
                step_parked: Some(Arc::clone(&hook)),
                ..dst.params(out.path(), "bk_src", RestoreMode::Replace)
            };
            let act = async {
                for _ in 0..cleared {
                    hook.reached.notified().await;
                    hook.release.notify_one();
                }
                hook.reached.notified().await;
                dst.delete_for_good("d").await;
                domain_d(&dst, "own", "own", "own").await;
                hook.release.notify_one();
            };
            let err = beside(run_bounded(params), act).await.expect_err(begun);
            assert_eq!(err.to_string(), Y_RECREATED.replace("'y'", "'d'"));
            let d = format!("domain 'd': engines {begun} may have been emptied and may hold only part of the archive");
            assert_eq!(aborted(&err).0, [d]);
            assert_eq!(dst.value("d", "own").await.as_deref(), Some("v"));
            assert!(dst.json("d").get_document("d", "own").await.unwrap().is_some());
            assert_eq!(dst.rows("d", "SELECT id FROM own").await, [[ScalarValue::Integer(1)]]);
        }
    })
}

/// Nor does the restore write to one created while it waits for the purge.
#[test]
fn restore_abort_keeps_a_target_a_client_created_again_during_the_purge() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::KvDomain("y".to_string())).await;
        let dst = server(1, true, true).await;
        dst.create("y").await;
        let mut restore = pin!(run_bounded(dst.params(out.path(), "bk_src", RestoreMode::Replace)));
        let cleared = async {
            while dst.control.directory().get("y").unwrap().purging.is_empty() {
                compio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        if let Either::Left(_) = select(restore.as_mut(), pin!(cleared)).await {
            panic!("the restore ended before the purge");
        }

        // The restore stands still until it is awaited again.
        let _purging = dst.purging();
        dst.delete_for_good("y").await;
        dst.create("y").await;
        dst.put("y", "own", "v").await;
        let err = restore.await.unwrap_err();
        assert_eq!(err.to_string(), Y_RECREATED);
        assert_eq!(aborted(&err).0, ["domain 'y': engines kv were emptied and hold at most part of the archive"]);
        assert_eq!(dst.value("y", "own").await.as_deref(), Some("v"));
        assert_eq!(dst.value("y", "ky").await, None);
    })
}

/// A client deletes the target between the checks and the first entry.
#[test]
fn restore_abort_at_an_entry_of_a_target_deleted_meanwhile() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, false).await;
        src.create("d").await;
        src.put("d", "k", "v").await;
        src.json("d").create_index("d", "city", IndexFieldType::String).await.unwrap();
        for scope in [BackupScope::KvDomain("d".to_string()), BackupScope::JsonDomain("d".to_string())] {
            let out = tempfile::TempDir::new().unwrap();
            src.backup(out.path(), "bk_src", scope).await;
            let dst = server(1, true, false).await;
            let hook = Arc::new(TestHook::default());
            let params = RestoreParams {
                apply_parked: Some(Arc::clone(&hook)),
                ..dst.params(out.path(), "bk_src", RestoreMode::FailIfExists)
            };
            let act = async {
                hook.reached.notified().await;
                dst.control.delete_domain("d").await.unwrap();
                hook.release.notify_one();
            };
            let err = beside(run_bounded(params), act).await.unwrap_err();
            assert!(err.to_string().contains("omain 'd' is being deleted"), "{err}");
            let affected = aborted(&err).0;
            assert!(affected.len() == 1 && affected[0].starts_with("domain 'd': created by the restore"), "{affected:?}");
        }
    })
}

/// Unlike a refusal, a clear that fails in a write may have changed the first
/// engine already.
#[test]
fn restore_abort_names_the_first_engine_whose_clear_failed_in_a_write() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::KvDomain("y".to_string())).await;
        let dst = server(1, true, true).await;
        dst.create("y").await;
        let hook = Arc::new(TestHook::default());
        let params = RestoreParams {
            prepare_parked: Some(Arc::clone(&hook)),
            ..dst.params(out.path(), "bk_src", RestoreMode::Replace)
        };
        let resources = dst.control.system_store().resources();
        let act = async {
            hook.reached.notified().await;
            resources.block_for_test(false, false);
            hook.release.notify_one();
        };
        let err = beside(run_bounded(params), act).await.unwrap_err();
        assert_eq!(err.to_string(), resources.check_write().unwrap_err().to_string());
        let y = "domain 'y': engines kv may have been emptied and may hold only part of the archive";
        assert_eq!(aborted(&err).0, [y]);
    })
}

/// The journal has one line per step, the deletion of a created domain
/// included; without its line the domain is not deleted.
#[test]
fn restore_abort_deletes_a_created_domain_only_after_its_journal_line() {
    crate::core::engine_runtime::block_on(async {
        let (out, path) = archived_d(BackupScope::KvDomain("y".to_string())).await;
        let original = std::fs::read(&path).unwrap();
        for lost in [false, true] {
            std::fs::write(&path, &original).unwrap();
            let dst = server(1, false, false).await;
            let (journal, hook) = (out.path().join(format!("rs_{lost}.restore")), Arc::new(TestHook::default()));
            let params = RestoreParams {
                journal: Some(journal.clone()),
                step_parked: Some(Arc::clone(&hook)),
                ..dst.params(out.path(), "bk_src", RestoreMode::FailIfExists)
            };
            let act = async {
                hook.reached.notified().await;
                edit_archive(&path, |lines| lines.last_mut().unwrap()["v"] = json!(hex::encode("w")));
                if lost {
                    std::fs::remove_file(&journal).unwrap();
                }
                hook.release.notify_one();
                if !lost {
                    hook.reached.notified().await;
                    let content = std::fs::read_to_string(&journal).unwrap();
                    let steps: Vec<&str> = content.lines().skip(1).collect();
                    assert_eq!(steps, [r#"{"create":"y"}"#, r#"{"delete":"y"}"#]);
                    assert_eq!(dst.state("y"), Some(Lifecycle::Active));
                    hook.release.notify_one();
                }
            };
            let err = beside(run_bounded(params), act).await.unwrap_err();
            assert_eq!(err.to_string(), ARCHIVE_CHANGED);
            let affected = aborted(&err).0;
            assert_eq!(affected.len(), 1);
            if lost {
                let kept = "domain 'y': created by the restore and holds at most part of the archive; deleting it \
                            failed: cannot write restore journal '";
                assert!(affected[0].starts_with(kept), "{affected:?}");
                assert_eq!(dst.state("y"), Some(Lifecycle::Active));
            } else {
                assert!(affected[0].ends_with("is being deleted, together with its permissions"), "{affected:?}");
                assert_eq!(dst.state("y"), Some(Lifecycle::Deleting));
            }
        }
    })
}

const STOPPING: &str = "stopped because the server is shutting down; start it again after the restart";

/// [`manager_over`] whose jobs reach a checkpoint at every entry.
fn unbatched_manager_over(dst: &Server, dir: &Path) -> Arc<BackupManager> {
    let mut manager = manager_over(dst, dir);
    Arc::get_mut(&mut manager).unwrap().set_scan_throttle(1, 0);
    manager
}

/// Two callers of [`BackupManager::stop`], both waiting for the running job.
async fn waiting_stops(manager: &Arc<BackupManager>) -> [compio::runtime::JoinHandle<()>; 2] {
    let stops = [(); 2].map(|()| {
        let manager = Arc::clone(manager);
        compio::runtime::spawn(async move { manager.stop().await })
    });
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(stops.iter().all(|stop| !stop.is_finished()), "a stop did not wait for the job");
    assert!(manager.running_job().is_some());
    stops
}

/// Upper bound against hanging only.
async fn all_end(manager: &BackupManager, stops: [compio::runtime::JoinHandle<()>; 2]) {
    for stop in stops {
        compio::time::timeout(Duration::from_secs(5), stop).await.expect("the stop never ends").unwrap();
    }
    assert!(manager.running_job().is_none());
}

/// Lets the job pass the checkpoint it parks at next.
async fn passes(hook: &TestHook) {
    hook.reached.notified().await;
    hook.release.notify_one();
}

fn assert_stopped(manager: &BackupManager, id: &str) {
    let status = manager.get_restore_status(id).unwrap();
    assert_eq!(status.state, RestoreState::Failed);
    assert_eq!(status.errors, entries(&[("_restore_", STOPPING)]));
}

/// Asserts that a restart over `out` finds nothing of the restore `id`.
fn assert_unknown_after_a_restart(dst: &Server, out: &Path, id: &str) {
    assert_eq!(journals_in(out), Vec::<String>::new());
    assert!(manager_over(dst, out).get_restore_status(id).is_none());
}

#[test]
fn shutdown_jobs_backup_stop_waits_and_removes_the_part_file() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        for key in ["k1", "k2", "k3"] {
            src.put("default", key, "v").await;
        }
        let out = tempfile::TempDir::new().unwrap();
        let manager = unbatched_manager_over(&src, out.path());
        let [job_start, domain, batch] = std::array::from_fn(|_| manager.park_stop_check_for_test());
        let scope = BackupScope::KvDomain("default".to_string());
        let (id, job) = manager.start_backup(scope, false, None).await.unwrap();
        passes(&job_start).await;
        passes(&domain).await;
        batch.reached.notified().await;
        assert_eq!(manager.checkpoints_reached_for_test(), BTreeMap::from([("batch", 1), ("domain", 1), ("job", 1)]));

        let stops = waiting_stops(&manager).await;
        batch.release.notify_one();
        all_end(&manager, stops).await;
        assert!(!job.await.unwrap());
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0, "a file of {id} stays");
        assert!(manager.list_backups().unwrap().is_empty());
        assert_eq!(manager.metrics_snapshot().failed_total, 1);
    })
}

/// Keys that expire between their listing and their export count towards a
/// batch as well.
#[test]
fn shutdown_jobs_backup_stops_among_keys_that_expired_since_their_listing() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, false).await;
        for key in ["k1", "k2", "k3"] {
            src.put("default", key, "v").await;
        }
        let out = tempfile::TempDir::new().unwrap();
        let manager = unbatched_manager_over(&src, out.path());
        let [job_start, domain, live, expired] = std::array::from_fn(|_| manager.park_stop_check_for_test());
        let scope = BackupScope::KvDomain("default".to_string());
        let (_, mut job) = manager.start_backup(scope, false, None).await.unwrap();
        passes(&job_start).await;
        passes(&domain).await;
        live.reached_by(&mut job).await;
        // Replaces the listed versions by expired ones of the same stamp.
        let store = src.owners_kv("default").store("default").await.unwrap();
        let version = src.owners_kv("default").engine().version();
        for key in ["k2", "k3"] {
            let (_, _, stamp) = store.get_with_stamp(key.as_bytes()).await.unwrap();
            let stored_key = [store.domain().system_prefix.as_slice(), key.as_bytes()].concat();
            let value = memtable::Value::Inline(b"v".to_vec(), Some(1));
            version.memtable.set(stored_key, Timestamp::new(stamp), value);
            assert_eq!(store.get(key.as_bytes()).await.unwrap(), GetResult::Absent);
        }
        live.release.notify_one();
        expired.reached_by(&mut job).await;

        let stops = waiting_stops(&manager).await;
        expired.release.notify_one();
        all_end(&manager, stops).await;
        assert!(!job.await.unwrap());
        assert_eq!(manager.checkpoints_reached_for_test()["batch"], 2);
    })
}

#[test]
fn shutdown_jobs_restore_stopped_after_a_write_keeps_its_journal() {
    crate::core::engine_runtime::block_on(async {
        let (out, path) = archived_d(BackupScope::All).await;
        let dst = server(1, true, true).await;
        domain_d(&dst, "old", "j2", "u").await;
        let _purging = dst.purging();
        let mut manager = unbatched_manager_over(&dst, out.path());
        let hook = Arc::new(TestHook::default());
        Arc::get_mut(&mut manager).unwrap().set_apply_parked(Arc::clone(&hook));
        let (id, mut job) = manager.start_restore("bk_src", RestoreMode::Replace, None, false).await.unwrap();
        hook.reached_by(&mut job).await;
        // A stop does not read on to the end, where this change would show.
        let original = std::fs::read(&path).unwrap();
        edit_archive(&path, |lines| lines.push(json!({"t": "added"})));

        let stops = waiting_stops(&manager).await;
        hook.release.notify_one();
        all_end(&manager, stops).await;
        assert_stopped(&manager, &id);
        assert_eq!(dst.state("y"), Some(Lifecycle::Active));
        let journal = std::fs::read_to_string(out.path().join(format!("{id}.restore"))).unwrap();
        assert!(journal.lines().any(|line| line == r#"{"create":"y"}"#), "{journal}");
        assert!(!journal.contains("delete"), "{journal}");
        std::fs::write(&path, original).unwrap();

        let restarted = manager_over(&dst, out.path());
        let status = restarted.get_restore_status(&id).unwrap();
        assert_eq!(status.state, RestoreState::Failed);
        let may_be_emptied = |name: &str| {
            format!("domain '{name}': engines kv, json, rel may have been emptied and may hold only part of the archive")
        };
        let y = "domain 'y': may have been created by the restore and may hold only part of the archive; it was not \
                 deleted";
        let expected = entries(&[
            ("_restore_", INTERRUPTED),
            ("_affected_", &may_be_emptied("d")),
            ("_affected_", &may_be_emptied("default")),
            ("_affected_", y),
            ("_next_", &next_steps("bk_src", None)),
        ]);
        assert_eq!(status.errors, expected);

        let status = restored_by(&restarted, "bk_src", RestoreMode::Replace).await;
        assert_eq!(status.state, RestoreState::Complete, "{:?}", status.errors);
        assert_d_restored(&dst).await;
        assert_eq!(dst.value("y", "ky").await.as_deref(), Some("v"));
    })
}

/// After an error in applying a line, the rest of the archive is only read.
#[test]
fn shutdown_jobs_restore_stopped_while_it_reads_on_after_an_error_keeps_its_journal() {
    crate::core::engine_runtime::block_on(async {
        let (out, path) = archived_d(BackupScope::All).await;
        let ky = archive_lines(&path).iter().position(|line| line["k"] == hex::encode("ky")).unwrap();
        let dst = server(1, true, true).await;
        domain_d(&dst, "old", "j2", "u").await;
        let _purging = dst.purging();
        let mut manager = unbatched_manager_over(&dst, out.path());
        let hook = Arc::new(TestHook::default());
        Arc::get_mut(&mut manager).unwrap().set_apply_parked(Arc::clone(&hook));
        let (id, mut job) = manager.start_restore("bk_src", RestoreMode::Replace, None, false).await.unwrap();
        hook.reached_by(&mut job).await;
        // Fails the first key-value line, that of `d`.
        dst.control.delete_domain("d").await.unwrap();

        // A checkpoint per line; the last one is that of the line after `ky`.
        let mut passed: Vec<_> = (0..ky + 2).map(|_| manager.park_stop_check_for_test()).collect();
        let last = passed.pop().unwrap();
        hook.release.notify_one();
        for check in passed {
            check.reached_by(&mut job).await;
            check.release.notify_one();
        }
        last.reached_by(&mut job).await;
        assert_eq!(dst.value("y", "ky").await, None, "the restore still applies lines");

        let stops = waiting_stops(&manager).await;
        last.release.notify_one();
        all_end(&manager, stops).await;
        assert_stopped(&manager, &id);
        assert_eq!(dst.state("y"), Some(Lifecycle::Active));
        let journal = std::fs::read_to_string(out.path().join(format!("{id}.restore"))).unwrap();
        assert!(journal.lines().any(|line| line == r#"{"create":"y"}"#), "{journal}");
        assert!(!journal.contains("delete"), "{journal}");
    })
}

// Nothing purges the deleted target: only the stop ends the wait.
#[test]
fn shutdown_jobs_restore_waiting_for_a_purge_ends_at_the_stop() {
    crate::core::engine_runtime::block_on(async {
        let out = archived_a_and_b().await;
        let dst = target_with_b_deleted(true).await;
        let manager = manager_over(&dst, out.path());
        let [job_start, first_poll, second_poll] = std::array::from_fn(|_| manager.park_stop_check_for_test());
        let (id, _job) = manager.start_restore("bk_src", RestoreMode::Replace, None, false).await.unwrap();
        passes(&job_start).await;
        passes(&first_poll).await;
        second_poll.reached.notified().await;
        assert_eq!(manager.checkpoints_reached_for_test(), BTreeMap::from([("job", 1), ("purge", 2)]));

        let stops = waiting_stops(&manager).await;
        second_poll.release.notify_one();
        all_end(&manager, stops).await;
        assert_stopped(&manager, &id);
        assert_eq!(dst.value("a", "k").await.as_deref(), Some("old"));
        assert_unknown_after_a_restart(&dst, out.path(), &id);
    })
}

#[test]
fn shutdown_jobs_restore_stopped_in_the_archive_check_changes_nothing() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        src.create("a").await;
        for (key, value) in [("k", "new"), ("k2", "v"), ("k3", "v"), ("k4", "v")] {
            src.put("a", key, value).await;
        }
        let out = tempfile::TempDir::new().unwrap();
        src.backup(out.path(), "bk_src", BackupScope::Domain("a".to_string())).await;

        let dst = server(1, true, true).await;
        dst.create("a").await;
        dst.put("a", "k", "old").await;
        let _purging = dst.purging();
        let manager = unbatched_manager_over(&dst, out.path());
        let [job_start, scan] = std::array::from_fn(|_| manager.park_stop_check_for_test());
        let (id, _job) = manager.start_restore("bk_src", RestoreMode::Replace, None, false).await.unwrap();
        passes(&job_start).await;
        scan.reached.notified().await;
        assert_eq!(manager.checkpoints_reached_for_test()["scan"], 1);

        let stops = waiting_stops(&manager).await;
        scan.release.notify_one();
        all_end(&manager, stops).await;
        assert_stopped(&manager, &id);
        assert_eq!(dst.value("a", "k").await.as_deref(), Some("old"));
        assert!(!manager.checkpoints_reached_for_test().contains_key("step"));
        assert_unknown_after_a_restart(&dst, out.path(), &id);
    })
}

#[test]
fn shutdown_jobs_restore_stopped_before_its_first_write_leaves_no_journal() {
    crate::core::engine_runtime::block_on(async {
        let (out, _) = archived_d(BackupScope::All).await;
        let dst = server(1, true, true).await;
        domain_d(&dst, "old", "j2", "u").await;
        let _purging = dst.purging();
        let mut manager = unbatched_manager_over(&dst, out.path());
        let hook = Arc::new(TestHook::default());
        Arc::get_mut(&mut manager).unwrap().set_prepare_parked(Arc::clone(&hook));
        let (id, mut job) = manager.start_restore("bk_src", RestoreMode::Replace, None, false).await.unwrap();
        hook.reached_by(&mut job).await;

        let stops = waiting_stops(&manager).await;
        hook.release.notify_one();
        all_end(&manager, stops).await;
        assert_stopped(&manager, &id);
        assert_eq!(dst.value("d", "old").await.as_deref(), Some("v"));
        assert_eq!(dst.state("y"), None);
        assert_unknown_after_a_restart(&dst, out.path(), &id);
    })
}

#[test]
fn shutdown_jobs_every_checkpoint_kind_is_reached() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        src.create("a").await;
        src.sql("a", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
        for i in 1..=3 {
            src.put("a", &format!("k{i}"), "v").await;
            src.json("a").put_document("a", &format!("j{i}"), json!({"n": i})).await.unwrap();
            src.sql("a", "INSERT INTO t VALUES (?)", &[json!(i)]).await;
        }
        let user = json!({"name": "u", "api_key_hash": "f00d", "role": "User", "created_at": 1});
        let user = crate::control::AuthChange::UpsertUser(serde_json::from_value(user).unwrap());
        src.control.change_auth(user).await.unwrap();
        let permission = crate::control::AuthChange::SetPermission {
            username: "u".to_string(),
            domain: "a".to_string(),
            engine: None,
            access: crate::auth::AccessLevel::Read,
        };
        src.control.change_auth(permission).await.unwrap();

        let out = tempfile::TempDir::new().unwrap();
        let manager = unbatched_manager_over(&src, out.path());
        let (backup, job) = manager.start_backup(BackupScope::All, true, None).await.unwrap();
        // Upper bound against hanging only.
        assert!(compio::time::timeout(Duration::from_secs(10), job).await.expect("the job never ends").unwrap());
        let reached = manager.checkpoints_reached_for_test();
        for (kind, least) in [("job", 1), ("domain", 3), ("table", 1), ("batch", 9), ("auth", 2)] {
            assert!(reached.get(kind).is_some_and(|n| *n >= least), "{kind}: {reached:?}");
        }
        assert_eq!(reached["job"], 1);

        let data = |line: &Value| ["kv", "doc", "rel-row"].contains(&line["t"].as_str().unwrap());
        let n = archive_lines(&manager.ndjson_path(&backup)).iter().filter(|line| data(line)).count();
        assert!(n >= 9, "{n}");

        let dst = server(1, true, true).await;
        dst.create("a").await;
        dst.put("a", "old", "v").await;
        let _purging = dst.purging();
        let manager = unbatched_manager_over(&dst, out.path());
        let status = restored_by(&manager, &backup, RestoreMode::Replace).await;
        assert_eq!(status.state, RestoreState::Complete, "{:?}", status.errors);
        let reached = manager.checkpoints_reached_for_test();
        for (kind, least) in [("job", 1), ("scan", n), ("step", 3), ("purge", 1), ("apply", n)] {
            assert!(reached.get(kind).is_some_and(|n| *n >= least), "{kind}: {reached:?}");
        }
        assert_eq!(reached["job"], 1);
    })
}

#[test]
fn shutdown_jobs_restore_passes_one_checkpoint_per_batch() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        src.create("a").await;
        src.sql("a", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await;
        for i in 1..=5 {
            src.put("a", &format!("k{i}"), "v").await;
            src.json("a").put_document("a", &format!("j{i}"), json!({"n": i})).await.unwrap();
            src.sql("a", "INSERT INTO t VALUES (?)", &[json!(i)]).await;
        }
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_src", BackupScope::Domain("a".to_string())).await;
        let lines = archive_lines(&path);
        for t in ["kv", "doc", "rel-row"] {
            assert_eq!(lines.iter().filter(|line| line["t"] == t).count(), 5, "{t}");
        }

        let dst = server(1, true, true).await;
        let params = RestoreParams { scan_batch_size: 2, ..dst.params(out.path(), "bk_src", RestoreMode::FailIfExists) };
        assert_eq!(run_bounded(params).await.unwrap().imported, 15);
        // Every second line ahead of the checksum, every second key, and the
        // documents and the rows in batches of 2, 2 and 1 each.
        assert_eq!(dst.stop.reached.lock()["apply"], (lines.len() - 1) / 2 + 2 + 3 + 3);
    })
}

/// After an error, the lines left are counted afresh, the checksum included.
#[test]
fn shutdown_jobs_restore_reads_on_with_one_checkpoint_per_batch() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, false).await;
        src.create("a").await;
        for i in 1..=6 {
            src.put("a", &format!("k{i}"), "v").await;
        }
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_src", BackupScope::KvDomain("a".to_string())).await;
        let kinds: Vec<_> = archive_lines(&path).iter().map(|line| line["t"].as_str().unwrap().to_string()).collect();
        assert_eq!(kinds, ["manifest", "kv-domain", "kv", "kv", "kv", "kv", "kv", "kv", "checksum"]);

        let dst = server(1, false, false).await;
        let hook = Arc::new(TestHook::default());
        let params = RestoreParams {
            scan_batch_size: 2,
            apply_parked: Some(Arc::clone(&hook)),
            ..dst.params(out.path(), "bk_src", RestoreMode::FailIfExists)
        };
        let act = async {
            hook.reached.notified().await;
            // Fails the first key-value line.
            dst.control.delete_domain("a").await.unwrap();
            hook.release.notify_one();
        };
        beside(run_bounded(params), act).await.unwrap_err();
        // One in the three lines up to the error, three in the six after it.
        assert_eq!(dst.stop.reached.lock()["apply"], 1 + 3);
    })
}

#[test]
fn archive_line_backup_records_a_long_view_line() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY, n TEXT)", &[]).await;
        src.sql("f", "INSERT INTO t VALUES (1, 'short')", &[]).await;
        let view = format!("CREATE VIEW v AS SELECT id FROM t WHERE n <> '{}'", "x".repeat(2_000));
        src.sql("f", &view, &[]).await;
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_f", BackupScope::RelDomain("f".to_string())).await;

        let body = body_of(&path);
        let (number, len) = line_with(&body, r#""t":"rel-view""#);
        for (i, line) in body.iter().enumerate().skip(1) {
            assert!(i + 1 == number || line.len() + 1 < len, "{line}");
        }
        assert_eq!(longest_line_of(&path), len);
    })
}

// `s1` goes out ahead of a line that holds no row, `t1` with the change of
// the table, `u1` and `u2` as a full batch, each of which starts the count again.
#[test]
fn restore_batch_bytes_flushes_table_rows_at_the_limit() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, false, true).await;
        src.create("f").await;
        src.sql("f", "CREATE TABLE s (id INTEGER PRIMARY KEY AUTOINCREMENT, n TEXT)", &[]).await;
        src.sql("f", "CREATE TABLE t (id INTEGER PRIMARY KEY, n TEXT)", &[]).await;
        src.sql("f", "CREATE TABLE u (id INTEGER PRIMARY KEY, n TEXT)", &[]).await;
        let text = |name: &str, len: usize| format!("{name}{}", "-".repeat(len - name.len()));
        src.sql("f", "INSERT INTO s (n) VALUES (?)", &[json!(text("s1", 100))]).await;
        for (table, id, name) in [("t", 1, "t1"), ("u", 1, "u1"), ("u", 2, "u2"), ("u", 3, "u3")] {
            let insert = format!("INSERT INTO {table} VALUES (?, ?)");
            src.sql("f", &insert, &[json!(id), json!(text(name, 1_000))]).await;
        }
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_src", BackupScope::RelDomain("f".to_string())).await;
        let original = std::fs::read(&path).unwrap();
        let mut body = body_of(&path);
        let [s1, t1, u1, u2, u3] = ["s1-", "t1-", "u1-", "u2-", "u3-"].map(|part| line_with(&body, part));
        let seq = line_with(&body, r#""t":"rel-seq""#);
        assert_eq!([seq.0, t1.0, u1.0, u2.0, u3.0], [1, 2, 3, 4, 5].map(|i| s1.0 + i));
        let b = u1.1 + u2.1;
        assert!(t1.1 == u2.1 && s1.1 + t1.1 < b);
        body[u3.0 - 1] = body[u3.0 - 1].replace("u3-", "w3-");

        for (batch_bytes, u) in [(b, vec!["u1", "u2"]), (b + 1, vec!["u1", "u2", "w3"])] {
            std::fs::write(&path, &original).unwrap();
            let dst = server(1, false, true).await;
            dst.create("f").await;
            let _purging = dst.purging();
            let params = RestoreParams { batch_bytes, ..dst.params(out.path(), "bk_src", RestoreMode::Replace) };
            let err = restore_during(params, || reseal(&path, &body)).await.unwrap_err();
            assert_eq!(err.to_string(), ARCHIVE_CHANGED);
            for (table, expected) in [("s", vec!["s1"]), ("t", vec!["t1"]), ("u", u)] {
                let rows = dst.rows("f", &format!("SELECT n FROM {table} ORDER BY id")).await;
                let names: Vec<_> = rows
                    .iter()
                    .map(|row| match &row[0] {
                        ScalarValue::Text(n) => &n[..2],
                        other => panic!("expected text, got {other:?}"),
                    })
                    .collect();
                assert_eq!(names, expected, "{table} at {batch_bytes} bytes");
            }
        }
    })
}

#[test]
fn shutdown_jobs_stop_ends_after_a_job_that_panicked() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        let out = tempfile::TempDir::new().unwrap();
        let manager = manager_over(&src, out.path());
        let hook = manager.park_stop_check_for_test();
        let scope = BackupScope::KvDomain("default".to_string());
        let (_, job) = manager.start_backup(scope, false, None).await.unwrap();
        hook.reached.notified().await;
        manager.panic_at_next_check_for_test();

        let stops = waiting_stops(&manager).await;
        hook.release.notify_one();
        all_end(&manager, stops).await;
        assert!(job.await.is_err(), "the job did not panic");
    })
}

// REFERENCES on a KVREF or JSONREF column, which CREATE TABLE refuses, stays
// where an archive or a data directory holds it: the table comes back, its
// links work, and it takes further columns.
#[test]
fn link_column_references_in_stored_tables_stay() {
    crate::core::engine_runtime::block_on(async {
        let src = server(1, true, true).await;
        link_targets(&src).await;
        src.sql("d", "CREATE TABLE parent (id INTEGER PRIMARY KEY)", &[]).await;
        src.sql("d", "CREATE TABLE links (id INTEGER PRIMARY KEY, kv KVREF, doc JSONREF)", &[]).await;
        src.sql("d", "INSERT INTO links VALUES (1, 'k1', 'doc1')", &[]).await;
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_old", BackupScope::Domain("d".to_string())).await;
        edit_archive(&path, |lines| {
            let table = line_of(lines, "rel-table", "d", "name", "links");
            table["columns"][1]["references"] = json!("parent");
            table["columns"][2]["references"] = json!("Ghost");
        });

        let rel_root = tempfile::TempDir::new().unwrap();
        let dst = server_on(tempfile::TempDir::new().unwrap(), Some(rel_root.path()), 1, true).await;
        dst.restore(out.path(), "bk_old", RestoreMode::FailIfExists, None).await.unwrap();
        let references = |server: &Server| {
            let links = server.catalog("d").into_iter().find(|entry| entry["name"] == "links").unwrap();
            [links["columns"][1]["references"].clone(), links["columns"][2]["references"].clone()]
        };
        assert_eq!(references(&dst), [json!("parent"), json!("Ghost")]);
        dst.sql("d", "INSERT INTO links VALUES (2, 'k1', NULL)", &[]).await;
        let insert = "INSERT INTO links VALUES (3, 'gone', NULL)";
        let err = dst.rel("d").execute("d", insert, &[]).await.unwrap_err();
        assert!(matches!(err, RelStoreError::CrossEngineLinkMissing { .. }), "{err}");
        assert_eq!(expanded(&dst, "d", "links", "doc").await[0], json!({"exists": true, "document": {"n": 1}}));
        dst.sql("d", "ALTER TABLE links ADD COLUMN n INTEGER", &[]).await;
        let add = "ALTER TABLE links ADD COLUMN k2 KVREF REFERENCES parent";
        let err = dst.rel("d").execute("d", add, &[]).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid schema: column 'k2' is a KVREF and points to a key-value entry, not to a table row; leave out \
             REFERENCES, or link the table from a second column of its primary key's type, INTEGER or TEXT"
        );

        // The clause is no link: a rename leaves it, and it holds up no drop.
        dst.sql("d", "ALTER TABLE parent RENAME TO renamed", &[]).await;
        assert_eq!(references(&dst), [json!("parent"), json!("Ghost")]);
        dst.sql("d", "DROP TABLE renamed", &[]).await;

        dst.backup(out.path(), "bk_new", BackupScope::Domain("d".to_string())).await;
        let again = server(1, true, true).await;
        again.restore(out.path(), "bk_new", RestoreMode::FailIfExists, None).await.unwrap();
        assert_eq!(again.catalog("d"), dst.catalog("d"));

        let before = dst.catalog("d");
        // Upper bound against hanging only.
        let shutdown = compio::time::timeout(Duration::from_secs(10), dst.rel("d").shutdown());
        shutdown.await.expect("the engine never shuts down");
        let restarted = server_on(tempfile::TempDir::new().unwrap(), Some(rel_root.path()), 1, true).await;
        assert_eq!(restarted.catalog("d"), before);
    })
}
