//! Logical backup & restore.
//!
//! `BackupManager` owns the global backup/restore job slot, ID assignment,
//! the on-disk backup listing, retention, and the in-RAM restore-status
//! registry. The actual NDJSON export/import pipelines live in `writer`/
//! `restore`, what a restore changed in `journal`; the cron subset and
//! minute-tick scheduler live in `cron`/`scheduler`. HTTP handlers live in
//! `crate::api::backup`.

pub mod cron;
mod journal;
#[cfg(test)]
mod rel_tests;
pub mod restore;
pub mod scheduler;
pub mod writer;

pub use journal::log_interrupted_restores;

use crate::config::{BackupConfig, LuraConfig};
use crate::control::ControlPlane;
use crate::core::engine_runtime::spawn_io;
use crate::engines::lsm::domain::now_secs;
#[cfg(test)]
use crate::engines::lsm::engine::{TestHook, TestHookQueue};
use crate::engines::rel::LSM_MIN_VALUE_SIZE_LIMIT;
use anyhow::Context;
#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Notify;

/// Longest manifest line of an archive; its fields stay far below.
pub(crate) const MANIFEST_LINE_BYTES: usize = 64 * 1024;

/// Archived documents or rows, counted as raw lines, that a restore gathers
/// before it writes them.
pub(crate) const RESTORE_BATCH_BYTES: usize = 16 * 1024 * 1024;

/// The settings [`archive_line_limit`] follows from.
pub(crate) const LINE_LIMIT_KEYS: &str = "lsm.max_key_length, lsm.max_value_size, json.lsm.max_key_length, \
                                          json.lsm.max_value_size, rel.lsm.max_key_length, rel.max_row_size";

/// Longest line after the manifest that this server reads from an archive:
/// room for any entry its size limits allow. Key-value pairs are in hex;
/// document keys and rows grow up to sixfold as JSON strings. The rest of a
/// line fits into 64 KiB. The fixed part of the relational term also covers
/// users and permissions, whose store has fixed limits.
pub(crate) fn archive_line_limit(cfg: &LuraConfig) -> usize {
    let kv = 2 * (cfg.lsm.max_key_length + cfg.lsm.max_value_size);
    let json = 6 * cfg.json.lsm.max_key_length + cfg.json.lsm.max_value_size;
    let rel = 6 * (cfg.rel.lsm.max_key_length + LSM_MIN_VALUE_SIZE_LIMIT.max(cfg.rel.max_row_size));
    kv.max(json).max(rel) + 64 * 1024
}

pub(crate) fn manifest_too_long() -> BackupError {
    BackupError::InvalidBackupFile(format!(
        "the manifest line of the backup archive exceeds {MANIFEST_LINE_BYTES} bytes"
    ))
}

/// Which data a backup covers (scope syntax). Parsing is
/// syntax-only — domain existence is checked when a backup job actually runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupScope {
    /// Every engine, all active domains.
    All,
    /// KV engine, all KV domains.
    Kv,
    /// JSON engine, all JSON domains (incl. index definitions).
    Json,
    /// Relational engine, all relational domains (schema and rows).
    Rel,
    /// A single KV domain.
    KvDomain(String),
    /// A single JSON domain.
    JsonDomain(String),
    /// A single relational domain.
    RelDomain(String),
    /// The domain of this name in every engine that has it.
    Domain(String),
}

impl BackupScope {
    /// Parses a scope string: `all`, `kv`, `json`, `rel`, `kv:<domain>`,
    /// `json:<domain>`, `rel:<domain>`, or `domain:<name>`.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "all" => return Ok(Self::All),
            "kv" => return Ok(Self::Kv),
            "json" => return Ok(Self::Json),
            "rel" => return Ok(Self::Rel),
            _ => {}
        }
        if let Some(domain) = s.strip_prefix("kv:") {
            return Ok(Self::KvDomain(validate_scope_domain(domain)?.to_string()));
        }
        if let Some(domain) = s.strip_prefix("json:") {
            return Ok(Self::JsonDomain(validate_scope_domain(domain)?.to_string()));
        }
        if let Some(domain) = s.strip_prefix("rel:") {
            return Ok(Self::RelDomain(validate_scope_domain(domain)?.to_string()));
        }
        if let Some(domain) = s.strip_prefix("domain:") {
            return Ok(Self::Domain(validate_scope_domain(domain)?.to_string()));
        }
        anyhow::bail!(
            "invalid backup scope '{s}': expected 'all', 'kv', 'json', 'rel', 'kv:<domain>', 'json:<domain>', \
             'rel:<domain>', or 'domain:<name>'"
        );
    }
}

impl BackupScope {
    /// Canonical string form — the inverse of [`Self::parse`]; stored in the
    /// backup manifest's `scope` field.
    pub fn as_string(&self) -> String {
        match self {
            Self::All => "all".to_string(),
            Self::Kv => "kv".to_string(),
            Self::Json => "json".to_string(),
            Self::Rel => "rel".to_string(),
            Self::KvDomain(d) => format!("kv:{d}"),
            Self::JsonDomain(d) => format!("json:{d}"),
            Self::RelDomain(d) => format!("rel:{d}"),
            Self::Domain(d) => format!("domain:{d}"),
        }
    }

    /// Filesystem/ID-safe slug used in `bk_<timestamp>_<slug>` when no
    /// schedule name overrides it.
    pub fn slug(&self) -> String {
        self.as_string().replace(':', "-")
    }
}

/// Syntax check only (matches the `[a-zA-Z0-9_-]` domain-name charset used
/// elsewhere in the repo) — no existence check, no engine access.
fn validate_scope_domain(name: &str) -> anyhow::Result<&str> {
    anyhow::ensure!(!name.is_empty(), "invalid backup scope: domain name must not be empty");
    anyhow::ensure!(
        name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
        "invalid backup scope: domain name '{name}' contains invalid characters (only [a-zA-Z0-9_-] allowed)"
    );
    Ok(name)
}

/// Typed errors the HTTP layer (later step) maps to specific status codes.
/// Anything not worth a dedicated variant collapses into `Other`.
#[derive(Debug, Error)]
pub enum BackupError {
    #[error("backup_busy")]
    Busy,
    #[error("backup_not_found")]
    NotFound,
    #[error("restore_not_found")]
    RestoreNotFound,
    #[error("domain_not_found: {0}")]
    DomainNotFound(String),
    #[error("backup_running")]
    BackupRunning,
    #[error("invalid_backup_file: {0}")]
    InvalidBackupFile(String),
    #[error("remap_requires_single_domain")]
    RemapRequiresSingleDomain,
    #[error("domain_exists: {0}")]
    DomainExists(String),
    #[error("unsupported_format_version: {0}")]
    UnsupportedFormatVersion(u32),
    #[error("json_engine_disabled")]
    JsonEngineDisabled,
    #[error("rel_engine_disabled")]
    RelEngineDisabled,
    #[error("invalid backup id '{0}'")]
    InvalidId(String),
    /// `backup.dir` took no new archive because its volume or quota is full.
    #[error(transparent)]
    NoSpace(anyhow::Error),
    /// Ends a running job at its next checkpoint.
    #[error("stopped because the server is shutting down; start it again after the restart")]
    Stopping,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl BackupError {
    fn is_stopping(error: &anyhow::Error) -> bool {
        matches!(error.downcast_ref(), Some(Self::Stopping))
    }
}

/// Validates the client-facing backup id charset (`^bk_[A-Za-z0-9_-]+$`) —
/// the only input that ever turns into a path under `backup.dir`, so this is
/// the traversal guard (no path from client data).
pub(crate) fn validate_backup_id(id: &str) -> Result<(), BackupError> {
    let valid = id.len() > 3
        && id.starts_with("bk_")
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if valid {
        Ok(())
    } else {
        Err(BackupError::InvalidId(id.to_string()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    Backup,
    Restore,
}

#[derive(Debug, Clone)]
pub struct RunningJobInfo {
    pub id: String,
    pub kind: JobKind,
    pub scope: String,
    pub started_at: u64,
}

/// Ends the jobs at their next checkpoint once the server stops.
#[derive(Default)]
pub(crate) struct JobStop {
    stopping: AtomicBool,
    /// Parks jobs, one per hook, at the checkpoints they reach.
    #[cfg(test)]
    parked: TestHookQueue,
    #[cfg(test)]
    panic_at_check: AtomicBool,
    /// How often each kind of checkpoint was reached.
    #[cfg(test)]
    reached: parking_lot::Mutex<BTreeMap<&'static str, usize>>,
}

impl JobStop {
    /// A checkpoint of the kind `at`: fails once the server stops.
    pub(crate) async fn check(&self, at: &'static str) -> Result<(), BackupError> {
        #[cfg(test)]
        {
            *self.reached.lock().entry(at).or_default() += 1;
            self.parked.pause().await;
            assert!(!self.panic_at_check.load(Ordering::Relaxed), "a test makes the job panic");
        }
        #[cfg(not(test))]
        let _ = at;
        if self.stopping.load(Ordering::Relaxed) {
            return Err(BackupError::Stopping);
        }
        Ok(())
    }
}

/// Clears the global job slot when the spawned job task ends, on every exit
/// path (success, error, or panic) — the busy check in `start_backup`/
/// `start_restore` would otherwise wedge forever after a job panics, and
/// [`BackupManager::stop`] would wait forever.
struct SlotGuard(Arc<BackupManager>);

impl Drop for SlotGuard {
    fn drop(&mut self) {
        *self.0.slot.lock() = None;
        self.0.idle.notify_waiters();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupState {
    Complete,
    Incomplete,
}

#[derive(Debug, Clone)]
pub struct BackupSummary {
    pub id: String,
    pub state: BackupState,
    pub scope: String,
    pub created_at: u64,
    pub size_bytes: u64,
    pub schedule: Option<String>,
    pub format_version: u32,
    /// Uploaded archive: its manifest id differs from the file name it was
    /// given here. Internal only — not part of the API response.
    pub uploaded: bool,
}

/// Cap on retained restore statuses — the registry lives in RAM for the
/// whole process lifetime, and each entry carries its full `errors` list.
const MAX_RESTORE_STATUSES: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreState {
    Running,
    Complete,
    Failed,
}

#[derive(Debug, Clone)]
pub struct RestoreStatus {
    pub restore_id: String,
    pub backup_id: String,
    pub state: RestoreState,
    pub imported: u64,
    pub skipped: u64,
    pub failed: u64,
    pub errors: Vec<(String, String)>,
    pub started_at: u64,
    pub finished_at: Option<u64>,
}

/// Lifetime backup counters: jobs count when they end; a start that cannot
/// claim an id and a refused start of a schedule, unless the job slot is
/// busy, count as failed. Held directly on `BackupManager` (not
/// `MetricsStore`) so the `/store-api/metrics` handler is the only
/// cross-module coupling point.
#[derive(Default)]
struct BackupMetrics {
    last_success_at: AtomicU64,
    last_duration_ms: AtomicU64,
    last_size_bytes: AtomicU64,
    failed_total: AtomicU64,
    last_success_at_by_schedule: parking_lot::RwLock<HashMap<String, u64>>,
}

impl BackupMetrics {
    fn record_success(&self, schedule: Option<&str>, at: u64, duration_ms: u64, size_bytes: u64) {
        self.last_success_at.store(at, Ordering::Relaxed);
        self.last_duration_ms.store(duration_ms, Ordering::Relaxed);
        self.last_size_bytes.store(size_bytes, Ordering::Relaxed);
        if let Some(name) = schedule {
            self.last_success_at_by_schedule.write().insert(name.to_string(), at);
        }
    }

    fn record_failure(&self) {
        self.failed_total.fetch_add(1, Ordering::Relaxed);
    }
}

/// `GET /store-api/metrics` "backup" block projection.
#[derive(Debug, Clone, Default)]
pub struct BackupMetricsSnapshot {
    pub last_success_at: u64,
    pub last_duration_ms: u64,
    pub last_size_bytes: u64,
    pub failed_total: u64,
    pub last_success_at_by_schedule: HashMap<String, u64>,
}

/// Entries scanned per batch and the pause between batches; keeps the
/// foreground latency impact small.
const SCAN_BATCH_SIZE: usize = 500;
const SCAN_PAUSE_MS: u64 = 10;

/// Owns the global backup/restore job slot, ID assignment, the on-disk
/// backup listing/retention, and the RAM restore-status registry. It lives
/// on the control plane, whose thread starts every job: the requests that
/// start one carry no domain, and the scheduler runs there.
///
/// Job-starting methods take `self: &Arc<Self>`: they validate synchronously
/// (job slot, and for backups the scope) and spawn the actual work as a task
/// of the engine runtime, returning the id and a `JoinHandle` immediately —
/// the handle lets tests and the scheduler await completion. Dropping it
/// cancels the job; callers that do not wait detach it.
pub struct BackupManager {
    dir: PathBuf,
    scan_batch_size: usize,
    scan_pause_ms: u64,
    /// [`archive_line_limit`] of this server.
    pub(crate) line_limit: usize,
    /// Reaches the domains of every data shard.
    control: Arc<ControlPlane>,
    slot: parking_lot::Mutex<Option<RunningJobInfo>>,
    stop: JobStop,
    /// Notified whenever a job leaves the slot.
    idle: Notify,
    restores: parking_lot::RwLock<HashMap<String, RestoreStatus>>,
    metrics: BackupMetrics,
    /// The second new backup ids are made of, instead of the clock's.
    #[cfg(test)]
    id_clock: parking_lot::Mutex<Option<u64>>,
    /// [`restore::RestoreParams::apply_parked`] of the restores started here.
    #[cfg(test)]
    apply_parked: Option<Arc<TestHook>>,
    /// Likewise, [`restore::RestoreParams::prepare_parked`].
    #[cfg(test)]
    prepare_parked: Option<Arc<TestHook>>,
    /// Likewise, [`restore::RestoreParams::step_parked`].
    #[cfg(test)]
    step_parked: Option<Arc<TestHook>>,
}

impl BackupManager {
    /// Creates the manager, ensures `config.dir` exists, drops `.part`
    /// leftovers from a previous process, and reports the restores it left
    /// unfinished as failed.
    pub fn new(config: &BackupConfig, control: Arc<ControlPlane>, line_limit: usize) -> anyhow::Result<Arc<Self>> {
        let dir = PathBuf::from(&config.dir);
        std::fs::create_dir_all(&dir)?;
        sweep_scratch_files(&dir);
        let restores = take_interrupted_restores(&dir);
        Ok(Arc::new(Self {
            dir,
            scan_batch_size: SCAN_BATCH_SIZE,
            scan_pause_ms: SCAN_PAUSE_MS,
            line_limit,
            control,
            slot: parking_lot::Mutex::new(None),
            stop: JobStop::default(),
            idle: Notify::new(),
            restores: parking_lot::RwLock::new(restores),
            metrics: BackupMetrics::default(),
            #[cfg(test)]
            id_clock: parking_lot::Mutex::new(None),
            #[cfg(test)]
            apply_parked: None,
            #[cfg(test)]
            prepare_parked: None,
            #[cfg(test)]
            step_parked: None,
        }))
    }

    #[cfg(test)]
    pub(crate) fn set_prepare_parked(&mut self, hook: Arc<TestHook>) {
        self.prepare_parked = Some(hook);
    }

    #[cfg(test)]
    pub(crate) fn set_step_parked(&mut self, hook: Arc<TestHook>) {
        self.step_parked = Some(hook);
    }

    #[cfg(test)]
    pub(crate) fn set_apply_parked(&mut self, hook: Arc<TestHook>) {
        self.apply_parked = Some(hook);
    }

    /// Overrides the fixed scan throttle, e.g. for a job that keeps the slot busy.
    #[cfg(test)]
    pub(crate) fn set_scan_throttle(&mut self, batch_size: usize, pause_ms: u64) {
        self.scan_batch_size = batch_size;
        self.scan_pause_ms = pause_ms;
    }

    /// Parks a job at the next checkpoint no other hook takes.
    #[cfg(test)]
    pub(crate) fn park_stop_check_for_test(&self) -> Arc<TestHook> {
        self.stop.parked.push()
    }

    /// The job panics at the next checkpoint it reaches or leaves.
    #[cfg(test)]
    pub(crate) fn panic_at_next_check_for_test(&self) {
        self.stop.panic_at_check.store(true, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn checkpoints_reached_for_test(&self) -> BTreeMap<&'static str, usize> {
        self.stop.reached.lock().clone()
    }

    #[cfg(test)]
    pub(crate) fn fix_id_clock(&self, secs: u64) {
        *self.id_clock.lock() = Some(secs);
    }

    fn id_secs(&self) -> u64 {
        #[cfg(test)]
        if let Some(secs) = *self.id_clock.lock() {
            return secs;
        }
        now_secs()
    }

    /// `GET /store-api/metrics` "backup" block.
    pub fn metrics_snapshot(&self) -> BackupMetricsSnapshot {
        BackupMetricsSnapshot {
            last_success_at: self.metrics.last_success_at.load(Ordering::Relaxed),
            last_duration_ms: self.metrics.last_duration_ms.load(Ordering::Relaxed),
            last_size_bytes: self.metrics.last_size_bytes.load(Ordering::Relaxed),
            failed_total: self.metrics.failed_total.load(Ordering::Relaxed),
            last_success_at_by_schedule: self.metrics.last_success_at_by_schedule.read().clone(),
        }
    }

    /// Whether a backup may start now: always while writes go in; while they
    /// are refused for want of disk space or memory, only into a backup
    /// directory on a volume of its own with room.
    pub fn backup_allowed(&self) -> bool {
        self.control.resources().backup_allowed()
    }

    /// The currently running job, if any (backup list's `running` field and
    /// the busy check share this).
    pub fn running_job(&self) -> Option<RunningJobInfo> {
        self.slot.lock().clone()
    }

    /// From now on every job ends at its next checkpoint and no schedule
    /// starts one.
    pub fn begin_stop(&self) {
        self.stop.stopping.store(true, Ordering::Relaxed);
    }

    pub fn is_stopping(&self) -> bool {
        self.stop.stopping.load(Ordering::Relaxed)
    }

    /// [`Self::begin_stop`], then waits until no job runs any more.
    pub async fn stop(&self) {
        self.begin_stop();
        if let Some(RunningJobInfo { id, kind, .. }) = self.running_job() {
            match kind {
                JobKind::Backup => tracing::info!("[Backup] waiting for backup '{id}' to stop at its next checkpoint"),
                JobKind::Restore => tracing::info!("[Restore] waiting for restore '{id}' to stop at its next checkpoint"),
            }
        }
        loop {
            let mut idle = std::pin::pin!(self.idle.notified());
            idle.as_mut().enable();
            if self.slot.lock().is_none() {
                return;
            }
            idle.await;
        }
    }

    /// Validates the scope, claims an id, marks the slot busy, and spawns
    /// the export, whose handle tells whether it succeeded. Scope validation
    /// is synchronous (unlike restore) because a rejected backup never
    /// produces any artifact or status entry — this is the only chance to
    /// tell the caller why. A failed claim counts as a failed backup.
    pub async fn start_backup(
        self: &Arc<Self>,
        scope: BackupScope,
        include_auth: bool,
        schedule: Option<String>,
    ) -> Result<(String, compio::runtime::JoinHandle<bool>), BackupError> {
        let resolved = writer::resolve_scope(&scope, &self.control)?;

        let (id, part) = {
            let mut slot = self.slot.lock();
            if slot.is_some() {
                return Err(BackupError::Busy);
            }
            let suffix = schedule.clone().unwrap_or_else(|| scope.slug());
            let (id, part) = self.claim_backup_id(&suffix).inspect_err(|_| self.metrics.record_failure())?;
            *slot = Some(RunningJobInfo {
                id: id.clone(),
                kind: JobKind::Backup,
                scope: scope.as_string(),
                started_at: now_secs(),
            });
            (id, part)
        };

        let manager = Arc::clone(self);
        let job_id = id.clone();
        let handle = compio::runtime::spawn(async move {
            let _guard = SlotGuard(Arc::clone(&manager));
            let started = std::time::Instant::now();
            let params = writer::BackupParams {
                dir: &manager.dir,
                id: &job_id,
                part,
                scope: &scope,
                include_auth,
                schedule: schedule.as_deref(),
                resolved: &resolved,
                control: &manager.control,
                stop: &manager.stop,
                scan_batch_size: manager.scan_batch_size,
                scan_pause_ms: manager.scan_pause_ms,
                line_limit: manager.line_limit,
            };
            match writer::run_backup(params).await {
                Ok(warning) => {
                    if let Some(warning) = warning {
                        tracing::warn!("{warning}");
                    }
                    tracing::info!("[Backup] job '{job_id}' completed");
                    let duration_ms = started.elapsed().as_millis() as u64;
                    let size_bytes = std::fs::metadata(manager.ndjson_path(&job_id)).map(|m| m.len()).unwrap_or(0);
                    manager.metrics.record_success(schedule.as_deref(), now_secs(), duration_ms, size_bytes);
                    true
                }
                Err(e) => {
                    tracing::warn!("[Backup] job '{job_id}' failed: {e:#}");
                    manager.metrics.record_failure();
                    false
                }
            }
        });

        Ok((id, handle))
    }

    /// Claims the first free id of `bk_<now>_<suffix>`, `…_2`, `…_3` and so on
    /// with its `.part` file, returned open. The holder keeps that file until
    /// the archive is there, so no one else gets the id.
    pub(crate) fn claim_backup_id(&self, suffix: &str) -> Result<(String, std::fs::File), BackupError> {
        let base = format!("bk_{}_{suffix}", cron::format_utc_timestamp(self.id_secs()));
        let further = (2..).map(|n| format!("{base}_{n}"));
        // A test with a broken claim fails instead of hanging.
        #[cfg(test)]
        let further = further.take(100);
        for id in std::iter::once(base.clone()).chain(further) {
            let claimed = self.try_claim(&id).with_context(|| {
                format!("cannot create '{}' in backup.dir", writer::part_path(&self.dir, &id).display())
            });
            if let Some(part) = claimed.map_err(space_or_other)? {
                return Ok((id, part));
            }
        }
        unreachable!("directories are finite")
    }

    /// `None` if `id` is taken. Looks for the archive only after the claim:
    /// before, another job could still publish it.
    fn try_claim(&self, id: &str) -> std::io::Result<Option<std::fs::File>> {
        let part = match writer::create_part(&self.dir, id) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(None),
            created => created?,
        };
        let archive = std::fs::symlink_metadata(self.ndjson_path(id));
        if archive.as_ref().is_err_and(|e| e.kind() == ErrorKind::NotFound) {
            return Ok(Some(part));
        }
        std::fs::remove_file(writer::part_path(&self.dir, id))?;
        archive.map(|_| None)
    }

    /// Marks the slot busy, records a `running` status entry, and spawns the
    /// restore. Beyond "does the backup file exist", validation (checksum,
    /// remap, domain-exists) happens inside the job and surfaces only via
    /// [`Self::get_restore_status`] — the restore response itself is always
    /// `202 running`.
    pub async fn start_restore(
        self: &Arc<Self>,
        backup_id: &str,
        mode: restore::RestoreMode,
        into_domain: Option<String>,
        include_auth: bool,
    ) -> Result<(String, compio::runtime::JoinHandle<()>), BackupError> {
        validate_backup_id(backup_id)?;
        if !self.dir.join(format!("{backup_id}.ndjson")).exists() {
            return Err(BackupError::NotFound);
        }

        let restore_id = {
            let mut slot = self.slot.lock();
            if slot.is_some() {
                return Err(BackupError::Busy);
            }
            let id = self.allocate_restore_id();
            *slot = Some(RunningJobInfo {
                id: id.clone(),
                kind: JobKind::Restore,
                scope: backup_id.to_string(),
                started_at: now_secs(),
            });
            id
        };

        let started_at = now_secs();
        {
            let mut restores = self.restores.write();
            evict_finished_restores(&mut restores);
            restores.insert(
                restore_id.clone(),
                RestoreStatus {
                    restore_id: restore_id.clone(),
                    backup_id: backup_id.to_string(),
                    state: RestoreState::Running,
                    imported: 0,
                    skipped: 0,
                    failed: 0,
                    errors: Vec::new(),
                    started_at,
                    finished_at: None,
                },
            );
        }

        let manager = Arc::clone(self);
        let job_restore_id = restore_id.clone();
        let job_backup_id = backup_id.to_string();
        let handle = compio::runtime::spawn(async move {
            let _guard = SlotGuard(Arc::clone(&manager));
            let journal = manager.dir.join(format!("{job_restore_id}.restore"));
            let params = restore::RestoreParams {
                dir: &manager.dir,
                backup_id: &job_backup_id,
                mode,
                into_domain: into_domain.as_deref(),
                include_auth,
                control: &manager.control,
                stop: &manager.stop,
                scan_batch_size: manager.scan_batch_size,
                scan_pause_ms: manager.scan_pause_ms,
                line_limit: manager.line_limit,
                batch_bytes: RESTORE_BATCH_BYTES,
                journal:Some(journal.clone()),
                #[cfg(test)]
                prepare_parked: manager.prepare_parked.clone(),
                #[cfg(test)]
                step_parked: manager.step_parked.clone(),
                #[cfg(test)]
                apply_parked: manager.apply_parked.clone(),
                #[cfg(test)]
                refill_parked: None,
            };
            let result = restore::run_restore(params).await;
            // Before the end shows: a crash in between leaves no journal of a
            // finished restore. That of a stopped one is for the next start.
            if !result.as_ref().is_err_and(BackupError::is_stopping) {
                if let Err(e) = journal::remove(&journal).await {
                    tracing::warn!("[Restore] cannot remove restore journal '{}': {e}", journal.display());
                }
            }
            let mut restores = manager.restores.write();
            if let Some(status) = restores.get_mut(&job_restore_id) {
                status.finished_at = Some(now_secs());
                match result {
                    Ok(outcome) => {
                        status.imported = outcome.imported;
                        status.skipped = outcome.skipped;
                        status.failed = outcome.failed;
                        status.errors = outcome.errors;
                        status.state = RestoreState::Complete;
                        tracing::info!(
                            "[Restore] job '{job_restore_id}' completed (backup '{job_backup_id}')"
                        );
                    }
                    Err(e) => {
                        let reason = e.to_string();
                        let (cause, errors) = match e.downcast::<journal::RestoreFailed>() {
                            Ok(failed) => (failed.cause, failure_entries(&reason, failed.affected, failed.next)),
                            Err(e) => (e, vec![("_restore_".to_string(), reason)]),
                        };
                        status.errors = errors;
                        status.state = RestoreState::Failed;
                        tracing::warn!("[Restore] job '{job_restore_id}' failed: {cause:#}");
                    }
                }
            }
        });

        Ok((restore_id, handle))
    }

    fn allocate_restore_id(&self) -> String {
        let base = format!("rs_{}", cron::format_utc_timestamp(now_secs()));
        let restores = self.restores.read();
        if !restores.contains_key(&base) {
            return base;
        }
        for n in 2.. {
            let candidate = format!("{base}_{n}");
            if !restores.contains_key(&candidate) {
                return candidate;
            }
        }
        unreachable!("the restore registry is finite")
    }

    /// Snapshot of a restore job's status (`GET /restores/{id}`).
    pub fn get_restore_status(&self, restore_id: &str) -> Option<RestoreStatus> {
        self.restores.read().get(restore_id).cloned()
    }

    pub(crate) fn ndjson_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.ndjson"))
    }

    /// Collision-safe scratch path for a streamed upload, before its
    /// identity (checksum-verified manifest -> allocated id) is known. Named
    /// outside the `bk_*.ndjson`/`bk_*.ndjson.part` address space so it is
    /// invisible to `list_backups`/`claim_backup_id` while streaming.
    pub(crate) fn upload_scratch_path(&self) -> PathBuf {
        self.dir.join(format!("upload-{:016x}.part", rand::random::<u64>()))
    }

    /// Takes over the validated scratch file `temp_path`: claims a
    /// `bk_..._upload[_N]` id (the manifest's own id is never adopted), moves
    /// the file onto the claim and publishes it. The moves are one I/O task,
    /// so they run to their end even if the caller is dropped. On an error the
    /// scratch file, the claim and the archive are removed.
    pub(crate) async fn finalize_upload(&self, temp_path: PathBuf) -> Result<String, BackupError> {
        let id = match self.claim_backup_id("upload") {
            Ok((id, _)) => id,
            Err(e) => {
                if let Some(message) = writer::removal_failure(&temp_path, std::fs::remove_file(&temp_path)) {
                    tracing::warn!("[Backup] {message}");
                }
                return Err(e);
            }
        };
        let (dir, claimed) = (self.dir.clone(), id.clone());
        let finished = spawn_io(async move {
            let part = writer::part_path(&dir, &claimed);
            let (result, left) = match writer::move_file(&temp_path, &part).await {
                Ok(()) => writer::publish_part(dir, claimed, writer::OnSyncFailure::RemoveArchive).await,
                Err(e) => {
                    let left = [writer::remove_after_failure(&temp_path).await, writer::remove_after_failure(&part).await];
                    (Err(e), left.into_iter().flatten().collect())
                }
            };
            for message in left {
                tracing::warn!("[Backup] {message}");
            }
            result
        });
        finished.await.map_err(space_or_other)?;
        Ok(id)
    }

    /// Full manifest-line read for `GET /backups/{id}`, alongside the same
    /// cheap Complete/Incomplete classification `list_backups`/`get_backup`
    /// use (no full SHA-256 pass).
    pub(crate) fn get_backup_manifest(&self, id: &str) -> Result<(writer::ManifestLine, BackupState, u64), BackupError> {
        validate_backup_id(id)?;
        let path = self.ndjson_path(id);
        if !path.exists() {
            return Err(BackupError::NotFound);
        }
        let (manifest, is_complete, size) = read_backup_manifest_raw(&path).map_err(typed_or_other)?;
        let state = if is_complete { BackupState::Complete } else { BackupState::Incomplete };
        Ok((manifest, state, size))
    }

    /// Directory scan for `GET /backups`: every `bk_*.ndjson` file (never
    /// `.part` — an in-progress job is reported separately via
    /// [`Self::running_job`]), reading only the manifest line plus a cheap
    /// tail-peek for the checksum line per file.
    pub fn list_backups(&self) -> anyhow::Result<Vec<BackupSummary>> {
        let mut out = Vec::new();
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("bk_") || !name.ends_with(".ndjson") {
                continue;
            }
            match read_backup_summary(&entry.path()) {
                Ok(summary) => out.push(summary),
                Err(e) => tracing::warn!(
                    "[Backup] skipping unreadable backup file {}: {e}",
                    entry.path().display()
                ),
            }
        }
        Ok(out)
    }

    /// `GET /backups/{id}` data lookup.
    pub fn get_backup(&self, id: &str) -> Result<BackupSummary, BackupError> {
        validate_backup_id(id)?;
        let path = self.ndjson_path(id);
        if !path.exists() {
            return Err(BackupError::NotFound);
        }
        read_backup_summary(&path).map_err(typed_or_other)
    }

    /// `DELETE /backups/{id}`. Refuses while the id is the active job, while
    /// a running restore reads this archive (the slot's id is then the
    /// restore id and the archive id sits in `scope`), or while a `.part`
    /// file for it exists — error `backup_running`.
    pub fn delete_backup(&self, id: &str) -> Result<(), BackupError> {
        validate_backup_id(id)?;
        let blocked = self
            .slot
            .lock()
            .as_ref()
            .is_some_and(|j| j.id == id || (j.kind == JobKind::Restore && j.scope == id));
        if blocked {
            return Err(BackupError::BackupRunning);
        }
        if self.dir.join(format!("{id}.ndjson.part")).exists() {
            return Err(BackupError::BackupRunning);
        }
        let path = self.ndjson_path(id);
        if !path.exists() {
            return Err(BackupError::NotFound);
        }
        std::fs::remove_file(&path).map_err(|e| BackupError::Other(e.into()))
    }

    /// Retention: keeps the `keep_last`
    /// most recent **complete** backups of `schedule_name`, deletes the
    /// rest. On-demand backups (`schedule = null`) never match the
    /// caller-supplied name; uploaded archives are excluded explicitly,
    /// because they keep their source manifest verbatim and may well carry
    /// a foreign schedule name. Not wired to any scheduler here; the
    /// follow-up scheduler task calls this after a successful scheduled run.
    pub fn apply_retention(&self, schedule_name: &str, keep_last: usize) -> anyhow::Result<usize> {
        let mut matching: Vec<BackupSummary> = self
            .list_backups()?
            .into_iter()
            .filter(|b| b.state == BackupState::Complete && !b.uploaded && b.schedule.as_deref() == Some(schedule_name))
            .collect();
        matching.sort_by_key(|b| std::cmp::Reverse(b.created_at));

        let mut deleted = 0;
        for old in matching.into_iter().skip(keep_last) {
            match std::fs::remove_file(self.ndjson_path(&old.id)) {
                Ok(()) => deleted += 1,
                Err(e) => tracing::warn!("[Backup] retention: cannot delete '{}': {e}", old.id),
            }
        }
        Ok(deleted)
    }
}

/// Removes `.part` leftovers: an upload scratch file whose client vanished
/// mid-stream, or an export interrupted by a crash (which would otherwise
/// block `DELETE /backups/{id}` forever). Only safe at construction time,
/// where no job can be running.
fn sweep_scratch_files(dir: &Path) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!("[Backup] cannot scan '{}' for leftover .part files: {e}", dir.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let leftover = name.ends_with(".ndjson.part") || (name.starts_with("upload-") && name.ends_with(".part"));
        if !leftover {
            continue;
        }
        match std::fs::remove_file(entry.path()) {
            Ok(()) => tracing::info!("[Backup] removed leftover scratch file '{name}'"),
            Err(e) => tracing::warn!("[Backup] cannot remove leftover scratch file '{name}': {e}"),
        }
    }
}

/// The `errors` of a restore that may have changed domains.
fn failure_entries(reason: &str, affected: Vec<String>, next: String) -> Vec<(String, String)> {
    let entry = |key: &str, text: String| (key.to_string(), text);
    let mut errors = vec![entry("_restore_", reason.to_string())];
    errors.extend(affected.into_iter().map(|text| entry("_affected_", text)));
    errors.push(entry("_next_", next));
    errors
}

/// The restores whose journals lie in `dir`, as failed ones by id, each
/// logged and its journal removed. Changes no domain, and no error stops the
/// start.
fn take_interrupted_restores(dir: &Path) -> HashMap<String, RestoreStatus> {
    let (interrupted, messages) = journal::read_interrupted_restores(dir);
    for message in messages {
        tracing::warn!("{message}");
    }
    let mut statuses = HashMap::new();
    for restore in interrupted {
        if let Err(e) = restore.forget() {
            tracing::warn!("[Restore] cannot remove restore journal '{}.restore': {e}", restore.header.restore_id);
        }
        let reason = "the server stopped while this restore was running or just after it ended; the domains below may \
                      be affected";
        let status = RestoreStatus {
            restore_id: restore.header.restore_id.clone(),
            backup_id: restore.header.backup_id.clone(),
            state: RestoreState::Failed,
            imported: 0,
            skipped: 0,
            failed: 0,
            errors: failure_entries(reason, restore.affected(), restore.next()),
            started_at: restore.header.started_at,
            finished_at: Some(now_secs()),
        };
        statuses.insert(status.restore_id.clone(), status);
    }
    statuses
}

/// The [`BackupError`] in `error`, or [`BackupError::Other`].
fn typed_or_other(error: anyhow::Error) -> BackupError {
    error.downcast().unwrap_or_else(BackupError::Other)
}

/// The error of a claim or finish in `backup.dir`: [`BackupError::NoSpace`]
/// if a full volume or quota caused it.
pub(crate) fn space_or_other(error: anyhow::Error) -> BackupError {
    let mut causes = error.chain().filter_map(|cause| cause.downcast_ref::<std::io::Error>());
    if causes.any(|e| matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))) {
        BackupError::NoSpace(error)
    } else {
        BackupError::Other(error)
    }
}

/// Drops the oldest **finished** statuses until one more entry fits under
/// [`MAX_RESTORE_STATUSES`]; a running restore is never evicted.
fn evict_finished_restores(restores: &mut HashMap<String, RestoreStatus>) {
    while restores.len() >= MAX_RESTORE_STATUSES {
        let oldest = restores
            .values()
            .filter(|s| s.finished_at.is_some())
            .min_by_key(|s| s.started_at)
            .map(|s| s.restore_id.clone());
        let Some(id) = oldest else { break };
        restores.remove(&id);
    }
}

/// Shared low-level read: manifest line + completeness (checksum-line
/// presence, not a full SHA-256 pass) + file size. Backs both
/// `read_backup_summary` (list/get_backup) and `BackupManager::get_backup_manifest`
/// (the API layer's fuller "full manifest fields" projection).
fn read_backup_manifest_raw(path: &Path) -> anyhow::Result<(writer::ManifestLine, bool, u64)> {
    let metadata = std::fs::metadata(path)?;
    let first = read_first_line(path)?
        .ok_or_else(|| anyhow::anyhow!("empty backup file {}", path.display()))?;
    let manifest: writer::ManifestLine = serde_json::from_str(&first)?;

    let is_complete = read_last_line(path)?
        .and_then(|last| serde_json::from_str::<serde_json::Value>(&last).ok())
        .and_then(|v| v.get("t").and_then(|t| t.as_str()).map(|t| t == "checksum"))
        .unwrap_or(false);

    Ok((manifest, is_complete, metadata.len()))
}

/// Reads a backup's manifest line (first line) plus a cheap tail-peek to
/// classify it `Complete`/`Incomplete` without a full SHA-256 pass (the
/// real verification runs only in the restore/upload path).
fn read_backup_summary(path: &Path) -> anyhow::Result<BackupSummary> {
    let (manifest, is_complete, size_bytes) = read_backup_manifest_raw(path)?;

    // The file name, not the manifest, is a backup's identity: an uploaded
    // archive keeps its original manifest id (rewriting it would break the
    // checksum) but is addressed by its fresh server-assigned name.
    let id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("backup file {} has no valid name stem", path.display()))?
        .to_string();

    Ok(BackupSummary {
        uploaded: manifest.id != id,
        id,
        state: if is_complete { BackupState::Complete } else { BackupState::Incomplete },
        scope: manifest.scope,
        created_at: manifest.created_at,
        size_bytes,
        schedule: manifest.schedule,
        format_version: manifest.format_version,
    })
}

fn read_first_line(path: &Path) -> anyhow::Result<Option<String>> {
    use std::io::{BufRead, Read};
    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::new(file).take(MANIFEST_LINE_BYTES as u64 + 1);
    let mut line = Vec::new();
    let n = reader.read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if n > MANIFEST_LINE_BYTES {
        return Err(manifest_too_long().into());
    }
    Ok(Some(std::io::read_to_string(line.as_slice())?.trim_end().to_string()))
}

/// Reads the last non-empty line of `path` from a bounded tail window
/// (avoids a full read for the incomplete-check on potentially large files).
fn read_last_line(path: &Path) -> std::io::Result<Option<String>> {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL: u64 = 8192;
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(len.saturating_sub(TAIL)))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    Ok(text.lines().rev().find(|l| !l.trim().is_empty()).map(|s| s.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_fixed_scopes() {
        assert_eq!(BackupScope::parse("all").unwrap(), BackupScope::All);
        assert_eq!(BackupScope::parse("kv").unwrap(), BackupScope::Kv);
        assert_eq!(BackupScope::parse("json").unwrap(), BackupScope::Json);
        assert_eq!(BackupScope::parse("rel").unwrap(), BackupScope::Rel);
    }

    #[test]
    fn test_parse_domain_scopes() {
        assert_eq!(
            BackupScope::parse("kv:shop").unwrap(),
            BackupScope::KvDomain("shop".to_string())
        );
        assert_eq!(
            BackupScope::parse("json:shop").unwrap(),
            BackupScope::JsonDomain("shop".to_string())
        );
        assert_eq!(
            BackupScope::parse("rel:shop").unwrap(),
            BackupScope::RelDomain("shop".to_string())
        );
        assert_eq!(
            BackupScope::parse("domain:shop").unwrap(),
            BackupScope::Domain("shop".to_string())
        );
    }

    #[test]
    fn test_parse_domain_name_allows_underscore_and_hyphen() {
        assert_eq!(
            BackupScope::parse("kv:my-domain_1").unwrap(),
            BackupScope::KvDomain("my-domain_1".to_string())
        );
    }

    #[test]
    fn test_parse_rejects_unknown_scope() {
        assert!(BackupScope::parse("").is_err());
        assert!(BackupScope::parse("unknown").is_err());
        assert!(BackupScope::parse("Kv").is_err()); // case-sensitive
        assert!(BackupScope::parse("kv:shop:extra").is_err());
    }

    #[test]
    fn test_parse_rejects_empty_domain_name() {
        assert!(BackupScope::parse("kv:").is_err());
        assert!(BackupScope::parse("json:").is_err());
        assert!(BackupScope::parse("rel:").is_err());
        assert!(BackupScope::parse("domain:").is_err());
    }

    #[test]
    fn test_parse_rejects_invalid_domain_characters() {
        assert!(BackupScope::parse("kv:sh op").is_err());
        assert!(BackupScope::parse("domain:sh/op").is_err());
        assert!(BackupScope::parse("json:sh.op").is_err());
    }

    #[test]
    fn test_as_string_round_trips_through_parse() {
        for s in ["all", "kv", "json", "rel", "kv:shop", "json:shop", "rel:shop", "domain:shop"] {
            let scope = BackupScope::parse(s).unwrap();
            assert_eq!(scope.as_string(), s);
        }
    }

    #[test]
    fn test_slug_replaces_colon_with_hyphen() {
        assert_eq!(BackupScope::KvDomain("shop".to_string()).slug(), "kv-shop");
        assert_eq!(BackupScope::Domain("shop".to_string()).slug(), "domain-shop");
        assert_eq!(BackupScope::All.slug(), "all");
    }

    #[test]
    fn test_validate_backup_id() {
        assert!(validate_backup_id("bk_20260712T030000Z_all").is_ok());
        assert!(validate_backup_id("bk_x").is_ok());
        assert!(validate_backup_id("bk_").is_err(), "must have at least one char after the prefix");
        assert!(validate_backup_id("../../etc/passwd").is_err());
        assert!(validate_backup_id("bk_../x").is_err());
        assert!(validate_backup_id("not_bk_prefixed").is_err());
        assert!(validate_backup_id("bk_has space").is_err());
    }

    #[test]
    fn archive_line_limit_follows_the_size_settings() {
        let limit = |change: fn(&mut LuraConfig)| {
            let mut cfg = LuraConfig::default();
            change(&mut cfg);
            archive_line_limit(&cfg)
        };
        assert_eq!(limit(|_| {}), 3_212_800);
        assert_eq!(limit(|cfg| cfg.lsm.max_value_size = 41_943_040), 83_952_640);
        assert_eq!(limit(|cfg| cfg.lsm.max_key_length = 4_194_304), 9_502_720);
        assert_eq!(limit(|cfg| cfg.json.lsm.max_value_size = 8_388_608), 8_455_680);
        assert_eq!(limit(|cfg| cfg.json.lsm.max_key_length = 1_048_576), 6_881_280);
        assert_eq!(limit(|cfg| cfg.rel.max_row_size = 2_097_152), 12_649_984);
        assert_eq!(limit(|cfg| cfg.rel.max_row_size = 1_000), 3_212_800);
        assert_eq!(limit(|cfg| cfg.rel.lsm.max_key_length = 1_048_576), 9_502_720);
        let all = limit(|cfg| {
            const MAX: usize = 100_663_296;
            (cfg.lsm.max_key_length, cfg.lsm.max_value_size) = (MAX, MAX);
            (cfg.json.lsm.max_key_length, cfg.json.lsm.max_value_size) = (MAX, MAX);
            (cfg.rel.lsm.max_key_length, cfg.rel.max_row_size) = (MAX, MAX);
        });
        assert_eq!(all, 1_208_025_088);
    }

    #[test]
    fn restore_batch_bytes_of_a_server_are_16_mib() {
        assert_eq!(RESTORE_BATCH_BYTES, 16_777_216);
    }
}

#[cfg(test)]
mod manager_tests {
    use super::restore::tests::{
        body_of, line_with, longest_line_of, manifest_of_length, reseal, too_long_text, MANIFEST_TOO_LONG,
    };
    use super::*;
    use crate::engines::lsm::domain::{DomainConfig, DomainRegistry};
    use crate::engines::lsm::engine::{LsmEngineConfig, LsmEngineOptions, LsmStorageEngine};
    use crate::engines::lsm::GetResult;
    use crate::metrics::{MetricsConfig, MetricsStore};
    use crate::storage::file_manager::FileManager;
    use crate::storage::manifest::ManifestManager;
    use crate::storage::vlog::VLog;
    use crate::core::wal::WriteAheadLog;

    async fn make_manager() -> (Arc<BackupManager>, tempfile::TempDir, tempfile::TempDir) {
        let (control, engine_dir) = make_control(LsmEngineConfig::default(), DomainConfig::default()).await;
        let backup_dir = tempfile::TempDir::new().unwrap();
        let manager = manager_over(control, backup_dir.path(), archive_line_limit(&LuraConfig::default()));
        (manager, engine_dir, backup_dir)
    }

    fn manager_over(control: Arc<ControlPlane>, dir: &Path, line_limit: usize) -> Arc<BackupManager> {
        let config = BackupConfig { enabled: true, dir: dir.to_string_lossy().into_owned(), schedule: Vec::new() };
        BackupManager::new(&config, control, line_limit).unwrap()
    }

    async fn make_control(engine: LsmEngineConfig, domains: DomainConfig) -> (Arc<ControlPlane>, tempfile::TempDir) {
        let engine_dir = tempfile::TempDir::new().unwrap();
        let wal_path = engine_dir.path().join("wal.log");
        let wal = Arc::new(WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = engine_dir.path().join("vlog.log");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let fm = Arc::new(FileManager::new(engine_dir.path()).await.unwrap());
        let mm = Arc::new(ManifestManager::new(engine_dir.path()));
        let options = LsmEngineOptions { engine, ..LsmEngineOptions::default() };
        let engine = Arc::new(LsmStorageEngine::new(wal, wal_path, vlog, vlog_path, fm, mm, options).await.unwrap());
        let metrics = MetricsStore::new(MetricsConfig::default());
        let registry = Arc::new(DomainRegistry::recover(Arc::clone(&engine), domains, metrics).await.unwrap());
        let bus = Arc::new(crate::core::events::GlobalEventBus::new(16, 16));
        let (control, _) =
            crate::control::testing::start(engine_dir.path(), Arc::clone(&registry), None, None, bus).await;
        (control, engine_dir)
    }

    /// Writes a minimal, well-formed-enough NDJSON backup file directly
    /// (bypassing `writer::run_backup`) so tests can control `created_at`/
    /// `schedule` precisely without running a real export.
    fn write_fake_backup(dir: &Path, id: &str, scope: &str, created_at: u64, schedule: Option<&str>, complete: bool) {
        let manifest = writer::ManifestLine {
            t: "manifest".to_string(),
            format_version: writer::FORMAT_VERSION,
            id: id.to_string(),
            created_at,
            luradb_version: "test".to_string(),
            scope: scope.to_string(),
            include_auth: false,
            kv_snapshot_ts: 0,
            json_snapshot_ts: 0,
            rel_snapshot_ts: 0,
            encoding: "hex".to_string(),
            schedule: schedule.map(|s| s.to_string()),
            shards: 1,
            lsn_cut: writer::LsnCut::default(),
        };
        let mut content = serde_json::to_string(&manifest).unwrap();
        content.push('\n');
        if complete {
            let checksum = writer::ChecksumLine {
                t: "checksum".to_string(),
                sha256: "deadbeef".to_string(),
                lines: 1,
                longest_line: 0,
            };
            content.push_str(&serde_json::to_string(&checksum).unwrap());
            content.push('\n');
        }
        std::fs::write(dir.join(format!("{id}.ndjson")), content).unwrap();
    }

    // 1. Job slot: a second backup while one is running -> Busy.
    #[test]
    fn test_start_backup_busy_while_running() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let (_id1, handle1) =
                manager.start_backup(BackupScope::All, false, None).await.expect("first backup must start");
            let err = manager.start_backup(BackupScope::All, false, None).await.unwrap_err();
            assert!(matches!(err, BackupError::Busy));
            handle1.await.unwrap();
            // Slot freed after completion -> a new backup can start.
            let (_id2, handle2) = manager.start_backup(BackupScope::All, false, None).await.unwrap();
            handle2.await.unwrap();
        })
    }

    // 2. The slot is shared between backup and restore.
    #[test]
    fn test_backup_and_restore_share_one_slot() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_shared", "all", now_secs(), None, true);
            // Manually mark the slot busy (as if a backup were running) instead
            // of racing a real one -- deterministic and instant.
            *manager.slot.lock() = Some(RunningJobInfo {
                id: "bk_shared".to_string(),
                kind: JobKind::Backup,
                scope: "all".to_string(),
                started_at: now_secs(),
            });
            let err = manager
                .start_restore("bk_shared", restore::RestoreMode::FailIfExists, None, false)
                .await
                .unwrap_err();
            assert!(matches!(err, BackupError::Busy));
        })
    }

    // 3. ID collision -> "_2" suffix.
    #[test]
    fn test_backup_id_collision_gets_suffix() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            // Occupy the base id for this second AND the next, so the assertion
            // holds even when the wall clock rolls over between this now_secs()
            // call and the one inside claim_backup_id (no time-flaky
            // tests).
            let now = now_secs();
            for ts in [now, now + 1] {
                let base_id = format!("bk_{}_kv", cron::format_utc_timestamp(ts));
                write_fake_backup(backup_dir.path(), &base_id, "kv", ts, None, true);
            }

            let (id, handle) = manager.start_backup(BackupScope::Kv, false, None).await.unwrap();
            assert!(id.ends_with("_2"), "colliding id must get a _2 suffix, got '{id}'");
            handle.await.unwrap();
        })
    }

    // 4. Restore id collision also gets a suffix.
    #[test]
    fn test_restore_id_collision_gets_suffix() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_x", "all", now_secs(), None, true);
            let ts = cron::format_utc_timestamp(now_secs());
            let base_id = format!("rs_{ts}");
            manager.restores.write().insert(
                base_id.clone(),
                RestoreStatus {
                    restore_id: base_id.clone(),
                    backup_id: "bk_x".to_string(),
                    state: RestoreState::Running,
                    imported: 0,
                    skipped: 0,
                    failed: 0,
                    errors: Vec::new(),
                    started_at: now_secs(),
                    finished_at: None,
                },
            );

            let (id, handle) =
                manager.start_restore("bk_x", restore::RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!(id, format!("{base_id}_2"));
            handle.await.unwrap();
        })
    }

    // 5. start_backup on an invalid/missing domain scope fails synchronously
    //    (no job slot ever gets taken).
    #[test]
    fn test_start_backup_domain_not_found_is_synchronous() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let err = manager
                .start_backup(BackupScope::KvDomain("nope".to_string()), false, None)
                .await
                .unwrap_err();
            assert!(matches!(err, BackupError::DomainNotFound(_)));
            assert!(manager.running_job().is_none(), "a rejected backup must never take the slot");
        })
    }

    // 6. start_restore on an unknown backup id -> NotFound, synchronously.
    #[test]
    fn test_start_restore_missing_backup_not_found() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let err = manager
                .start_restore("bk_does_not_exist", restore::RestoreMode::FailIfExists, None, false)
                .await
                .unwrap_err();
            assert!(matches!(err, BackupError::NotFound));
        })
    }

    // 7. get_restore_status reflects the completed job's outcome.
    #[test]
    fn test_restore_status_reflects_completion() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_status", "all", now_secs(), None, true);
            let (id, handle) =
                manager.start_restore("bk_status", restore::RestoreMode::FailIfExists, None, false).await.unwrap();
            // The fake file's checksum won't verify -> the job fails, but the
            // status registry must still observe a terminal state.
            handle.await.unwrap();
            let status = manager.get_restore_status(&id).unwrap();
            assert_eq!(status.state, RestoreState::Failed);
            assert!(status.finished_at.is_some());
            assert!(!status.errors.is_empty());
        })
    }

    // 8. list_backups: only `*.ndjson` files are listed (never `.part`), and
    //    complete vs incomplete is detected from the checksum tail-peek.
    #[test]
    fn test_list_backups_complete_vs_incomplete() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_ok", "all", 1000, None, true);
            write_fake_backup(backup_dir.path(), "bk_bad", "all", 2000, None, false);
            std::fs::write(backup_dir.path().join("bk_running.ndjson.part"), "{}\n").unwrap();

            let mut list = manager.list_backups().unwrap();
            list.sort_by(|a, b| a.id.cmp(&b.id));
            assert_eq!(list.len(), 2, ".part files must never appear in the list");
            assert_eq!(list[0].id, "bk_bad");
            assert_eq!(list[0].state, BackupState::Incomplete);
            assert_eq!(list[1].id, "bk_ok");
            assert_eq!(list[1].state, BackupState::Complete);
        })
    }

    // 9. get_backup / delete_backup basics: not-found, id validation, and
    //    busy-while-running.
    #[test]
    fn test_get_and_delete_backup() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_del", "all", 1000, None, true);

            let summary = manager.get_backup("bk_del").unwrap();
            assert_eq!(summary.state, BackupState::Complete);

            assert!(matches!(manager.get_backup("bk_missing").unwrap_err(), BackupError::NotFound));
            assert!(matches!(manager.get_backup("../etc/passwd").unwrap_err(), BackupError::InvalidId(_)));

            *manager.slot.lock() = Some(RunningJobInfo {
                id: "bk_del".to_string(),
                kind: JobKind::Backup,
                scope: "all".to_string(),
                started_at: now_secs(),
            });
            assert!(matches!(manager.delete_backup("bk_del").unwrap_err(), BackupError::BackupRunning));
            *manager.slot.lock() = None;

            manager.delete_backup("bk_del").unwrap();
            assert!(matches!(manager.delete_backup("bk_del").unwrap_err(), BackupError::NotFound));
        })
    }

    // 9b. The file name wins over the manifest id (upload case: the server
    //     assigns a fresh name; the archive keeps its original manifest id).
    #[test]
    fn test_backup_identity_is_the_file_name_not_the_manifest_id() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_original", "all", 1000, None, true);
            std::fs::rename(
                backup_dir.path().join("bk_original.ndjson"),
                backup_dir.path().join("bk_uploaded.ndjson"),
            )
            .unwrap();

            let summary = manager.get_backup("bk_uploaded").unwrap();
            assert_eq!(summary.id, "bk_uploaded");
            let list = manager.list_backups().unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].id, "bk_uploaded");
            assert!(matches!(manager.get_backup("bk_original").unwrap_err(), BackupError::NotFound));
        })
    }

    // 10. delete_backup refuses a backup whose id only has a lingering
    //     `.part` file (e.g. after a crash) even with a free slot.
    #[test]
    fn test_delete_backup_refuses_lingering_part_file() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_p", "all", 1000, None, true);
            std::fs::write(backup_dir.path().join("bk_p.ndjson.part"), "{}\n").unwrap();
            assert!(matches!(manager.delete_backup("bk_p").unwrap_err(), BackupError::BackupRunning));
        })
    }

    // 10b. delete_backup refuses the archive a running restore reads: the
    //      slot's id is the restore id, the archive id sits in `scope`.
    #[test]
    fn test_delete_backup_refuses_source_of_running_restore() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_src", "all", 1000, None, true);
            *manager.slot.lock() = Some(RunningJobInfo {
                id: "rs_20260712T030000Z".to_string(),
                kind: JobKind::Restore,
                scope: "bk_src".to_string(),
                started_at: now_secs(),
            });
            assert!(matches!(manager.delete_backup("bk_src").unwrap_err(), BackupError::BackupRunning));

            *manager.slot.lock() = None;
            manager.delete_backup("bk_src").unwrap();
        })
    }

    // 11. Retention keeps only the newest `keep_last` COMPLETE backups of one
    //     schedule; on-demand (`schedule = null`) backups are never touched,
    //     regardless of count, and other schedules are untouched.
    #[test]
    fn test_retention_keeps_newest_per_schedule_only() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            for (i, ts) in [1000u64, 2000, 3000, 4000].into_iter().enumerate() {
                write_fake_backup(backup_dir.path(), &format!("bk_nightly_{i}"), "all", ts, Some("nightly"), true);
            }
            write_fake_backup(backup_dir.path(), "bk_other_1", "all", 5000, Some("other-schedule"), true);
            write_fake_backup(backup_dir.path(), "bk_ondemand_1", "all", 6000, None, true);
            write_fake_backup(backup_dir.path(), "bk_ondemand_2", "all", 7000, None, true);
            // An incomplete "nightly" backup must not count toward keep_last nor be deleted by retention.
            write_fake_backup(backup_dir.path(), "bk_nightly_incomplete", "all", 8000, Some("nightly"), false);

            let deleted = manager.apply_retention("nightly", 2).unwrap();
            assert_eq!(deleted, 2, "must delete the two oldest complete 'nightly' backups");

            let remaining: std::collections::HashSet<String> =
                manager.list_backups().unwrap().into_iter().map(|b| b.id).collect();
            assert!(remaining.contains("bk_nightly_2"));
            assert!(remaining.contains("bk_nightly_3"));
            assert!(!remaining.contains("bk_nightly_0"));
            assert!(!remaining.contains("bk_nightly_1"));
            assert!(remaining.contains("bk_nightly_incomplete"), "incomplete backups are never touched by retention");
            assert!(remaining.contains("bk_other_1"), "other schedules must be untouched");
            assert!(remaining.contains("bk_ondemand_1"), "on-demand backups (schedule=null) are never touched");
            assert!(remaining.contains("bk_ondemand_2"));
        })
    }

    // 11b. An uploaded archive keeps its source manifest verbatim, so its
    //      `schedule` may name a schedule of this server — retention must
    //      still never prune it.
    #[test]
    fn test_retention_never_touches_uploaded_backups() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_nightly_0", "all", 1000, Some("nightly"), true);
            write_fake_backup(backup_dir.path(), "bk_nightly_1", "all", 2000, Some("nightly"), true);
            // Upload: only the file is renamed, the manifest (id + schedule) stays.
            write_fake_backup(backup_dir.path(), "bk_foreign", "all", 500, Some("nightly"), true);
            std::fs::rename(
                backup_dir.path().join("bk_foreign.ndjson"),
                backup_dir.path().join("bk_20260712T030000Z_upload.ndjson"),
            )
            .unwrap();

            assert!(manager.get_backup("bk_20260712T030000Z_upload").unwrap().uploaded);
            assert!(!manager.get_backup("bk_nightly_1").unwrap().uploaded);

            let deleted = manager.apply_retention("nightly", 1).unwrap();
            assert_eq!(deleted, 1, "only the older scheduled backup is pruned");

            let remaining: std::collections::HashSet<String> =
                manager.list_backups().unwrap().into_iter().map(|b| b.id).collect();
            assert!(remaining.contains("bk_20260712T030000Z_upload"), "uploads are never pruned by retention");
            assert!(remaining.contains("bk_nightly_1"));
            assert!(!remaining.contains("bk_nightly_0"));
        })
    }

    /// Second manager over the same backup dir (restart simulation), reusing
    /// the first one's registry.
    fn restart_manager(manager: &Arc<BackupManager>, dir: &Path) -> Arc<BackupManager> {
        manager_over(Arc::clone(&manager.control), dir, manager.line_limit)
    }

    // 12. Startup sweeps `.part` leftovers (crashed export, abandoned upload
    //     stream) and leaves finished archives alone.
    #[test]
    fn test_new_sweeps_leftover_part_files() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_keep", "all", 1000, None, true);
            std::fs::write(backup_dir.path().join("upload-00000000deadbeef.part"), "x").unwrap();
            std::fs::write(backup_dir.path().join("bk_crashed.ndjson.part"), "x").unwrap();

            let restarted = restart_manager(&manager, backup_dir.path());

            assert!(!backup_dir.path().join("upload-00000000deadbeef.part").exists());
            assert!(!backup_dir.path().join("bk_crashed.ndjson.part").exists());
            let list = restarted.list_backups().unwrap();
            assert_eq!(list.len(), 1, "finished archives survive the sweep");
            assert_eq!(list[0].id, "bk_keep");
            // The crashed job's id no longer answers `backup_running` forever.
            assert!(matches!(restarted.delete_backup("bk_crashed").unwrap_err(), BackupError::NotFound));
        })
    }

    // 13. The restore registry is capped: a new restore evicts the oldest
    //     finished statuses, never a running one.
    #[test]
    fn test_restore_registry_evicts_oldest_finished() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_cap", "all", now_secs(), None, true);
            {
                let mut restores = manager.restores.write();
                for i in 0..MAX_RESTORE_STATUSES + 5 {
                    let id = format!("rs_old_{i}");
                    restores.insert(
                        id.clone(),
                        RestoreStatus {
                            restore_id: id,
                            backup_id: "bk_cap".to_string(),
                            state: RestoreState::Complete,
                            imported: 0,
                            skipped: 0,
                            failed: 0,
                            errors: Vec::new(),
                            started_at: i as u64,
                            finished_at: Some(i as u64),
                        },
                    );
                }
            }

            let (id, handle) =
                manager.start_restore("bk_cap", restore::RestoreMode::FailIfExists, None, false).await.unwrap();
            handle.await.unwrap();

            let restores = manager.restores.read();
            assert_eq!(restores.len(), MAX_RESTORE_STATUSES);
            assert!(restores.contains_key(&id), "the new restore must never evict itself");
            assert!(!restores.contains_key("rs_old_0"), "the oldest finished status goes first");
            assert!(restores.contains_key(&format!("rs_old_{}", MAX_RESTORE_STATUSES + 4)));
        })
    }

    /// A second new backup ids are made of, and its form in them.
    const CLAIM_SECS: u64 = 1_800_000_000;

    fn claim_id(suffix: &str) -> String {
        format!("bk_{}_{suffix}", cron::format_utc_timestamp(CLAIM_SECS))
    }

    /// What a backup job reports, bounded against hanging only.
    async fn finished(job: compio::runtime::JoinHandle<bool>) -> bool {
        compio::time::timeout(std::time::Duration::from_secs(10), job).await.expect("the backup never ends").unwrap()
    }

    fn file_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    // A scheduled backup named like an upload and two uploads of the same
    // second end up in three archives, none replacing another.
    #[test]
    fn backup_id_claim_keeps_uploads_and_a_job_of_the_same_second_apart() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            manager.fix_id_clock(CLAIM_SECS);
            let store = manager.control.owners_of("default").kv.store("default").await.unwrap();
            store.put(b"k", b"v").await.unwrap();

            let (id, job) = manager.start_backup(BackupScope::Kv, false, Some("upload".to_string())).await.unwrap();
            assert_eq!(id, claim_id("upload"));
            let markers = ["{\"marker\":1}\n", "{\"marker\":2}\n"];
            let [first, second] = markers.map(|marker| {
                let path = manager.upload_scratch_path();
                std::fs::write(&path, marker).unwrap();
                path
            });
            let uploads = futures::future::join(manager.finalize_upload(first), manager.finalize_upload(second));
            let uploads = compio::time::timeout(std::time::Duration::from_secs(10), uploads).await;
            let (first, second) = uploads.expect("the uploads never end");
            assert_eq!([first.unwrap(), second.unwrap()], [claim_id("upload_2"), claim_id("upload_3")]);
            assert!(finished(job).await);

            let archive = std::fs::read_to_string(manager.ndjson_path(&id)).unwrap();
            let manifest: writer::ManifestLine = serde_json::from_str(archive.lines().next().unwrap()).unwrap();
            assert_eq!((manifest.id, manifest.schedule.as_deref()), (id.clone(), Some("upload")));
            for (upload, marker) in ["upload_2", "upload_3"].into_iter().zip(markers) {
                assert_eq!(std::fs::read_to_string(manager.ndjson_path(&claim_id(upload))).unwrap(), marker);
            }
            assert_eq!(file_names(backup_dir.path()).len(), 3);
            assert_eq!(manager.metrics_snapshot().failed_total, 0);
        })
    }

    #[test]
    fn backup_id_claim_does_not_write_through_a_link() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            manager.fix_id_clock(CLAIM_SECS);
            let elsewhere = tempfile::TempDir::new().unwrap();
            let victim = elsewhere.path().join("victim");
            let link = backup_dir.path().join(format!("{}.ndjson.part", claim_id("kv")));
            std::os::unix::fs::symlink(&victim, &link).unwrap();

            let (id, job) = manager.start_backup(BackupScope::Kv, false, None).await.unwrap();
            assert_eq!(id, claim_id("kv_2"));
            assert!(finished(job).await);
            assert!(!victim.exists());
            assert!(link.is_symlink());
            assert_eq!(manager.get_backup(&id).unwrap().state, BackupState::Complete);
        })
    }

    #[test]
    fn backup_id_claim_skips_a_finished_archive_and_leaves_no_claim() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            manager.fix_id_clock(CLAIM_SECS);
            write_fake_backup(backup_dir.path(), &claim_id("kv"), "kv", 1000, None, true);

            let (id, job) = manager.start_backup(BackupScope::Kv, false, None).await.unwrap();
            assert_eq!(id, claim_id("kv_2"));
            assert_eq!(
                file_names(backup_dir.path()),
                [format!("{}.ndjson", claim_id("kv")), format!("{}.ndjson.part", claim_id("kv_2"))]
            );
            assert!(finished(job).await);
        })
    }

    // A link whose target is gone still holds its name.
    #[test]
    fn backup_id_claim_does_not_replace_a_dangling_link() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            manager.fix_id_clock(CLAIM_SECS);
            let link = manager.ndjson_path(&claim_id("kv"));
            std::os::unix::fs::symlink(backup_dir.path().join("gone"), &link).unwrap();

            let (id, job) = manager.start_backup(BackupScope::Kv, false, None).await.unwrap();
            assert_eq!(id, claim_id("kv_2"));
            assert!(finished(job).await);
            assert!(link.is_symlink());
        })
    }

    #[test]
    fn backup_id_claim_failure_fails_the_start_with_context() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            manager.fix_id_clock(CLAIM_SECS);
            crate::storage::test_fault::fail_next_writes(backup_dir.path(), libc::EACCES, 1);

            let error = match manager.start_backup(BackupScope::Kv, false, None).await {
                Err(BackupError::Other(error)) => format!("{error:#}"),
                other => panic!("expected an untyped error, got {:?}", other.map(|(id, _)| id)),
            };
            let part = backup_dir.path().join(format!("{}.ndjson.part", claim_id("kv")));
            assert_eq!(
                error,
                format!("cannot create '{}' in backup.dir: Permission denied (os error 13)", part.display())
            );
            assert!(manager.running_job().is_none());
            assert_eq!(manager.metrics_snapshot().failed_total, 1);

            let (id, job) = manager.start_backup(BackupScope::Kv, false, None).await.unwrap();
            assert!(finished(job).await);
            assert_eq!(manager.get_backup(&id).unwrap().state, BackupState::Complete);
        })
    }

    #[test]
    fn backup_finish_removes_the_part_file_when_the_rename_fails() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            let (id, job) = manager.start_backup(BackupScope::Kv, false, None).await.unwrap();
            let in_the_way = manager.ndjson_path(&id);
            std::fs::create_dir(&in_the_way).unwrap();
            std::fs::write(in_the_way.join("keep"), "").unwrap();

            assert!(!finished(job).await);
            assert_eq!(file_names(backup_dir.path()), [format!("{id}.ndjson")]);
            assert!(in_the_way.join("keep").exists());
            let metrics = manager.metrics_snapshot();
            assert_eq!((metrics.failed_total, metrics.last_success_at), (1, 0));
            assert!(manager.running_job().is_none());
        })
    }

    // The content of the archive is on disk, so it stays.
    #[test]
    fn backup_finish_keeps_the_job_archive_when_the_directory_sync_fails() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            crate::storage::test_fault::fail_syncs_of(backup_dir.path());
            let (id, job) = manager.start_backup(BackupScope::Kv, false, None).await.unwrap();
            let succeeded = finished(job).await;
            crate::storage::test_fault::allow_syncs_of(backup_dir.path());

            assert!(!succeeded);
            assert_eq!(manager.get_backup(&id).unwrap().state, BackupState::Complete);
            assert_eq!(file_names(backup_dir.path()), [format!("{id}.ndjson")]);
            let metrics = manager.metrics_snapshot();
            assert_eq!((metrics.failed_total, metrics.last_success_at), (1, 0));
        })
    }

    #[test]
    fn backup_finish_upload_that_cannot_be_moved_leaves_nothing() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            let missing = backup_dir.path().join("upload-missing.part");
            let stored = manager.finalize_upload(missing);
            let stored = compio::time::timeout(std::time::Duration::from_secs(10), stored).await;
            assert!(stored.expect("the upload never ends").is_err());
            assert!(file_names(backup_dir.path()).is_empty());
        })
    }

    // Something else took the place of the claim: the upload itself goes.
    #[test]
    fn backup_finish_upload_that_cannot_replace_its_claim_is_removed() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            manager.fix_id_clock(CLAIM_SECS);
            let path = manager.upload_scratch_path();
            std::fs::write(&path, "").unwrap();
            let mut upload = std::pin::pin!(manager.finalize_upload(path));
            assert!(futures::poll!(upload.as_mut()).is_pending());
            let claim = backup_dir.path().join(format!("{}.ndjson.part", claim_id("upload")));
            std::fs::remove_file(&claim).unwrap();
            std::fs::create_dir(&claim).unwrap();

            let stored = compio::time::timeout(std::time::Duration::from_secs(10), upload).await;
            assert!(stored.expect("the upload never ends").is_err());
            assert_eq!(file_names(backup_dir.path()), [format!("{}.ndjson.part", claim_id("upload"))]);
        })
    }

    /// Creates `domain` with `value` under `key`.
    async fn put_in_new_domain(control: &ControlPlane, domain: &str, key: &str, value: &[u8]) {
        control.create_domain(domain, Default::default()).await.unwrap();
        control.owners_of(domain).kv.store(domain).await.unwrap().put(key.as_bytes(), value).await.unwrap();
    }

    async fn value_in(control: &ControlPlane, domain: &str, key: &str) -> GetResult {
        control.owners_of(domain).kv.store(domain).await.unwrap().get(key.as_bytes()).await.unwrap()
    }

    /// The status of a restore of `backup` once it ended, bounded against
    /// hanging only.
    async fn restored(
        manager: &Arc<BackupManager>,
        backup: &str,
        mode: restore::RestoreMode,
        into_domain: Option<&str>,
    ) -> RestoreStatus {
        let (id, job) = manager.start_restore(backup, mode, into_domain.map(str::to_string), false).await.unwrap();
        compio::time::timeout(std::time::Duration::from_secs(120), job).await.expect("the restore never ends").unwrap();
        manager.get_restore_status(&id).unwrap()
    }

    /// A backup of the domain `d` with the key `k` of 2 000 bytes, taken by a
    /// server with the default limits: its id, and number and length of the
    /// line of `k`.
    async fn backup_of_d(manager: &Arc<BackupManager>) -> (String, usize, usize) {
        put_in_new_domain(&manager.control, "d", "k", &[b'v'; 2_000]).await;
        let (id, job) = manager.start_backup(BackupScope::KvDomain("d".to_string()), false, None).await.unwrap();
        assert!(finished(job).await);
        let (number, len) = line_with(&body_of(&manager.ndjson_path(&id)), r#""k":"6b""#);
        (id, number, len)
    }

    #[test]
    fn archive_line_backup_over_the_limit_completes() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let (_, _, n) = backup_of_d(&manager).await;

            let backup_dir = tempfile::TempDir::new().unwrap();
            let manager = manager_over(Arc::clone(&manager.control), backup_dir.path(), n - 1);
            let (id, job) = manager.start_backup(BackupScope::KvDomain("d".to_string()), false, None).await.unwrap();
            assert!(finished(job).await);
            assert_eq!(manager.get_backup(&id).unwrap().state, BackupState::Complete);
            assert_eq!(longest_line_of(&manager.ndjson_path(&id)), n);
            assert_eq!(manager.metrics_snapshot().failed_total, 0);
        })
    }

    #[test]
    fn archive_line_backup_of_a_large_value_restores() {
        crate::core::engine_runtime::block_on(async {
            const MAX_VALUE: usize = 41_943_040;
            let engine = LsmEngineConfig { max_value_size: MAX_VALUE, ..LsmEngineConfig::default() };
            let domains = DomainConfig { max_value_size: MAX_VALUE, ..DomainConfig::default() };
            let (control, _e) = make_control(engine, domains).await;
            let mut cfg = LuraConfig::default();
            cfg.lsm.max_value_size = MAX_VALUE;
            let backup_dir = tempfile::TempDir::new().unwrap();
            let manager = manager_over(Arc::clone(&control), backup_dir.path(), archive_line_limit(&cfg));
            let value = vec![b'v'; 34_603_009];
            put_in_new_domain(&control, "big", "v", &value).await;

            let (id, job) = manager.start_backup(BackupScope::KvDomain("big".to_string()), false, None).await.unwrap();
            // Upper bound against hanging only.
            let job = compio::time::timeout(std::time::Duration::from_secs(120), job).await;
            assert!(job.expect("the backup never ends").unwrap());
            assert_eq!(manager.get_backup(&id).unwrap().state, BackupState::Complete);

            let status = restored(&manager, &id, restore::RestoreMode::Replace, Some("big2")).await;
            assert_eq!(status.state, RestoreState::Complete, "{:?}", status.errors);
            assert_eq!((status.imported, status.failed), (1, 0));
            assert!(value_in(&control, "big2", "v").await == GetResult::Present(value), "the value came back changed");
        })
    }

    #[test]
    fn archive_line_read_restore_refuses_a_longer_line_before_writing() {
        crate::core::engine_runtime::block_on(async {
            let (source, _e, backup_dir) = make_manager().await;
            let (id, i, n) = backup_of_d(&source).await;
            let (target, _t) = make_control(LsmEngineConfig::default(), DomainConfig::default()).await;

            let manager = manager_over(Arc::clone(&target), backup_dir.path(), n - 1);
            let status = restored(&manager, &id, restore::RestoreMode::FailIfExists, None).await;
            assert_eq!(status.state, RestoreState::Failed);
            assert_eq!((status.imported, status.skipped, status.failed), (0, 0, 0));
            let refused = format!("invalid_backup_file: {}", too_long_text(i, n, n - 1));
            assert_eq!(status.errors, [("_restore_".to_string(), refused)]);
            assert!(target.directory().get("d").is_none());

            let manager = manager_over(Arc::clone(&target), backup_dir.path(), n);
            let status = restored(&manager, &id, restore::RestoreMode::FailIfExists, None).await;
            assert_eq!(status.state, RestoreState::Complete, "{:?}", status.errors);
            assert_eq!(value_in(&target, "d", "k").await, GetResult::Present(vec![b'v'; 2_000]));
        })
    }

    #[test]
    fn archive_line_read_list_skips_an_oversized_manifest() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            reseal(&manager.ndjson_path("bk_a"), &[manifest_of_length("bk_a", 3, 65_536)]);
            reseal(&manager.ndjson_path("bk_b"), &[manifest_of_length("bk_b", 3, 65_537)]);
            // A character of two bytes lies across the end of what is read.
            let mut split = manifest_of_length("bk_c", 3, 66_000);
            assert_eq!(&split[65_535..65_539], "xxxx");
            split.replace_range(65_536..65_538, "é");
            reseal(&manager.ndjson_path("bk_c"), &[split]);

            let listed: Vec<_> = manager.list_backups().unwrap().into_iter().map(|backup| backup.id).collect();
            assert_eq!(listed, ["bk_a"]);
            for id in ["bk_b", "bk_c"] {
                match manager.get_backup(id) {
                    Err(BackupError::InvalidBackupFile(text)) => assert_eq!(text, MANIFEST_TOO_LONG, "{id}"),
                    other => panic!("{id}: {other:?}"),
                }
            }
            assert_eq!(manager.get_backup("bk_a").unwrap().state, BackupState::Complete);
        })
    }
}
