//! Backup scheduler: an engine task that ticks
//! once a minute, matches every configured schedule's cron expression against
//! the current UTC minute, and starts a backup job on a match. Retention runs
//! after a scheduled job completes successfully.
//!
//! Follows the `DomainPurger`/`JsonDomainPurger` pattern (`src/engines/lsm/domain.rs`):
//! a thin `run` loop (sleep + tick) around a pure, directly-testable `tick`.

use super::cron::CronSchedule;
use super::{cron, BackupError, BackupManager, BackupScope, BackupState};
use crate::config::BackupScheduleConfig;
use crate::engines::lsm::domain::now_secs;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Steps back of the clock up to this size (time sync, early timer wake-up)
/// are ignored; a larger one is treated as a clock correction.
const CLOCK_STEP_BACK_TOLERANCE_MINUTES: u64 = 5;

/// One `[[backup.schedule]]` entry, pre-parsed at scheduler construction
/// (config was already validated at startup — `BackupConfig::validate` — so
/// parsing here cannot fail in practice; it is still propagated, not
/// unwrapped, to avoid a panic on any future validation gap).
struct SchedulerEntry {
    name: String,
    cron: CronSchedule,
    scope: BackupScope,
    include_auth: bool,
    keep_last: usize,
    /// Last cron minute (`unix / 60`) this schedule matched; 0 = none since the start or the last clock correction.
    last_minute: AtomicU64,
}

impl SchedulerEntry {
    fn from_config(cfg: &BackupScheduleConfig) -> anyhow::Result<Self> {
        Ok(Self {
            name: cfg.name.clone(),
            cron: CronSchedule::parse(&cfg.cron)?,
            scope: BackupScope::parse(&cfg.scope)?,
            include_auth: cfg.include_auth,
            keep_last: cfg.keep_last,
            last_minute: AtomicU64::new(0),
        })
    }
}

pub struct BackupScheduler {
    manager: Arc<BackupManager>,
    entries: Vec<SchedulerEntry>,
}

impl BackupScheduler {
    pub fn new(manager: Arc<BackupManager>, schedules: &[BackupScheduleConfig]) -> anyhow::Result<Self> {
        let entries = schedules.iter().map(SchedulerEntry::from_config).collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Self { manager, entries })
    }

    /// Runs the tick loop until the sender of `stop` drops; the shutdown waits
    /// for its end.
    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<()>) {
        loop {
            // Sleep to the next minute boundary before ticking, like classic
            // cron, so a start inside an already-matching minute does not
            // fire that slot (no catch-up). Sleeping to the boundary instead
            // of a flat 60s also avoids drifting by the tick's own duration
            // each round. A timer that wakes early is caught by `tick`.
            let sleep_secs = secs_to_next_minute(now_secs()).get();
            tokio::select! {
                _ = compio::time::sleep(Duration::from_secs(sleep_secs)) => {}
                _ = stop.changed() => break,
            }
            self.tick(now_secs()).await;
        }
    }

    /// One minute tick: evaluates every schedule's cron against `now`'s UTC
    /// calendar fields (match against the current minute, not next-fire
    /// computation; no catch-up of missed ticks). A schedule is attempted at
    /// most once per cron minute, whether or not the job starts, unless the
    /// clock was set back by more than `CLOCK_STEP_BACK_TOLERANCE_MINUTES`.
    /// Starts nothing once the server stops.
    /// Callable directly so tests can drive it without a real 60s sleep loop.
    pub async fn tick(&self, now: u64) {
        let t = cron::civil_from_unix(now);
        let minute = now / 60;
        for entry in &self.entries {
            if self.manager.is_stopping() {
                return;
            }
            let last = entry.last_minute.load(Ordering::Relaxed);
            if last > minute + CLOCK_STEP_BACK_TOLERANCE_MINUTES {
                tracing::warn!(
                    "[Backup Scheduler] the clock moved back by at least {} minutes; schedule '{}' resumes from the \
                     current time",
                    last - minute,
                    entry.name
                );
                entry.last_minute.store(0, Ordering::Relaxed);
            }
            if !entry.cron.matches(t.minute, t.hour, t.day, t.month, t.weekday) {
                continue;
            }
            if minute <= entry.last_minute.load(Ordering::Relaxed) {
                continue;
            }
            entry.last_minute.store(minute, Ordering::Relaxed);
            if !self.manager.backup_allowed() {
                tracing::warn!(
                    "[Backup Scheduler] skipping this tick for schedule '{}': writes are refused for want of \
                     disk space or memory, and the backup directory has no volume of its own with room",
                    entry.name
                );
                continue;
            }
            match self.manager.start_backup(entry.scope.clone(), entry.include_auth, Some(entry.name.clone())).await
            {
                Ok((id, handle)) => {
                    compio::runtime::spawn(retain_after_success(
                        Arc::clone(&self.manager),
                        id,
                        entry.name.clone(),
                        entry.keep_last,
                        handle,
                    ))
                    .detach();
                }
                // Slot busy -> skip this tick, warn, no catch-up.
                Err(BackupError::Busy) => {
                    tracing::warn!(
                        "[Backup Scheduler] job slot busy, skipping this tick for schedule '{}'",
                        entry.name
                    );
                }
                // A schedule pointing at a missing domain (or any other
                // synchronous rejection) fails at runtime and is logged —
                // the scheduler itself must never abort on one bad schedule.
                // It counts as a failed backup; `start_backup` has counted a
                // failed claim (`Other`, `NoSpace`) already.
                Err(e) => {
                    if !matches!(e, BackupError::Other(_) | BackupError::NoSpace(_)) {
                        self.manager.metrics.record_failure();
                    }
                    tracing::warn!("[Backup Scheduler] schedule '{}' failed to start: {e:#}", entry.name);
                }
            }
        }
    }
}

/// Seconds from `now` to the next minute boundary; a whole minute on one.
/// Never zero: the loop would spin.
fn secs_to_next_minute(now: u64) -> NonZeroU64 {
    NonZeroU64::new(60 - (now % 60)).expect("a remainder is below 60")
}

/// Waits for a scheduled backup job to finish, then applies retention if —
/// and only if — it succeeded and its backup is complete. Split out from
/// `tick` so tests can await it directly instead of racing a detached task.
async fn retain_after_success(
    manager: Arc<BackupManager>,
    id: String,
    schedule_name: String,
    keep_last: usize,
    handle: compio::runtime::JoinHandle<bool>,
) {
    let succeeded = matches!(handle.await, Ok(true))
        && manager.get_backup(&id).is_ok_and(|b| b.state == BackupState::Complete);
    if succeeded {
        if let Err(e) = manager.apply_retention(&schedule_name, keep_last) {
            tracing::warn!("[Backup Scheduler] retention for '{schedule_name}' failed: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{JobKind, RunningJobInfo};
    use crate::config::BackupConfig;
    use crate::engines::lsm::domain::{DomainConfig, DomainRegistry};
    use crate::engines::lsm::engine::{LsmEngineOptions, LsmStorageEngine};
    use crate::metrics::{MetricsConfig, MetricsStore};
    use crate::storage::file_manager::FileManager;
    use crate::storage::manifest::ManifestManager;
    use crate::storage::vlog::VLog;
    use crate::core::wal::WriteAheadLog;

    async fn make_manager() -> (Arc<BackupManager>, tempfile::TempDir, tempfile::TempDir) {
        let engine_dir = tempfile::TempDir::new().unwrap();
        let wal_path = engine_dir.path().join("wal.log");
        let wal = Arc::new(WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = engine_dir.path().join("vlog.log");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let fm = Arc::new(FileManager::new(engine_dir.path()).await.unwrap());
        let mm = Arc::new(ManifestManager::new(engine_dir.path()));
        let engine = Arc::new(
            LsmStorageEngine::new(wal, wal_path, vlog, vlog_path, fm, mm, LsmEngineOptions::default())
                .await
                .unwrap(),
        );
        let metrics = MetricsStore::new(MetricsConfig::default());
        let registry =
            Arc::new(DomainRegistry::recover(Arc::clone(&engine), DomainConfig::default(), metrics).await.unwrap());
        let bus = Arc::new(crate::core::events::GlobalEventBus::new(16, 16));
        let (control, _) =
            crate::control::testing::start(engine_dir.path(), Arc::clone(&registry), None, None, bus).await;

        let backup_dir = tempfile::TempDir::new().unwrap();
        let config = BackupConfig {
            enabled: true,
            dir: backup_dir.path().to_string_lossy().into_owned(),
            schedule: Vec::new(),
        };
        let line_limit = crate::backup::archive_line_limit(&crate::config::LuraConfig::default());
        let manager = BackupManager::new(&config, control, line_limit).unwrap();
        (manager, engine_dir, backup_dir)
    }

    fn always_matching_schedule(name: &str) -> BackupScheduleConfig {
        BackupScheduleConfig {
            name: name.to_string(),
            cron: "* * * * *".to_string(),
            scope: "all".to_string(),
            include_auth: false,
            keep_last: 2,
        }
    }

    fn never_matching_schedule(name: &str) -> BackupScheduleConfig {
        // The test drives tick() with a fixed `now` (the Unix epoch,
        // 1970-01-01T00:00:00Z) that this cron can never match: minute 0 != 5.
        BackupScheduleConfig {
            name: name.to_string(),
            cron: "5 0 1 1 0".to_string(),
            scope: "all".to_string(),
            include_auth: false,
            keep_last: 2,
        }
    }

    // 1. Tick skips a matching schedule while the job slot is busy -- the
    //    pre-existing running job must be left completely undisturbed.
    #[test]
    fn test_tick_skips_matching_schedule_when_slot_busy() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            *manager.slot.lock() = Some(RunningJobInfo {
                id: "bk_manual".to_string(),
                kind: JobKind::Backup,
                scope: "all".to_string(),
                started_at: now_secs(),
            });

            let scheduler =
                BackupScheduler::new(Arc::clone(&manager), &[always_matching_schedule("nightly")])
                    .unwrap();
            scheduler.tick(now_secs()).await;

            let job = manager.running_job().expect("the pre-existing job must still be there");
            assert_eq!(job.id, "bk_manual", "tick must not have started (and overwritten) a new job");
            assert!(manager.list_backups().unwrap().is_empty(), "no backup file must have been produced");
        })
    }

    // A due schedule is skipped while writes are refused for want of disk
    // space and the backup directory has no volume of its own with room; it
    // starts once that volume has room.
    #[test]
    fn test_tick_skips_a_schedule_while_backups_are_refused() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler =
                BackupScheduler::new(Arc::clone(&manager), &[always_matching_schedule("nightly")])
                    .unwrap();
            manager.control.resources().block_for_test(false, false);
            let now = now_secs();
            scheduler.tick(now).await;
            assert!(manager.running_job().is_none(), "no backup during the block");

            manager.control.resources().block_for_test(false, true);
            scheduler.tick(now + 60).await;
            assert!(manager.running_job().is_some(), "a backup onto a volume with room");
        })
    }

    // 2. Tick starts a backup when a schedule's cron matches and the slot is
    //    free.
    #[test]
    fn test_tick_starts_backup_when_cron_matches_and_slot_free() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler =
                BackupScheduler::new(Arc::clone(&manager), &[always_matching_schedule("nightly")])
                    .unwrap();

            scheduler.tick(now_secs()).await;

            let job = manager.running_job().expect("a matching schedule with a free slot must start a job");
            assert_eq!(job.kind, JobKind::Backup);
            assert_eq!(job.scope, "all");
        })
    }

    // 3. A schedule whose cron does not match `now` never touches the slot.
    #[test]
    fn test_tick_skips_non_matching_cron() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = BackupScheduler::new(
                Arc::clone(&manager),
                &[never_matching_schedule("rare")],
            )
            .unwrap();

            // Use a `now` that is guaranteed not to be 00:05:00 UTC on a Sunday
            // Jan 1st -- the Unix epoch itself (1970-01-01T00:00:00Z, minute 0).
            scheduler.tick(0).await;

            assert!(manager.running_job().is_none());
        })
    }

    // 4. Two schedules matching the same tick: the first takes the slot, the
    //    second's start_backup synchronously observes Busy and is skipped
    //    (not a panic, not an error propagated to the caller).
    #[test]
    fn test_tick_second_matching_schedule_in_same_tick_gets_busy() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = BackupScheduler::new(
                Arc::clone(&manager),
                &[always_matching_schedule("first"), always_matching_schedule("second")],
            )
            .unwrap();

            scheduler.tick(now_secs()).await;

            let job = manager.running_job().expect("the first schedule must have started a job");
            // ID suffix carries the schedule name.
            assert!(job.id.ends_with("_first"), "the first schedule must have won the slot, got id '{}'", job.id);
        })
    }

    async fn tick_and_finish(scheduler: &BackupScheduler, now: u64) {
        scheduler.tick(now).await;
        // Bounded against hanging only.
        for _ in 0..2000 {
            if scheduler.manager.running_job().is_none() {
                return;
            }
            compio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the backup never ends");
    }

    fn scheduler_with_one_schedule(manager: &Arc<BackupManager>) -> BackupScheduler {
        BackupScheduler::new(Arc::clone(manager), &[always_matching_schedule("nightly")])
            .unwrap()
    }

    // A schedule runs at most once per cron minute, even when ticks land
    // twice inside that minute (early timer wake-up).
    #[test]
    fn test_tick_runs_a_schedule_once_per_cron_minute() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = scheduler_with_one_schedule(&manager);

            tick_and_finish(&scheduler, 60).await;
            tick_and_finish(&scheduler, 119).await;

            assert_eq!(manager.list_backups().unwrap().len(), 1, "the second tick in minute 1 must not run again");
        })
    }

    #[test]
    fn test_tick_runs_a_schedule_again_in_the_next_minute() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = scheduler_with_one_schedule(&manager);

            tick_and_finish(&scheduler, 60).await;
            tick_and_finish(&scheduler, 120).await;

            assert_eq!(manager.list_backups().unwrap().len(), 2);
        })
    }

    #[test]
    fn test_tick_does_not_rerun_after_the_clock_jumps_back() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = scheduler_with_one_schedule(&manager);

            tick_and_finish(&scheduler, 120).await;
            tick_and_finish(&scheduler, 60).await;

            assert_eq!(manager.list_backups().unwrap().len(), 1, "an already served minute must not run again");
        })
    }

    // Keeps more backups than any test here makes, so retention deletes none of them.
    fn scheduler_keeping_ten(manager: &Arc<BackupManager>) -> BackupScheduler {
        let schedule = BackupScheduleConfig { keep_last: 10, ..always_matching_schedule("nightly") };
        BackupScheduler::new(Arc::clone(manager), &[schedule]).unwrap()
    }

    #[test]
    fn test_tick_resumes_after_the_clock_is_set_back_by_a_year() {
        crate::core::engine_runtime::block_on(async {
            const DAY: u64 = 86_400;
            let (manager, _e, _b) = make_manager().await;
            let scheduler = scheduler_keeping_ten(&manager);

            tick_and_finish(&scheduler, 600 + 365 * DAY).await;
            tick_and_finish(&scheduler, 600).await;
            tick_and_finish(&scheduler, 660).await;

            assert_eq!(manager.list_backups().unwrap().len(), 3, "each tick after the correction must run");
        })
    }

    #[test]
    fn test_tick_does_not_rerun_after_a_step_back_of_exactly_the_tolerance() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = scheduler_keeping_ten(&manager);

            tick_and_finish(&scheduler, 600).await;
            tick_and_finish(&scheduler, 600 - CLOCK_STEP_BACK_TOLERANCE_MINUTES * 60).await;

            assert_eq!(manager.list_backups().unwrap().len(), 1, "a step back of five minutes is still ignored");
        })
    }

    #[test]
    fn test_tick_resumes_after_a_step_back_beyond_the_tolerance() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = scheduler_keeping_ten(&manager);

            tick_and_finish(&scheduler, 600).await;
            tick_and_finish(&scheduler, 600 - (CLOCK_STEP_BACK_TOLERANCE_MINUTES + 1) * 60).await;

            assert_eq!(manager.list_backups().unwrap().len(), 2, "a step back of six minutes resumes the schedule");
        })
    }

    // 5. retain_after_success applies retention only for its own schedule
    //    after a successful run; on-demand backups are untouched (wiring
    //    test -- apply_retention's own scope-filtering is covered in
    //    backup::mod's unit tests already).
    #[test]
    fn test_retain_after_success_applies_retention_for_own_schedule_only() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            // Two pre-existing complete "nightly" backups plus keep_last=2 means
            // a third successful run must push the retention count to "delete 1".
            for (i, ts) in [1000u64, 2000].into_iter().enumerate() {
                write_fake_backup(backup_dir.path(), &format!("bk_nightly_{i}"), "all", ts, Some("nightly"), true);
            }
            write_fake_backup(backup_dir.path(), "bk_ondemand", "all", 3000, None, true);

            let (id, handle) = manager.start_backup(BackupScope::All, false, Some("nightly".to_string())).await.unwrap();
            retain_after_success(Arc::clone(&manager), id.clone(), "nightly".to_string(), 2, handle).await;

            let remaining: std::collections::HashSet<String> =
                manager.list_backups().unwrap().into_iter().map(|b| b.id).collect();
            assert!(remaining.contains(&id), "the just-completed run must survive its own retention pass");
            assert!(remaining.contains("bk_nightly_1"), "newest of the two pre-existing backups must survive");
            assert!(!remaining.contains("bk_nightly_0"), "oldest pre-existing backup must be pruned (keep_last=2)");
            assert!(remaining.contains("bk_ondemand"), "on-demand backups (schedule=null) are never touched");
        })
    }

    // 6. retain_after_success is a no-op when the job failed -- nothing gets
    //    deleted (a failed run must never trigger retention on a schedule's
    //    otherwise-healthy backup history).
    #[test]
    fn test_retain_after_success_skips_retention_on_failed_job() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_nightly_0", "all", 1000, Some("nightly"), true);
            write_fake_backup(backup_dir.path(), "bk_nightly_1", "all", 2000, Some("nightly"), true);

            // A restore against a nonexistent backup id fails synchronously
            // (BackupError::NotFound) -- simulate the "job never produced a file"
            // case directly against retain_after_success with a fabricated id
            // and an already-finished no-op handle.
            let handle = compio::runtime::spawn(async { false });
            retain_after_success(Arc::clone(&manager), "bk_never_existed".to_string(), "nightly".to_string(), 1, handle)
                .await;

            let remaining: std::collections::HashSet<String> =
                manager.list_backups().unwrap().into_iter().map(|b| b.id).collect();
            assert!(remaining.contains("bk_nightly_0"), "retention must not run when the job produced no backup");
            assert!(remaining.contains("bk_nightly_1"));
        })
    }

    // 7. run() must not tick while shutting down: it returns without starting
    //    a backup even though the schedule matches every minute.
    #[test]
    fn test_run_does_not_tick_when_shutdown_is_set() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = Arc::new(scheduler_with_one_schedule(&manager));
            let (stop, stopped) = watch::channel(());
            drop(stop);

            scheduler.run(stopped).await;

            assert!(manager.running_job().is_none(), "a shutting-down scheduler must not start a backup");
        })
    }

    #[test]
    fn test_secs_to_next_minute() {
        for (now, secs) in [(0, 60), (1, 59), (59, 1), (60, 60), (90, 30), (1_800_000_045, 15)] {
            assert_eq!(secs_to_next_minute(now).get(), secs, "{now}");
        }
    }

    #[test]
    fn shutdown_jobs_scheduler_starts_no_backup_once_stopping() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            let scheduler = scheduler_with_one_schedule(&manager);
            manager.begin_stop();
            scheduler.tick(now_secs()).await;

            assert!(manager.running_job().is_none());
            assert!(manager.list_backups().unwrap().is_empty());
            assert_eq!(std::fs::read_dir(backup_dir.path()).unwrap().count(), 0);
        })
    }

    #[test]
    fn shutdown_order_scheduler_ends_when_stopped() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, _b) = make_manager().await;
            let scheduler = Arc::new(scheduler_with_one_schedule(&manager));
            let (stop, stopped) = watch::channel(());
            let running = compio::runtime::spawn(scheduler.run(stopped));
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            assert!(!running.is_finished());

            drop(stop);
            // Upper bound against hanging only.
            compio::time::timeout(Duration::from_secs(5), running).await.expect("the scheduler never ends").unwrap();
            assert!(manager.running_job().is_none());
        })
    }

    // The new archive is complete, but may not survive a crash: the older
    // ones stay.
    #[test]
    fn backup_finish_failed_sync_runs_no_retention() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            write_fake_backup(backup_dir.path(), "bk_nightly_0", "all", 1000, Some("nightly"), true);
            write_fake_backup(backup_dir.path(), "bk_nightly_1", "all", 2000, Some("nightly"), true);

            crate::storage::test_fault::fail_syncs_of(backup_dir.path());
            let (id, handle) = manager.start_backup(BackupScope::All, false, Some("nightly".to_string())).await.unwrap();
            let retention = retain_after_success(Arc::clone(&manager), id.clone(), "nightly".to_string(), 1, handle);
            let ended = compio::time::timeout(Duration::from_secs(10), retention).await;
            crate::storage::test_fault::allow_syncs_of(backup_dir.path());
            ended.expect("the backup never ends");

            let mut remaining: Vec<String> = manager.list_backups().unwrap().into_iter().map(|b| b.id).collect();
            remaining.sort();
            let mut expected = ["bk_nightly_0".to_string(), "bk_nightly_1".to_string(), id];
            expected.sort();
            assert_eq!(remaining, expected);
        })
    }

    // Each start the server refuses counts as one failed backup, whoever
    // refuses it; a tick skipped for a busy slot does not count.
    #[test]
    fn backup_id_claim_schedule_counts_each_refused_start_once() {
        crate::core::engine_runtime::block_on(async {
            let (manager, _e, backup_dir) = make_manager().await;
            let failed_after_tick = async |schedule: BackupScheduleConfig| {
                BackupScheduler::new(Arc::clone(&manager), &[schedule])
                    .unwrap()
                    .tick(now_secs())
                    .await;
                manager.metrics_snapshot().failed_total
            };

            crate::storage::test_fault::fail_next_writes(backup_dir.path(), libc::EACCES, 1);
            assert_eq!(failed_after_tick(always_matching_schedule("nightly")).await, 1);
            assert!(manager.running_job().is_none());

            let missing = BackupScheduleConfig { scope: "kv:nope".to_string(), ..always_matching_schedule("nope") };
            assert_eq!(failed_after_tick(missing).await, 2);

            *manager.slot.lock() = Some(RunningJobInfo {
                id: "bk_manual".to_string(),
                kind: JobKind::Backup,
                scope: "all".to_string(),
                started_at: now_secs(),
            });
            assert_eq!(failed_after_tick(always_matching_schedule("nightly")).await, 2);
            *manager.slot.lock() = None;

            crate::storage::test_fault::fail_next_writes(backup_dir.path(), libc::ENOSPC, 1);
            assert_eq!(failed_after_tick(always_matching_schedule("nightly")).await, 3);
        })
    }

    /// Mirrors `backup::mod::manager_tests::write_fake_backup` -- duplicated
    /// (not exported) since it is a tiny test-only fixture and the source
    /// module's test helpers are private to it.
    fn write_fake_backup(dir: &std::path::Path, id: &str, scope: &str, created_at: u64, schedule: Option<&str>, complete: bool) {
        use crate::backup::writer;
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
}
