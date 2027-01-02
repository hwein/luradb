//! Value Log Garbage Collector — the Janitor.
//!
//! The vLog is append-only: deleted and overwritten values accumulate as *dead*
//! bytes that are never reclaimed by the compaction process (which only rewrites
//! the SSTable index, not the vLog payloads).
//!
//! The Janitor runs as a background engine task and reclaims dead space by
//! rolling the vLog forward one *generation* per cycle:
//!
//! 1. Gate on the estimated dead-byte ratio; below the threshold, skip, and
//!    so while the volume lacks the free space the live values take.
//! 2. Open generation `N+1` and publish it as the active append target,
//!    together with a fresh MemTable.
//! 3. Seal every generation `<= N`, so no new pointer into them can appear.
//! 4. Flush barrier: freeze and flush all MemTables, so every remaining
//!    pointer into `<= N` resides in an SSTable.
//! 5. Snapshot the manifest and collect the live `(file_id, offset, len)` set.
//! 6. Copy those values into `N+1`, recording the remap.
//! 7. Rebuild every snapshot SSTable with the remapped pointers, then sync
//!    `N+1` and the vLog and SSTable directories before the manifest changes:
//!    it names the rebuilt tables and lists `N+1` in place of the old
//!    generations.
//! 8. Install a version without the old generations and sync the directory
//!    of the saved manifest; each file is then deleted once no version holds
//!    its generation any more, so a reader still on an older version keeps
//!    reading it.
//!
//! All steps are performed without holding any write-path locks for extended
//! periods, so normal reads and writes are never stalled.

use crate::control::resources::{Resources, SpaceWait};
use crate::core::engine_runtime::spawn_io;
use crate::engines::lsm::block_cache::StripedBlockCache;
use crate::engines::lsm::engine::LsmStorageEngine;
#[cfg(test)]
use crate::engines::lsm::engine::TestHook;
use crate::engines::lsm::reader::SnapshotRegistry;
use crate::engines::lsm::version::VersionCell;
use crate::storage::file_manager::{FileManager, NoSstableIdLeft};
use crate::storage::format::DataBlockValue;
use crate::storage::manifest::{Manifest, ManifestManager, SSTableMetadata};
use crate::storage::sstable::{SSTableBuilder, SSTableReader};
use crate::storage::vlog::{checked_value, generation_path, read_failure, NoGenerationLeft, VLog};
use crate::storage::DamagedData;
use anyhow::Result;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::future::Future;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, atomic::{AtomicBool, AtomicU64, Ordering}};
use compio::time::sleep;
use std::time::Duration;
use tokio::sync::watch;

/// Engine callback that freezes and flushes every MemTable. Injected at
/// construction because the Janitor knows nothing about MemTables.
pub type FlushBarrier =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;

/// The engine's write drain and its last applied LSN.
pub(crate) type WriteDrain = (Arc<tokio::sync::RwLock<()>>, Arc<AtomicU64>);

/// Tuning parameters for the Janitor background task.
#[derive(Debug, Clone)]
pub struct JanitorConfig {
    /// How often to check whether a GC cycle is needed (seconds).
    pub check_interval_secs: u64,

    /// Fraction of dead bytes in the vLog that triggers a full GC pass (0–1).
    ///
    /// For example, `0.3` means GC runs when ≥ 30 % of vLog space is dead.
    pub dead_bytes_threshold: f64,

    /// Minimum vLog size (bytes) below which GC is skipped regardless of ratio.
    ///
    /// Avoids unnecessary work when the database is small.
    pub min_vlog_size_bytes: u64,
}

impl Default for JanitorConfig {
    fn default() -> Self {
        Self {
            check_interval_secs: 60,
            dead_bytes_threshold: 0.30, // 30 %
            min_vlog_size_bytes: 64 * 1024 * 1024, // 64 MB
        }
    }
}

/// Outcome of a single Janitor GC cycle.
#[derive(Debug, Default)]
pub struct GcStats {
    /// Whether a GC pass was actually performed.
    pub ran: bool,
    /// Number of live bytes copied to the new generation.
    pub live_bytes: u64,
    /// Live bytes copied out of each source generation.
    pub live_bytes_by_generation: Vec<(u32, u64)>,
    /// Number of dead bytes reclaimed by dropping the source generations.
    pub reclaimed_bytes: u64,
    /// Number of SSTables rebuilt with updated pointers.
    pub sstables_rebuilt: usize,
    /// Generation the live values were copied into.
    pub new_generation: u32,
}

impl GcStats {
    fn skipped() -> Self {
        Self { ran: false, ..Default::default() }
    }
}

/// A value an SSTable points to, in the order the copy reads them.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LiveValue {
    file_id: u32,
    offset: u64,
    len: u32,
    checksum: u32,
}

/// Background garbage collector for the Value Log.
pub struct Janitor {
    /// The engine's version: the GC reads the vLog generations from it and
    /// installs every change it makes.
    version: Arc<VersionCell>,

    /// Canonical vLog path — generation 1 and base for every later generation.
    vlog_base_path: PathBuf,

    manifest: Arc<RwLock<Manifest>>,
    manifest_manager: Arc<ManifestManager>,
    file_manager: Arc<FileManager>,

    /// Shared block cache — entries of SSTables replaced by GC are invalidated.
    block_cache: Arc<StripedBlockCache>,

    /// Used to check whether a GC cycle is safe (e.g. no active readers that
    /// might hold stale vLog offsets).  Currently informational only — the GC
    /// is safe because it rebuilds SSTables atomically before deleting the old
    /// vLog; active readers will finish against the old vLog via their Arc.
    #[allow(dead_code)]
    snapshot_registry: Arc<SnapshotRegistry>,

    config: JanitorConfig,

    /// Mirrors `LsmEngineConfig::use_mmap` for reopening rebuilt SSTables.
    use_mmap: bool,

    shutdown: Arc<AtomicBool>,

    /// Incremented once per GC cycle that actually ran (`GcStats::ran ==
    /// true`) -- shared with `LsmStorageEngine::janitor_runs` for the
    /// `/metrics` system block.
    janitor_runs: Arc<AtomicU64>,

    /// Drains all MemTables before the live scan. `None` only for fixtures
    /// that have no MemTables at all.
    flush_barrier: Option<FlushBarrier>,

    /// The engine's flush lock: held over the manifest swap and the level
    /// install, it keeps a flush from installing an SSTable the reload would
    /// not see. `None` only for fixtures without an engine.
    flush_lock: Option<Arc<tokio::sync::Mutex<()>>>,

    /// The engine's maintenance lock: held over a whole GC cycle, it keeps a
    /// compaction from entering the manifest between the live scan and the
    /// retire. `None` only for fixtures without an engine.
    maintenance_lock: Option<Arc<tokio::sync::Mutex<()>>>,

    /// The engine's write drain (`in_flight_writes`): held while a new active
    /// generation and its fresh MemTable are installed, so no writer sits
    /// between its stamp and its apply across that rotation, together with
    /// the engine's last applied LSN, the watermark of the MemTable rotated
    /// out. `None` only for fixtures without writers.
    write_drain: Option<WriteDrain>,

    /// Generations already out of the current version whose files wait until
    /// no older version holds them.
    retired: Mutex<Vec<Arc<VLog>>>,

    /// Where the free space of the value log's volume comes from.
    resources: Resources,
    /// Cycles skipped for want of disk space.
    space: SpaceWait,
    /// A cycle found damage or no generation or SSTable id left. None runs
    /// until the next start: each would fail again, after damage leaving
    /// another generation behind.
    stopped: AtomicBool,

    /// Test-only pause point between opening the rebuilt readers and
    /// installing them.
    #[cfg(test)]
    install_hook: Option<Arc<TestHook>>,

    /// Test-only pause point after the rebuild and before the flush lock —
    /// the window a whole flush fits into.
    #[cfg(test)]
    before_manifest_swap_hook: Option<Arc<TestHook>>,

    /// Test-only pause point between the manifest change in memory and the
    /// cycle's own save of it.
    #[cfg(test)]
    before_manifest_save_hook: Option<Arc<TestHook>>,
}

impl Janitor {
    /// Creates a new Janitor.
    pub(crate) fn new(
        version: Arc<VersionCell>,
        vlog_base_path: PathBuf,
        manifest: Arc<RwLock<Manifest>>,
        manifest_manager: Arc<ManifestManager>,
        file_manager: Arc<FileManager>,
        block_cache: Arc<StripedBlockCache>,
        snapshot_registry: Arc<SnapshotRegistry>,
        config: JanitorConfig,
        use_mmap: bool,
        shutdown: Arc<AtomicBool>,
        janitor_runs: Arc<AtomicU64>,
        flush_barrier: Option<FlushBarrier>,
        flush_lock: Option<Arc<tokio::sync::Mutex<()>>>,
        maintenance_lock: Option<Arc<tokio::sync::Mutex<()>>>,
        write_drain: Option<WriteDrain>,
        resources: Resources,
    ) -> Self {
        Self {
            version,
            vlog_base_path,
            manifest,
            manifest_manager,
            file_manager,
            block_cache,
            snapshot_registry,
            config,
            use_mmap,
            shutdown,
            janitor_runs,
            flush_barrier,
            flush_lock,
            maintenance_lock,
            write_drain,
            retired: Mutex::new(Vec::new()),
            resources,
            space: SpaceWait::default(),
            stopped: AtomicBool::new(false),
            #[cfg(test)]
            install_hook: None,
            #[cfg(test)]
            before_manifest_swap_hook: None,
            #[cfg(test)]
            before_manifest_save_hook: None,
        }
    }

    /// Parks the next [`Self::reload_level_readers`] right before it installs
    /// the rebuilt levels.
    #[cfg(test)]
    pub(crate) fn set_install_hook(&mut self, hook: Arc<TestHook>) {
        self.install_hook = Some(hook);
    }

    /// Parks the next [`Self::run_gc`] after its rebuild, before it takes the
    /// flush lock — a flush released here reaches the manifest in full, which
    /// the snapshot the rebuild worked on never listed.
    #[cfg(test)]
    pub(crate) fn set_before_manifest_swap_hook(&mut self, hook: Arc<TestHook>) {
        self.before_manifest_swap_hook = Some(hook);
    }

    /// Parks the next [`Self::run_gc`] after its manifest change in memory,
    /// before its own save — a flush released here saves the changed
    /// manifest first.
    #[cfg(test)]
    pub(crate) fn set_before_manifest_save_hook(&mut self, hook: Arc<TestHook>) {
        self.before_manifest_save_hook = Some(hook);
    }

    /// Runs the Janitor's periodic GC loop.
    ///
    /// Intended to be spawned as a task of the engine runtime. `shutdown_rx`
    /// wakes the loop immediately on shutdown instead of
    /// sleeping out the full `check_interval_secs`, which defaults to 60s.
    pub async fn run_background(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let interval = Duration::from_secs(self.config.check_interval_secs);
        while !self.shutdown.load(Ordering::Relaxed) {
            tokio::select! {
                _ = sleep(interval) => {}
                _ = shutdown_rx.changed() => {}
            }

            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }

            if let Err(e) = self.run_gc().await {
                eprintln!("[Janitor] GC cycle failed: {e}");
            }
        }

        // The rest goes now; a reader still holding one keeps reading from its
        // open descriptor.
        self.delete_retired_generations(true).await;
    }

    /// Runs one GC cycle.
    ///
    /// Returns [`GcStats`] describing what happened.  If the dead-byte ratio
    /// is below the threshold, or the value log's volume has less free space
    /// than the live values take, the cycle is a no-op. Every run, a skipped
    /// one included, first deletes the retired generations no version holds
    /// any more. After a cycle that failed on damaged data or for want of a
    /// generation or SSTable id every later one is skipped.
    pub async fn run_gc(&self) -> Result<GcStats> {
        self.delete_retired_generations(false).await;
        if self.stopped.load(Ordering::Relaxed) {
            return Ok(GcStats::skipped());
        }
        let collected = self.collect().await;
        if let Err(e) = &collected {
            if e.is::<DamagedData>() {
                tracing::error!("value log cleanup stops until the next start: {e}");
                self.stopped.store(true, Ordering::Relaxed);
            } else if e.is::<NoGenerationLeft>() || e.is::<NoSstableIdLeft>() {
                tracing::error!("{e}");
                self.stopped.store(true, Ordering::Relaxed);
            }
        }
        collected
    }

    async fn collect(&self) -> Result<GcStats> {
        let (source_ids, vlog_size, memtable_live) = {
            let version = self.version.get();
            let memtable_live: u64 = version.memtables_newest_first().map(|m| m.pointer_bytes()).sum();
            (version.vlog_ids(), version.vlog_size(), memtable_live)
        };

        // An estimate: overwritten versions still count as live; the
        // authoritative live set is collected after the barrier below.
        let probe = self.manifest.read().clone();
        let probe_live: u64 = memtable_live
            + self
                .collect_live_pointers(&probe, true)
                .await?
                .iter()
                .map(|value| u64::from(value.len))
                .sum::<u64>();
        let dead_bytes = vlog_size.saturating_sub(probe_live);
        let dead_ratio = if vlog_size > 0 {
            dead_bytes as f64 / vlog_size as f64
        } else {
            0.0
        };

        if vlog_size < self.config.min_vlog_size_bytes
            || dead_ratio < self.config.dead_bytes_threshold
        {
            return Ok(GcStats::skipped());
        }

        // The live values are what the copy below writes.
        let vlog_dir = self.vlog_base_path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
        if let Some(free) = self.resources.free_space(vlog_dir).filter(|&free| free < probe_live) {
            if self.space.skipped() {
                tracing::warn!(
                    "Value log cleanup waits for disk space: {free} bytes free in {}, its live values take {probe_live}.",
                    vlog_dir.display()
                );
            }
            return Ok(GcStats::skipped());
        }
        self.space.ran();

        eprintln!(
            "[Janitor] Starting GC: generations={source_ids:?}, vlog_size={vlog_size}, dead(est)={dead_bytes} ({:.1}%)",
            dead_ratio * 100.0
        );

        // Whole cycle under the maintenance lock, barrier included: no
        // compaction can enter the manifest between the live scan below and
        // the retire at the end, so nothing the scan never saw survives into
        // the generations this cycle deletes. Taken before
        // the flush lock, never after it.
        let _maintenance = match &self.maintenance_lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };

        let highest = source_ids.iter().max().copied().unwrap_or(0);
        let Some(new_id) = highest.checked_add(1) else {
            return Err(NoGenerationLeft { base: self.vlog_base_path.clone() }.into());
        };
        // Under the maintenance lock, where no compaction takes ids. Each
        // table takes one for its rebuild, each MemTable, the fresh one of
        // `activate` included, one for its flush as well.
        let tables = self.manifest.read().total_sstables();
        let memtables = self.version.get().memtables_newest_first().count() + 1;
        if !self.file_manager.can_allocate((tables + 2 * memtables) as u64) {
            return Err(NoSstableIdLeft { dir: self.file_manager.dir().to_path_buf() }.into());
        }

        // New writes land here from now on.
        let new_path = generation_path(&self.vlog_base_path, new_id);
        let new_vlog = Arc::new(VLog::open(&new_path, new_id).await?);
        self.activate(Arc::clone(&new_vlog)).await;

        // Invariant 1: seal AFTER publishing N+1 and BEFORE the flush barrier.
        // A racing append then fails with `Sealed` and retries against N+1, so
        // the set of pointers into the old generations is closed from here on.
        {
            let version = self.version.get();
            for id in &source_ids {
                if let Some(vlog) = version.vlog.get(id) {
                    vlog.seal();
                }
            }
        }

        // Flush barrier: drains every MemTable-resident pointer into an
        // SSTable — without it the live scan below would miss them.
        if let Some(barrier) = &self.flush_barrier {
            barrier().await?;
        }

        // Invariant 2: snapshot the manifest AFTER the barrier — a snapshot
        // taken earlier would not list the tables the barrier just wrote.
        let manifest_snapshot = self.manifest.read().clone();
        let mut live = self.collect_live_pointers(&manifest_snapshot, false).await?;
        // Pointers already in N+1 (a concurrent flush can have landed them in a
        // snapshot table) stay untouched.
        live.retain(|value| source_ids.contains(&value.file_id));
        live.sort_unstable();
        // Deduplicate — the same value can be referenced from several SSTables.
        live.dedup_by_key(|value| (value.file_id, value.offset));

        let remap = self.copy_live_values(&live, &new_vlog).await?;

        let (new_level_metas, old_file_ids) =
            self.rebuild_all_sstables(&manifest_snapshot, &remap, &source_ids, new_id).await?;
        let sstables_rebuilt = old_file_ids.len();

        // Before the manifest changes in memory, not just before its save: a
        // flush may save the shared manifest from then on, and a saved
        // manifest must name only files whose bytes and names are on disk.
        new_vlog.sync().await?;
        let vlog_dir = self.vlog_base_path.parent().unwrap_or(Path::new(""));
        crate::storage::sync_dirs(&[vlog_dir, self.file_manager.dir()]).await?;

        #[cfg(test)]
        if let Some(hook) = &self.before_manifest_swap_hook {
            hook.pause().await;
        }

        let retired = {
            // Manifest swap and level install under the flush lock: what the
            // reload reads from the manifest is exactly what the read path
            // ends up with, an SSTable flushed since the snapshot included.
            let _flush = match &self.flush_lock {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            let named = (!remap.is_empty()).then_some(new_id);
            self.apply_manifest_update(&old_file_ids, &new_level_metas, &source_ids, named);
            self.reload_level_readers().await?
        };

        #[cfg(test)]
        if let Some(hook) = &self.before_manifest_save_hook {
            hook.pause().await;
        }

        let manifest_for_save = self.manifest.read().clone();
        self.manifest_manager.save(&manifest_for_save).await?;

        // The old files go only once the manifest without them survives a
        // power loss.
        if let Err(e) = crate::storage::sync_dirs(&[self.manifest_manager.dir()]).await {
            let replaced: Vec<u64> = old_file_ids.iter().map(|(_, file_id)| *file_id).collect();
            eprintln!(
                "[Janitor] Warning: replaced SSTables {replaced:?} stay on disk unlisted; value log \
                 generations {source_ids:?} go with a later cycle: {e:#}"
            );
            return Err(e);
        }

        self.retire_old_sstables(&retired, &old_file_ids).await;

        // No SSTable references the source generations anymore. A reader's version that still
        // holds one keeps its file until that version is dropped.
        let live_bytes_by_generation = live_bytes_per_generation(&source_ids, &live);
        let live_bytes: u64 = live_bytes_by_generation.iter().map(|(_, b)| *b).sum();
        let reclaimed_bytes = self.retire_generations(&source_ids).await.saturating_sub(live_bytes);

        eprintln!(
            "[Janitor] GC complete: generation {new_id} took over {live_bytes} live bytes \
             {live_bytes_by_generation:?}, reclaimed={reclaimed_bytes} bytes, \
             rebuilt={sstables_rebuilt} SSTables"
        );

        // Counts actually-run cycles only (mirrors `GcStats::ran`), not
        // threshold checks that skipped -- otherwise this would be an uptime
        // counter instead of an activity signal. Placed
        // here rather than only in the background loop so direct `run_gc`
        // callers (tests, future triggers) count too.
        self.janitor_runs.fetch_add(1, Ordering::Relaxed);

        Ok(GcStats {
            ran: true,
            live_bytes,
            live_bytes_by_generation,
            reclaimed_bytes,
            sstables_rebuilt,
            new_generation: new_id,
        })
    }

    /// Installs `vlog` as the active generation with a fresh MemTable, under
    /// the engine's write drain (see [`Self::write_drain`]).
    async fn activate(&self, vlog: Arc<VLog>) {
        let (_drain, watermark) = match &self.write_drain {
            Some((drain, applied)) => {
                let guard = drain.write().await;
                (Some(guard), applied.load(Ordering::Acquire))
            }
            None => (None, 0),
        };
        self.version.install(|v| v.with_active_vlog(vlog, watermark));
    }

    /// Collects the live values every SSTable of `manifest` points to.
    ///
    /// A table that cannot be read fails the cycle: its values would get no
    /// copy and go with their generation. With `skip_missing`, for an
    /// estimate without the maintenance lock, one whose file is gone is
    /// skipped: a compaction may have deleted it since `manifest` was taken.
    async fn collect_live_pointers(&self, manifest: &Manifest, skip_missing: bool) -> Result<Vec<LiveValue>> {
        let missing = |e: &anyhow::Error| {
            e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == ErrorKind::NotFound)
        };
        let mut live: Vec<LiveValue> = Vec::new();

        for level_idx in 0..manifest.levels.len() {
            for meta in manifest.get_level(level_idx) {
                let opened = match self.file_manager.read_sstable(meta.file_id).await {
                    Err(e) if skip_missing && missing(&e) => {
                        eprintln!("[Janitor] Cannot read SSTable {}: {e}", meta.file_id);
                        continue;
                    }
                    read => read.and_then(SSTableReader::open),
                };
                let path = self.file_manager.file_path(meta.file_id);
                let mut reader = opened.map_err(|e| LsmStorageEngine::sstable_open_error(meta.file_id, &path, e))?;
                reader.set_file(meta.file_id, path);
                Self::collect_table_pointers(&reader, &mut live)?;
            }
        }

        Ok(live)
    }

    /// Collects the live vLog pointers of one SSTable into `live`.
    fn collect_table_pointers(reader: &SSTableReader, live: &mut Vec<LiveValue>) -> Result<()> {
        for entry in reader.iter() {
            let (_, dbv) = entry?;
            // Only Pointer entries reference the vLog; Inline entries do not.
            if let DataBlockValue::Pointer(vp) = dbv {
                // Skip the tombstone/NULL sentinels (both file_id == 0) and
                // empty values — neither references vLog bytes.
                if vp.file_id != 0 && vp.value_len > 0 {
                    live.push(LiveValue {
                        file_id: vp.file_id,
                        offset: vp.value_offset,
                        len: vp.value_len,
                        checksum: vp.checksum,
                    });
                }
            }
        }
        Ok(())
    }

    /// Copies every live value into `target`, returning the `(source
    /// generation, old offset) → new offset` remap; the first value that does
    /// not match its checksum ends the cycle. Keying on the generation makes
    /// the remap collision-free against pointers that already live in the
    /// target generation.
    async fn copy_live_values(
        &self,
        live: &[LiveValue],
        target: &Arc<VLog>,
    ) -> Result<HashMap<(u32, u64), u64>> {
        let mut remap: HashMap<(u32, u64), u64> = HashMap::with_capacity(live.len());
        let version = self.version.get();
        for &LiveValue { file_id, offset, len, checksum } in live {
            let source = version.vlog.get(&file_id).ok_or_else(|| {
                anyhow::anyhow!("live pointer references unknown vLog generation {file_id}")
            })?;
            // On the blocking pool: the values a GC copies are mostly cold.
            let (vlog, len) = (Arc::clone(source), len as usize);
            let value = tokio::task::spawn_blocking(move || vlog.read(offset, len))
                .await?
                .map_err(|e| read_failure(source.path(), offset, len, e))?;
            let value = checked_value(source.path(), offset, value, checksum)?;
            let new_offset = target.append(&value).await?;
            remap.insert((file_id, offset), new_offset);
        }
        Ok(remap)
    }

    /// Installs a version without the source generations and queues them for
    /// deletion; returns the total number of bytes they held.
    async fn retire_generations(&self, source_ids: &[u32]) -> u64 {
        let mut retired = Vec::new();
        self.version.install(|v| {
            let mut next = v.clone();
            let generations = Arc::make_mut(&mut next.vlog);
            retired.extend(source_ids.iter().filter_map(|id| generations.remove(id)));
            next
        });
        let removed_bytes = retired.iter().map(|vlog| vlog.size()).sum();
        self.retired.lock().extend(retired);
        self.delete_retired_generations(false).await;
        removed_bytes
    }

    /// Deletes the files of retired generations. Without `held_too`, only
    /// those the queue holds the last reference to: a reader's version that
    /// still names one keeps it.
    async fn delete_retired_generations(&self, held_too: bool) {
        let doomed: Vec<Arc<VLog>> = {
            let mut retired = self.retired.lock();
            let (doomed, kept) = retired.drain(..).partition(|vlog| held_too || Arc::strong_count(vlog) == 1);
            *retired = kept;
            doomed
        };
        for vlog in doomed {
            let path = vlog.path().to_path_buf();
            #[cfg(test)]
            let deleted = path.clone();
            match spawn_io(async move { compio::fs::remove_file(path).await }).await {
                Ok(()) => {
                    #[cfg(test)]
                    crate::storage::test_trace::record(&deleted, "delete");
                }
                Err(e) => eprintln!("[Janitor] Warning: could not delete vLog generation {}: {e}", vlog.id()),
            }
        }
    }

    /// Rebuilds one SSTable with pointers remapped into generation `new_id`;
    /// fails on a value of the generations `source_ids` that `remap` lacks.
    async fn rebuild_sstable(
        &self,
        meta: &SSTableMetadata,
        level_idx: usize,
        remap: &HashMap<(u32, u64), u64>,
        source_ids: &[u32],
        new_id: u32,
    ) -> Result<SSTableMetadata> {
        let reader = LsmStorageEngine::open_sstable_reader(&self.file_manager, meta.file_id, false).await?;

        // Not `count()`: the iterator repeats the error of a damaged block.
        let entries = reader.iter().try_fold(0, |entries, entry| entry.map(|_| entries + 1))?;
        let mut builder = SSTableBuilder::new(entries);
        let mut smallest_key: Option<Vec<u8>> = None;
        let mut largest_key: Option<Vec<u8>> = None;

        for entry in reader.iter() {
            let (key, dbv) = entry?;
            let key_vec = key.to_vec();

            if smallest_key.is_none() {
                smallest_key = Some(key_vec.clone());
            }
            largest_key = Some(key_vec.clone());

            match dbv {
                DataBlockValue::Pointer(mut vp) => {
                    // Sentinels, pointers to no bytes and those already in
                    // `new_id` have no copy and stay. A value of a source
                    // generation without one would go with that generation.
                    if let Some(&new_offset) = remap.get(&(vp.file_id, vp.value_offset)) {
                        vp.value_offset = new_offset;
                        vp.file_id = new_id;
                    } else if vp.value_len > 0 && source_ids.contains(&vp.file_id) {
                        anyhow::bail!(
                            "SSTable {} names a value at offset {} of value log generation {} that was not copied",
                            meta.file_id,
                            vp.value_offset,
                            vp.file_id
                        );
                    }
                    builder.add(key_vec, vp);
                }
                DataBlockValue::Inline { data, expire_at } => {
                    // Inline values have no vLog reference — copy as-is.
                    builder.add_inline(key_vec, data, expire_at);
                }
            }
        }

        let sstable_data = builder.finish()?;
        let file_size = sstable_data.len() as u64;
        let new_file_id = self.file_manager.allocate_file_id()?;
        self.file_manager.write_sstable(new_file_id, sstable_data).await?;

        Ok(SSTableMetadata {
            file_id: new_file_id,
            level: level_idx,
            smallest_key: smallest_key.unwrap_or_default(),
            largest_key: largest_key.unwrap_or_default(),
            file_size,
            // Same entries, only their vLog pointers move.
            max_timestamp: meta.max_timestamp,
        })
    }

    /// Rebuilds every SSTable at every level; returns the new per-level
    /// metadata and the replaced `(level, file_id)` pairs.
    async fn rebuild_all_sstables(
        &self,
        manifest: &Manifest,
        remap: &HashMap<(u32, u64), u64>,
        source_ids: &[u32],
        new_id: u32,
    ) -> Result<(Vec<Vec<SSTableMetadata>>, Vec<(usize, u64)>)> {
        let num_levels = manifest.levels.len();
        let mut new_level_metas: Vec<Vec<SSTableMetadata>> = Vec::with_capacity(num_levels);
        let mut old_file_ids: Vec<(usize, u64)> = Vec::new();

        for level_idx in 0..num_levels {
            let mut new_level: Vec<SSTableMetadata> = Vec::new();
            for meta in manifest.get_level(level_idx) {
                new_level.push(self.rebuild_sstable(meta, level_idx, remap, source_ids, new_id).await?);
                old_file_ids.push((level_idx, meta.file_id));
            }
            new_level_metas.push(new_level);
        }

        Ok((new_level_metas, old_file_ids))
    }

    /// Applies the GC result to the shared manifest (sync — no await under the lock).
    ///
    /// Every rebuild carries the content of a snapshot table and is therefore
    /// older than anything flushed since; L0 is read newest-last, so they go in
    /// front of what the level gained meanwhile. No table names a value in
    /// the generations `source_ids` any more; the rebuilt ones may in `named`.
    fn apply_manifest_update(
        &self,
        old_file_ids: &[(usize, u64)],
        new_level_metas: &[Vec<SSTableMetadata>],
        source_ids: &[u32],
        named: Option<u32>,
    ) {
        let mut manifest = self.manifest.write();
        for (level, file_id) in old_file_ids {
            manifest.remove_sstable(*level, *file_id);
        }
        for (level, level_metas) in new_level_metas.iter().enumerate() {
            manifest.prepend_sstables(level, level_metas.clone());
        }
        manifest.update_generations(source_ids, named);
    }

    /// Swaps in readers for every level of the current manifest — the rebuilt
    /// tables plus whatever else the manifest gained meanwhile — and returns
    /// the readers the install dropped. A table the version already holds
    /// keeps its reader (see [`LsmStorageEngine::level_readers`]).
    ///
    /// Every level keeps its old readers until all new ones are open, then
    /// they change in one install.
    async fn reload_level_readers(&self) -> Result<Vec<Arc<SSTableReader>>> {
        let current = self.version.get();
        let num_levels = self.manifest.read().levels.len();
        let mut updates = Vec::with_capacity(num_levels);
        for level_idx in 0..num_levels {
            let metas = self.manifest.read().get_level(level_idx).to_vec();
            let sstables =
                LsmStorageEngine::level_readers(&self.file_manager, &current, &metas, self.use_mmap).await?;
            updates.push((level_idx, sstables));
        }

        #[cfg(test)]
        if let Some(hook) = &self.install_hook {
            hook.pause().await;
        }

        let mut dropped = Vec::new();
        self.version.install(|v| {
            let next = v.with_levels(updates);
            dropped = v.sstables_dropped_by(&next);
            next
        });
        Ok(dropped)
    }

    /// Retires the dropped readers, invalidates cached blocks of the replaced
    /// SSTables, then deletes the files.
    async fn retire_old_sstables(&self, retired: &[Arc<SSTableReader>], old_file_ids: &[(usize, u64)]) {
        for reader in retired {
            reader.retire();
        }
        for (_, file_id) in old_file_ids {
            self.block_cache.invalidate_file(*file_id);
        }
        for (_, file_id) in old_file_ids {
            if let Err(e) = self.file_manager.delete_sstable(*file_id).await {
                eprintln!("[Janitor] Warning: could not delete SSTable {file_id}: {e}");
            }
        }
    }
}

/// Live bytes per source generation, one entry per generation (0 when nothing
/// of it survived).
fn live_bytes_per_generation(source_ids: &[u32], live: &[LiveValue]) -> Vec<(u32, u64)> {
    source_ids
        .iter()
        .map(|id| {
            let bytes = live
                .iter()
                .filter(|value| value.file_id == *id)
                .map(|value| u64::from(value.len))
                .sum();
            (*id, bytes)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BlockCacheConfig;
    use crate::engines::lsm::engine::tests::{damage, engine_split, flush_new_table, gc_always, vlog_value};
    use crate::engines::lsm::key::Timestamp;
    use crate::engines::lsm::memtable::{MemTable, Value};
    use crate::engines::lsm::version::Version;
    use crate::engines::StorageEngine;
    use crate::storage::format::ValuePointer;
    use crate::storage::test_fault;
    use crate::storage::vlog::VLogError;

    /// The engine-less fixtures' state: `vlog` as the only generation, plus
    /// `levels`.
    fn version_over(vlog: Arc<VLog>, levels: Vec<(usize, Vec<Arc<SSTableReader>>)>) -> Arc<VersionCell> {
        Arc::new(VersionCell::new(Version::new(vlog).with_levels(levels)))
    }

    /// Everything a GC fixture test needs.
    struct GcFixture {
        vlog_path: PathBuf,
        version: Arc<VersionCell>,
        janitor: Janitor,
        live_val: Vec<u8>,
    }

    /// Generation 1 with one live (100 B) and one dead (900 B) value, plus one
    /// SSTable naming the live one.
    async fn gc_fixture(dir: &std::path::Path) -> GcFixture {
        let vlog_path = dir.join("vlog");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let live_val = vec![b'L'; 100];
        let live_off = vlog.append(&live_val).await.unwrap();
        vlog.append(&vec![b'D'; 900]).await.unwrap();
        assert_eq!(live_off, 16);
        assert_eq!(vlog.size(), 1016);

        let file_manager = Arc::new(FileManager::new(dir).await.unwrap());
        let file_id = file_manager.allocate_file_id().unwrap();
        let mut builder = SSTableBuilder::new(1);
        builder.add(
            b"live-key".to_vec(),
            ValuePointer {
                file_id: 1,
                value_offset: live_off,
                value_len: 100,
                expire_at: 0,
                checksum: crc32fast::hash(&live_val),
            },
        );
        let sst = builder.finish().unwrap();
        let sst = file_manager.write_sstable(file_id, sst).await.unwrap();

        let mut manifest = Manifest::new();
        manifest.add_sstable(SSTableMetadata {
            file_id,
            level: 0,
            smallest_key: b"live-key".to_vec(),
            largest_key: b"live-key".to_vec(),
            file_size: sst.len() as u64,
            max_timestamp: 0,
        });
        let manifest = Arc::new(RwLock::new(manifest));

        let reader = LsmStorageEngine::open_sstable_reader(&file_manager, file_id, false).await.unwrap();
        let version = version_over(vlog, vec![(0, vec![Arc::new(reader)])]);

        let janitor = build_janitor(
            dir,
            Arc::clone(&version),
            vlog_path.clone(),
            manifest,
            file_manager,
            JanitorConfig { check_interval_secs: 3600, dead_bytes_threshold: 0.3, min_vlog_size_bytes: 1 },
            Arc::new(AtomicU64::new(0)),
        );

        GcFixture { vlog_path, version, janitor, live_val }
    }

    // A GC pass rolls the vLog into a fresh generation that takes over the
    // live values and every later append: the live value moves behind the
    // header of generation 2, the next append lands right behind it.
    #[test]
    fn test_gc_moves_live_values_and_later_appends_into_the_new_generation() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let fx = gc_fixture(dir.path()).await;

            let stats = fx.janitor.run_gc().await.unwrap();
            assert!(stats.ran, "916/1016 dead bytes must trigger GC");
            assert_eq!(stats.reclaimed_bytes, 916);
            assert_eq!(stats.new_generation, 2, "live values were copied into 2");

            let version = fx.version.get();
            let active = Arc::clone(&version.active_vlog);
            assert_eq!(active.id(), 2);
            assert_eq!(active.path(), generation_path(&fx.vlog_path, 2));
            assert_eq!(version.vlog_ids(), vec![2]);
            assert_eq!(active.read(16, 100).unwrap(), fx.live_val);

            assert_eq!(active.append(b"AFTER-GC").await.unwrap(), 116);
            assert_eq!(active.read(116, 8).unwrap(), b"AFTER-GC");
            let file = std::fs::read(generation_path(&fx.vlog_path, 2)).unwrap();
            assert_eq!(file, [&crate::storage::vlog::header(2)[..], &fx.live_val, b"AFTER-GC"].concat());
        })
    }

    // Reads go through each generation's own descriptor, so a source
    // generation held across the GC still reads its own file, which stays on
    // disk until the holder lets go.
    #[test]
    fn test_gc_keeps_a_held_source_generation_readable_until_released() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let fx = gc_fixture(dir.path()).await;
            let held = Arc::clone(&fx.version.get().vlog[&1]);

            assert!(fx.janitor.run_gc().await.unwrap().ran);
            assert!(!fx.version.get().vlog.contains_key(&1), "generation 1 is retired");
            assert_eq!(held.read(16, 100).unwrap(), fx.live_val, "the active generation is 2 now");
            assert!(fx.vlog_path.exists(), "a holder keeps the file");

            drop(held);
            assert!(!fx.janitor.run_gc().await.unwrap().ran, "nothing left to collect");
            assert!(!fx.vlog_path.exists(), "the next run deletes the released generation");
        })
    }

    // A late writer still holding a source generation is bounced instead of
    // appending to a retired file; the new generation's appends land behind
    // the copied live value and leave it byte-identical.
    #[test]
    fn test_gc_bounces_a_late_writer_off_the_source_generation() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let fx = gc_fixture(dir.path()).await;
            let source = Arc::clone(&fx.version.get().vlog[&1]);
            assert!(fx.janitor.run_gc().await.unwrap().ran);

            assert!(matches!(source.append(b"late").await, Err(VLogError::Sealed { id: 1 })));
            assert_eq!(std::fs::metadata(source.path()).unwrap().len(), 1016, "the source file does not grow");

            let active = Arc::clone(&fx.version.get().active_vlog);
            for i in 0..4u64 {
                assert_eq!(active.append(&[b'T'; 10]).await.unwrap(), 116 + i * 10);
            }
            assert_eq!(std::fs::metadata(active.path()).unwrap().len(), 156);
            assert_eq!(active.read(16, 100).unwrap(), fx.live_val);
        })
    }

    // Only pointers to bytes are live values: an empty one may stand at the
    // offset of another value, whose place in the new generation it would
    // take.
    #[test]
    fn test_sentinels_and_empty_values_are_no_live_values() {
        let pointer = |value_offset, value_len| ValuePointer { value_offset, expire_at: 0, file_id: 3, value_len, checksum: 9 };
        let mut builder = SSTableBuilder::new(4);
        builder.add(b"empty".to_vec(), pointer(16, 0));
        builder.add(b"null".to_vec(), ValuePointer::NULL);
        builder.add(b"tombstone".to_vec(), ValuePointer::TOMBSTONE);
        builder.add(b"value".to_vec(), pointer(16, 1));
        let reader = SSTableReader::open(builder.finish().unwrap()).unwrap();
        let mut live = Vec::new();
        Janitor::collect_table_pointers(&reader, &mut live).unwrap();
        assert_eq!(live, [LiveValue { file_id: 3, offset: 16, len: 1, checksum: 9 }]);
    }

    // A rebuilt table's filter is sized for the entries it holds, not for
    // the oversized filter of the table it replaces.
    #[test]
    fn test_rebuild_sizes_the_filter_for_the_entries() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let fx = gc_fixture(dir.path()).await;
            let file_manager = &fx.janitor.file_manager;

            let file_id = file_manager.allocate_file_id().unwrap();
            let mut builder = SSTableBuilder::new(50_000);
            for i in 0..1000 {
                builder.add(
                    format!("key-{i:04}").into_bytes(),
                    ValuePointer { file_id: 1, value_offset: i, value_len: 1, expire_at: 0, checksum: 0 },
                );
            }
            let sst = file_manager.write_sstable(file_id, builder.finish().unwrap()).await.unwrap();
            let meta = SSTableMetadata {
                file_id,
                level: 1,
                smallest_key: b"key-0000".to_vec(),
                largest_key: b"key-0999".to_vec(),
                file_size: sst.len() as u64,
                max_timestamp: 0,
            };

            let rebuilt = fx.janitor.rebuild_sstable(&meta, 1, &HashMap::new(), &[], 2).await.unwrap();
            let reader = SSTableReader::open(file_manager.read_sstable(rebuilt.file_id).await.unwrap()).unwrap();
            assert_eq!(reader.bloom_capacity(), 1000);
        })
    }

    // A table damaged after the live scan fails its rebuild with its file.
    #[test]
    fn damaged_table_block_fails_the_rebuild_with_its_path() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let fx = gc_fixture(dir.path()).await;
            let meta = fx.janitor.manifest.read().get_level(0)[0].clone();
            let table = fx.janitor.file_manager.file_path(meta.file_id);
            let mut bytes = std::fs::read(&table).unwrap();
            let block = SSTableReader::open(bytes.clone()).unwrap().data_bytes() as usize;
            bytes[..block].fill(0xFF);
            std::fs::write(&table, &bytes).unwrap();

            let err = fx.janitor.rebuild_sstable(&meta, 0, &HashMap::new(), &[], 2).await.unwrap_err();
            let damaged = err.downcast_ref::<crate::storage::DamagedData>().expect("DamagedData");
            assert_eq!(damaged.path, table);
            let what = format!("SSTable {} cannot be read (checksum mismatch in the data block at offset 0", meta.file_id);
            assert!(damaged.what.starts_with(&what), "{err:#}");
        })
    }

    #[test]
    fn table_checksum_a_damaged_footer_fails_the_rebuild_with_its_path() {
        use crate::engines::lsm::engine::tests::{damage, flip_bit, footer_offset};
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let fx = gc_fixture(dir.path()).await;
            let meta = fx.janitor.manifest.read().get_level(0)[0].clone();
            let table = fx.janitor.file_manager.file_path(meta.file_id);
            flip_bit(&table, footer_offset(&std::fs::read(&table).unwrap()));

            let rebuilt = fx.janitor.rebuild_sstable(&meta, 0, &HashMap::new(), &[], 2).await;
            let (path, text) = damage(rebuilt.unwrap_err());
            assert_eq!(path, table);
            assert!(text.contains("cannot be read (checksum mismatch in the footer)"), "{text}");
        })
    }

    /// Builds a Janitor over the given fixtures. No flush barrier: these
    /// fixtures have no MemTables.
    /// `janitor_runs` is passed straight through, so a caller that wants to
    /// inspect it keeps its own clone.
    fn build_janitor(
        dir: &std::path::Path,
        version: Arc<VersionCell>,
        vlog_path: PathBuf,
        manifest: Arc<RwLock<Manifest>>,
        file_manager: Arc<FileManager>,
        config: JanitorConfig,
        janitor_runs: Arc<AtomicU64>,
    ) -> Janitor {
        let bc = BlockCacheConfig::default();
        Janitor::new(
            version,
            vlog_path,
            manifest,
            Arc::new(ManifestManager::new(dir)),
            file_manager,
            Arc::new(StripedBlockCache::new(bc.capacity_bytes, bc.small_ratio, bc.ghost_capacity)),
            Arc::new(SnapshotRegistry::new()),
            config,
            false,
            Arc::new(AtomicBool::new(false)),
            janitor_runs,
            None,
            None,
            None,
            None,
            Resources::default(),
        )
    }

    /// Writes an SSTable of vLog pointers; `entries` = (key, value_offset, value), sorted.
    async fn write_pointer_sstable(
        file_manager: &Arc<FileManager>,
        entries: &[(&[u8], u64, &[u8])],
        level: usize,
    ) -> SSTableMetadata {
        let file_id = file_manager.allocate_file_id().unwrap();
        let mut builder = SSTableBuilder::new(entries.len());
        for (key, off, value) in entries {
            builder.add(
                key.to_vec(),
                ValuePointer {
                    file_id: 1,
                    value_offset: *off,
                    value_len: value.len() as u32,
                    expire_at: 0,
                    checksum: crc32fast::hash(value),
                },
            );
        }
        let sst = builder.finish().unwrap();
        let sst = file_manager.write_sstable(file_id, sst).await.unwrap();
        SSTableMetadata {
            file_id,
            level,
            smallest_key: entries.first().unwrap().0.to_vec(),
            largest_key: entries.last().unwrap().0.to_vec(),
            file_size: sst.len() as u64,
            max_timestamp: 0,
        }
    }

    // Skip gate: below min size OR below dead-ratio threshold → no-op, nothing touched.
    #[test]
    fn test_gc_skips_below_thresholds() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let vlog_path = dir.path().join("vlog");
            let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
            let live_off = vlog.append(&[b'L'; 100]).await.unwrap();
            vlog.append(&vec![b'D'; 900]).await.unwrap(); // dead_ratio = 0.9

            let file_manager = Arc::new(FileManager::new(dir.path()).await.unwrap());
            let meta = write_pointer_sstable(&file_manager, &[(b"live-key", live_off, &[b'L'; 100])], 0).await;
            let mut manifest = Manifest::new();
            manifest.add_sstable(meta.clone());
            let manifest = Arc::new(RwLock::new(manifest));
            let reader = LsmStorageEngine::open_sstable_reader(&file_manager, meta.file_id, false).await.unwrap();
            let version = version_over(vlog, vec![(0, vec![Arc::new(reader)])]);
            let before = Arc::clone(&version.get().active_vlog);
            let janitor_runs = Arc::new(AtomicU64::new(0));

            // (a) vLog smaller than min_vlog_size_bytes.
            let janitor = build_janitor(
                dir.path(),
                Arc::clone(&version),
                vlog_path.clone(),
                Arc::clone(&manifest),
                Arc::clone(&file_manager),
                JanitorConfig { check_interval_secs: 3600, dead_bytes_threshold: 0.3, min_vlog_size_bytes: 10_000 },
                Arc::clone(&janitor_runs),
            );
            let stats = janitor.run_gc().await.unwrap();
            assert!(!stats.ran, "vlog below min size must skip");

            // (b) dead ratio below threshold.
            let janitor = build_janitor(
                dir.path(),
                Arc::clone(&version),
                vlog_path.clone(),
                Arc::clone(&manifest),
                Arc::clone(&file_manager),
                JanitorConfig { check_interval_secs: 3600, dead_bytes_threshold: 0.95, min_vlog_size_bytes: 1 },
                Arc::clone(&janitor_runs),
            );
            let stats = janitor.run_gc().await.unwrap();
            assert!(!stats.ran, "dead ratio below threshold must skip");
            assert_eq!(stats.sstables_rebuilt, 0);
            assert_eq!(janitor_runs.load(Ordering::Relaxed), 0, "skip cycles (ran == false) must not increment janitor_runs");

            // Nothing was touched: same vLog Arc, no new generation, SSTable intact.
            let after = Arc::clone(&version.get().active_vlog);
            assert!(Arc::ptr_eq(&before, &after));
            assert!(!generation_path(&vlog_path, 2).exists());
            assert_eq!(manifest.read().get_level(0)[0].file_id, meta.file_id);
            assert!(file_manager.read_sstable(meta.file_id).await.is_ok());
        })
    }

    /// MemTable naming `len` vLog bytes of generation 1 from `offset` on.
    fn pointer_memtable(offset: u64, len: usize) -> Arc<MemTable> {
        let memtable = MemTable::new();
        let pointer = Value::Pointer { file_id: 1, offset, len, expire_at: None, checksum: 0 };
        memtable.set(b"mem-key".to_vec(), Timestamp::new(1), pointer);
        Arc::new(memtable)
    }

    /// Runs one GC cycle over generation 1 with 1000 bytes: the first 100
    /// named by an SSTable, the other 900 only by what `place_memtables`
    /// puts into the version (threshold 0.3).
    async fn gc_ran_with_memtables(place_memtables: impl FnOnce(&mut Version)) -> bool {
        let dir = tempfile::TempDir::new().unwrap();
        let vlog_path = dir.path().join("vlog");
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let sst_off = vlog.append(&[b'S'; 100]).await.unwrap();
        vlog.append(&vec![b'M'; 900]).await.unwrap();

        let file_manager = Arc::new(FileManager::new(dir.path()).await.unwrap());
        let meta = write_pointer_sstable(&file_manager, &[(b"sst-key", sst_off, &[b'S'; 100])], 0).await;
        let mut manifest = Manifest::new();
        manifest.add_sstable(meta.clone());
        let reader = LsmStorageEngine::open_sstable_reader(&file_manager, meta.file_id, false).await.unwrap();
        let mut version = Version::new(vlog).with_levels(vec![(0, vec![Arc::new(reader)])]);
        place_memtables(&mut version);

        let janitor = build_janitor(
            dir.path(),
            Arc::new(VersionCell::new(version)),
            vlog_path,
            Arc::new(RwLock::new(manifest)),
            file_manager,
            JanitorConfig { check_interval_secs: 3600, dead_bytes_threshold: 0.3, min_vlog_size_bytes: 1 },
            Arc::new(AtomicU64::new(0)),
        );
        janitor.run_gc().await.unwrap().ran
    }

    // Test 1: values still in the active MemTable are live, so 90 % of the
    // vLog there keeps the GC from running; without them they are dead.
    #[test]
    fn test_gc_counts_active_memtable_values_as_live() {
        crate::core::engine_runtime::block_on(async {
            assert!(!gc_ran_with_memtables(|v| v.memtable = pointer_memtable(100, 900)).await, "only 10 % dead");
            assert!(gc_ran_with_memtables(|_| {}).await, "90 % dead");
        })
    }

    // Test 2: frozen MemTables and those of a flush in flight count the same.
    #[test]
    fn test_gc_counts_immutable_and_flushing_memtable_values_as_live() {
        crate::core::engine_runtime::block_on(async {
            let ran = gc_ran_with_memtables(|v| {
                v.immutables.push(pointer_memtable(100, 450));
                v.flushing.push(pointer_memtable(550, 450));
            })
            .await;
            assert!(!ran, "only 10 % dead");
        })
    }

    /// Lets the next read of `table` behind the flush barrier of `janitor`
    /// fail: the one of its second scan.
    fn fail_second_scan(janitor: &mut Janitor, table: &Path, errno: i32) {
        let (table, barrier) = (table.to_path_buf(), janitor.flush_barrier.take());
        janitor.flush_barrier = Some(Arc::new(move || {
            test_fault::fail_next_reads(&table, errno, 1);
            let flushed = barrier.as_ref().map(|barrier| barrier());
            Box::pin(async move {
                match flushed {
                    Some(flushed) => flushed.await,
                    None => Ok(()),
                }
            })
        }));
    }

    // A table that either scan cannot read for a reason that may pass fails
    // the cycle before it copies or replaces anything. Its value stays
    // readable, also after a restart, and the next cycle runs.
    #[test]
    fn a_table_a_scan_cannot_read_for_now_fails_the_cycle_and_keeps_its_value() {
        crate::core::engine_runtime::block_on(async {
            for (second_scan, restarted) in [(true, false), (true, true), (false, false), (false, true)] {
                let dir = tempfile::TempDir::new().unwrap();
                let mut engine = Arc::new(engine_split(dir.path()).await.unwrap());
                engine.put(b"a", &vlog_value(b'a')).await.unwrap();
                let file_id = flush_new_table(&engine).await;
                let mut janitor = engine.build_janitor(gc_always());
                let table = janitor.file_manager.file_path(file_id);
                let barrier = janitor.flush_barrier.clone();
                if second_scan {
                    fail_second_scan(&mut janitor, &table, libc::EMFILE);
                } else {
                    test_fault::fail_next_reads(&table, libc::EMFILE, 1);
                }

                let err = janitor.run_gc().await.unwrap_err();
                assert!(!err.is::<DamagedData>(), "{err:#}");
                let what = format!("cannot open SSTable file {}: ", table.display());
                assert!(format!("{err:#}").starts_with(&what), "{err:#}");
                let version = janitor.version.get();
                assert_eq!(version.vlog_ids(), if second_scan { vec![1, 2] } else { vec![1] });
                assert_eq!(version.level(0).iter().map(|t| t.file_id).collect::<Vec<_>>(), [file_id]);
                assert_eq!(engine.get(b"a").await.unwrap(), Some(vlog_value(b'a')));

                janitor.flush_barrier = barrier;
                if restarted {
                    drop((version, janitor, engine)); // crash
                    engine = Arc::new(engine_split(dir.path()).await.unwrap());
                    assert_eq!(engine.get(b"a").await.unwrap(), Some(vlog_value(b'a')));
                    janitor = engine.build_janitor(gc_always());
                }
                assert!(janitor.run_gc().await.unwrap().ran);
                assert_eq!(engine.get(b"a").await.unwrap(), Some(vlog_value(b'a')));
                drop((janitor, engine)); // crash
                let engine = engine_split(dir.path()).await.unwrap();
                assert_eq!(engine.get(b"a").await.unwrap(), Some(vlog_value(b'a')));
            }
        })
    }

    // A table the device cannot read, and one gone where no compaction can
    // have deleted it, fail the cycle as damage before it copies a value; no
    // later one runs.
    #[test]
    fn a_table_damaged_or_gone_in_a_scan_stops_the_cleanup_before_it_copies() {
        crate::core::engine_runtime::block_on(async {
            for (second_scan, errno, what) in [
                (false, libc::EIO, "cannot be read (Input/output error"),
                (true, libc::EIO, "cannot be read (Input/output error"),
                (true, libc::ENOENT, "is listed in the manifest but missing"),
            ] {
                let dir = tempfile::TempDir::new().unwrap();
                let mut fx = gc_fixture(dir.path()).await;
                let file_id = fx.janitor.manifest.read().get_level(0)[0].file_id;
                let table = fx.janitor.file_manager.file_path(file_id);
                if second_scan {
                    fail_second_scan(&mut fx.janitor, &table, errno);
                } else {
                    test_fault::fail_next_reads(&table, errno, 1);
                }

                let (path, text) = damage(fx.janitor.run_gc().await.unwrap_err());
                assert_eq!(path, table);
                assert!(text.contains(&format!("SSTable {file_id} {what}")), "{text}");
                let active = Arc::clone(&fx.version.get().active_vlog);
                assert_eq!((active.id(), active.size()), if second_scan { (2, 16) } else { (1, 1016) });
                assert_eq!(fx.version.get().vlog[&1].read(16, 100).unwrap(), fx.live_val);
                assert!(fx.vlog_path.exists());

                assert!(!fx.janitor.run_gc().await.unwrap().ran);
                assert_eq!(fx.version.get().active_vlog.id(), active.id());
            }
        })
    }

    // A rebuild fails on a value of a source generation that has no copy.
    // Pointers to no bytes and into the new generation have none and stay as
    // they are.
    #[test]
    fn a_rebuild_fails_on_a_value_without_a_copy() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let fx = gc_fixture(dir.path()).await;
            let file_manager = &fx.janitor.file_manager;
            let pointer = |file_id, value_len| ValuePointer { value_offset: 40, expire_at: 0, file_id, value_len, checksum: 9 };
            for (found, passes) in [
                (pointer(1, 1), false),
                (pointer(1, 0), true),
                (pointer(2, 1), true),
                (ValuePointer::NULL, true),
                (ValuePointer::TOMBSTONE, true),
            ] {
                let file_id = file_manager.allocate_file_id().unwrap();
                let mut builder = SSTableBuilder::new(1);
                builder.add(b"k".to_vec(), ValuePointer { ..found });
                file_manager.write_sstable(file_id, builder.finish().unwrap()).await.unwrap();
                let meta = SSTableMetadata { file_id, ..fx.janitor.manifest.read().get_level(0)[0].clone() };
                let remap = HashMap::from([((1, 16), 16)]);

                let rebuilt = fx.janitor.rebuild_sstable(&meta, 0, &remap, &[1], 2).await;
                if !passes {
                    let expected = format!("SSTable {file_id} names a value at offset 40 of value log generation 1 that was not copied");
                    assert_eq!(rebuilt.unwrap_err().to_string(), expected);
                    continue;
                }
                let table = file_manager.read_sstable(rebuilt.unwrap().file_id).await.unwrap();
                let reader = SSTableReader::open(table).unwrap();
                let (_, value) = reader.iter().next().unwrap().unwrap();
                let DataBlockValue::Pointer(kept) = value else { panic!("no pointer") };
                assert_eq!(kept, found);
            }
        })
    }

    // A table gone since the manifest was read does not fail the estimate.
    #[test]
    fn test_gc_skips_a_missing_sstable_in_its_estimate() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let vlog_path = dir.path().join("vlog");
            let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
            vlog.append(&[b'D'; 100]).await.unwrap();

            let file_manager = Arc::new(FileManager::new(dir.path()).await.unwrap());
            let mut manifest = Manifest::new();
            manifest.add_sstable(SSTableMetadata {
                file_id: 999, // no such file on disk
                level: 0,
                smallest_key: b"a".to_vec(),
                largest_key: b"z".to_vec(),
                file_size: 1,
                max_timestamp: 0,
            });

            let janitor = build_janitor(
                dir.path(),
                version_over(vlog, Vec::new()),
                vlog_path,
                Arc::new(RwLock::new(manifest)),
                file_manager,
                JanitorConfig { check_interval_secs: 3600, dead_bytes_threshold: 0.3, min_vlog_size_bytes: 10_000 },
                Arc::new(AtomicU64::new(0)),
            );

            let stats = janitor.run_gc().await.unwrap();
            assert!(!stats.ran);
        })
    }

    // Full cycle on the local-file path: multi-level rebuild + duplicate-offset dedup.
    #[test]
    fn test_gc_rebuilds_multiple_levels_and_dedups_offsets() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let vlog_path = dir.path().join("vlog");
            let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
            let val_a = vec![b'A'; 100];
            let val_b = vec![b'B'; 100];
            let off_a = vlog.append(&val_a).await.unwrap();
            let off_b = vlog.append(&val_b).await.unwrap();
            vlog.append(&vec![b'D'; 800]).await.unwrap(); // dead
            assert_eq!(vlog.size(), 1016);

            let file_manager = Arc::new(FileManager::new(dir.path()).await.unwrap());
            let l0 = write_pointer_sstable(&file_manager, &[(b"ka", off_a, &val_a), (b"kb", off_b, &val_b)], 0).await;
            // L1 references the same off_b → dedup must copy it only once.
            let l1 = write_pointer_sstable(&file_manager, &[(b"kb", off_b, &val_b)], 1).await;

            let mut manifest = Manifest::new();
            manifest.add_sstable(l0.clone());
            manifest.add_sstable(l1.clone());
            let manifest = Arc::new(RwLock::new(manifest));

            let mut levels = Vec::new();
            for meta in [&l0, &l1] {
                let reader = LsmStorageEngine::open_sstable_reader(&file_manager, meta.file_id, false).await.unwrap();
                levels.push((meta.level, vec![Arc::new(reader)]));
            }
            let version = version_over(vlog, levels);
            let janitor_runs = Arc::new(AtomicU64::new(0));

            let janitor = build_janitor(
                dir.path(),
                Arc::clone(&version),
                vlog_path.clone(),
                Arc::clone(&manifest),
                Arc::clone(&file_manager),
                JanitorConfig { check_interval_secs: 3600, dead_bytes_threshold: 0.3, min_vlog_size_bytes: 1 },
                Arc::clone(&janitor_runs),
            );

            let stats = janitor.run_gc().await.unwrap();
            assert!(stats.ran);
            assert_eq!(stats.sstables_rebuilt, 2);
            assert_eq!(stats.live_bytes_by_generation, vec![(1, 200)]);
            assert_eq!(janitor_runs.load(Ordering::Relaxed), 1, "a ran == true cycle must increment janitor_runs");

            // Deduped copy: A at 16, behind the header, B at 116, nothing else.
            let swapped = Arc::clone(&version.get().active_vlog);
            assert_eq!(swapped.size(), 216);
            assert_eq!(swapped.read(16, 100).unwrap(), val_a);
            assert_eq!(swapped.read(116, 100).unwrap(), val_b);

            // Both levels rebuilt with pointers remapped into generation 2; old
            // files deleted.
            let m = manifest.read().clone();
            let expectations = [
                (0, &l0, vec![(b"ka".to_vec(), 16), (b"kb".to_vec(), 116)]),
                (1, &l1, vec![(b"kb".to_vec(), 116)]),
            ];
            for (level, old, expected) in expectations {
                let metas = m.get_level(level);
                assert_eq!(metas.len(), 1);
                assert_ne!(metas[0].file_id, old.file_id);
                let data = file_manager.read_sstable(metas[0].file_id).await.unwrap();
                let reader = SSTableReader::open(data).unwrap();
                let mut got: Vec<(Vec<u8>, u64)> = Vec::new();
                for entry in reader.iter() {
                    let (key, dbv) = entry.unwrap();
                    match dbv {
                        DataBlockValue::Pointer(vp) => {
                            assert_eq!(vp.file_id, 2, "rebuilt pointers name the new generation");
                            got.push((key.to_vec(), vp.value_offset));
                        }
                        _ => panic!("Expected Pointer variant"),
                    }
                }
                assert_eq!(got, expected);
                assert!(
                    file_manager.read_sstable(old.file_id).await.is_err(),
                    "old SSTable must be deleted"
                );
            }

            // The source generation is gone, the new one carries the live values.
            assert!(!vlog_path.exists());
            assert!(generation_path(&vlog_path, 2).exists());
            assert_eq!(version.get().vlog_ids(), vec![2]);
        })
    }
}
