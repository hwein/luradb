//! The resource watch: once a second, the free space of every volume the
//! data paths lie on and the server's own anonymous memory, against the
//! configured thresholds. Its state warns, refuses writes while space or
//! memory runs short, and lets them in again once both recovered.

use crate::config::{LuraConfig, MIN_MEMORY_BUDGET};
use crate::control::system;
use crate::engines::lsm::format_upgrade::{size_to_convert, StoreSize};
use crate::server::layout::{parse_shard, shard_dir, shard_file};
use crate::storage::file_manager::parse_sstable_id;
use crate::storage::write_failures::IoFailures;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// How often the watch reads its probes.
pub const RESOURCE_WATCH_INTERVAL: Duration = Duration::from_secs(1);
// The hang messages count whole seconds.
const _: () = assert!(RESOURCE_WATCH_INTERVAL.subsec_nanos() == 0);
/// What a refused write tells the client to wait, in seconds.
pub const RETRY_AFTER_SECS: u64 = 5;
/// A state that lasts repeats its log line every this many ticks.
pub(crate) const REPEAT_TICKS: u64 = 60;
/// A volume probe without a reading for this many ticks hangs.
const PROBE_STALL_TICKS: u64 = 5;
const MIN_DISK_FREE_BLOCK: u64 = 64 * 1024 * 1024;
/// Memory warns from, refuses writes from and resumes below these shares of
/// the budget, in percent.
const MEMORY_WARN_PERCENT: u64 = 80;
const MEMORY_BLOCK_PERCENT: u64 = 95;
const MEMORY_RESUME_PERCENT: u64 = 90;
/// While writes are refused for memory, the watch has the MemTables flushed
/// and free heap returned to the kernel on the first tick and every this
/// many ticks after it.
const MEMORY_RELIEF_EVERY: u64 = 10;

/// The flushes of every MemTable the watch asked for during a memory block,
/// and how many of them the write-ahead log checkpoint has done.
#[derive(Default)]
pub struct Relief {
    pub(crate) requested: AtomicU64,
    pub(crate) flushed: AtomicU64,
}

/// How the watch returns free heap to the kernel.
enum Trimmer {
    /// `malloc_trim` on a short-lived thread: it locks every arena in turn
    /// and must not hold up the control plane.
    Thread,
    #[cfg(test)]
    Inline(Box<dyn Fn() + Send + Sync>),
}

/// How the server stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Normal,
    Warning,
    Blocked,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Normal => "ok",
            Level::Warning => "warning",
            Level::Blocked => "blocked",
        }
    }
}

// The shared state byte: the level in the low two bits, then why writes are
// refused and whether a backup may run meanwhile.
const LEVEL_BITS: u8 = 0b11;
const FOR_DISK: u8 = 1 << 2;
const FOR_MEMORY: u8 = 1 << 3;
const BACKUP_ALLOWED: u8 = 1 << 4;

/// A write refused while disk space or memory runs short; the API answers it
/// with 507 Insufficient Storage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("507 Insufficient Storage: write blocked: {reason}, retry in {} s", RETRY_AFTER_SECS)]
pub struct WriteBlocked {
    reason: &'static str,
}

impl WriteBlocked {
    /// The refusal anywhere in `e`'s chain, which context may hide behind its
    /// own text.
    pub fn in_chain(e: &anyhow::Error) -> Option<Self> {
        e.chain().find_map(|cause| cause.downcast_ref::<Self>()).cloned()
    }
}

/// The resource state as writers, the bridge and the health report read it;
/// clones share it. A fresh one is normal and stays so unless a
/// [`ResourceWatch`] sets it, and reads free space from the host.
#[derive(Clone, Default)]
pub struct Resources(Arc<Shared>);

#[derive(Default)]
struct Shared {
    state: AtomicU8,
    report: RwLock<ResourceReport>,
    /// The watch's probe; the host's without a watch.
    probe: Option<Arc<dyn Probe>>,
    io: IoFailures,
}

impl Resources {
    pub(crate) fn with_probe(probe: Arc<dyn Probe>) -> Self {
        Self(Arc::new(Shared { probe: Some(probe), ..Shared::default() }))
    }

    fn state(&self) -> u8 {
        self.0.state.load(Ordering::Acquire)
    }

    pub fn level(&self) -> Level {
        level_of(self.state())
    }

    /// `Err` while writes are refused.
    pub fn check_write(&self) -> Result<(), WriteBlocked> {
        let state = self.state();
        if level_of(state) != Level::Blocked {
            return Ok(());
        }
        let reason = match (state & FOR_DISK != 0, state & FOR_MEMORY != 0) {
            (true, true) => "disk space below threshold and memory budget exhausted",
            (false, true) => "memory budget exhausted",
            _ => "disk space below threshold",
        };
        Err(WriteBlocked { reason })
    }

    /// Whether a backup may run: always while writes go in; while they are
    /// refused only into a backup directory on a volume of its own above the
    /// warn threshold, and not when memory is short.
    pub fn backup_allowed(&self) -> bool {
        self.level() != Level::Blocked || self.state() & BACKUP_ALLOWED != 0
    }

    /// The state for the health report and the metrics.
    pub fn report(&self) -> ResourceReport {
        self.0.report.read().clone()
    }

    /// The failed writes of the data files, for the health report.
    pub fn io(&self) -> &IoFailures {
        &self.0.io
    }

    /// The bytes free on the volume of `path`, which exists; `None` when
    /// they cannot be read.
    pub fn free_space(&self, path: &Path) -> Option<u64> {
        let space = match &self.0.probe {
            Some(probe) => probe.space(path),
            None => SystemProbe.space(path),
        };
        space.ok().map(|space| space.free)
    }

    #[cfg(test)]
    pub(crate) fn block_for_test(&self, memory: bool, backup_allowed: bool) {
        let reason = if memory { FOR_MEMORY } else { FOR_DISK };
        let backup = if backup_allowed { BACKUP_ALLOWED } else { 0 };
        self.0.state.store(Level::Blocked as u8 | reason | backup, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn unblock_for_test(&self) {
        self.0.state.store(Level::Normal as u8, Ordering::Release);
    }
}

fn level_of(state: u8) -> Level {
    match state & LEVEL_BITS {
        0 => Level::Normal,
        1 => Level::Warning,
        _ => Level::Blocked,
    }
}

/// Counts the runs a job skipped for want of disk space: the first of a row
/// and every 60th after it get a log line.
#[derive(Default)]
pub struct SpaceWait(std::sync::atomic::AtomicU64);

impl SpaceWait {
    /// Counts a skipped run; whether it gets a log line.
    pub fn skipped(&self) -> bool {
        self.0.fetch_add(1, Ordering::Relaxed).is_multiple_of(REPEAT_TICKS)
    }

    /// The job ran: the next skip starts a new row.
    pub fn ran(&self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

/// `resources` of `GET /store-api/metrics`.
#[derive(Debug, Clone, Serialize)]
pub struct ResourceReport {
    /// `ok`, `warning` (below a warn threshold) or `blocked` (writes refused).
    pub state: &'static str,
    /// Every volume a data path lies on.
    pub disk: Vec<DiskReport>,
    pub memory: MemoryReport,
}

impl Default for ResourceReport {
    fn default() -> Self {
        Self { state: Level::Normal.name(), disk: Vec::new(), memory: MemoryReport::default() }
    }
}

/// `resources` of `GET /health`: the states of the report, without volumes,
/// paths or numbers.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ResourceState {
    /// `ok`, `warning` (below a warn threshold) or `blocked` (writes refused).
    pub state: &'static str,
    /// The worst state of the data volumes: `ok`, `warning` or `blocked`.
    pub disk_state: &'static str,
    /// `ok`, `warning` or `blocked`.
    pub memory_state: &'static str,
}

impl From<&ResourceReport> for ResourceState {
    fn from(report: &ResourceReport) -> Self {
        let rank = |state: &str| match state {
            "blocked" => 2,
            "warning" => 1,
            _ => 0,
        };
        Self {
            state: report.state,
            disk_state: report.disk.iter().map(|disk| disk.state).max_by_key(|state| rank(state)).unwrap_or(Level::Normal.name()),
            memory_state: report.memory.state,
        }
    }
}

/// A volume in the resource report.
#[derive(Debug, Clone, Serialize)]
pub struct DiskReport {
    /// A data path on the volume.
    pub path: String,
    pub size_bytes: u64,
    /// Free to the server, without the space reserved for root.
    pub free_bytes: u64,
    /// `ok`, `warning` or `blocked`.
    pub state: &'static str,
}

/// The server's anonymous memory against its budget.
#[derive(Debug, Clone, Serialize)]
pub struct MemoryReport {
    pub rss_anon_bytes: u64,
    pub budget_bytes: u64,
    /// `ok`, `warning` or `blocked`.
    pub state: &'static str,
}

impl Default for MemoryReport {
    fn default() -> Self {
        Self { rss_anon_bytes: 0, budget_bytes: 0, state: Level::Normal.name() }
    }
}

/// The volume a path lies on: its device, its size and the bytes free to
/// an unprivileged process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    pub device: u64,
    pub size: u64,
    pub free: u64,
}

/// Where the watch reads disk space and memory.
pub trait Probe: Send + Sync {
    /// The volume of `path`, which exists.
    fn space(&self, path: &Path) -> std::io::Result<Space>;
    /// `RssAnon` of this process.
    fn rss_anon(&self) -> std::io::Result<u64>;
    /// `MemTotal` and the `memory.max` of this process's cgroup, `None`
    /// without a limit.
    fn mem_limits(&self) -> std::io::Result<(u64, Option<u64>)>;
}

/// The probe of the host: `statvfs`, `/proc` and cgroup v2.
pub struct SystemProbe;

impl Probe for SystemProbe {
    fn space(&self, path: &Path) -> std::io::Result<Space> {
        let device = std::fs::metadata(path)?.dev();
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        // Safe: `stat` is plain old data that `statvfs` fills in.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let block = stat.f_frsize as u64;
        Ok(Space { device, size: stat.f_blocks as u64 * block, free: stat.f_bavail as u64 * block })
    }

    fn rss_anon(&self) -> std::io::Result<u64> {
        status_kib(&std::fs::read_to_string("/proc/self/status")?, "RssAnon:")
    }

    fn mem_limits(&self) -> std::io::Result<(u64, Option<u64>)> {
        let total = status_kib(&std::fs::read_to_string("/proc/meminfo")?, "MemTotal:")?;
        let limit = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|cgroups| cgroup_v2_path(&cgroups))
            .and_then(|path| std::fs::read_to_string(format!("/sys/fs/cgroup{path}/memory.max")).ok())
            .and_then(|max| memory_max(&max));
        Ok((total, limit))
    }
}

/// The value of a `<field> <n> kB` line of `/proc/self/status` or
/// `/proc/meminfo`, in bytes.
fn status_kib(text: &str, field: &str) -> std::io::Result<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|kib| kib.parse::<u64>().ok())
        .map(|kib| kib * 1024)
        .ok_or_else(|| std::io::Error::other(format!("no {field} line")))
}

/// The cgroup v2 path in `/proc/self/cgroup` (`0::/path`).
fn cgroup_v2_path(cgroups: &str) -> Option<String> {
    cgroups.lines().find_map(|line| line.strip_prefix("0::")).map(|path| path.trim_end_matches('/').to_string())
}

/// A `memory.max`: bytes, or `None` for `max`.
fn memory_max(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

/// A notice for the server log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub level: tracing::Level,
    pub line: String,
}

impl Notice {
    fn info(line: String) -> Self {
        Self { level: tracing::Level::INFO, line }
    }

    fn warn(line: String) -> Self {
        Self { level: tracing::Level::WARN, line }
    }

    fn error(line: String) -> Self {
        Self { level: tracing::Level::ERROR, line }
    }
}

/// Writes `notices` to the server log.
pub fn log(notices: &[Notice]) {
    for notice in notices {
        match notice.level {
            tracing::Level::ERROR => tracing::error!("{}", notice.line),
            tracing::Level::WARN => tracing::warn!("{}", notice.line),
            _ => tracing::info!("{}", notice.line),
        }
    }
}

/// The exit code of a start refused with [`NoRoomToRecover`].
pub const EXIT_NO_ROOM_TO_RECOVER: u8 = 4;

/// A start with less free space than its recovery may write.
#[derive(Debug, thiserror::Error)]
#[error(
    "not enough free disk space to recover: {volume} has {free} bytes free, the start needs {needed} \
     (the write-ahead logs that recover onto the volume{})",
    if *.converts { " and the conversion of the largest store to the current data format" } else { "" }
)]
pub struct NoRoomToRecover {
    volume: String,
    free: u64,
    needed: u64,
    /// Whether the start converts a store on the volume.
    converts: bool,
}

/// A volume the watch reads, with its thresholds in bytes.
struct Volume {
    /// The first data path on it.
    path: PathBuf,
    device: u64,
    warn: u64,
    block: u64,
    resume: u64,
    space: Space,
    /// Where its probe thread puts each reading.
    slot: Arc<Mutex<ProbeSlot>>,
    /// The sequence of the slot the last tick saw, and the ticks since it
    /// changed.
    sequence: u64,
    stalled_ticks: u64,
    /// The steps of its probe thread and how many were sent.
    #[cfg(test)]
    steps: Option<(std::sync::mpsc::Sender<()>, u64)>,
}

/// The last reading of a volume's probe thread; `sequence` counts its
/// readings, failed ones included, which leave `space` as it was.
#[derive(Clone, Copy)]
struct ProbeSlot {
    space: Space,
    sequence: u64,
}

/// What paces the probe threads.
pub enum Ticker {
    /// A reading every [`RESOURCE_WATCH_INTERVAL`].
    Interval,
    /// A reading per step of `step_probes`.
    #[cfg(test)]
    Steps,
}

/// Reads the volume of `path` into `slot` once per beat, until `stop`: a
/// step of `steps`, or [`RESOURCE_WATCH_INTERVAL`] without.
fn probe_volume(
    probe: Arc<dyn Probe>,
    path: PathBuf,
    slot: Arc<Mutex<ProbeSlot>>,
    stop: Arc<AtomicBool>,
    steps: Option<std::sync::mpsc::Receiver<()>>,
) {
    loop {
        let beat = match &steps {
            None => {
                std::thread::sleep(RESOURCE_WATCH_INTERVAL);
                true
            }
            Some(steps) => steps.recv().is_ok(),
        };
        if !beat || stop.load(Ordering::Acquire) {
            return;
        }
        let space = probe.space(&path);
        let mut slot = slot.lock();
        if let Ok(space) = space {
            slot.space = space;
        }
        slot.sequence += 1;
    }
}

/// The files of one engine the recovery reads and writes.
pub struct EngineFiles {
    wal: PathBuf,
    vlog: PathBuf,
    sstables: PathBuf,
    /// Those of the system store.
    system: bool,
    enabled: bool,
}

/// What the last block of a file wastes at most.
const BLOCK: u64 = 4096;

/// A store the start converts from the previous data format.
struct OldStore {
    vlog: PathBuf,
    sstables: PathBuf,
    size: StoreSize,
    system: bool,
}

impl OldStore {
    /// The bytes its SSTables take once converted, at most.
    fn new_sstables(&self) -> u64 {
        self.size.sstables + self.size.sstables.div_ceil(4)
    }

    /// The bytes its conversion writes to the volume `on_volume` tells.
    fn written_to(&self, on_volume: &impl Fn(&Path) -> bool) -> u64 {
        let sstables = if on_volume(&self.sstables) { self.new_sstables() } else { 0 };
        sstables + if on_volume(&self.vlog) { self.size.value_logs } else { 0 }
    }

    /// The bytes its converted SSTables take there beyond the old ones. Few
    /// keys make a table grow by more than an eighth; the store under way has
    /// room to spare for those.
    fn growth_on(&self, on_volume: &impl Fn(&Path) -> bool) -> u64 {
        if on_volume(&self.sstables) { self.size.sstables.div_ceil(8) } else { 0 }
    }

    /// What the blocks of its new files waste there: those of its SSTables,
    /// of the manifest and a first compaction, of its value logs and of the
    /// next one.
    fn waste_on(&self, on_volume: &impl Fn(&Path) -> bool) -> u64 {
        let sstables = if on_volume(&self.sstables) { self.size.tables + 2 } else { 0 };
        (sstables + if on_volume(&self.vlog) { self.size.generations + 1 } else { 0 }) * BLOCK
    }

    /// The bytes an interrupted conversion left on that volume.
    fn left_on(&self, on_volume: &impl Fn(&Path) -> bool) -> u64 {
        let sstables = if on_volume(&self.sstables) { self.size.left_sstables } else { 0 };
        sstables + if on_volume(&self.vlog) { self.size.left_value_logs } else { 0 }
    }
}

/// The stores of `engines` in the previous data format, in the order the
/// start converts them: of a shard or, in a data directory without shard
/// directories, of the engine.
fn old_stores(engines: &[EngineFiles]) -> Vec<OldStore> {
    let mut stores = Vec::new();
    for engine in engines {
        let names = std::fs::read_dir(&engine.sstables).into_iter().flatten().flatten().map(|entry| entry.file_name());
        let mut shards: Vec<usize> = names.filter_map(|name| parse_shard(name.to_str()?)).collect();
        shards.sort_unstable();
        let shards = shards.into_iter().map(|shard| (shard_file(&engine.vlog, shard), shard_dir(&engine.sstables, shard)));
        for (vlog, sstables) in std::iter::once((engine.vlog.clone(), engine.sstables.clone())).chain(shards) {
            if let Some(size) = size_to_convert(&vlog, &sstables) {
                stores.push(OldStore { vlog, sstables, size, system: engine.system });
            }
        }
    }
    stores
}

/// The bytes the conversion of `stores`, in their order, needs on the volume
/// `on_volume` tells. Each store deletes what an interrupted conversion left
/// beside it, then converts and deletes its old files before the next one
/// starts, so the neediest counts, beside what those before it have grown. The
/// first compaction of the system store can run beside the conversion of the
/// others, also if an earlier start converted it: `system` is its size then.
fn conversion_bytes(stores: &[OldStore], system: u64, on_volume: impl Fn(&Path) -> bool) -> u64 {
    let compacting = stores.iter().filter(|store| store.system && on_volume(&store.sstables));
    let converts = stores.iter().any(|store| on_volume(&store.sstables) || on_volume(&store.vlog));
    let compaction = compacting.map(OldStore::new_sstables).sum::<u64>() + if converts { system } else { 0 };
    let waste: u64 = stores.iter().map(|store| store.waste_on(&on_volume)).sum();
    let (mut needed, mut left, mut grown) = (0, 0, 0);
    for store in stores {
        left += store.left_on(&on_volume);
        needed = (grown + store.written_to(&on_volume) + compaction + waste).saturating_sub(left).max(needed);
        grown += store.growth_on(&on_volume);
    }
    needed
}

/// Refuses a volume the recovery of `engines` writes to with less free than
/// the write-ahead logs recovering onto it and the conversion of stores of
/// the previous data format take ([`NoRoomToRecover`]). Creates nothing.
pub fn check_room(probe: &dyn Probe, engines: &[EngineFiles]) -> anyhow::Result<()> {
    let old_stores = old_stores(engines);
    let mut checked = Vec::new();
    for path in engines.iter().flat_map(|engine| [&engine.sstables, &engine.vlog]).filter_map(|path| existing(path)) {
        let Space { device, free, .. } = free_space(probe, &path)?;
        if checked.contains(&device) {
            continue;
        }
        checked.push(device);
        let on_volume = |path: &Path| {
            existing(path).and_then(|path| probe.space(&path).ok()).is_some_and(|space| space.device == device)
        };
        let logs: u64 = engines
            .iter()
            .filter(|engine| on_volume(&engine.sstables) || on_volume(&engine.vlog))
            .map(|engine| wal_bytes(&engine.wal))
            .sum();
        let converted = |engine: &&EngineFiles| {
            engine.system && on_volume(&engine.sstables) && !old_stores.iter().any(|store| store.system)
        };
        let system = engines.iter().filter(converted).map(|engine| sstable_bytes(&engine.sstables)).sum();
        let conversion = conversion_bytes(&old_stores, system, on_volume);
        let needed = logs + conversion;
        if free < needed {
            let volume = path.display().to_string();
            return Err(NoRoomToRecover { volume, free, needed, converts: conversion > 0 }.into());
        }
    }
    Ok(())
}

/// The bytes of the SSTables in `dir`.
fn sstable_bytes(dir: &Path) -> u64 {
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let tables = files.filter(|file| file.file_name().to_str().and_then(parse_sstable_id).is_some());
    tables.filter_map(|table| table.metadata().ok()).map(|file| file.len()).sum()
}

fn free_space(probe: &dyn Probe, path: &Path) -> anyhow::Result<Space> {
    probe.space(path).map_err(|e| anyhow::anyhow!("reading the free space of {}: {e}", path.display()))
}

/// How a probe value stands against its thresholds.
#[derive(Debug, Clone, Copy, Default)]
struct Reading {
    below_warn: bool,
    below_resume: bool,
    below_block: bool,
}

impl Reading {
    fn of_free(free: u64, volume: &Volume) -> Self {
        Self { below_warn: free < volume.warn, below_resume: free < volume.resume, below_block: free < volume.block }
    }

    fn of_memory(rss: u64, budget: u64) -> Self {
        let share = |percent: u64| u128::from(rss) * 100 >= u128::from(budget) * u128::from(percent);
        Self {
            below_warn: share(MEMORY_WARN_PERCENT),
            below_resume: share(MEMORY_RESUME_PERCENT),
            below_block: share(MEMORY_BLOCK_PERCENT),
        }
    }

    /// Its state in the report while the server is at `level`.
    fn state(self, level: Level) -> &'static str {
        if self.below_block || (level == Level::Blocked && self.below_resume) {
            Level::Blocked.name()
        } else if self.below_warn {
            Level::Warning.name()
        } else {
            Level::Normal.name()
        }
    }
}

/// Reads the probes once a tick, sets the state of its [`Resources`] and
/// says what the server log gets. Each volume has a probe thread of its own,
/// so a hanging volume holds up nothing but that thread.
pub struct ResourceWatch {
    probe: Arc<dyn Probe>,
    /// Ends the probe threads at their next beat.
    stop: Arc<AtomicBool>,
    volumes: Vec<Volume>,
    budget: u64,
    /// The volume of `backup.dir`, when backups are on.
    backup_device: Option<u64>,
    resources: Resources,
    level: Level,
    /// Why writes are refused: disk, memory.
    reasons: (bool, bool),
    ticks_in_state: u64,
    /// Ticks in a row the readings allowed the next better level.
    ticks_above: u32,
    rss: u64,
    relief: Arc<Relief>,
    /// Ticks so far of a block that holds for memory.
    memory_ticks: u64,
    /// The flush request the last trim followed.
    trimmed_for: u64,
    trimmer: Trimmer,
    trim_running: Arc<AtomicBool>,
}

impl ResourceWatch {
    /// Before any recovery: creates every data directory, relative ones under
    /// `base`, and the parents of the data files; finds the volumes they lie
    /// on and resolves the thresholds on each; refuses one without room for
    /// the recovery ([`check_room`]); resolves the memory budget; then starts
    /// a probe thread per volume, paced by `ticker`. Returns the watch, whose
    /// state stays normal until its first [`Self::tick`], and its start lines.
    pub fn start(
        config: &LuraConfig,
        base: &Path,
        probe: Arc<dyn Probe>,
        ticker: Ticker,
    ) -> anyhow::Result<(Self, Vec<Notice>)> {
        let paths = create_data_dirs(config, base)?;
        let [warn, block, resume] = config.resources.disk_thresholds()?;
        let mut volumes: Vec<Volume> = Vec::new();
        for path in &paths {
            let space = free_space(&*probe, path)?;
            if volumes.iter().any(|volume| volume.device == space.device) {
                continue;
            }
            let (warn, block, resume) = (warn.of(space.size), block.of(space.size), resume.of(space.size));
            anyhow::ensure!(
                block <= resume && resume <= warn && block >= MIN_DISK_FREE_BLOCK,
                "invalid config: resources thresholds on the volume of {} ({} bytes) resolve to \
                 disk_free_block {block}, disk_free_resume {resume} and disk_free_warn {warn} bytes; \
                 they need block <= resume <= warn and block >= {MIN_DISK_FREE_BLOCK} bytes",
                path.display(),
                space.size
            );
            volumes.push(Volume {
                path: path.clone(),
                device: space.device,
                warn,
                block,
                resume,
                space,
                slot: Arc::new(Mutex::new(ProbeSlot { space, sequence: 0 })),
                sequence: 0,
                stalled_ticks: 0,
                #[cfg(test)]
                steps: None,
            });
        }

        check_room(&*probe, &engine_files(config, base))?;

        let budget_threshold = config.resources.memory_budget()?;
        let (total, cgroup) = probe.mem_limits().map_err(|e| anyhow::anyhow!("reading the memory limits: {e}"))?;
        let limit = cgroup.map_or(total, |cgroup| cgroup.min(total));
        let budget = budget_threshold.of(limit);
        anyhow::ensure!(
            budget >= MIN_MEMORY_BUDGET,
            "invalid config: resources.memory_budget ({}) resolves to {budget} bytes of {limit}; \
             it must be at least 256 MiB",
            config.resources.memory_budget
        );

        let mut notices: Vec<Notice> = volumes
            .iter()
            .map(|v| {
                Notice::info(format!(
                    "Watching the volume of {}: {} bytes, {} free; warning below {} bytes free, \
                     writes refused below {}, resumed above {}.",
                    v.path.display(),
                    v.space.size,
                    v.space.free,
                    v.warn,
                    v.block,
                    v.resume
                ))
            })
            .collect();
        let source = if cgroup.is_some_and(|cgroup| cgroup < total) { "cgroup memory.max" } else { "MemTotal" };
        notices.push(Notice::info(format!(
            "Memory budget {budget} bytes of {limit} ({source}); warning from {MEMORY_WARN_PERCENT} %, \
             writes refused from {MEMORY_BLOCK_PERCENT} %, resumed below {MEMORY_RESUME_PERCENT} %."
        )));

        let backup_device = config
            .backup
            .enabled
            .then(|| probe.space(&base.join(&config.backup.dir)).ok().map(|space| space.device))
            .flatten();

        let stop = Arc::new(AtomicBool::new(false));
        for (n, volume) in volumes.iter_mut().enumerate() {
            let steps = match ticker {
                Ticker::Interval => None,
                #[cfg(test)]
                Ticker::Steps => {
                    let (step, steps) = std::sync::mpsc::channel();
                    volume.steps = Some((step, 0));
                    Some(steps)
                }
            };
            let (probe, path, slot, ends) = (Arc::clone(&probe), volume.path.clone(), Arc::clone(&volume.slot), Arc::clone(&stop));
            let spawned = std::thread::Builder::new()
                .name(format!("luradb-probe-{n}"))
                .spawn(move || probe_volume(probe, path, slot, ends, steps));
            if let Err(e) = spawned {
                stop.store(true, Ordering::Release);
                anyhow::bail!("starting the probe thread of {}: {e}", volume.path.display());
            }
        }
        let watch = Self {
            resources: Resources::with_probe(Arc::clone(&probe)),
            probe,
            stop,
            volumes,
            budget,
            backup_device,
            level: Level::Normal,
            reasons: (false, false),
            ticks_in_state: 0,
            ticks_above: 0,
            rss: 0,
            relief: Arc::default(),
            memory_ticks: 0,
            trimmed_for: 0,
            trimmer: Trimmer::Thread,
            trim_running: Arc::default(),
        };
        Ok((watch, notices))
    }

    pub fn resources(&self) -> Resources {
        self.resources.clone()
    }

    /// The flush requests, for the write-ahead log checkpoint to serve.
    pub fn relief(&self) -> Arc<Relief> {
        Arc::clone(&self.relief)
    }

    /// The warning about memory every instance takes regardless of load,
    /// when `items` sum to more than half the budget.
    pub fn fixed_memory_notice(&self, items: &[(&'static str, u64)]) -> Option<Notice> {
        let sum: u64 = items.iter().map(|(_, bytes)| bytes).sum();
        if sum * 2 <= self.budget {
            return None;
        }
        let listed: Vec<String> = items.iter().map(|(name, bytes)| format!("{name} {bytes}")).collect();
        Some(Notice::warn(format!(
            "The fixed memory of the server, {sum} bytes ({}), takes more than half the memory budget of {} bytes.",
            listed.join(", "),
            self.budget
        )))
    }

    /// Takes the last reading of every volume probe thread and reads the
    /// memory, moves the state on, publishes it and relieves a memory block;
    /// returns the lines for the server log. A probe that fails or hangs
    /// keeps its last value; a hang is logged.
    pub fn tick(&mut self) -> Vec<Notice> {
        let mut notices = Vec::new();
        for volume in &mut self.volumes {
            let ProbeSlot { space, sequence } = *volume.slot.lock();
            if sequence != volume.sequence {
                if volume.stalled_ticks >= PROBE_STALL_TICKS {
                    notices.push(Notice::info(format!(
                        "The volume probe of {} answers again after about {} s.",
                        volume.path.display(),
                        volume.stalled_ticks * RESOURCE_WATCH_INTERVAL.as_secs()
                    )));
                }
                (volume.space, volume.sequence, volume.stalled_ticks) = (space, sequence, 0);
            } else {
                volume.stalled_ticks += 1;
                if volume.stalled_ticks >= PROBE_STALL_TICKS
                    && (volume.stalled_ticks - PROBE_STALL_TICKS).is_multiple_of(REPEAT_TICKS)
                {
                    notices.push(Notice::warn(format!(
                        "The volume probe of {} has not answered for at least {} s; the resource watch \
                         keeps its last reading ({} of {} bytes free).",
                        volume.path.display(),
                        volume.stalled_ticks * RESOURCE_WATCH_INTERVAL.as_secs(),
                        volume.space.free,
                        volume.space.size
                    )));
                }
            }
        }
        if let Ok(rss) = self.probe.rss_anon() {
            self.rss = rss;
        }
        let disk: Vec<Reading> = self.volumes.iter().map(|v| Reading::of_free(v.space.free, v)).collect();
        let memory = Reading::of_memory(self.rss, self.budget);
        let below = |test: fn(&Reading) -> bool| disk.iter().chain([&memory]).any(test);
        let (block, hold, warn) = (below(|r| r.below_block), below(|r| r.below_resume), below(|r| r.below_warn));

        let previous = self.level;
        // Readings that keep the level; better ones lead to the next better
        // level on the second tick in a row.
        let keeps = match previous {
            Level::Blocked => hold,
            Level::Warning => warn,
            Level::Normal => true,
        };
        self.level = if block {
            Level::Blocked
        } else if previous == Level::Normal {
            if warn { Level::Warning } else { Level::Normal }
        } else if keeps {
            previous
        } else {
            self.ticks_above += 1;
            match (previous, self.ticks_above >= 2) {
                (Level::Blocked, true) => Level::Warning,
                (Level::Warning, true) => Level::Normal,
                (level, _) => level,
            }
        };
        if keeps || self.level != previous {
            self.ticks_above = 0;
        }
        // A reason holds from its first tick below block until the block ends.
        if self.level == Level::Blocked {
            self.reasons.0 |= disk.iter().any(|r| r.below_block);
            self.reasons.1 |= memory.below_block;
        } else {
            self.reasons = (false, false);
        }
        self.ticks_in_state = if self.level == previous { self.ticks_in_state + 1 } else { 0 };
        self.publish(&disk, memory);
        notices.extend(self.notices(previous, &disk, memory));
        notices.extend(self.relieve());
        notices
    }

    /// During a block that holds for memory, asks for a flush of every
    /// MemTable on its first tick and every [`MEMORY_RELIEF_EVERY`] ticks,
    /// unless the last one is not done; once a flush is done, returns free
    /// heap to the kernel. The line for the first tick.
    fn relieve(&mut self) -> Option<Notice> {
        let mut entry = None;
        if self.reasons.1 {
            let requested = self.relief.requested.load(Ordering::Acquire);
            if self.memory_ticks.is_multiple_of(MEMORY_RELIEF_EVERY) && requested <= self.relief.flushed.load(Ordering::Acquire) {
                self.relief.requested.store(requested + 1, Ordering::Release);
            }
            if self.memory_ticks == 0 {
                entry = Some(Notice::info("Memory block: flushing MemTables and returning free heap to the kernel.".to_string()));
            }
            self.memory_ticks += 1;
        } else {
            self.memory_ticks = 0;
        }
        let requested = self.relief.requested.load(Ordering::Acquire);
        if requested > self.trimmed_for && self.relief.flushed.load(Ordering::Acquire) == requested && self.trim() {
            self.trimmed_for = requested;
        }
        entry
    }

    /// Starts a trim unless one runs; whether it started.
    fn trim(&self) -> bool {
        if self.trim_running.swap(true, Ordering::AcqRel) {
            return false;
        }
        let running = Arc::clone(&self.trim_running);
        match &self.trimmer {
            Trimmer::Thread => {
                let spawned = std::thread::Builder::new().name("luradb-trim".to_string()).spawn(move || {
                    // Safe: takes no pointers and only touches the allocator.
                    unsafe { libc::malloc_trim(0) };
                    running.store(false, Ordering::Release);
                });
                if spawned.is_err() {
                    self.trim_running.store(false, Ordering::Release);
                }
                spawned.is_ok()
            }
            #[cfg(test)]
            Trimmer::Inline(trim) => {
                trim();
                running.store(false, Ordering::Release);
                true
            }
        }
    }

    fn publish(&self, disk: &[Reading], memory: Reading) {
        let disk_reports: Vec<DiskReport> = self
            .volumes
            .iter()
            .zip(disk)
            .map(|(v, reading)| DiskReport {
                path: v.path.display().to_string(),
                size_bytes: v.space.size,
                free_bytes: v.space.free,
                state: reading.state(self.level),
            })
            .collect();
        let backup_volume_ok = self.backup_device.is_some_and(|device| {
            disk_reports.iter().zip(&self.volumes).any(|(report, v)| v.device == device && report.state == Level::Normal.name())
        });
        let mut state = self.level as u8;
        if self.level == Level::Blocked {
            state |= if self.reasons.0 { FOR_DISK } else { 0 } | if self.reasons.1 { FOR_MEMORY } else { 0 };
            if backup_volume_ok && !self.reasons.1 {
                state |= BACKUP_ALLOWED;
            }
        }
        let report = ResourceReport {
            state: self.level.name(),
            disk: disk_reports,
            memory: MemoryReport { rss_anon_bytes: self.rss, budget_bytes: self.budget, state: memory.state(self.level) },
        };
        *self.resources.0.report.write() = report;
        self.resources.0.state.store(state, Ordering::Release);
    }

    fn notices(&self, previous: Level, disk: &[Reading], memory: Reading) -> Vec<Notice> {
        let repeat = self.level == previous && self.ticks_in_state.is_multiple_of(REPEAT_TICKS);
        match (previous, self.level) {
            (Level::Blocked, Level::Warning) => vec![Notice::info(format!(
                "Writes are accepted again: every volume is above its resume threshold and memory below {MEMORY_RESUME_PERCENT} % of its budget.{}",
                self.reasons_line(disk, memory, |r| r.below_warn, |v| v.warn).map(|line| format!(" Still low: {line}.")).unwrap_or_default()
            ))],
            (Level::Warning, Level::Normal) => {
                vec![Notice::info("Disk space and memory are back above their warn thresholds.".to_string())]
            }
            (_, Level::Blocked) if previous != Level::Blocked || repeat => {
                // Between block and resume, the resources that hold the block.
                let reasons = self
                    .reasons_line(disk, memory, |r| r.below_block, |v| v.block)
                    .or_else(|| self.reasons_line(disk, memory, |r| r.below_resume, |v| v.resume))
                    .unwrap_or_default();
                vec![Notice::error(format!(
                    "Writes refused: {reasons}. Writes, deletes and new backups on a short volume answer 507 \
                     until every volume is above its resume threshold; reads, health, backup downloads and \
                     deletions and sign-ins go on."
                ))]
            }
            (_, Level::Warning) if previous != Level::Warning || repeat => {
                let reasons = self.reasons_line(disk, memory, |r| r.below_warn, |v| v.warn).unwrap_or_default();
                vec![Notice::warn(format!(
                    "Resources running short: {reasons}. Nothing is refused yet; writes are refused below the block threshold."
                ))]
            }
            _ => Vec::new(),
        }
    }

    /// The resources `short` holds for, each with its threshold.
    fn reasons_line(
        &self,
        disk: &[Reading],
        memory: Reading,
        short: fn(&Reading) -> bool,
        threshold: fn(&Volume) -> u64,
    ) -> Option<String> {
        let mut reasons: Vec<String> = self
            .volumes
            .iter()
            .zip(disk)
            .filter(|(_, reading)| short(reading))
            .map(|(v, _)| format!("disk {} free {} of {}, threshold {}", v.path.display(), v.space.free, v.space.size, threshold(v)))
            .collect();
        if short(&memory) {
            reasons.push(format!("memory rss {} of budget {}", self.rss, self.budget));
        }
        (!reasons.is_empty()).then(|| reasons.join("; "))
    }
}

/// The probe threads end at their next beat; one in a hanging call stays
/// until the process ends.
impl Drop for ResourceWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// The memory each instance holds regardless of load, by item.
pub fn fixed_memory(config: &LuraConfig, shards: u16) -> Vec<(&'static str, u64)> {
    let shards = u64::from(shards);
    let engines = 1 + u64::from(config.json.enabled) + u64::from(config.rel.enabled);
    let default_memtable = crate::engines::lsm::engine::LsmEngineConfig::default().memtable_size_threshold as u64;
    let block_cache = crate::config::BlockCacheConfig::default().capacity_bytes as u64;
    let memtables = 2 * shards * (config.lsm.memtable_size_threshold as u64 + (engines - 1) * default_memtable)
        + 2 * default_memtable;
    let mut items = vec![
        ("memtables", memtables),
        ("block caches", (engines + 1) * block_cache),
    ];
    if config.shm.enabled {
        items.push(("shared memory", 3 * config.shm.data_buffer_size as u64));
    }
    if config.io_engine.enabled && shards == 1 {
        use crate::core::io_engine::{REGISTERED_BUFFER_COUNT, REGISTERED_BUFFER_SIZE};
        items.push(("registered I/O buffers", (REGISTERED_BUFFER_COUNT * REGISTERED_BUFFER_SIZE) as u64));
    }
    items
}

/// Creates the configured data directories and the directories of the data
/// files, relative ones under `base`; returns every data path that exists,
/// or the directory of one that does not yet, symlinks resolved.
fn create_data_dirs(config: &LuraConfig, base: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let storage = &config.storage;
    let mut dirs = vec![&storage.sstable_dir, &storage.system_dir];
    let mut files = vec![&storage.wal_path, &storage.vlog_path];
    for (enabled, wal, vlog, sstables) in [
        (config.json.enabled, &config.json.wal_path, &config.json.vlog_path, &config.json.sstable_dir),
        (config.rel.enabled, &config.rel.wal_path, &config.rel.vlog_path, &config.rel.sstable_dir),
    ] {
        if enabled {
            dirs.push(sstables);
            files.extend([wal, vlog]);
        }
    }
    if config.backup.enabled {
        dirs.push(&config.backup.dir);
    }
    if !config.log.path.is_empty() {
        dirs.push(&config.log.path);
    }
    let create = |dir: &Path| {
        std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("creating the data directory {}: {e}", dir.display()))
    };
    for dir in &dirs {
        create(&base.join(dir))?;
    }
    // Only the parent of a write-ahead log is made here; the directory of the
    // log comes from system::create_owned_dirs.
    for file in &files {
        if let Some(parent) = base.join(file).parent() {
            create(parent)?;
        }
    }
    dirs.iter().chain(&files).map(|path| existing(&base.join(path)).ok_or_else(|| anyhow::anyhow!("{} vanished", path))).collect()
}

/// `path` with its symlinks resolved, or its directory when it does not
/// exist yet.
fn existing(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok().or_else(|| path.parent().and_then(|parent| std::fs::canonicalize(parent).ok()))
}

/// The files of the system store and of every engine, on or off, in the
/// order the start opens them.
fn all_files(config: &LuraConfig, base: &Path) -> [EngineFiles; 4] {
    let system_dir = base.join(&config.storage.system_dir);
    let engine = |enabled: bool, wal: &str, vlog: &str, sstables: &str| EngineFiles {
        wal: base.join(wal),
        vlog: base.join(vlog),
        sstables: base.join(sstables),
        system: false,
        enabled,
    };
    let (kv, json, rel) = (&config.storage, &config.json, &config.rel);
    [
        EngineFiles {
            wal: system_dir.join(system::WAL_FILE),
            vlog: system_dir.join(system::VLOG_FILE),
            sstables: system_dir.join(system::SSTABLE_DIR),
            system: true,
            enabled: true,
        },
        engine(true, &kv.wal_path, &kv.vlog_path, &kv.sstable_dir),
        engine(json.enabled, &json.wal_path, &json.vlog_path, &json.sstable_dir),
        engine(rel.enabled, &rel.wal_path, &rel.vlog_path, &rel.sstable_dir),
    ]
}

/// Those of them whose recovery runs at the start.
fn engine_files(config: &LuraConfig, base: &Path) -> Vec<EngineFiles> {
    all_files(config, base).into_iter().filter(|engine| engine.enabled).collect()
}

/// Those of them a change of the shard count can rewrite: the system store
/// and every engine with an SSTable directory, on or off.
pub fn stores_to_rewrite(config: &LuraConfig, base: &Path) -> Vec<EngineFiles> {
    all_files(config, base).into_iter().filter(|engine| engine.system || engine.sstables.is_dir()).collect()
}

/// The bytes of the write-ahead log at `path`: its segments, or the file of
/// an earlier version, and a log moved aside for its first replay.
fn wal_bytes(path: &Path) -> u64 {
    let size = |path: &Path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    let mut bytes = match std::fs::read_dir(path) {
        Ok(entries) => entries.filter_map(Result::ok).map(|entry| size(&entry.path())).sum(),
        Err(_) => size(path),
    };
    let mut migrating = path.as_os_str().to_owned();
    migrating.push(".migrating");
    bytes += size(Path::new(&migrating));
    bytes
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::storage::{DamagedData, EXIT_DAMAGED_DATA};
    use parking_lot::Condvar;

    pub(crate) const GB: u64 = 1_000_000_000;
    const GIB: u64 = 1 << 30;

    /// Volumes by path prefix, the longest match counting, and memory, all
    /// set by the test; records every path it was asked about and whether
    /// it existed then. A blocked volume holds its calls until released, a
    /// failing one answers with an error.
    pub(crate) struct FakeProbe {
        volumes: Mutex<Vec<(PathBuf, Space)>>,
        rss: Mutex<u64>,
        limits: Mutex<(u64, Option<u64>)>,
        asked: Mutex<Vec<(PathBuf, bool)>>,
        /// Blocked volumes by root, and whether a call waits there now.
        blocked: Mutex<Vec<(PathBuf, bool)>>,
        released: Condvar,
        failing: Mutex<Vec<PathBuf>>,
    }

    impl FakeProbe {
        /// One 100 GB volume with 50 GB free under `/`, 16 GiB of memory
        /// without a cgroup limit, no memory in use.
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                volumes: Mutex::new(vec![(PathBuf::from("/"), Space { device: 1, size: 100 * GB, free: 50 * GB })]),
                rss: Mutex::new(0),
                limits: Mutex::new((16 * GIB, None)),
                asked: Mutex::new(Vec::new()),
                blocked: Mutex::new(Vec::new()),
                released: Condvar::new(),
                failing: Mutex::new(Vec::new()),
            })
        }

        /// The root of the volume `path` lies on.
        fn root_of(&self, path: &Path) -> PathBuf {
            let volumes = self.volumes.lock();
            let (root, _) = volumes
                .iter()
                .filter(|(root, _)| path.starts_with(root))
                .max_by_key(|(root, _)| root.as_os_str().len())
                .expect("the root volume");
            root.clone()
        }

        fn canonical(root: &Path) -> PathBuf {
            root.canonicalize().unwrap_or_else(|_| root.to_path_buf())
        }

        /// Calls for the volume of `root` wait until [`Self::release`].
        fn block(&self, root: &Path) {
            self.blocked.lock().push((Self::canonical(root), false));
        }

        fn release(&self, root: &Path) {
            let root = Self::canonical(root);
            self.blocked.lock().retain(|(blocked, _)| *blocked != root);
            self.released.notify_all();
        }

        /// Whether a call for the volume of `path` waits at its block now.
        fn parked(&self, path: &Path) -> bool {
            let root = self.root_of(path);
            self.blocked.lock().iter().any(|(blocked, waits)| *blocked == root && *waits)
        }

        fn set_failing(&self, root: &Path, failing: bool) {
            let root = Self::canonical(root);
            let mut roots = self.failing.lock();
            roots.retain(|failing| *failing != root);
            if failing {
                roots.push(root);
            }
        }

        /// The calls so far for paths on the volume of `root`.
        fn calls(&self, root: &Path) -> usize {
            let root = Self::canonical(root);
            let asked: Vec<PathBuf> = self.asked.lock().iter().map(|(path, _)| path.clone()).collect();
            asked.iter().filter(|path| self.root_of(path) == root).count()
        }

        /// A volume of its own below `root`.
        pub(crate) fn mount(&self, root: &Path, size: u64, free: u64) {
            let mut volumes = self.volumes.lock();
            let device = volumes.len() as u64 + 1;
            volumes.push((root.canonicalize().unwrap(), Space { device, size, free }));
        }

        pub(crate) fn set_free(&self, root: &Path, free: u64) {
            let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
            for (path, space) in self.volumes.lock().iter_mut() {
                if *path == root {
                    space.free = free;
                }
            }
        }

        pub(crate) fn set_rss(&self, rss: u64) {
            *self.rss.lock() = rss;
        }

        fn set_limits(&self, total: u64, cgroup: Option<u64>) {
            *self.limits.lock() = (total, cgroup);
        }
    }

    impl Probe for FakeProbe {
        fn space(&self, path: &Path) -> std::io::Result<Space> {
            self.asked.lock().push((path.to_path_buf(), path.exists()));
            let root = self.root_of(path);
            let mut blocked = self.blocked.lock();
            while let Some(entry) = blocked.iter_mut().find(|(blocked, _)| *blocked == root) {
                entry.1 = true;
                self.released.wait(&mut blocked);
            }
            drop(blocked);
            if self.failing.lock().contains(&root) {
                return Err(std::io::Error::other("the volume does not answer"));
            }
            Ok(self.volumes.lock().iter().find(|(volume, _)| *volume == root).expect("the volume").1)
        }

        fn rss_anon(&self) -> std::io::Result<u64> {
            Ok(*self.rss.lock())
        }

        fn mem_limits(&self) -> std::io::Result<(u64, Option<u64>)> {
            Ok(*self.limits.lock())
        }
    }

    /// A config whose data paths all lie below `dir`.
    pub(crate) fn config_in(dir: &Path) -> LuraConfig {
        let mut config = LuraConfig::default();
        let at = |name: &str| dir.join(name).to_string_lossy().into_owned();
        config.storage.wal_path = at("wal/luradb.wal");
        config.storage.vlog_path = at("data/luradb.vlog");
        config.storage.sstable_dir = at("data/sstables");
        config.storage.system_dir = at("data/sys");
        config.json.enabled = false;
        config.rel.enabled = false;
        config
    }

    impl ResourceWatch {
        /// Gives every probe thread a step and waits until each has read its
        /// volume since, or until a call of it waits at a block of `probe`.
        pub(crate) fn step_probes(&mut self, probe: &FakeProbe) {
            for volume in &mut self.volumes {
                let (step, sent) = volume.steps.as_mut().expect("a stepped watch");
                step.send(()).expect("a running probe thread");
                *sent += 1;
                // A thread reads once per step, in order.
                while volume.slot.lock().sequence < *sent && !probe.parked(&volume.path) {
                    std::thread::yield_now();
                }
            }
        }
    }

    fn started(config: &LuraConfig, probe: &Arc<FakeProbe>) -> (ResourceWatch, Vec<Notice>) {
        ResourceWatch::start(config, Path::new("/"), Arc::clone(probe) as Arc<dyn Probe>, Ticker::Steps).unwrap()
    }

    fn start_error(config: &LuraConfig, probe: &Arc<FakeProbe>) -> String {
        let probe = Arc::clone(probe) as Arc<dyn Probe>;
        ResourceWatch::start(config, Path::new("/"), probe, Ticker::Steps).err().expect("a start error").to_string()
    }

    /// A step of the probe threads, then a tick.
    fn tick(watch: &mut ResourceWatch, probe: &FakeProbe) -> Vec<Notice> {
        watch.step_probes(probe);
        watch.tick()
    }

    /// A watch over two volumes, `dir` and `dir/wal` with 50 GB free of
    /// 100 GB each; the path of the second.
    fn two_volumes(dir: &Path, probe: &Arc<FakeProbe>) -> (ResourceWatch, PathBuf) {
        let wal = dir.join("wal");
        std::fs::create_dir_all(&wal).unwrap();
        probe.mount(dir, 100 * GB, 50 * GB);
        probe.mount(&wal, 100 * GB, 50 * GB);
        let (watch, _) = started(&config_in(dir), probe);
        (watch, wal)
    }

    /// The data path the watch names the volume of `root` by.
    fn volume_path(watch: &ResourceWatch, probe: &FakeProbe, root: &Path) -> String {
        let root = FakeProbe::canonical(root);
        let volume = watch.volumes.iter().find(|v| probe.root_of(&v.path) == root).expect("the volume");
        volume.path.display().to_string()
    }

    /// The bytes free on the volume of `root` in the report.
    fn free_of(watch: &ResourceWatch, probe: &FakeProbe, root: &Path) -> u64 {
        let path = volume_path(watch, probe, root);
        watch.resources().report().disk.iter().find(|disk| disk.path == path).expect("the volume").free_bytes
    }

    // Test 1: a volume whose probe hangs holds up neither the tick nor the
    // other volume: it keeps its first reading, the other and the memory
    // move on.
    #[test]
    fn test_a_hanging_probe_does_not_hold_up_the_tick() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, wal) = two_volumes(dir.path(), &probe);
        probe.block(dir.path());
        for step in 1..=10 {
            probe.set_free(dir.path(), step * GB);
            probe.set_free(&wal, step * GB);
            probe.set_rss(step);
            tick(&mut watch, &probe);
            assert_eq!(free_of(&watch, &probe, &wal), step * GB);
            assert_eq!(free_of(&watch, &probe, dir.path()), 50 * GB, "the first reading");
            assert_eq!(watch.resources().report().memory.rss_anon_bytes, step);
        }
        probe.release(dir.path());
    }

    // Test 2: a hang is reported on its fifth tick and every 60 ticks
    // after, each time with the seconds it has lasted at least; the probe
    // answering again is reported once with the seconds it hung, and its
    // values count again.
    #[test]
    fn test_a_hanging_probe_is_reported_and_its_return_too() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, wal) = two_volumes(dir.path(), &probe);
        let path = volume_path(&watch, &probe, &wal);
        let stalled = |seconds: u64| {
            format!(
                "The volume probe of {path} has not answered for at least {seconds} s; the resource watch keeps \
                 its last reading (50000000000 of 100000000000 bytes free)."
            )
        };
        probe.block(&wal);
        let mut warned = Vec::new();
        for tick_number in 1..=125 {
            let notices = tick(&mut watch, &probe);
            assert_eq!(lines(&notices, tracing::Level::INFO), Vec::<&str>::new());
            let warnings = lines(&notices, tracing::Level::WARN);
            assert!(warnings.iter().all(|line| *line == stalled(tick_number)), "{warnings:?}");
            if !warnings.is_empty() {
                warned.push((tick_number, warnings.len()));
            }
        }
        assert_eq!(warned, [(5, 1), (65, 1), (125, 1)]);

        probe.set_free(&wal, 40 * GB);
        probe.release(&wal);
        let notices = tick(&mut watch, &probe);
        assert_eq!(
            lines(&notices, tracing::Level::INFO),
            [format!("The volume probe of {path} answers again after about 125 s.")]
        );
        assert_eq!(free_of(&watch, &probe, &wal), 40 * GB);
        probe.set_free(&wal, 30 * GB);
        assert_eq!(tick(&mut watch, &probe), Vec::new());
        assert_eq!(free_of(&watch, &probe, &wal), 30 * GB);
    }

    // Test 3: the state follows the last reading of a hanging probe: below
    // the block threshold the block holds, above resume it ends after the
    // usual two ticks.
    #[test]
    fn test_the_state_follows_the_last_reading_of_a_hanging_probe() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        let config = config_in(dir.path());
        let (mut watch, _) = started(&config, &probe);
        probe.set_free(dir.path(), GB);
        tick(&mut watch, &probe);
        probe.block(dir.path());
        probe.set_free(dir.path(), 50 * GB);
        for _ in 0..10 {
            tick(&mut watch, &probe);
            assert_eq!(watch.resources().level(), Level::Blocked);
        }
        probe.release(dir.path());

        let (mut watch, _) = started(&config, &probe);
        probe.set_free(dir.path(), GB);
        tick(&mut watch, &probe);
        probe.set_free(dir.path(), 5 * GB);
        tick(&mut watch, &probe);
        assert_eq!(watch.resources().level(), Level::Blocked, "one tick above resume");
        probe.block(dir.path());
        probe.set_free(dir.path(), GB);
        tick(&mut watch, &probe);
        assert_eq!(watch.resources().level(), Level::Warning, "the second tick on the last reading");
        tick(&mut watch, &probe);
        assert_eq!(watch.resources().level(), Level::Warning);
        probe.release(dir.path());
    }

    // Test 4: a volume has one probe call at a time: a hanging call holds
    // back the steps after it, then each step makes one call again.
    #[test]
    fn test_a_volume_has_one_probe_call_at_a_time() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        let (mut watch, _) = started(&config_in(dir.path()), &probe);
        let base = probe.calls(dir.path());
        probe.block(dir.path());
        for _ in 0..5 {
            watch.step_probes(&probe);
            assert_eq!(probe.calls(dir.path()), base + 1);
        }
        probe.release(dir.path());
        watch.step_probes(&probe);
        assert_eq!(probe.calls(dir.path()), base + 6, "one call per step");
        watch.step_probes(&probe);
        assert_eq!(probe.calls(dir.path()), base + 7);
    }

    // Test 5: a probe that fails counts as an answer: the volume keeps its
    // last value and no hang is reported.
    #[test]
    fn test_a_failing_probe_keeps_the_last_value_without_a_hang() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        let (mut watch, _) = started(&config_in(dir.path()), &probe);
        probe.set_failing(dir.path(), true);
        probe.set_free(dir.path(), 9 * GB);
        for step in 1..=10 {
            assert_eq!(tick(&mut watch, &probe), Vec::new());
            assert_eq!(watch.volumes[0].slot.lock().sequence, step);
            assert_eq!(free_of(&watch, &probe, dir.path()), 50 * GB);
        }
        probe.set_failing(dir.path(), false);
        tick(&mut watch, &probe);
        assert_eq!(free_of(&watch, &probe, dir.path()), 9 * GB);
    }

    // Test 6: once the watch is gone, a probe thread ends on its next step
    // without another call.
    #[test]
    fn test_the_probe_threads_end_with_the_watch() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        let (mut watch, _) = started(&config_in(dir.path()), &probe);
        tick(&mut watch, &probe);
        let step = watch.volumes[0].steps.as_ref().unwrap().0.clone();
        let calls = probe.calls(dir.path());
        drop(watch);
        // The send fails once the thread has ended and dropped its end.
        while step.send(()).is_ok() {
            std::thread::yield_now();
        }
        assert_eq!(probe.calls(dir.path()), calls);
    }

    fn lines(notices: &[Notice], level: tracing::Level) -> Vec<&str> {
        notices.iter().filter(|n| n.level == level).map(|n| n.line.as_str()).collect()
    }

    // The host probe reads a volume, this process's anonymous memory and
    // the host's memory.
    #[test]
    fn test_the_system_probe_reads_the_host() {
        let dir = tempfile::TempDir::new().unwrap();
        let space = SystemProbe.space(dir.path()).unwrap();
        assert!(space.size > 0 && space.free <= space.size, "{space:?}");
        assert!(SystemProbe.rss_anon().unwrap() > 0);
        let (total, limit) = SystemProbe.mem_limits().unwrap();
        assert!(total > 0 && limit.is_none_or(|limit| limit > 0), "{total} {limit:?}");
    }

    // Test 1: thresholds resolve on each volume; an order broken only there,
    // a block threshold under 64 MiB and a memory budget under 256 MiB stop
    // the start, naming the volume and the bytes.
    #[test]
    fn test_thresholds_are_checked_per_volume_after_resolution() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let mut config = config_in(dir.path());
        probe.mount(dir.path(), 20 * GB, 15 * GB);
        config.resources.disk_free_warn = "15% max 10 GB".into();
        config.resources.disk_free_resume = "4 GB".into();
        let err = start_error(&config, &probe);
        assert!(err.contains(&dir.path().canonicalize().unwrap().display().to_string()), "{err}");
        assert!(err.contains("disk_free_warn 3000000000") && err.contains("disk_free_resume 4000000000"), "{err}");

        // On 200 GB the same thresholds keep their order.
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 200 * GB, 150 * GB);
        started(&config, &probe);

        let mut config = config_in(dir.path());
        config.resources.disk_free_block = "60 MiB".into();
        config.resources.disk_free_resume = "60 MiB".into();
        assert!(start_error(&config, &probe).contains("block >= 67108864"));

        let mut config = config_in(dir.path());
        config.resources.memory_budget = "1%".into();
        probe.set_limits(16 * GIB, None);
        let err = start_error(&config, &probe);
        assert!(err.contains("resources.memory_budget (1%)") && err.contains("at least 256 MiB"), "{err}");
    }

    // Test 2: below warn the server warns, below block it refuses writes; it
    // leaves the block after two ticks above resume and the warning after
    // two ticks above warn.
    #[test]
    fn test_the_state_moves_with_hysteresis() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        let (mut watch, _) = started(&config_in(dir.path()), &probe);
        let resources = watch.resources();
        let mut level_after = |free: u64| {
            probe.set_free(dir.path(), free);
            tick(&mut watch, &probe);
            resources.level()
        };
        // Warn below 10 GB, block below 2 GB, resume above 4 GB.
        assert_eq!(level_after(50 * GB), Level::Normal);
        assert_eq!(level_after(9 * GB), Level::Warning);
        assert_eq!(level_after(19 * GB / 10), Level::Blocked);
        assert_eq!(level_after(3 * GB), Level::Blocked, "below resume");
        assert_eq!(level_after(5 * GB), Level::Blocked, "one tick above resume");
        assert_eq!(level_after(3 * GB), Level::Blocked, "below resume again");
        assert_eq!(level_after(5 * GB), Level::Blocked);
        assert_eq!(level_after(5 * GB), Level::Warning, "two ticks above resume");
        assert_eq!(level_after(11 * GB), Level::Warning);
        assert_eq!(level_after(11 * GB), Level::Normal, "two ticks above warn");
        assert_eq!(level_after(GB), Level::Blocked, "at once below block");
        assert_eq!(
            resources.check_write().unwrap_err().to_string(),
            "507 Insufficient Storage: write blocked: disk space below threshold, retry in 5 s"
        );
        assert!(!resources.backup_allowed());
    }

    // Test 2: of two volumes the worse one counts; the report shows each.
    #[test]
    fn test_the_worse_of_two_volumes_counts() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let config = config_in(dir.path());
        std::fs::create_dir_all(dir.path().join("wal")).unwrap();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        probe.mount(&dir.path().join("wal"), 100 * GB, 50 * GB);
        let (mut watch, _) = started(&config, &probe);
        probe.set_free(&dir.path().join("wal"), GB);
        tick(&mut watch, &probe);
        let report = watch.resources().report();
        assert_eq!(report.state, "blocked");
        let states: Vec<(&str, &str)> =
            report.disk.iter().map(|d| (d.path.rsplit('/').next().unwrap(), d.state)).collect();
        assert!(states.contains(&("wal", "blocked")) && states.iter().filter(|(_, s)| *s == "ok").count() == 1, "{states:?}");
    }

    // Test 2: anonymous memory above 95 % of the budget refuses writes for
    // memory alone while the disk lies between its block and resume
    // thresholds; with the disk below its block threshold too, the line
    // names both.
    #[test]
    fn test_memory_refuses_writes_and_both_reasons_are_named() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        let mut config = config_in(dir.path());
        config.resources.memory_budget = "1 GiB".into();
        let (mut watch, _) = started(&config, &probe);
        let resources = watch.resources();

        probe.set_free(dir.path(), 3 * GB);
        probe.set_rss(GIB * 96 / 100);
        let notices = tick(&mut watch, &probe);
        assert_eq!(resources.level(), Level::Blocked);
        assert_eq!(
            resources.check_write().unwrap_err().to_string(),
            "507 Insufficient Storage: write blocked: memory budget exhausted, retry in 5 s"
        );
        let error = lines(&notices, tracing::Level::ERROR).concat();
        assert!(error.contains(&format!("memory rss {} of budget {GIB}", GIB * 96 / 100)), "{error}");
        assert!(!error.contains("disk "), "the disk is above its block threshold: {error}");

        probe.set_free(dir.path(), GB);
        for _ in 0..REPEAT_TICKS - 1 {
            tick(&mut watch, &probe);
        }
        let error = lines(&tick(&mut watch, &probe), tracing::Level::ERROR).concat();
        assert!(error.contains("disk ") && error.contains("memory rss"), "{error}");
        assert!(resources.check_write().unwrap_err().to_string().contains("disk space below threshold and memory"));
    }

    // Test 2: the budget is a share of the cgroup's memory.max when that is
    // below MemTotal, of MemTotal when the cgroup has no limit.
    #[test]
    fn test_the_memory_budget_follows_the_lower_limit() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let config = config_in(dir.path());
        probe.set_limits(16 * GIB, Some(4 * GIB));
        let (mut watch, _) = started(&config, &probe);
        tick(&mut watch, &probe);
        assert_eq!(watch.resources().report().memory.budget_bytes, 3 * GIB);

        probe.set_limits(16 * GIB, None);
        let (mut watch, _) = started(&config, &probe);
        tick(&mut watch, &probe);
        assert_eq!(watch.resources().report().memory.budget_bytes, 12 * GIB);

        assert_eq!(memory_max("max\n"), None);
        assert_eq!(memory_max("4294967296\n"), Some(4 * GIB));
        assert_eq!(cgroup_v2_path("0::/system.slice/luradb.service\n").as_deref(), Some("/system.slice/luradb.service"));
        assert_eq!(cgroup_v2_path("0::/\n").as_deref(), Some(""));
        assert_eq!(status_kib("Name:\tluradb\nRssAnon:\t  2048 kB\n", "RssAnon:").unwrap(), 2048 * 1024);
        assert_eq!(status_kib("MemTotal:       16303284 kB\n", "MemTotal:").unwrap(), 16303284 * 1024);
    }

    // Test 3: a block of 180 ticks logs its ERROR line on entry and twice
    // more, its end an INFO line; the start logs each volume and the budget
    // in bytes.
    #[test]
    fn test_a_lasting_block_repeats_its_line_every_60_ticks() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        let (mut watch, start) = started(&config_in(dir.path()), &probe);
        let info = lines(&start, tracing::Level::INFO);
        assert_eq!(info.len(), 2, "{info:?}");
        assert!(info[0].contains("100000000000 bytes, 50000000000 free") && info[0].contains("refused below 2000000000"), "{info:?}");
        assert!(info[1].contains(&format!("Memory budget {} bytes", 12 * GIB)), "{info:?}");

        probe.set_free(dir.path(), GB);
        let mut notices = Vec::new();
        for _ in 0..180 {
            notices.extend(tick(&mut watch, &probe));
        }
        let errors = lines(&notices, tracing::Level::ERROR);
        assert_eq!(errors.len(), 3, "{errors:?}");
        let volume = dir.path().join("data/sstables").canonicalize().unwrap();
        let reason = format!("Writes refused: disk {} free 1000000000 of 100000000000, threshold 2000000000", volume.display());
        assert!(errors[0].starts_with(&reason), "{}", errors[0]);

        probe.set_free(dir.path(), 50 * GB);
        let leaving: Vec<Notice> = (0..2).flat_map(|_| tick(&mut watch, &probe)).collect();
        assert_eq!(lines(&leaving, tracing::Level::INFO).len(), 1, "{leaving:?}");
        assert!(lines(&leaving, tracing::Level::INFO)[0].starts_with("Writes are accepted again"));
    }

    // Test 4 (backup rule): during a disk block a backup may run into a
    // backup directory on another volume above warn, not into a short one
    // and not during a memory block.
    #[test]
    fn test_backups_run_during_a_block_only_onto_a_volume_with_room() {
        let dir = tempfile::TempDir::new().unwrap();
        let backups = dir.path().join("backups");
        std::fs::create_dir_all(&backups).unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        probe.mount(&backups, 100 * GB, 50 * GB);
        let mut config = config_in(dir.path());
        config.backup.enabled = true;
        config.backup.dir = backups.to_string_lossy().into_owned();
        config.resources.memory_budget = "1 GiB".into();
        let (mut watch, _) = started(&config, &probe);
        let resources = watch.resources();

        probe.set_free(dir.path(), GB);
        probe.set_rss(GIB * 92 / 100);
        tick(&mut watch, &probe);
        assert_eq!(resources.level(), Level::Blocked);
        assert!(resources.backup_allowed(), "memory above its resume share is no reason of the block");

        probe.set_free(&backups, 5 * GB);
        tick(&mut watch, &probe);
        assert!(!resources.backup_allowed(), "the backup volume is below warn");

        probe.set_free(&backups, 50 * GB);
        probe.set_free(dir.path(), 50 * GB);
        probe.set_rss(GIB);
        tick(&mut watch, &probe);
        assert!(resources.check_write().unwrap_err().to_string().contains("memory"));
        assert!(!resources.backup_allowed(), "short of memory");
    }

    // Test 8: the start creates the data directories before it asks for any
    // volume; a volume the recovery writes to needs the write-ahead logs
    // recovering onto it, or the start fails with `NoRoomToRecover`. With
    // that room, a volume below the block threshold starts, and in the block.
    #[test]
    fn test_the_start_needs_room_to_recover_on_the_volume_of_the_tables() {
        let dir = tempfile::TempDir::new().unwrap();
        let config = config_in(dir.path());
        let segments = dir.path().join("wal/luradb.wal");
        std::fs::create_dir_all(&segments).unwrap();
        std::fs::write(segments.join("00000001.wal"), vec![0u8; 3000]).unwrap();
        let data = dir.path().join("data");
        let wal = dir.path().join("wal");
        std::fs::create_dir_all(&data).unwrap();
        let probe = FakeProbe::new();
        probe.mount(dir.path(), 100 * GB, 50 * GB);
        probe.mount(&data, 100 * GB, 2999);
        probe.mount(&wal, 100 * GB, 50 * GB);
        let err = ResourceWatch::start(&config, Path::new("/"), Arc::clone(&probe) as Arc<dyn Probe>, Ticker::Steps).err().unwrap();
        let refused = err.downcast_ref::<NoRoomToRecover>().expect("NoRoomToRecover");
        assert_eq!(refused.needed, 3000);
        assert!(err.to_string().starts_with("not enough free disk space to recover"), "{err}");
        for name in ["data/sstables", "data/sys", "wal"] {
            assert!(dir.path().join(name).is_dir(), "{name}");
        }
        assert!(!probe.asked.lock().is_empty() && probe.asked.lock().iter().all(|(_, existed)| *existed));

        probe.set_free(&data, 3000);
        started(&config, &probe);

        probe.set_free(&data, GB);
        let (mut watch, _) = started(&config, &probe);
        tick(&mut watch, &probe);
        assert_eq!(watch.resources().level(), Level::Blocked, "room to recover, below the block threshold");
    }

    /// The bytes the start on `config` lacks with none free on the volume of
    /// `root`, and whether its error names a conversion.
    fn needed_on(config: &LuraConfig, probe: &Arc<FakeProbe>, root: &Path) -> (u64, bool) {
        probe.set_free(root, 0);
        let err = ResourceWatch::start(config, Path::new("/"), Arc::clone(probe) as Arc<dyn Probe>, Ticker::Steps).err().unwrap();
        probe.set_free(root, 50 * GB);
        let converts = err.to_string().contains("and the conversion of the largest store to the current data format)");
        (err.downcast_ref::<NoRoomToRecover>().expect("NoRoomToRecover").needed, converts)
    }

    // Each volume needs room for what the conversion writes there: new
    // SSTables where the SSTables lie, copies where the value logs do. A
    // store outside a shard directory counts like one inside.
    #[test]
    fn format_upgrade_room_is_counted_per_volume() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut config = config_in(dir.path());
        (config.json.enabled, config.rel.enabled) = (false, false);
        let data = dir.path().join("data");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lsm-v0/data-dir");
        crate::engines::lsm::format_upgrade::tests::copy_tree(&fixture, &data);
        let sstables = data.join("sstables");
        let probe = FakeProbe::new();
        for root in [dir.path(), &data, &sstables] {
            probe.mount(root, 100 * GB, 50 * GB);
        }

        // The key-value store has 544 bytes of SSTables and 1600 of value
        // logs, the system store 568 and none, and a log of 16 bytes. Each
        // store wastes up to three blocks beside its table and two beside
        // its value log; the system store may have grown by 71 bytes.
        let on_sstables = 680 + 3 * BLOCK;
        let on_data = 16 + 71 + 1600 + 710 + 7 * BLOCK;
        assert_eq!(needed_on(&config, &probe, &sstables), (on_sstables, true));
        assert_eq!(needed_on(&config, &probe, &data), (on_data, true));

        for name in ["MANIFEST", "sstable_000000.sst"] {
            std::fs::rename(sstables.join("shard_0").join(name), sstables.join(name)).unwrap();
        }
        std::fs::rename(data.join("shard_0/luradb.vlog"), data.join("luradb.vlog")).unwrap();
        assert_eq!(needed_on(&config, &probe, &sstables), (on_sstables, true));
        assert_eq!(needed_on(&config, &probe, &data), (on_data, true));

        std::fs::write(sstables.join("sstable_000001.sst"), [0; 80]).unwrap();
        std::fs::write(data.join("luradb.vlog.upgrade.2"), [0; 300]).unwrap();
        assert_eq!(needed_on(&config, &probe, &sstables), (on_sstables - 80, true));
        assert_eq!(needed_on(&config, &probe, &data), (on_data - 300, true));

        std::fs::write(sstables.join("sstable_000001.sst"), [0; 20_000]).unwrap();
        std::fs::create_dir_all(&config.storage.wal_path).unwrap();
        std::fs::write(Path::new(&config.storage.wal_path).join("00000001.wal"), [0; 50]).unwrap();
        // The blocks are asked for from the first store on, which has nothing
        // left beside it.
        assert_eq!(needed_on(&config, &probe, &sstables), (50 + 3 * BLOCK, true));
    }

    // What a store has left beside it is free for itself and the stores
    // after it: the system store converts first, then those of the
    // key-value, JSON and relational engines.
    #[test]
    fn format_upgrade_room_counts_what_is_left_only_from_its_store_on() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut config = config_in(dir.path());
        (config.json.enabled, config.rel.enabled) = (true, true);
        let at = |name: &str| dir.path().join("data").join(name).to_string_lossy().into_owned();
        (config.json.sstable_dir, config.json.vlog_path) = (at("json_sstables"), at("json.vlog"));
        (config.rel.sstable_dir, config.rel.vlog_path) = (at("rel_sstables"), at("rel.vlog"));
        (config.json.wal_path, config.rel.wal_path) = (at("json.wal"), at("rel.wal"));
        let data = dir.path().join("data");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lsm-v0/data-dir");
        crate::engines::lsm::format_upgrade::tests::copy_tree(&fixture, &data);
        let probe = FakeProbe::new();
        for root in [dir.path(), &data] {
            probe.mount(root, 100 * GB, 50 * GB);
        }

        // Three logs of 16 bytes; the stores write 710, 2280, 680 and 1660
        // bytes in this order, the first grows by 71, and the system store
        // compacts 710.
        let waste = 4 * 5 * BLOCK;
        let needed = 71 + 2280 + 710 + waste;
        for (store, left, conversion) in [
            ("sys/sstables", 0, needed),
            ("sys/sstables", 1000, needed - 1000),
            ("sys/sstables", needed, 0),
            ("sys/sstables", 100_000, 0),
            ("sstables/shard_0", 1000, needed - 1000),
            ("sstables/shard_0", 100_000, 710 + 710 + waste),
            ("json_sstables/shard_0", 100_000, needed),
            ("rel_sstables/shard_0", 100_000, needed),
        ] {
            let unused = data.join(store).join("sstable_000099.sst");
            std::fs::write(&unused, vec![0; left as usize]).unwrap();
            assert_eq!(needed_on(&config, &probe, &data), (48 + conversion, conversion > 0), "{left} bytes in {store}");
            std::fs::remove_file(unused).unwrap();
        }
    }

    // Before the last store converts, those before it have grown: room for the
    // neediest one alone is not enough.
    #[test]
    fn format_upgrade_room_counts_the_growth_of_every_store_before() {
        let store = |sstables| OldStore {
            vlog: "/data/vlog".into(),
            sstables: "/data/sstables".into(),
            size: StoreSize { tables: 1, generations: 1, sstables, ..StoreSize::default() },
            system: false,
        };
        let stores = [store(4000), store(4000), store(4000)];
        assert_eq!(conversion_bytes(&stores, 0, |_| true), 500 + 500 + 5000 + 3 * 5 * BLOCK);
        assert_eq!(conversion_bytes(&stores, 300, |_| true), 300 + 500 + 500 + 5000 + 3 * 5 * BLOCK);
        for (root, blocks) in [("vlog", 2), ("sstables", 3)] {
            let (needed, on_root) = (3 * blocks * BLOCK, |path: &Path| path.ends_with(root));
            let sstables = if root == "sstables" { 500 + 500 + 5000 } else { 0 };
            assert_eq!(conversion_bytes(&stores, 300, on_root), 300 + sstables + needed, "{root}");
        }
        assert_eq!(conversion_bytes(&stores, 300, |_| false), 0);
    }

    // The shards of an engine convert in the order of their numbers.
    #[test]
    fn format_upgrade_old_stores_come_in_the_order_they_convert() {
        let dir = tempfile::TempDir::new().unwrap();
        let config = config_in(dir.path());
        let stores = ["sys/sstables", "sstables/shard_0", "sstables/shard_2", "sstables/shard_10"];
        let stores = stores.map(|store| dir.path().join("data").join(store));
        for store in stores.iter().rev() {
            std::fs::create_dir_all(store).unwrap();
            std::fs::write(store.join("MANIFEST"), br#"{"levels": [], "version": 1}"#).unwrap();
            std::fs::create_dir_all(dir.path().join("data").join(store.file_name().unwrap())).unwrap();
        }
        let found = old_stores(&engine_files(&config, Path::new("/")));
        assert_eq!(found.iter().map(|store| &store.sstables).collect::<Vec<_>>(), stores.iter().collect::<Vec<_>>());
    }

    /// A data directory of the previous format below `dir`, on a volume of
    /// its own.
    fn old_data_dir(dir: &Path) -> (LuraConfig, Arc<FakeProbe>, PathBuf) {
        let data = dir.join("data");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lsm-v0/data-dir");
        crate::engines::lsm::format_upgrade::tests::copy_tree(&fixture, &data);
        let probe = FakeProbe::new();
        probe.mount(&data, 100 * GB, 50 * GB);
        (config_in(dir), probe, data)
    }

    // Read loosely, `shard_00` would be `shard_0` once more.
    #[test]
    fn foreign_shard_name_needs_no_room() {
        let dir = tempfile::TempDir::new().unwrap();
        let (config, probe, data) = old_data_dir(dir.path());
        let needed = needed_on(&config, &probe, &data);
        for name in ["shard_00", "shard_007"] {
            std::fs::create_dir(data.join("sstables").join(name)).unwrap();
            assert_eq!(needed_on(&config, &probe, &data), needed, "{name}");
        }
    }

    // The SSTables of a system store converted earlier count, and only they.
    #[test]
    fn foreign_sstable_name_needs_no_room() {
        let dir = tempfile::TempDir::new().unwrap();
        let (config, probe, data) = old_data_dir(dir.path());
        let sstables = data.join("sys/sstables");
        std::fs::write(sstables.join("MANIFEST"), b"LURAMAN\x01").unwrap();
        let (needed, _) = needed_on(&config, &probe, &data);
        for (name, more) in [("sstable_42.sst", 0), ("notes.sst", 0), ("sstable_000042.sst", 100_000)] {
            std::fs::write(sstables.join(name), [0; 100_000]).unwrap();
            assert_eq!(needed_on(&config, &probe, &data), (needed + more, true), "{name}");
        }
    }

    // Test 6: a job that keeps waiting for disk space logs its first skip
    // and every 60th after it; a run starts a new row.
    #[test]
    fn test_waits_for_disk_space_log_like_a_lasting_state() {
        let wait = SpaceWait::default();
        let logged: Vec<bool> = (0..121).map(|_| wait.skipped()).collect();
        let at: Vec<usize> = logged.iter().enumerate().filter(|(_, &logged)| logged).map(|(i, _)| i).collect();
        assert_eq!(at, [0, 60, 120]);
        wait.ran();
        assert!(wait.skipped());
    }

    #[test]
    fn damaged_data_and_missing_room_have_exit_codes_of_their_own() {
        let damaged = || DamagedData { path: "/data".into(), what: "x".into(), remedy: "y".into() };
        let no_room = || NoRoomToRecover { volume: "/".into(), free: 1, needed: 2, converts: false };
        let in_context = |error: anyhow::Error| error.context("data shard 0");
        for (error, code) in [
            (damaged().into(), 5),
            (in_context(damaged().into()), 5),
            (no_room().into(), 4),
            (in_context(no_room().into()), 4),
            (anyhow::anyhow!("other"), 1),
        ] {
            assert_eq!(crate::server::exit_code(&error), code, "{error:#}");
        }
    }

    #[test]
    fn damaged_data_names_the_path_the_damage_and_the_way_out() {
        let damaged = DamagedData {
            path: "/var/lib/luradb/rel".into(),
            what: "entry x cannot be read".into(),
            remedy: "do y".into(),
        };
        assert_eq!(damaged.to_string(), "unusable data in /var/lib/luradb/rel: entry x cannot be read; do y");
    }

    // Test 9: the systemd unit restarts after a failed sync but not after a
    // start without room to recover or with data it cannot use, and gives up
    // after three starts in five minutes.
    #[test]
    fn test_the_unit_keeps_exit_4_and_5_from_a_restart_loop() {
        const UNIT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/packaging/luradb.service"));
        let mut section = "";
        let mut settings = Vec::new();
        for line in UNIT.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
            match line.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
                Some(name) => section = name,
                None => settings.push(format!("{section}: {line}")),
            }
        }
        for expected in [
            format!("Service: RestartPreventExitStatus={EXIT_NO_ROOM_TO_RECOVER} {EXIT_DAMAGED_DATA}"),
            "Service: Restart=on-failure".to_string(),
            "Unit: StartLimitIntervalSec=300".to_string(),
            "Unit: StartLimitBurst=3".to_string(),
        ] {
            assert!(settings.contains(&expected), "{expected} missing in packaging/luradb.service: {settings:?}");
        }
        assert_eq!(crate::storage::EXIT_SYNC_FAILED, 3);
        assert!(!settings.iter().any(|s| s.contains("RestartPreventExitStatus") && s.contains('3')));
    }

    // Test 8: fixed memory above half the budget is a warning naming the items.
    #[test]
    fn test_fixed_memory_above_half_the_budget_warns() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let mut config = config_in(dir.path());
        config.resources.memory_budget = "256 MiB".into();
        let (watch, _) = started(&config, &probe);
        let items = fixed_memory(&config, 4);
        let notice = watch.fixed_memory_notice(&items).expect("a warning");
        assert_eq!(notice.level, tracing::Level::WARN);
        assert!(notice.line.contains("memtables") && notice.line.contains("block caches"), "{}", notice.line);

        config.resources.memory_budget = "64 GiB".into();
        let (watch, _) = started(&config, &probe);
        assert_eq!(watch.fixed_memory_notice(&items), None);
    }

    // The health states are the worst of all volumes, `ok` without one, and
    // the state of the memory.
    #[test]
    fn test_the_health_states_take_the_worst_volume() {
        let volume = |state| DiskReport { path: "/data".into(), size_bytes: 1, free_bytes: 1, state };
        let report = |disk: Vec<DiskReport>, memory: &'static str| ResourceReport {
            state: "warning",
            disk,
            memory: MemoryReport { rss_anon_bytes: 1, budget_bytes: 2, state: memory },
        };
        let states = |report: ResourceReport| serde_json::to_value(ResourceState::from(&report)).unwrap();

        assert_eq!(
            states(report(vec![volume("ok"), volume("blocked"), volume("warning")], "warning")),
            serde_json::json!({ "state": "warning", "disk_state": "blocked", "memory_state": "warning" })
        );
        assert_eq!(
            states(report(vec![volume("ok"), volume("warning")], "blocked")),
            serde_json::json!({ "state": "warning", "disk_state": "warning", "memory_state": "blocked" })
        );
        assert_eq!(
            states(report(Vec::new(), "ok")),
            serde_json::json!({ "state": "warning", "disk_state": "ok", "memory_state": "ok" })
        );
    }

    const RELIEF_LINE: &str = "Memory block: flushing MemTables and returning free heap to the kernel.";

    /// A watch over one volume below `dir` with a memory budget of 1 GiB,
    /// whose trims run inline, count in the counter returned and set the
    /// probe's memory to `rss_after_trim`.
    fn memory_watch(probe: &Arc<FakeProbe>, dir: &Path, rss_after_trim: u64) -> (ResourceWatch, Arc<AtomicU64>) {
        probe.mount(dir, 100 * GB, 50 * GB);
        let mut config = config_in(dir);
        config.resources.memory_budget = "1 GiB".into();
        let (mut watch, _) = started(&config, probe);
        let trims = Arc::new(AtomicU64::new(0));
        let (counted, probe) = (Arc::clone(&trims), Arc::clone(probe));
        watch.trimmer = Trimmer::Inline(Box::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            probe.set_rss(rss_after_trim);
        }));
        (watch, trims)
    }

    /// The ticks, counted from 1, that raised the flush request and those
    /// that trimmed, and every notice, over `ticks` ticks with `after`
    /// called after each one with its number.
    fn run_ticks(
        watch: &mut ResourceWatch,
        probe: &FakeProbe,
        trims: &AtomicU64,
        ticks: u64,
        mut after: impl FnMut(u64, &Relief),
    ) -> (Vec<u64>, Vec<u64>, Vec<Notice>) {
        let relief = watch.relief();
        let (mut requests, mut trimmed, mut notices) = (Vec::new(), Vec::new(), Vec::new());
        for number in 1..=ticks {
            let (requested, trimmed_before) = (relief.requested.load(Ordering::Acquire), trims.load(Ordering::Relaxed));
            notices.extend(tick(watch, probe));
            if relief.requested.load(Ordering::Acquire) > requested {
                requests.push(number);
            }
            if trims.load(Ordering::Relaxed) > trimmed_before {
                trimmed.push(number);
            }
            after(number, &relief);
        }
        (requests, trimmed, notices)
    }

    fn relief_lines(notices: &[Notice]) -> usize {
        lines(notices, tracing::Level::INFO).iter().filter(|line| **line == RELIEF_LINE).count()
    }

    // Test 1: a memory block asks for a flush on its first tick and trims
    // once that is done; the memory measured after the trim lifts the block
    // with the usual hysteresis, without a write.
    #[test]
    fn test_a_memory_block_lifts_after_a_flush_and_a_trim() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, trims) = memory_watch(&probe, dir.path(), GIB * 70 / 100);
        let resources = watch.resources();
        let relief = watch.relief();
        probe.set_rss(GIB * 96 / 100);

        let notices = tick(&mut watch, &probe);
        assert_eq!(resources.level(), Level::Blocked);
        assert!(resources.check_write().unwrap_err().to_string().contains("memory budget exhausted"));
        assert_eq!(relief.requested.load(Ordering::Acquire), 1);
        assert_eq!(relief_lines(&notices), 1, "{notices:?}");
        relief.flushed.store(1, Ordering::Release);

        tick(&mut watch, &probe);
        assert_eq!(trims.load(Ordering::Relaxed), 1);
        assert_eq!(resources.report().memory.rss_anon_bytes, GIB * 96 / 100, "measured before the trim");
        assert_eq!(resources.level(), Level::Blocked);

        tick(&mut watch, &probe);
        assert_eq!((resources.level(), watch.ticks_above), (Level::Blocked, 1));
        tick(&mut watch, &probe);
        assert_eq!(resources.level(), Level::Warning);
        tick(&mut watch, &probe);
        assert_eq!((resources.level(), watch.ticks_above), (Level::Warning, 1));
        tick(&mut watch, &probe);
        assert_eq!(resources.level(), Level::Normal);
        assert_eq!((trims.load(Ordering::Relaxed), relief.requested.load(Ordering::Acquire)), (1, 1));
    }

    // Test 2: a lasting memory block asks for a flush every ten ticks and
    // trims on the tick after each finished one; the INFO line comes once.
    #[test]
    fn test_a_lasting_memory_block_relieves_every_ten_ticks() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, trims) = memory_watch(&probe, dir.path(), GIB * 96 / 100);
        probe.set_rss(GIB * 96 / 100);
        let (requests, trimmed, notices) = run_ticks(&mut watch, &probe, &trims, 25, |_, relief| {
            relief.flushed.store(relief.requested.load(Ordering::Acquire), Ordering::Release);
        });
        assert_eq!(requests, [1, 11, 21]);
        assert_eq!(trimmed, [2, 12, 22]);
        assert_eq!(relief_lines(&notices), 1);
    }

    // Test 3: while the last flush is not done, no new one is asked for and
    // nothing is trimmed; once it is, the next tick trims and the next
    // request comes on its turn.
    #[test]
    fn test_no_new_request_or_trim_while_a_flush_runs() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, trims) = memory_watch(&probe, dir.path(), GIB * 96 / 100);
        probe.set_rss(GIB * 96 / 100);
        let relief = watch.relief();
        let (requests, trimmed, _) = run_ticks(&mut watch, &probe, &trims, 21, |tick, relief| {
            if tick == 11 {
                assert_eq!(relief.requested.load(Ordering::Acquire), 1);
            }
            if tick == 15 {
                relief.flushed.store(1, Ordering::Release);
            }
        });
        assert_eq!(requests, [1, 21]);
        assert_eq!(trimmed, [16]);
        assert_eq!(relief.requested.load(Ordering::Acquire), 2);
    }

    // Test 3a: memory short during a disk block adds its reason, and the
    // relief starts on that tick.
    #[test]
    fn test_relief_starts_when_memory_joins_a_disk_block() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, trims) = memory_watch(&probe, dir.path(), GIB * 96 / 100);
        let resources = watch.resources();
        let relief = watch.relief();
        let flushed = |_: u64, relief: &Relief| relief.flushed.store(relief.requested.load(Ordering::Acquire), Ordering::Release);
        probe.set_free(dir.path(), GB);
        let (requests, _, notices) = run_ticks(&mut watch, &probe, &trims, 4, flushed);
        assert_eq!(resources.level(), Level::Blocked);
        assert_eq!((requests, relief_lines(&notices)), (vec![], 0));

        probe.set_rss(GIB * 96 / 100);
        let notices = tick(&mut watch, &probe);
        assert_eq!((relief.requested.load(Ordering::Acquire), relief_lines(&notices)), (1, 1));
        assert!(resources.check_write().unwrap_err().to_string().contains("disk space below threshold and memory"));
        relief.flushed.store(1, Ordering::Release);

        // Ticks 6 to 15.
        let (requests, _, notices) = run_ticks(&mut watch, &probe, &trims, 10, flushed);
        assert_eq!((requests, relief_lines(&notices)), (vec![10], 0));
    }

    // Test 4: a disk block alone asks for no flush and trims nothing.
    #[test]
    fn test_a_disk_block_alone_relieves_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, trims) = memory_watch(&probe, dir.path(), 0);
        probe.set_free(dir.path(), GB);
        let (requests, trimmed, notices) = run_ticks(&mut watch, &probe, &trims, 20, |_, relief| {
            relief.flushed.store(relief.requested.load(Ordering::Acquire), Ordering::Release);
        });
        assert_eq!(watch.resources().level(), Level::Blocked);
        assert_eq!((requests, trimmed, relief_lines(&notices)), (vec![], vec![], 0));
        assert_eq!(watch.relief().requested.load(Ordering::Acquire), 0);
    }

    // Test 6: a trim due while another runs waits for the next tick; it
    // runs once per request. The next request comes on its turn.
    #[test]
    fn test_one_trim_at_a_time() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, trims) = memory_watch(&probe, dir.path(), GIB * 96 / 100);
        probe.set_rss(GIB * 96 / 100);
        let relief = watch.relief();
        tick(&mut watch, &probe);
        relief.flushed.store(1, Ordering::Release);
        watch.trim_running.store(true, Ordering::Release);
        tick(&mut watch, &probe);
        assert_eq!((trims.load(Ordering::Relaxed), watch.trimmed_for), (0, 0));

        watch.trim_running.store(false, Ordering::Release);
        tick(&mut watch, &probe);
        assert_eq!((trims.load(Ordering::Relaxed), watch.trimmed_for), (1, 1));
        for _ in 4..=11 {
            tick(&mut watch, &probe);
        }
        assert_eq!((trims.load(Ordering::Relaxed), relief.requested.load(Ordering::Acquire)), (1, 2));
    }

    // The trim of a server runs on a thread of its own, which clears the
    // running flag when it is done.
    #[test]
    fn test_the_server_trims_on_a_thread_of_its_own() {
        let dir = tempfile::TempDir::new().unwrap();
        let probe = FakeProbe::new();
        let (mut watch, _) = memory_watch(&probe, dir.path(), 0);
        watch.trimmer = Trimmer::Thread;
        probe.set_rss(GIB * 96 / 100);
        tick(&mut watch, &probe);
        watch.relief().flushed.store(1, Ordering::Release);
        tick(&mut watch, &probe);
        assert_eq!(watch.trimmed_for, 1);
        // Upper bound against hanging only.
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while watch.trim_running.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < until, "the trim thread does not end");
            std::thread::yield_now();
        }
    }
}
