//! System store: an LSM instance of its own, under `storage.system_dir`, for
//! the keys that belong to no domain — auth records and the store's markers.
//! Beside it lies the file that names the data format of the data directory.
//! Every directory with data files has a lock file, held by the one process
//! that uses them; the one beside the system store names that process.

use crate::auth::{PREFIX_PERM, PREFIX_USER};
use crate::config::LuraConfig;
use crate::core::wal::{log_location, WriteAheadLog};
use crate::engines::lsm::domain::now_secs;
use crate::engines::lsm::engine::{BatchOp, LsmEngineConfig, LsmEngineOptions, LsmStorageEngine};
use crate::engines::lsm::format_upgrade::prepare_store;
use crate::engines::StorageEngine;
use crate::server::layout::{shard_dir, shard_dirs};
use crate::storage::vlog::VLog;
use crate::storage::{sync_dir, DamagedData, DATA_FORMAT_FILE_REMEDY, NEWER_DATA_FORMAT_REMEDY};
use anyhow::{Context, Result};
use std::fs::{File, OpenOptions, Permissions, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Write-ahead log of the system store, inside `storage.system_dir`.
pub const WAL_FILE: &str = "wal";
/// Value log of the system store, inside `storage.system_dir`.
pub const VLOG_FILE: &str = "vlog";
/// SSTable directory of the system store, inside `storage.system_dir`.
pub const SSTABLE_DIR: &str = "sstables";

/// Shard count the data directories were last started with.
const SHARDS_KEY: &[u8] = b"__sys:meta:shards";
/// Set once the auth records moved out of the key-value engine.
const AUTH_MIGRATED_KEY: &[u8] = b"__sys:meta:auth_migrated";
/// Data directory layout; `2` keeps each data shard's files in `shard_<k>/`.
const LAYOUT_KEY: &[u8] = b"__sys:meta:layout";
const SHARDED_LAYOUT: &[u8] = b"2";
/// Set while a shard-count migration moves its new layout into place.
const MIGRATION_KEY: &[u8] = b"__sys:meta:migration";
/// In every data directory, locked by the one process that uses it.
const LOCK_FILE: &str = "lock";
/// Names the data format of the data directory and the version that set it.
const DATA_FORMAT_FILE: &str = "data_format";
/// The version of the data format of the data directory; every change to a
/// stored format raises it by one.
pub const DATA_FORMAT: u32 = 1;

/// Exclusive use of the data directories, held until it drops: the lock file
/// of each of them, whose open descriptor holds the lock, with the device and
/// the inode of its directory.
pub struct DataLock {
    held: Vec<(File, (u64, u64))>,
}

/// A data directory another process has locked.
#[derive(Debug, thiserror::Error)]
#[error("{} is in use by another LuraDB process ({setting}){}", dir.display(), describe(*holder))]
pub struct DirInUse {
    pub dir: PathBuf,
    /// The setting that names the directory.
    pub setting: String,
    /// Process number and start time, in Unix seconds, of the other process.
    pub holder: Option<(u32, u64)>,
}

fn describe(holder: Option<(u32, u64)>) -> String {
    holder.map_or_else(String::new, |(pid, started)| {
        let seconds = now_secs().saturating_sub(started);
        format!(": process {pid} in its own PID namespace, started {seconds} s ago")
    })
}

/// The name and the value of an engine's settings for its write-ahead log, its
/// value log and its SSTable directory.
type EnginePaths<'a> = [(&'static str, &'a str); 3];

/// Each engine with whether it is enabled.
fn engine_paths(config: &LuraConfig) -> [(bool, EnginePaths<'_>); 3] {
    let (kv, json, rel) = (&config.storage, &config.json, &config.rel);
    [
        (true, [
            ("storage.wal_path", &kv.wal_path),
            ("storage.vlog_path", &kv.vlog_path),
            ("storage.sstable_dir", &kv.sstable_dir),
        ]),
        (json.enabled, [
            ("json.wal_path", &json.wal_path),
            ("json.vlog_path", &json.vlog_path),
            ("json.sstable_dir", &json.sstable_dir),
        ]),
        (rel.enabled, [
            ("rel.wal_path", &rel.wal_path),
            ("rel.vlog_path", &rel.vlog_path),
            ("rel.sstable_dir", &rel.sstable_dir),
        ]),
    ]
}

/// The directory of the value log at `path`, relative to `base`.
fn vlog_dir(base: &Path, path: &str) -> PathBuf {
    base.join(path).parent().unwrap_or(base).to_path_buf()
}

/// Every existing directory that holds data files of `config`, each with the
/// setting that names it: the system store's first, then those of each engine
/// with an SSTable directory, also of one that is off, for a change of the
/// shard count rewrites its data too. Relative paths count from `base`.
pub fn data_dirs(config: &LuraConfig, base: &Path) -> Result<Vec<(&'static str, PathBuf)>> {
    let log_dir =
        |setting: &str, path: PathBuf| log_location(&path).with_context(|| format!("{setting} {}", path.display()));
    let system_dir = base.join(&config.storage.system_dir);
    let system = "storage.system_dir";
    let mut dirs = vec![(system, system_dir.clone())];
    let inside = [log_dir(system, system_dir.join(WAL_FILE))?, system_dir.join(SSTABLE_DIR)];
    dirs.extend(inside.into_iter().filter(|dir| dir.is_dir()).map(|dir| (system, dir)));
    for (_, [(wal, wal_path), (vlog, vlog_path), (sstables, sstable_dir)]) in engine_paths(config) {
        let sstable_dir = base.join(sstable_dir);
        if !sstable_dir.is_dir() {
            continue;
        }
        let roots = [(vlog, vlog_dir(base, vlog_path)), (sstables, sstable_dir)];
        let existing = std::iter::once((wal, log_dir(wal, base.join(wal_path))?)).chain(roots.clone());
        dirs.extend(existing.filter(|(_, dir)| dir.is_dir()));
        for (setting, root) in roots.into_iter().filter(|(_, root)| root.is_dir()) {
            dirs.extend(shard_dirs(&root)?.into_iter().map(|dir| (setting, dir)));
        }
    }
    dirs.into_iter()
        .map(|(setting, dir)| {
            let canonical = std::fs::canonicalize(&dir).with_context(|| format!("{setting} {}", dir.display()))?;
            Ok((setting, canonical))
        })
        .collect()
}

/// Creates `dir`, synced into its parent.
fn create_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir(dir)
        .map_err(anyhow::Error::from)
        .and_then(|()| sync_dir(dir.parent().unwrap_or(Path::new(""))))
        .with_context(|| format!("create the data directory {}", dir.display()))
}

/// Creates the directories the storage thread and the system store would
/// create, where nothing lies yet, for them to be locked before: that of each
/// enabled engine's write-ahead log and those inside `storage.system_dir`.
pub fn create_owned_dirs(config: &LuraConfig, base: &Path) -> Result<()> {
    let system_dir = base.join(&config.storage.system_dir);
    let logs = engine_paths(config).into_iter().filter(|(enabled, _)| *enabled).map(|(_, [(_, wal), ..])| base.join(wal));
    let mut dirs = vec![system_dir.join(SSTABLE_DIR)];
    for log in logs.chain([system_dir.join(WAL_FILE)]) {
        dirs.push(log_location(&log).with_context(|| format!("create the data directory {}", log.display()))?);
    }
    for dir in dirs {
        if dir.symlink_metadata().is_err() {
            create_dir(&dir)?;
        }
    }
    Ok(())
}

/// Creates the missing directories of the `shards` data shards of every
/// enabled engine.
fn create_shard_dirs(config: &LuraConfig, base: &Path, shards: u16) -> Result<()> {
    for (_, [_, (_, vlog), (_, sstables)]) in engine_paths(config).into_iter().filter(|(enabled, _)| *enabled) {
        for root in [vlog_dir(base, vlog), base.join(sstables)] {
            for dir in (0..usize::from(shards)).map(|shard| shard_dir(&root, shard)) {
                if !dir.is_dir() {
                    create_dir(&dir)?;
                }
            }
        }
    }
    Ok(())
}

/// Locks `dirs`, each with the setting that names it, for this process, and
/// writes process number and start time into the lock file of the first.
/// Fails with [`DirInUse`] while another process holds one of them.
pub fn lock_data_dirs(dirs: &[(&str, PathBuf)]) -> Result<DataLock> {
    let mut lock = DataLock { held: Vec::new() };
    let Some((first, others)) = dirs.split_first() else { return Ok(lock) };
    let unwritable = || format!("write {}", first.1.join(LOCK_FILE).display());
    lock.extend(std::slice::from_ref(first))?;
    // What an earlier holder wrote is not true of this one.
    lock.held[0].0.set_len(0).with_context(unwritable)?;
    lock.extend(others)?;
    let holder = format!("pid {} started {}\n", std::process::id(), now_secs());
    lock.held[0].0.write_all_at(holder.as_bytes(), 0).with_context(unwritable)?;
    Ok(lock)
}

impl DataLock {
    /// Locks `dirs`, too, except those it holds already. When one fails, it
    /// holds what it held before.
    pub fn extend(&mut self, dirs: &[(&str, PathBuf)]) -> Result<()> {
        let before = self.held.len();
        for (setting, dir) in dirs {
            if let Err(e) = self.add(setting, dir) {
                self.held.truncate(before);
                return Err(e);
            }
        }
        Ok(())
    }

    fn add(&mut self, setting: &str, dir: &Path) -> Result<()> {
        let meta = std::fs::metadata(dir).with_context(|| format!("{setting} {}", dir.display()))?;
        let id = (meta.dev(), meta.ino());
        if !self.held.iter().any(|(_, held)| *held == id) {
            self.held.push((lock_dir(setting, dir)?, id));
        }
        Ok(())
    }

    /// Creates the missing directories of the `shards` data shards and locks
    /// every data directory it does not hold yet.
    pub fn add_shard_dirs(&mut self, config: &LuraConfig, base: &Path, shards: u16) -> Result<()> {
        create_shard_dirs(config, base, shards)?;
        self.extend(&data_dirs(config, base)?)
    }
}

/// The locked lock file of `dir`. Only the account of this process can open
/// it: whoever can, can hold the lock.
fn lock_dir(setting: &str, dir: &Path) -> Result<File> {
    let path = dir.join(LOCK_FILE);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let file = options.open(&path).map_err(|e| match e.raw_os_error() {
        Some(libc::ELOOP | libc::EISDIR) => anyhow::anyhow!(
            "{} is a symbolic link or a directory ({setting}); remove it, the next start creates the lock file anew",
            path.display()
        ),
        _ => anyhow::anyhow!(
            "open {} ({setting}): {e}; LuraDB creates and locks this file, so its account needs write access to {}",
            path.display(),
            dir.display()
        ),
    })?;
    file.set_permissions(Permissions::from_mode(0o600))
        .with_context(|| format!("set the mode of {} to 0600", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            Err(DirInUse { dir: dir.to_path_buf(), setting: setting.to_string(), holder: read_holder(&file) }.into())
        }
        Err(TryLockError::Error(e)) => anyhow::bail!("lock {}: {e}", path.display()),
    }
}

/// The process the lock file `file` names, `None` for anything but the line
/// [`lock_data_dirs`] writes.
fn read_holder(file: &File) -> Option<(u32, u64)> {
    let mut content = String::new();
    file.take(64).read_to_string(&mut content).ok()?;
    let line = content.strip_suffix('\n').unwrap_or(&content);
    let (pid, started) = line.strip_prefix("pid ")?.split_once(" started ")?;
    let digits = |number: &str| number.bytes().all(|b| b.is_ascii_digit());
    (digits(pid) && digits(started)).then_some((pid.parse().ok()?, started.parse().ok()?))
}

/// The data format the data directory with the system store in `dir` is
/// marked with, `None` for a new one and one of an earlier version. Fails
/// with [`DamagedData`] for a newer format and an unreadable file; changes
/// nothing.
pub fn check_data_format(dir: &Path) -> Result<Option<u32>> {
    let path = dir.join(DATA_FORMAT_FILE);
    let content = match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        content => content.with_context(|| format!("read {}", path.display()))?,
    };
    let (what, remedy) = match parse_data_format(&content) {
        Some((number, _)) if number <= DATA_FORMAT => return Ok(Some(number)),
        Some((number, version)) => (
            format!(
                "the data directory has data format {number}, set by LuraDB {version}; \
                 this version reads data format {DATA_FORMAT}"
            ),
            NEWER_DATA_FORMAT_REMEDY.replace("<v>", version),
        ),
        None => {
            let start = content[..content.len().min(64)].escape_ascii();
            (format!("the data format file cannot be read ({start})"), DATA_FORMAT_FILE_REMEDY.to_string())
        }
    };
    Err(DamagedData { path, what, remedy }.into())
}

/// The number and the version in `content`, `None` unless it is exactly what
/// [`mark_data_format`] of some version writes.
fn parse_data_format(content: &[u8]) -> Option<(u32, &str)> {
    let text = std::str::from_utf8(content).ok()?.strip_prefix("LuraDB data format ")?.strip_suffix('\n')?;
    let (digits, version) = text.split_once("\nset by LuraDB ")?;
    let number: u32 = digits.parse().ok()?;
    let exact = number > 0 && number.to_string() == digits && !version.is_empty() && !version.contains(['\n', '\r']);
    exact.then_some((number, version))
}

/// Marks the data directory with the system store in `dir` with
/// [`DATA_FORMAT`]. A crash leaves the file whole or as it was.
pub fn mark_data_format(dir: &Path) -> Result<()> {
    let path = dir.join(DATA_FORMAT_FILE);
    let temporary = path.with_extension("tmp");
    let text = format!("LuraDB data format {DATA_FORMAT}\nset by LuraDB {}\n", env!("CARGO_PKG_VERSION"));
    let write = || {
        #[cfg(test)]
        crate::storage::test_fault::check(&temporary)?;
        let mut file = File::create(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()
    };
    write().with_context(|| format!("write {}", temporary.display()))?;
    std::fs::rename(&temporary, &path)
        .with_context(|| format!("rename {} to {}", temporary.display(), path.display()))?;
    sync_dir(dir)
}

/// The marker of a shard-count migration that has not finished.
pub async fn pending_migration(sys: &LsmStorageEngine) -> Result<Option<Vec<u8>>> {
    sys.get(MIGRATION_KEY).await
}

pub async fn mark_migration(sys: &LsmStorageEngine, marker: &[u8]) -> Result<()> {
    sys.put(MIGRATION_KEY, marker).await
}

/// Records `shards` as the shard count and drops the migration marker, in
/// one write.
pub async fn complete_migration(sys: &LsmStorageEngine, shards: u16) -> Result<()> {
    sys.write_batch(vec![
        BatchOp::Put { key: SHARDS_KEY.to_vec(), value: shards.to_string().into_bytes() },
        BatchOp::Delete { key: MIGRATION_KEY.to_vec() },
    ])
    .await
}

/// Refuses to start while a shard-count migration has not finished.
pub async fn refuse_pending_migration(sys: &LsmStorageEngine) -> Result<()> {
    if pending_migration(sys).await?.is_some() {
        anyhow::bail!("shard migration incomplete — rerun the migration tool");
    }
    Ok(())
}

/// Opens (or creates) the system store in `dir` with `wal`, the log at
/// `<dir>/wal`, and recovers it.
pub async fn open_with_wal(dir: &Path, wal: WriteAheadLog) -> Result<Arc<LsmStorageEngine>> {
    let wal_path = dir.join(WAL_FILE);
    let vlog_path = dir.join(VLOG_FILE);
    // Creates `dir` too, before the value log goes into it.
    let (file_manager, manifest_manager) = prepare_store(&vlog_path, &dir.join(SSTABLE_DIR)).await?;
    let wal = Arc::new(wal);
    let vlog = Arc::new(VLog::new(&vlog_path).await?);
    let options = LsmEngineOptions {
        engine: LsmEngineConfig { watch_replay_buffer_size: 0, ..LsmEngineConfig::default() },
        ..LsmEngineOptions::default()
    };
    let engine =
        Arc::new(LsmStorageEngine::new(wal, wal_path, vlog, vlog_path, file_manager, manifest_manager, options).await?);
    engine.start_background_tasks();
    Ok(engine)
}

/// Tests only: [`open_with_wal`] on a local WAL committer instead of the
/// storage hub.
#[cfg(test)]
pub(crate) async fn open(dir: &Path) -> Result<Arc<LsmStorageEngine>> {
    std::fs::create_dir_all(dir)?;
    open_with_wal(dir, WriteAheadLog::new(dir.join(WAL_FILE)).await?).await
}

/// The shard count stored by an earlier start, if any.
pub async fn stored_shard_count(sys: &LsmStorageEngine) -> Result<Option<u16>> {
    let Some(raw) = sys.get(SHARDS_KEY).await? else { return Ok(None) };
    let text = std::str::from_utf8(&raw)?;
    Ok(Some(text.parse().map_err(|e| anyhow::anyhow!("invalid stored shard count '{text}': {e}"))?))
}

/// Refuses to start on data laid out for another shard count; a first
/// start records `configured`.
pub async fn check_shard_count(sys: &LsmStorageEngine, configured: u16) -> Result<()> {
    match stored_shard_count(sys).await? {
        None => sys.put(SHARDS_KEY, configured.to_string().as_bytes()).await,
        Some(stored) if stored == configured => Ok(()),
        Some(stored) => anyhow::bail!(
            "shard count changed (stored {stored}, configured {configured}) — run `luradb --migrate-shards {configured}`"
        ),
    }
}

/// Whether the data directories keep each shard's files in `shard_<k>/`.
pub async fn layout_is_sharded(sys: &LsmStorageEngine) -> Result<bool> {
    Ok(sys.get(LAYOUT_KEY).await?.as_deref() == Some(SHARDED_LAYOUT))
}

/// Records that the data directories keep each shard's files in `shard_<k>/`.
pub async fn mark_layout_sharded(sys: &LsmStorageEngine) -> Result<()> {
    sys.put(LAYOUT_KEY, SHARDED_LAYOUT).await
}

/// Moves the auth records from the key-value engine into the system store,
/// once: copy, then the marker, then delete the originals. A rerun after a
/// crash repeats whatever step did not finish; after the marker the system
/// store's records win and leftovers in the key-value engine are dropped.
pub async fn migrate_auth(kv: &LsmStorageEngine, sys: &LsmStorageEngine) -> Result<()> {
    let mut keys = kv.scan_keys(PREFIX_USER.as_bytes()).await?;
    keys.extend(kv.scan_keys(PREFIX_PERM.as_bytes()).await?);
    if sys.get(AUTH_MIGRATED_KEY).await?.is_none() {
        let mut copies = Vec::with_capacity(keys.len());
        for key in &keys {
            if let Some(value) = kv.get(key).await? {
                copies.push(BatchOp::Put { key: key.clone(), value });
            }
        }
        let copied = copies.len();
        sys.write_batch(copies).await?;
        sys.put(AUTH_MIGRATED_KEY, b"1").await?;
        if copied > 0 {
            tracing::info!("Auth records moved to the system store ({copied} keys).");
        }
    }
    kv.write_batch(keys.into_iter().map(|key| BatchOp::Delete { key }).collect()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage_thread::{TestHub, WalTarget};

    /// The directories of these names, in a temporary one, symlinks resolved.
    fn dirs<const N: usize>(tmp: &tempfile::TempDir, names: [&str; N]) -> [PathBuf; N] {
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        names.map(|name| {
            std::fs::create_dir_all(root.join(name)).unwrap();
            root.join(name)
        })
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn in_use(result: Result<DataLock>) -> DirInUse {
        result.map(|_| ()).unwrap_err().downcast().unwrap()
    }

    fn lock_text(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("lock")).unwrap()
    }

    /// Fails unless the lock file in `dir` names this process since `begun`.
    fn assert_names_this_process(dir: &Path, begun: u64) {
        let text = lock_text(dir);
        let started = text.strip_prefix(&format!("pid {} started ", std::process::id())).and_then(|s| s.strip_suffix('\n'));
        let started: u64 = started.unwrap_or_else(|| panic!("{text:?}")).parse().unwrap();
        assert!((begun..=now_secs()).contains(&started), "{text:?}");
    }

    #[test]
    fn lock_file_is_private_and_never_followed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let [s, d, other] = dirs(&tmp, ["s", "d", "other"]);
        let (begun, file) = (now_secs(), d.join("lock"));
        let lock = || lock_data_dirs(&[("storage.system_dir", s.clone()), ("x", d.clone())]);
        for before in [0o640, 0o666] {
            std::fs::write(&file, "x").unwrap();
            std::fs::set_permissions(&file, Permissions::from_mode(before)).unwrap();
            lock().unwrap();
            assert_eq!((mode(&file), lock_text(&d).as_str()), (0o600, "x"), "{before:o}");
        }
        std::fs::remove_file(&file).unwrap();
        lock().unwrap();
        assert_eq!((mode(&file), lock_text(&d).as_str()), (0o600, ""));
        assert_eq!(mode(&s.join("lock")), 0o600);
        assert_names_this_process(&s, begun);

        let refused = |kind: &str| {
            let err = format!("{:#}", lock().map(|_| ()).unwrap_err());
            let text = format!("{} is a symbolic link or a directory (x); remove it", file.display());
            assert!(err.starts_with(&text), "{kind}: {err}");
        };
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(other.join("target"), &file).unwrap();
        refused("symbolic link");
        assert!(!other.join("target").exists());
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        refused("directory");
    }

    #[test]
    fn lock_file_held_elsewhere_names_the_setting_and_frees_the_rest() {
        let tmp = tempfile::TempDir::new().unwrap();
        let [h, s, d] = dirs(&tmp, ["h", "s", "d"]);
        let holder = lock_data_dirs(&[("storage.system_dir", h), ("storage.sstable_dir", d.clone())]).unwrap();
        assert_eq!(lock_text(&d), "");
        std::fs::write(s.join("lock"), "pid 1 started 0").unwrap();
        let found = in_use(lock_data_dirs(&[("storage.system_dir", s.clone()), ("json.sstable_dir", d.clone())]));
        assert_eq!((&found.dir, found.setting.as_str(), found.holder), (&d, "json.sstable_dir", None));
        assert_eq!(found.to_string(), format!("{} is in use by another LuraDB process (json.sstable_dir)", d.display()));
        assert_eq!(lock_text(&s), "");
        lock_data_dirs(&[("storage.system_dir", s)]).unwrap();
        drop(holder);
        lock_data_dirs(&[("json.sstable_dir", d)]).unwrap();
    }

    #[test]
    fn lock_file_one_per_directory() {
        let tmp = tempfile::TempDir::new().unwrap();
        let [d] = dirs(&tmp, ["d"]);
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&d, &link).unwrap();
        let _held = lock_data_dirs(&[("a", d.clone()), ("b", d.clone()), ("c", link.clone())]).unwrap();
        let names: Vec<_> = std::fs::read_dir(&d).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(names, ["lock"]);
        let found = in_use(lock_data_dirs(&[("c", link)]));
        assert_eq!((found.setting.as_str(), found.holder.unwrap().0), ("c", std::process::id()));
    }

    #[test]
    fn lock_file_names_the_holder_only_from_valid_content() {
        let tmp = tempfile::TempDir::new().unwrap();
        let [s] = dirs(&tmp, ["s"]);
        let lock = || lock_data_dirs(&[("storage.system_dir", s.clone())]);
        let (begun, held) = (now_secs(), lock().unwrap());
        let bare = format!("{} is in use by another LuraDB process (storage.system_dir)", s.display());
        let seconds = |text: &str, pid: u32| -> u64 {
            let rest = text.strip_prefix(&format!("{bare}: process {pid} in its own PID namespace, started "));
            rest.and_then(|rest| rest.strip_suffix(" s ago")).unwrap_or_else(|| panic!("{text}")).parse().unwrap()
        };
        assert!(seconds(&in_use(lock()).to_string(), std::process::id()) <= now_secs() - begun);

        let with = |content: &str| {
            std::fs::write(s.join("lock"), content).unwrap();
            in_use(lock())
        };
        for content in ["pid 7 started 5", "pid 7 started 5\n"] {
            let (before, found) = (now_secs(), with(content));
            assert_eq!(found.holder, Some((7, 5)), "{content:?}");
            assert!((before - 5..=now_secs() - 5).contains(&seconds(&found.to_string(), 7)));
        }
        assert_eq!(seconds(&with(&format!("pid 7 started {}", now_secs() + 1000)).to_string(), 7), 0);
        for content in [
            "garbage",
            "",
            "pid 7 started 5 x",
            " pid 7 started 5",
            "pid 7 started 5\n\n",
            "pid 7 started",
            "pid 7 started ",
            "pid -7 started 5",
            "pid +7 started 5",
            "pid 7 started +5",
        ] {
            let found = with(content);
            assert_eq!((found.holder, found.to_string()), (None, bare.clone()), "{content:?}");
        }
        drop(held);
        lock().unwrap();
        assert_names_this_process(&s, begun);
    }

    #[test]
    fn lock_file_dirs_follow_the_engines_with_data() {
        let tmp = tempfile::TempDir::new().unwrap();
        let (t, ct) = (tmp.path(), std::fs::canonicalize(tmp.path()).unwrap());
        let mut config = LuraConfig::default();
        let text = |names: [&str; 3]| names.map(str::to_string);
        [config.storage.wal_path, config.storage.vlog_path, config.storage.sstable_dir] = text(["kv.wal", "kv.vlog", "kv"]);
        config.storage.system_dir = "sys".to_string();
        config.json.enabled = true;
        [config.json.wal_path, config.json.vlog_path, config.json.sstable_dir] = text(["jlink.wal", "j/json.vlog", "json"]);
        config.rel.enabled = false;
        [config.rel.wal_path, config.rel.vlog_path, config.rel.sstable_dir] = text(["rel.wal", "rel.vlog", "rel"]);
        dirs(&tmp, ["sys", "kv", "json", "j", "kv/shard_0", "kv/shard_x", "kv/shard_007", "j/shard_10", "j/shard_2"]);
        std::fs::write(t.join("kv.wal"), "a log of an earlier version").unwrap();
        std::fs::write(t.join("kv/shard_1"), "").unwrap();
        std::os::unix::fs::symlink("../syswal", t.join("sys/wal")).unwrap();
        std::os::unix::fs::symlink("./json.wal", t.join("jlink.wal")).unwrap();

        create_owned_dirs(&config, t).unwrap();
        for dir in ["json.wal", "syswal", "sys/sstables"] {
            assert!(t.join(dir).is_dir(), "{dir}");
        }
        assert!(t.join("kv.wal").is_file());
        assert!(!t.join("rel.wal").exists());
        for name in ["json.wal", "jlink.wal", "sys", "syswal", "rel.wal"] {
            assert!(!Path::new(name).exists(), "{name} in the working directory");
        }

        let mut expected = vec![
            ("storage.system_dir", "sys"),
            ("storage.system_dir", "syswal"),
            ("storage.system_dir", "sys/sstables"),
            ("storage.vlog_path", ""),
            ("storage.sstable_dir", "kv"),
            ("storage.sstable_dir", "kv/shard_0"),
            ("json.wal_path", "json.wal"),
            ("json.vlog_path", "j"),
            ("json.sstable_dir", "json"),
            ("json.vlog_path", "j/shard_2"),
            ("json.vlog_path", "j/shard_10"),
        ];
        let at = |dirs: &[(&'static str, &str)]| {
            dirs.iter().map(|(setting, dir)| (*setting, ct.join(dir).components().collect())).collect::<Vec<(_, PathBuf)>>()
        };
        assert_eq!(data_dirs(&config, t).unwrap(), at(&expected));
        dirs(&tmp, ["rel", "rel.wal"]);
        expected.extend([("rel.wal_path", "rel.wal"), ("rel.vlog_path", ""), ("rel.sstable_dir", "rel")]);
        assert_eq!(data_dirs(&config, t).unwrap(), at(&expected));

        let err = create_shard_dirs(&config, t, 2).unwrap_err();
        let expected = format!("create the data directory {}: ", t.join("kv/shard_1").display());
        assert!(format!("{err:#}").starts_with(&expected), "{err:#}");
        std::fs::remove_file(t.join("kv/shard_1")).unwrap();
        create_shard_dirs(&config, t, 2).unwrap();
        for root in ["", "kv", "j", "json"] {
            assert_eq!([0, 1, 3].map(|k| shard_dir(&t.join(root), k).is_dir()), [true, true, false], "{root}");
        }
        assert_eq!(std::fs::read_dir(t.join("rel")).unwrap().count(), 0);
    }

    #[test]
    fn lock_file_in_an_unwritable_directory_names_the_setting() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = tempfile::TempDir::new().unwrap();
        let [d] = dirs(&tmp, ["d"]);
        std::fs::set_permissions(&d, Permissions::from_mode(0o500)).unwrap();
        let result = lock_data_dirs(&[("rel.sstable_dir", d.clone())]).map(|_| ());
        std::fs::set_permissions(&d, Permissions::from_mode(0o700)).unwrap();
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.starts_with(&format!("open {}/lock (rel.sstable_dir): ", d.display())), "{err}");
        assert!(err.ends_with(&format!("so its account needs write access to {}", d.display())), "{err}");
    }

    #[test]
    fn lock_file_extend_skips_held_and_frees_its_own() {
        let tmp = tempfile::TempDir::new().unwrap();
        let [s, h, d1, d2, d3] = dirs(&tmp, ["s", "h", "d1", "d2", "d3"]);
        let mut mine = lock_data_dirs(&[("storage.system_dir", s), ("a", d1.clone())]).unwrap();
        let _other = lock_data_dirs(&[("storage.system_dir", h), ("x", d3.clone())]).unwrap();
        let result = mine.extend(&[("a", d1.clone()), ("b", d2.clone()), ("c", d3)]);
        assert_eq!(result.unwrap_err().downcast::<DirInUse>().unwrap().setting, "c");
        let y = lock_data_dirs(&[("y", d2.clone())]).unwrap();
        assert_eq!(in_use(lock_data_dirs(&[("z", d1.clone())])).setting, "z");
        drop(y);
        mine.extend(&[("a", d1.clone()), ("b", d2.clone())]).unwrap();
        assert_eq!(in_use(lock_data_dirs(&[("y", d2)])).setting, "y");
        assert_eq!(std::fs::read_dir(&d1).unwrap().count(), 1);
    }

    /// Fails unless the data format file in `dir` stops the start with
    /// exactly `what` and `remedy`.
    fn assert_format_refused(dir: &Path, what: &str, remedy: &str) {
        let err = check_data_format(dir).expect_err(what);
        let damaged = err.downcast_ref::<DamagedData>().unwrap_or_else(|| panic!("no damage: {err:#}"));
        assert_eq!((&damaged.path, damaged.what.as_str(), damaged.remedy.as_str()), (&dir.join("data_format"), what, remedy));
    }

    #[test]
    fn data_format_file_text_and_checks() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();
        assert_eq!(check_data_format(&dir.join("missing")).unwrap(), None);
        assert_eq!(check_data_format(dir).unwrap(), None);
        mark_data_format(dir).unwrap();
        let file = dir.join("data_format");
        let text = format!("LuraDB data format {DATA_FORMAT}\nset by LuraDB {}\n", env!("CARGO_PKG_VERSION"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1, "no temporary file is left");
        assert_eq!(check_data_format(dir).unwrap(), Some(DATA_FORMAT));

        for newer in [DATA_FORMAT + 1, u32::MAX] {
            std::fs::write(&file, format!("LuraDB data format {newer}\nset by LuraDB 9.9.9\n")).unwrap();
            let what = format!(
                "the data directory has data format {newer}, set by LuraDB 9.9.9; this version reads data format {DATA_FORMAT}"
            );
            assert_format_refused(dir, &what, &NEWER_DATA_FORMAT_REMEDY.replace("<v>", "9.9.9"));
            let err = check_data_format(dir).unwrap_err().to_string();
            assert!(err.contains("; start LuraDB 9.9.9 or a later version; "), "{err}");
            assert!(err.contains("of the LuraDB source repository"), "{err}");
        }

        let numbered = |number: &str| format!("LuraDB data format {number}\nset by LuraDB 9.9.9\n").into_bytes();
        let unreadable = [
            Vec::new(),
            b"garbage".to_vec(),
            vec![b'x'; 64],
            numbered("0"),
            numbered(&format!("+{DATA_FORMAT}")),
            numbered(&format!("0{DATA_FORMAT}")),
            numbered("99999999999999999999"),
            format!("LuraDB data format {DATA_FORMAT}\n").into_bytes(),
            format!("LuraDB data format {DATA_FORMAT}\nset by LuraDB \n").into_bytes(),
            text.trim_end().as_bytes().to_vec(),
            text.replace('\n', "\r\n").into_bytes(),
            format!("{text}more\n").into_bytes(),
            text.replace(&DATA_FORMAT.to_string(), "?").into_bytes().iter().map(|b| if *b == b'?' { 0xFF } else { *b }).collect(),
        ];
        for content in unreadable {
            std::fs::write(&file, &content).unwrap();
            let shown = content[..content.len().min(64)].escape_ascii();
            let what = format!("the data format file cannot be read ({shown})");
            assert_format_refused(dir, &what, DATA_FORMAT_FILE_REMEDY);
        }
        std::fs::write(&file, [b'x'; 65]).unwrap();
        let what = format!("the data format file cannot be read ({})", "x".repeat(64));
        assert_format_refused(dir, &what, DATA_FORMAT_FILE_REMEDY);

        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let err = check_data_format(dir).unwrap_err();
        assert!(!err.is::<DamagedData>(), "{err:#}");
        assert!(format!("{err:#}").starts_with(&format!("read {}: ", file.display())), "{err:#}");
    }

    async fn reopen(engine: Arc<LsmStorageEngine>, dir: &Path) -> Arc<LsmStorageEngine> {
        engine.shutdown().await;
        drop(engine);
        open(dir).await.unwrap()
    }

    /// The system store in `dir`; with `on_hub` a fresh storage hub writes its WAL.
    async fn open_on(dir: &Path, on_hub: bool) -> (Arc<LsmStorageEngine>, Option<TestHub>) {
        if !on_hub {
            return (open(dir).await.unwrap(), None);
        }
        std::fs::create_dir_all(dir).unwrap();
        let hub = TestHub::start(&[(WalTarget::Sys, &dir.join(WAL_FILE))]);
        let sys = open_with_wal(dir, hub.wal(WalTarget::Sys)).await.unwrap();
        (sys, Some(hub))
    }

    #[test]
    fn open_lays_out_the_store_and_keeps_its_data_across_a_restart() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let tmp = tempfile::TempDir::new().unwrap();
                let dir = tmp.path().join("sys");
                let (sys, hub) = open_on(&dir, on_hub).await;
                assert!(dir.join(SSTABLE_DIR).is_dir());
                assert_eq!(dir.join(WAL_FILE).is_dir(), on_hub, "the hub keeps a directory of segments");

                sys.put(b"__sys:auth:user:alice", "clé ✓".as_bytes()).await.unwrap();
                sys.shutdown().await;
                drop(sys);
                drop(hub);
                let (sys, _hub) = open_on(&dir, on_hub).await;
                assert_eq!(sys.get(b"__sys:auth:user:alice").await.unwrap(), Some("clé ✓".as_bytes().to_vec()));
            }
        })
    }

    // Writes of a system store that stopped without a shutdown -- no flush,
    // no truncate -- come back from the WAL the storage hub wrote.
    #[test]
    fn unflushed_writes_come_back_from_the_hub_written_wal() {
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let dir = tmp.path().join("sys");
            let (sys, hub) = open_on(&dir, true).await;
            sys.put("__sys:auth:user:zoé".as_bytes(), b"zoe-record").await.unwrap();
            sys.stop_background_tasks().await;
            drop(sys);
            drop(hub);
            let segment = crate::core::wal::segment_path(&dir.join(WAL_FILE), 1);
            assert!(std::fs::metadata(segment).unwrap().len() > crate::core::wal::WAL_HEADER_LEN, "the write is only in the WAL");

            let (sys, _hub) = open_on(&dir, true).await;
            assert_eq!(sys.get("__sys:auth:user:zoé".as_bytes()).await.unwrap(), Some(b"zoe-record".to_vec()));
            sys.shutdown().await;
        })
    }

    // Auth records written over several flushes are all there after a crash;
    // the start replays only the one after the last flush, so the value log
    // does not take the flushed values a second time.
    #[test]
    fn a_crash_after_flushes_replays_only_the_records_after_them() {
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let dir = tmp.path().join("sys");
            let (sys, hub) = open_on(&dir, true).await;
            let user = |i: usize| format!("{PREFIX_USER}user-{i}").into_bytes();
            let record = |i: usize| format!("record {i} of zoé ✓ ").repeat(80).into_bytes();
            for round in 0..3 {
                for i in round * 10..(round + 1) * 10 {
                    sys.put(&user(i), &record(i)).await.unwrap();
                }
                sys.flush_all_memtables().await.unwrap();
            }
            sys.put(&user(30), b"after the flushes").await.unwrap();
            sys.stop_background_tasks().await;
            let vlog = std::fs::metadata(dir.join(VLOG_FILE)).unwrap().len();
            drop((sys, hub)); // crash

            let (sys, _hub) = open_on(&dir, true).await;
            for i in 0..30 {
                assert_eq!(sys.get(&user(i)).await.unwrap(), Some(record(i)));
            }
            assert_eq!(sys.get(&user(30)).await.unwrap(), Some(b"after the flushes".to_vec()));
            assert_eq!(std::fs::metadata(dir.join(VLOG_FILE)).unwrap().len(), vlog);
            sys.shutdown().await;
        })
    }

    // Auth records written over several segments past the size cap are all
    // there after a crash: the checkpoint raises the system store's flushed
    // LSN itself and drops the segments before the one appended to.
    #[test]
    fn auth_records_survive_dropped_segments_and_a_crash() {
        use crate::control::checkpoint::{Holder, WalCheckpoint};
        use crate::control::{ControlPlane, Owners};
        crate::core::engine_runtime::block_on(async {
            const SEGMENT: u64 = 4 * 1024;
            let tmp = tempfile::TempDir::new().unwrap();
            let dir = tmp.path().join("sys");
            std::fs::create_dir_all(&dir).unwrap();
            let hub = TestHub::with_segment_bytes(&[(WalTarget::Sys, &dir.join(WAL_FILE))], SEGMENT);
            let sys = open_with_wal(&dir, hub.wal(WalTarget::Sys)).await.unwrap();
            let auth = Arc::new(crate::auth::AuthCache::new(Arc::clone(&sys), None));
            let bus = Arc::new(crate::core::events::GlobalEventBus::new(64, 64));
            let owners = Owners { shards: Vec::new(), auth };
            let control =
                ControlPlane::start(owners, Arc::clone(&sys), bus, Default::default(), Default::default()).await.unwrap();
            let checkpoints =
                WalCheckpoint::new(control, vec![(Holder::System, hub.wal(WalTarget::Sys))], 3 * SEGMENT, Default::default());
            let user = |i: usize| format!("{PREFIX_USER}user-{i}").into_bytes();
            let record = |i: usize| format!("record {i} of zoé ✓").repeat(4).into_bytes();
            let log = dir.join(WAL_FILE);
            for i in 0..200 {
                sys.put(&user(i), &record(i)).await.unwrap();
            }
            assert!(crate::core::wal::segments_in(&log).unwrap().len() > 3);
            let flushed = sys.flushed_lsn();
            assert_eq!(checkpoints.run().await, []);
            assert!(sys.flushed_lsn() > flushed, "the checkpoint raised the system store's flushed LSN");
            let left = hub.wal(WalTarget::Sys).segments().await.unwrap();
            assert!(left.total_bytes() < 3 * SEGMENT, "{left:?}");
            assert!(!crate::core::wal::segment_path(&log, 1).exists());
            sys.put(&user(200), b"after the checkpoint").await.unwrap();
            sys.stop_background_tasks().await;
            drop((checkpoints, sys, hub));

            let (sys, _hub) = open_on(&dir, true).await;
            for i in 0..200 {
                assert_eq!(sys.get(&user(i)).await.unwrap(), Some(record(i)));
            }
            assert_eq!(sys.get(&user(200)).await.unwrap(), Some(b"after the checkpoint".to_vec()));
            sys.shutdown().await;
        })
    }

    // Test 6: while the data shards refuse writes, the system store, on a
    // state of its own, writes on: its TTL sweep removes the expired entries.
    #[test]
    fn the_system_ttl_sweep_runs_while_the_shards_refuse_writes() {
        use crate::control::resources::Resources;
        use crate::engines::lsm::ttl_sweeper::TtlSweeper;
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let shards = Resources::default();
            let files = crate::control::testing::kv_shard_files(tmp.path());
            let wal = Arc::new(WriteAheadLog::new(&files.wal).await.unwrap());
            let options = LsmEngineOptions { resources: shards.clone(), ..LsmEngineOptions::default() };
            let kv = crate::server::recovery::open_instance(&files, 0, wal, options).await.unwrap();
            let sys = open(&tmp.path().join("sys")).await.unwrap();
            let code = "__sys:oauth:code:clé".as_bytes();
            sys.put_expired_for_test(code, b"expired").await.unwrap();

            let lsn = sys.last_applied_lsn();

            shards.block_for_test(false, false);
            assert!(kv.put(b"k", b"v").await.is_err(), "the shards refuse writes");
            TtlSweeper::new(Arc::clone(&sys), 500).sweep_tick().await.unwrap();
            assert_eq!(sys.last_applied_lsn(), lsn + 1, "the sweep wrote its tombstone");
            assert_eq!(sys.get(code).await.unwrap(), None);
        })
    }

    #[test]
    fn shard_count_is_recorded_on_first_start_and_survives_a_restart() {
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let sys = open(tmp.path()).await.unwrap();
            assert_eq!(stored_shard_count(&sys).await.unwrap(), None);

            check_shard_count(&sys, 3).await.unwrap();
            let sys = reopen(sys, tmp.path()).await;
            assert_eq!(stored_shard_count(&sys).await.unwrap(), Some(3));
            check_shard_count(&sys, 3).await.unwrap();
        })
    }

    #[test]
    fn a_changed_shard_count_refuses_the_start() {
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let sys = open(tmp.path()).await.unwrap();
            check_shard_count(&sys, 1).await.unwrap();

            let err = check_shard_count(&sys, 2).await.unwrap_err().to_string();
            assert_eq!(err, "shard count changed (stored 1, configured 2) — run `luradb --migrate-shards 2`");
            assert_eq!(stored_shard_count(&sys).await.unwrap(), Some(1), "the stored count stays");
        })
    }

    /// A key-value engine with one user, one permission and one unrelated key.
    async fn kv_with_auth(dir: &Path) -> Arc<LsmStorageEngine> {
        let kv = open(dir).await.unwrap();
        kv.put(b"__sys:auth:user:alice", b"alice-record").await.unwrap();
        kv.put(b"__sys:auth:perm:alice:shop", b"alice-perm").await.unwrap();
        kv.put(b"__sys:domain:shop", b"domain-record").await.unwrap();
        kv
    }

    async fn auth_keys(engine: &LsmStorageEngine) -> Vec<Vec<u8>> {
        let mut keys = engine.scan_keys(b"__sys:auth:").await.unwrap();
        keys.sort();
        keys
    }

    // With the system store's WAL local and on the storage hub.
    #[test]
    fn migration_moves_auth_records_and_leaves_everything_else() {
        crate::core::engine_runtime::block_on(async {
            for on_hub in [false, true] {
                let tmp = tempfile::TempDir::new().unwrap();
                let kv = kv_with_auth(&tmp.path().join("kv")).await;
                let (sys, _hub) = open_on(&tmp.path().join("sys"), on_hub).await;

                migrate_auth(&kv, &sys).await.unwrap();

                assert_eq!(sys.get(b"__sys:auth:user:alice").await.unwrap(), Some(b"alice-record".to_vec()));
                assert_eq!(sys.get(b"__sys:auth:perm:alice:shop").await.unwrap(), Some(b"alice-perm".to_vec()));
                assert_eq!(sys.get(AUTH_MIGRATED_KEY).await.unwrap(), Some(b"1".to_vec()));
                assert!(auth_keys(&kv).await.is_empty(), "the originals are gone");
                assert_eq!(kv.get(b"__sys:domain:shop").await.unwrap(), Some(b"domain-record".to_vec()));
            }
        })
    }

    #[test]
    fn a_migration_without_auth_records_still_sets_the_marker() {
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let kv = open(&tmp.path().join("kv")).await.unwrap();
            let sys = open(&tmp.path().join("sys")).await.unwrap();

            migrate_auth(&kv, &sys).await.unwrap();

            assert_eq!(sys.get(AUTH_MIGRATED_KEY).await.unwrap(), Some(b"1".to_vec()));
            assert!(auth_keys(&sys).await.is_empty());
        })
    }

    #[test]
    fn a_second_migration_changes_nothing() {
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let kv = kv_with_auth(&tmp.path().join("kv")).await;
            let sys = open(&tmp.path().join("sys")).await.unwrap();
            migrate_auth(&kv, &sys).await.unwrap();
            // A record changed after the move must not be touched again.
            sys.put(b"__sys:auth:user:alice", b"rotated").await.unwrap();

            migrate_auth(&kv, &sys).await.unwrap();

            assert_eq!(sys.get(b"__sys:auth:user:alice").await.unwrap(), Some(b"rotated".to_vec()));
            assert_eq!(auth_keys(&sys).await.len(), 2);
            assert!(auth_keys(&kv).await.is_empty());
        })
    }

    #[test]
    fn a_migration_interrupted_before_the_marker_is_repeated() {
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let kv = kv_with_auth(&tmp.path().join("kv")).await;
            let sys = open(&tmp.path().join("sys")).await.unwrap();
            // Crash after the copy: records in both stores, no marker.
            sys.put(b"__sys:auth:user:alice", b"alice-record").await.unwrap();
            sys.put(b"__sys:auth:perm:alice:shop", b"alice-perm").await.unwrap();

            migrate_auth(&kv, &sys).await.unwrap();

            assert_eq!(sys.get(AUTH_MIGRATED_KEY).await.unwrap(), Some(b"1".to_vec()));
            assert_eq!(auth_keys(&sys).await.len(), 2);
            assert!(auth_keys(&kv).await.is_empty());
        })
    }

    #[test]
    fn a_migration_interrupted_after_the_marker_only_drops_the_leftovers() {
        crate::core::engine_runtime::block_on(async {
            let tmp = tempfile::TempDir::new().unwrap();
            let kv = kv_with_auth(&tmp.path().join("kv")).await;
            let sys = open(&tmp.path().join("sys")).await.unwrap();
            // Crash before the deletion: marker set, originals still there,
            // and the moved user record changed since.
            sys.put(b"__sys:auth:user:alice", b"rotated").await.unwrap();
            sys.put(b"__sys:auth:perm:alice:shop", b"alice-perm").await.unwrap();
            sys.put(AUTH_MIGRATED_KEY, b"1").await.unwrap();

            migrate_auth(&kv, &sys).await.unwrap();

            assert_eq!(sys.get(b"__sys:auth:user:alice").await.unwrap(), Some(b"rotated".to_vec()));
            assert_eq!(auth_keys(&sys).await.len(), 2);
            assert!(auth_keys(&kv).await.is_empty());
        })
    }
}
