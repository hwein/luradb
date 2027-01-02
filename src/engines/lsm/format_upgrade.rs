//! The conversion of a store of the previous data format, once, before it
//! opens.
//!
//! The format of the manifest alone tells whether a store is converted. Until
//! the new manifest replaces the old one, every old file stays as it is and
//! the new ones lie beside them under names of their own; a start after an
//! interruption deletes those and begins anew. The new manifest carries
//! [`UpgradeMarks`]; a start that finds them gives the new value logs their
//! names, deletes the old files and takes the marks away, every step
//! repeatable.

use crate::engines::lsm::engine::LsmStorageEngine;
use crate::engines::lsm::key::InternalKey;
use crate::storage::file_manager::{is_temporary, parse_sstable_id, FileManager};
use crate::storage::format::{DataBlockValue, ValuePointer};
use crate::storage::manifest::{Manifest, ManifestManager, SSTableMetadata, UpgradeMarks};
use crate::storage::sstable::{SSTableBuilder, SSTableSummary};
use crate::storage::vlog::{
    self, discover_generations, generation_path, parse_generation, read_failure, refuse_damaged_store, VLogError,
    MISSING_VALUE_LOG,
};
use crate::storage::{legacy, or_current, sync_dirs, DamagedData};
use anyhow::{Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Bytes a value log is copied in at a time.
const COPY_BUFFER_LEN: usize = 1 << 20;

/// The way out of a value log generation too high to renumber.
const HIGH_GENERATION_REMEDY: &str = "remove the file if it does not belong to this store; otherwise restore a backup \
    taken before the update, with users and keys (include_auth), into an empty data directory";

/// What a conversion did.
#[derive(Debug, PartialEq, Eq)]
pub struct UpgradeReport {
    /// The SSTables of the converted store.
    pub tables: usize,
}

/// The files of the store with its value log at `vlog_path` and its SSTables
/// in `sstable_dir`, which is refused if it is damaged and converted if it
/// has the previous format. Call it before anything opens the value log.
pub(crate) async fn prepare_store(
    vlog_path: &Path,
    sstable_dir: &Path,
) -> Result<(Arc<FileManager>, Arc<ManifestManager>)> {
    let manifest = ManifestManager::new(sstable_dir);
    convert_store(vlog_path, &manifest).await?;
    // Only now: it hands out the ids above those of the SSTables it finds.
    let files = FileManager::new(sstable_dir).await?;
    Ok((Arc::new(files), Arc::new(manifest)))
}

/// Converts the store of `manifest` with its value log at `vlog_path` if it
/// has the previous format, or finishes a conversion; `None` if there was
/// nothing to do. Fails with [`DamagedData`] over a manifest of neither format
/// and a store that lacks its manifest or a value log: before it changes
/// anything, but for a later value log of a store of the previous format,
/// whose loss shows only once the copies have begun. So it does over a value
/// log too high to renumber, before the first copy.
pub async fn convert_store(vlog_path: &Path, manifest: &ManifestManager) -> Result<Option<UpgradeReport>> {
    let dir = manifest.dir();
    let bytes = manifest.read().await?;
    let current = bytes.as_ref().filter(|bytes| !legacy::is_manifest(bytes));
    let current = current.map(|bytes| manifest.decode(bytes)).transpose()?;
    if let Some(current) = &current {
        refuse_lost_generation(vlog_path, current)?;
    }
    refuse_damaged_store(vlog_path, manifest)?;
    let Some(bytes) = bytes else {
        set_aside_unopenable(vlog_path, dir).await?;
        return Ok(None);
    };
    let converted = match current {
        Some(current) => current,
        None => write_converted(vlog_path, manifest, &bytes).await?,
    };
    let Some(marks) = converted.upgrade else { return Ok(None) };
    let tables = converted.total_sstables();
    finish(vlog_path, manifest, converted, marks).await?;
    tracing::info!("converted the store in {}: {tables} SSTables", dir.display());
    Ok(Some(UpgradeReport { tables }))
}

/// Fails with [`DamagedData`] if the file of a generation `manifest` lists is
/// gone. Until a conversion is finished, it may have the name of a copy.
fn refuse_lost_generation(vlog_path: &Path, manifest: &Manifest) -> Result<()> {
    let is_there = |path: &Path| path.try_exists().with_context(|| format!("cannot open the value log {}", path.display()));
    for &id in &manifest.generations {
        let path = generation_path(vlog_path, id);
        if !is_there(&path)? && !(manifest.upgrade.is_some() && is_there(&copy_path(vlog_path, id))?) {
            return Err(DamagedData::store_file(&path, MISSING_VALUE_LOG).into());
        }
    }
    Ok(())
}

/// Renames each value log next to `vlog_path` that would not open as its
/// generation, in a store without a manifest in `sstable_dir`. Never deletes
/// one: the SSTables that name its values may only be away.
async fn set_aside_unopenable(vlog_path: &Path, sstable_dir: &Path) -> Result<()> {
    let mut aside = Vec::new();
    for (id, path) in generations(vlog_path)? {
        if vlog::opens_as(&path, id).with_context(|| format!("cannot open the value log {}", path.display()))? {
            continue;
        }
        let name = free_name(&suffixed(vlog_path, &format!("unreferenced.{id}")))?;
        std::fs::rename(&path, &name).with_context(|| format!("cannot rename {} to {}", path.display(), name.display()))?;
        aside.push(name.display().to_string());
    }
    if aside.is_empty() {
        return Ok(());
    }
    sync_dirs(&[vlog_path.parent().unwrap_or(Path::new(""))]).await?;
    tracing::warn!(
        "set aside {} value log files that no SSTable in {} points to, as {}",
        aside.len(),
        sstable_dir.display(),
        aside.join(", ")
    );
    Ok(())
}

/// `<path>`, or if a file has that name, `<path>.<n>` with the first free
/// number.
fn free_name(path: &Path) -> Result<PathBuf> {
    let mut name = path.to_path_buf();
    for n in 1.. {
        if name.try_exists().with_context(|| format!("cannot look for {}", name.display()))? {
            name = suffixed(path, &n.to_string());
        } else {
            break;
        }
    }
    Ok(name)
}

/// `<path>.<suffix>`.
fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{suffix}"));
    PathBuf::from(name)
}

/// The files and bytes of a store of the previous format, and the bytes an
/// interrupted conversion left beside it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct StoreSize {
    pub tables: u64,
    pub generations: u64,
    pub sstables: u64,
    pub value_logs: u64,
    pub left_sstables: u64,
    pub left_value_logs: u64,
}

/// The size of the store with its value log at `vlog_path` and its SSTables
/// in `sstable_dir`, if a start has to convert it.
pub(crate) fn size_to_convert(vlog_path: &Path, sstable_dir: &Path) -> Option<StoreSize> {
    let bytes = std::fs::read(sstable_dir.join("MANIFEST")).ok().filter(|bytes| legacy::is_manifest(bytes))?;
    let listed = listed_tables(&serde_json::from_slice(&bytes).ok()?);
    let size = |path: PathBuf| std::fs::metadata(path).map_or(0, |file| file.len());
    let generations = generations(vlog_path).ok()?;
    Some(StoreSize {
        tables: listed.len() as u64,
        generations: generations.len() as u64,
        sstables: listed.iter().map(|id| size(FileManager::path_in(sstable_dir, *id))).sum(),
        value_logs: generations.into_iter().map(|(_, path)| size(path)).sum(),
        left_sstables: left_tables(sstable_dir, &listed).ok()?.into_iter().map(size).sum(),
        left_value_logs: copies(vlog_path).ok()?.into_iter().map(|(_, path)| size(path)).sum(),
    })
}

fn listed_tables(old: &legacy::Manifest) -> HashSet<u64> {
    old.levels.iter().flatten().map(|table| table.file_id).collect()
}

/// The value log files next to `vlog_path`, by generation.
fn generations(vlog_path: &Path) -> Result<Vec<(u32, PathBuf)>> {
    let named = discover_generations(vlog_path)?.into_iter().map(|id| (id, generation_path(vlog_path, id)));
    Ok(named.filter(|(_, path)| path.exists()).collect())
}

/// The name of generation `id` until the new manifest is in place.
fn copy_path(vlog_path: &Path, id: u32) -> PathBuf {
    suffixed(vlog_path, &format!("upgrade.{id}"))
}

/// The value log files a conversion has written next to `vlog_path`, by
/// generation.
fn copies(vlog_path: &Path) -> Result<Vec<(u32, PathBuf)>> {
    let Some(name) = vlog_path.file_name().and_then(|name| name.to_str()) else { return Ok(Vec::new()) };
    let prefix = format!("{name}.upgrade.");
    let dir = vlog_path.parent().unwrap_or(Path::new(""));
    let ids = file_names(dir)?.into_iter().filter_map(|name| parse_generation(name.strip_prefix(&prefix)?));
    Ok(ids.map(|id| (id, copy_path(vlog_path, id))).collect())
}

/// The SSTables in `dir` that are not `listed`, and the temporary files.
fn left_tables(dir: &Path, listed: &HashSet<u64>) -> Result<Vec<PathBuf>> {
    let left = |name: &String| is_temporary(name) || parse_sstable_id(name).is_some_and(|id| !listed.contains(&id));
    Ok(file_names(dir)?.into_iter().filter(left).map(|name| dir.join(name)).collect())
}

/// The names of the files in `dir`.
fn file_names(dir: &Path) -> Result<Vec<String>> {
    let dir = or_current(dir);
    let unlistable = || format!("cannot list the directory {}", dir.display());
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(unlistable)? {
        names.extend(entry.with_context(unlistable)?.file_name().into_string());
    }
    names.sort();
    Ok(names)
}

fn remove(path: &Path) -> Result<()> {
    std::fs::remove_file(path).with_context(|| format!("cannot delete {}", path.display()))?;
    #[cfg(test)]
    crate::storage::test_trace::record(path, "delete");
    Ok(())
}

/// Writes the store of the previous manifest `bytes` in the current format
/// beside its files, then replaces the manifest; the new one.
async fn write_converted(vlog_path: &Path, manifest: &ManifestManager, bytes: &[u8]) -> Result<Manifest> {
    let dir = manifest.dir();
    let old: legacy::Manifest = serde_json::from_slice(bytes).map_err(|e| manifest.damage(e))?;
    manifest.check_flushed_lsn(old.flushed_lsn)?;
    let left = left_tables(dir, &listed_tables(&old))?.into_iter().chain(copies(vlog_path)?.into_iter().map(|(_, path)| path));
    for path in left {
        remove(&path)?;
    }
    let tables = oldest_first(&old);
    let count = tables.len();
    tracing::info!("converting the store in {} to the current data format: {count} SSTables", dir.display());

    let old_generations = generations(vlog_path)?;
    let shift = old_generations.iter().map(|(id, _)| *id).max().unwrap_or(0);
    if shift.checked_add(shift).is_none() {
        return Err(DamagedData {
            path: generation_path(vlog_path, shift),
            what: format!(
                "value log generation {shift} is too high to renumber for the conversion to the current data format"
            ),
            remedy: HIGH_GENERATION_REMEDY.to_string(),
        }
        .into());
    }
    let mut logs = HashMap::new();
    for (id, path) in old_generations {
        let new_id = id + shift;
        let copy = copy_path(vlog_path, new_id);
        let log = tokio::task::spawn_blocking(move || copy_generation(path, &copy, new_id)).await??;
        logs.insert(id, log);
        step(dir)?;
    }
    let logs = Arc::new(logs);

    let files = FileManager::new(dir).await?;
    let ids = tables.iter().map(|_| files.allocate_file_id()).collect::<Result<Vec<u64>>>()?;
    let first_sstable = match ids.first() {
        Some(&id) => id,
        None => files.allocate_file_id()?,
    };
    let marks = UpgradeMarks { first_generation: shift + 1, first_sstable };
    let mut converted = Vec::with_capacity(count);
    let mut named = BTreeSet::new();
    for (i, (table, file_id)) in tables.into_iter().zip(ids).enumerate() {
        let path = files.file_path(table.file_id);
        let failed = |e| LsmStorageEngine::sstable_open_error(table.file_id, &path, e);
        let raw = files.read_sstable(table.file_id).await.map_err(failed)?;
        let entries = legacy::table_entries(raw).map_err(failed)?;
        let (logs, base) = (Arc::clone(&logs), vlog_path.to_path_buf());
        let entries = tokio::task::spawn_blocking(move || convert_entries(entries, &logs, &base)).await??;
        named.extend(entries.iter().filter_map(|(_, value)| match value {
            DataBlockValue::Pointer(pointer) => pointer.generation(),
            DataBlockValue::Inline { .. } => None,
        }));
        let summary = write_table(&files, file_id, entries)
            .await
            .with_context(|| format!("cannot write SSTable file {}", files.file_path(file_id).display()))?;
        converted.push(SSTableMetadata {
            file_id,
            level: 0,
            smallest_key: summary.smallest_key,
            largest_key: summary.largest_key,
            file_size: summary.file_size,
            max_timestamp: table.max_timestamp,
        });
        tracing::info!("converted SSTable {} of {count} in {}", i + 1, dir.display());
        step(dir)?;
    }

    // The manifest must name only files whose names are on disk.
    sync_dirs(&[vlog_path.parent().unwrap_or(Path::new("")), dir]).await?;
    let new = Manifest {
        levels: vec![converted],
        version: old.version,
        flushed_lsn: old.flushed_lsn,
        upgrade: Some(marks),
        generations: named,
    };
    replace_manifest(manifest, &new).await?;
    Ok(new)
}

async fn replace_manifest(manifest: &ManifestManager, new: &Manifest) -> Result<()> {
    manifest.replace(new).await.with_context(|| format!("cannot write the manifest {}", manifest.path().display()))?;
    step(manifest.dir())
}

/// The tables of `old`, oldest first, as level 0 lists them: the deepest
/// level first. Of two tables of a level below 0 that share a user key, the
/// one with the smaller keys holds its newer versions.
fn oldest_first(old: &legacy::Manifest) -> Vec<&legacy::SSTableMetadata> {
    let Some((level0, deeper)) = old.levels.split_first() else { return Vec::new() };
    let mut tables = Vec::new();
    for level in deeper.iter().rev() {
        let mut level: Vec<_> = level.iter().collect();
        level.sort_by(|a, b| b.smallest_key.cmp(&a.smallest_key));
        tables.extend(level);
    }
    tables.extend(level0);
    tables
}

/// A value log of the previous format, open for reading.
struct OldLog {
    path: PathBuf,
    file: File,
    len: u64,
    /// The generation its copy is.
    new_id: u32,
}

/// Copies the value log `path` behind the header of generation `new_id` into
/// the new file `copy`.
fn copy_generation(path: PathBuf, copy: &Path, new_id: u32) -> Result<OldLog> {
    let unreadable = |e: std::io::Error| match e.raw_os_error() {
        Some(libc::EIO) => DamagedData::store_file(&path, format!("the value log cannot be read ({e})")).into(),
        _ => anyhow::Error::new(e).context(format!("cannot read the value log {}", path.display())),
    };
    let unwritable = || format!("cannot write the value log {}", copy.display());
    let mut file = File::open(&path).map_err(unreadable)?;
    let mut target = File::create(copy).with_context(unwritable)?;
    target.write_all(&vlog::header(new_id)).with_context(unwritable)?;
    #[cfg(test)]
    crate::storage::test_fault::check_read(&path).map_err(unreadable)?;
    let mut buffer = vec![0; COPY_BUFFER_LEN];
    let mut len = 0;
    while let read @ 1.. = file.read(&mut buffer).map_err(unreadable)? {
        target.write_all(&buffer[..read]).with_context(unwritable)?;
        len += read as u64;
    }
    target.sync_all().with_context(unwritable)?;
    #[cfg(test)]
    crate::storage::test_trace::record(copy, "sync");
    Ok(OldLog { path, file, len, new_id })
}

type Entry = (Vec<u8>, DataBlockValue);

/// `entries` in the current format and key order; `logs` are the value logs
/// by their old generation, `vlog_path` is the path of the first one.
fn convert_entries(entries: Vec<legacy::Entry>, logs: &HashMap<u32, OldLog>, vlog_path: &Path) -> Result<Vec<Entry>> {
    let mut converted = Vec::with_capacity(entries.len());
    for legacy::Entry { user_key, timestamp, value } in entries {
        let value = match value {
            legacy::DataBlockValue::Inline { data, expire_at } => DataBlockValue::Inline { data, expire_at },
            legacy::DataBlockValue::Pointer(pointer) => {
                DataBlockValue::Pointer(convert_pointer(pointer, logs, vlog_path)?)
            }
        };
        converted.push((InternalKey::new(user_key, timestamp).encode(), value));
    }
    converted.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(converted)
}

/// `pointer` into the copy of its value log, with the checksum of its value;
/// one to no bytes as it is.
fn convert_pointer(
    pointer: legacy::ValuePointer,
    logs: &HashMap<u32, OldLog>,
    vlog_path: &Path,
) -> Result<ValuePointer> {
    let legacy::ValuePointer { file_id, value_offset, value_len, expire_at } = pointer;
    if file_id == 0 || value_len == 0 {
        return Ok(ValuePointer { value_offset, expire_at, file_id, value_len, checksum: 0 });
    }
    let Some(log) = logs.get(&file_id) else {
        let what = "the value log is missing, but an SSTable names a value in it";
        return Err(DamagedData::store_file(&generation_path(vlog_path, file_id), what).into());
    };
    let value = log.read(value_offset, value_len as usize)?;
    Ok(ValuePointer {
        value_offset: value_offset + vlog::HEADER_LEN as u64,
        expire_at,
        file_id: log.new_id,
        value_len,
        checksum: crc32fast::hash(&value),
    })
}

impl OldLog {
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let read = || {
            #[cfg(test)]
            crate::storage::test_fault::check_read(&self.path)?;
            // Before the buffer: a damaged length may be any.
            if offset.checked_add(len as u64).is_none_or(|end| end > self.len) {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let mut value = vec![0; len];
            self.file.read_exact_at(&mut value, offset)?;
            Ok(value)
        };
        read().map_err(|e| read_failure(&self.path, offset, len, VLogError::Io(e)))
    }
}

async fn write_table(files: &FileManager, file_id: u64, entries: Vec<Entry>) -> Result<SSTableSummary> {
    let mut builder = SSTableBuilder::new(entries.len());
    let mut writer = files.begin_sstable(file_id).await?;
    for (key, value) in entries {
        match value {
            DataBlockValue::Pointer(pointer) => builder.add(key, pointer),
            DataBlockValue::Inline { data, expire_at } => builder.add_inline(key, data, expire_at),
        }
        writer.write(&builder.take_encoded()?).await?;
    }
    let (tail, summary) = builder.finish_with_summary()?;
    writer.write(&tail).await?;
    writer.finish().await?;
    Ok(summary)
}

/// Brings the store of `converted` from the replaced manifest to its end.
async fn finish(
    vlog_path: &Path,
    manifest: &ManifestManager,
    mut converted: Manifest,
    marks: UpgradeMarks,
) -> Result<()> {
    let dir = manifest.dir();
    let vlog_dir = vlog_path.parent().unwrap_or(Path::new(""));
    // The old files may go once the manifest without them is durable, which
    // the start that replaced it may not have reached.
    sync_dirs(&[dir]).await?;
    for (id, path) in copies(vlog_path)? {
        let name = generation_path(vlog_path, id);
        std::fs::rename(&path, &name).with_context(|| format!("cannot rename {} to {}", path.display(), name.display()))?;
        #[cfg(test)]
        crate::storage::test_trace::record(&name, "rename to");
        step(dir)?;
    }
    // A value log must be there by its name before the old ones go.
    sync_dirs(&[vlog_dir]).await?;

    // Every new table, and so every one the manifest names, has a higher id.
    let old_generations = generations(vlog_path)?.into_iter().filter(|(id, _)| *id < marks.first_generation);
    let old_tables =
        file_names(dir)?.into_iter().filter(|name| parse_sstable_id(name).is_some_and(|id| id < marks.first_sstable));
    for path in old_generations.map(|(_, path)| path).chain(old_tables.map(|name| dir.join(name))) {
        remove(&path)?;
        step(dir)?;
    }
    sync_dirs(&[vlog_dir, dir]).await?;

    converted.upgrade = None;
    replace_manifest(manifest, &converted).await
}

/// A durable step of the conversion of the store in `dir` is done.
#[cfg(not(test))]
fn step(_dir: &Path) -> Result<()> {
    Ok(())
}

/// The stores in `tests/fixtures/lsm-v0`, written by the last commit before the
/// data format changed (ebe0338):
///
/// - `store`: level 1 with `a` = `old-alpha`, `ab` = `ab-value`, `big` = 4096
///   times `b` in the value log, `gone` = `x`, `k` = `plain`, `k\xFE\x01` =
///   `fe` and `k\xFF` = `ff`; level 0 with `a` = `alpha`, `gone` deleted,
///   `nulled` NULL and `ttl` = `later`, which expires in 2100.
/// - `store-gc`: the same, then `big2` = 4096 times `c`, `big` deleted, a
///   flush, a value log cleanup that left generation 2 alone, and `big3` =
///   4096 times `d`.
/// - `data-dir`: a data directory of one shard with the key-value, JSON and
///   relational engines: the keys `k` = `clé` and `big` = 400 times `clé`, the
///   document `doc-1` and the table `t` with three rows.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::engines::lsm::engine::tests::{damage, engine_split, flip_bit, flush_new_table, gc_always, vlog_value};
    use crate::engines::lsm::key::Timestamp;
    use crate::engines::lsm::reader::GetResult;
    use crate::engines::StorageEngine;
    use crate::core::engine_runtime::block_on;
    use crate::storage::sstable::SSTableReader;
    use crate::storage::test_log::LogLines;
    use crate::storage::{test_fault, test_trace};
    use std::ops::ControlFlow;
    use tempfile::TempDir;

    /// A copy of the fixture `name`.
    pub(crate) fn fixture(name: &str) -> TempDir {
        let dir = TempDir::new().unwrap();
        copy_tree(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lsm-v0").join(name), dir.path());
        dir
    }

    pub(crate) fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    fn vlog_path(dir: &TempDir) -> PathBuf {
        dir.path().join("vlog").join("vlog.log")
    }

    fn manifest_path(dir: &TempDir) -> PathBuf {
        dir.path().join("sst").join("MANIFEST")
    }

    fn old_manifest(dir: &TempDir) -> legacy::Manifest {
        serde_json::from_slice(&std::fs::read(manifest_path(dir)).unwrap()).unwrap()
    }

    async fn convert(dir: &TempDir) -> Result<Option<UpgradeReport>> {
        convert_store(&vlog_path(dir), &ManifestManager::new(dir.path().join("sst"))).await
    }

    async fn loaded(dir: &TempDir) -> Manifest {
        ManifestManager::new(dir.path().join("sst")).load().await.unwrap().unwrap()
    }

    /// Fails unless the directories of `dir` hold what `manifest` names and
    /// `logs`, by generation with their bytes behind the header, and nothing
    /// else.
    fn assert_files(dir: &TempDir, manifest: &Manifest, logs: &[(u32, &[u8])]) {
        assert_eq!(manifest.upgrade, None);
        let mut tables: Vec<String> =
            manifest.levels.iter().flatten().map(|table| format!("sstable_{:06}.sst", table.file_id)).collect();
        tables.push("MANIFEST".to_string());
        tables.sort();
        assert_eq!(file_names(&dir.path().join("sst")).unwrap(), tables);

        let names: Vec<String> = logs
            .iter()
            .map(|(id, _)| generation_path(Path::new("vlog.log"), *id).to_str().unwrap().to_string())
            .collect();
        assert_eq!(file_names(&dir.path().join("vlog")).unwrap(), names);
        for (id, values) in logs {
            let file = std::fs::read(generation_path(&vlog_path(dir), *id)).unwrap();
            assert!(file == [&vlog::header(*id)[..], values].concat(), "generation {id}");
        }
    }

    async fn assert_reads(engine: &LsmStorageEngine, expected: &[(&[u8], Option<&[u8]>)]) {
        for (key, value) in expected {
            assert_eq!(engine.get(key).await.unwrap().as_deref(), *value, "{}", key.escape_ascii());
        }
    }

    /// What is left of the first steps of the fixtures, but for `big`.
    async fn assert_shared_values(engine: &LsmStorageEngine) {
        let values: [(&[u8], Option<&[u8]>); 7] = [
            (b"a", Some(b"alpha")),
            (b"ab", Some(b"ab-value")),
            (b"gone", None),
            (b"k", Some(b"plain")),
            (b"k\xFE\x01", Some(b"fe")),
            (b"k\xFF", Some(b"ff")),
            (b"ttl", Some(b"later")),
        ];
        assert_reads(engine, &values).await;
        let (ttl, expire_at) = engine.get_latest_with_expiry(b"ttl").await.unwrap();
        assert_eq!((ttl, expire_at), (GetResult::Present(b"later".to_vec()), 4_102_444_800));
        assert_eq!(engine.get_latest_with_expiry(b"nulled").await.unwrap().0, GetResult::Null);
    }

    #[test]
    fn format_upgrade_converts_a_store_of_the_previous_format() {
        block_on(async {
            let dir = fixture("store");
            let old = old_manifest(&dir);
            let values = std::fs::read(vlog_path(&dir)).unwrap();
            let log = LogLines::capture();
            assert_eq!(convert(&dir).await.unwrap(), Some(UpgradeReport { tables: 2 }));

            let sst = dir.path().join("sst");
            let lines = log.with(&format!("in {}", sst.display()));
            let expected = [
                format!("converting the store in {} to the current data format: 2 SSTables", sst.display()),
                format!("converted SSTable 1 of 2 in {}", sst.display()),
                format!("converted SSTable 2 of 2 in {}", sst.display()),
                format!("converted the store in {}: 2 SSTables", sst.display()),
            ];
            assert_eq!(lines.len(), expected.len(), "{lines:?}");
            assert!(lines.iter().zip(&expected).all(|(line, text)| line.starts_with("INFO") && line.ends_with(text)), "{lines:?}");

            assert!(std::fs::read(manifest_path(&dir)).unwrap().starts_with(b"LURAMAN\x01"));
            let manifest = loaded(&dir).await;
            assert_eq!((manifest.version, manifest.flushed_lsn), (old.version, old.flushed_lsn));
            assert_eq!(manifest.levels.len(), 1);
            let tables: Vec<(u64, u64)> = manifest.levels[0].iter().map(|table| (table.file_id, table.max_timestamp)).collect();
            assert_eq!(tables, [(3, old.levels[1][0].max_timestamp), (4, old.levels[0][0].max_timestamp)]);
            for table in &manifest.levels[0] {
                let file = FileManager::path_in(&sst, table.file_id);
                assert_eq!(table.file_size, std::fs::metadata(&file).unwrap().len());
                let reader = SSTableReader::open(std::fs::read(&file).unwrap()).unwrap();
                let (smallest, largest, _) = LsmStorageEngine::sstable_key_range(&reader).unwrap();
                assert_eq!((&table.smallest_key, &table.largest_key), (&smallest, &largest));
            }
            assert_files(&dir, &manifest, &[(2, &values)]);
            assert_eq!(convert(&dir).await.unwrap(), None);

            let engine = engine_split(dir.path()).await.unwrap();
            assert_files(&dir, &loaded(&dir).await, &[(1, b""), (2, &values)]);
            assert_eq!(engine.version().active_vlog.id(), 2);
            assert_shared_values(&engine).await;
            assert_reads(&engine, &[(b"big", Some(&vlog_value(b'b')))]).await;
            assert_eq!(engine.scan_keys(b"a").await.unwrap(), [&b"a"[..], b"ab"]);
            assert_eq!(engine.scan_keys(b"k").await.unwrap(), [&b"k"[..], b"k\xFE\x01", b"k\xFF"]);

            // A second source between the converted keys.
            engine.put(b"k\xFE", b"fe-new").await.unwrap();
            engine.put(b"k\xFF\x00", b"ff-new").await.unwrap();
            let order: [&[u8]; 5] = [b"k\xFE\x01", b"k\xFE", b"k", b"k\xFF\x00", b"k\xFF"];
            let snapshot = engine.snapshot().await;
            let reader = engine.build_reader();
            let exported: Vec<Vec<u8>> = reader.export_raw(snapshot.snapshot()).unwrap().map(|entry| entry.unwrap().key).collect();
            assert_eq!(exported.into_iter().filter(|key| key.starts_with(b"k")).collect::<Vec<_>>(), order);
            let mut scanned = Vec::new();
            reader
                .scan_with_metadata(b"k", snapshot.snapshot(), |key, _| {
                    scanned.push(key.to_vec());
                    ControlFlow::Continue(())
                })
                .unwrap();
            assert_eq!(scanned, order);
        })
    }

    // The tables a converted store gets next do not take the place of the
    // converted ones, and both are there after a restart.
    #[test]
    fn format_upgrade_a_converted_store_goes_on() {
        block_on(async {
            let dir = fixture("store");
            let engine = Arc::new(engine_split(dir.path()).await.unwrap());
            engine.put(b"new", &vlog_value(b'n')).await.unwrap();
            assert_eq!(flush_new_table(&engine).await, 5);
            drop(engine);
            let engine = Arc::new(engine_split(dir.path()).await.unwrap());
            assert_shared_values(&engine).await;
            engine.compact_level(0).await.unwrap();
            assert!(engine.build_janitor(gc_always()).run_gc().await.unwrap().ran);
            assert_shared_values(&engine).await;
            let values = [vlog_value(b'b'), vlog_value(b'n')];
            assert_reads(&engine, &[(b"big", Some(&values[0])), (b"new", Some(&values[1]))]).await;
        })
    }

    // The names and the bytes of the new files are durable before the
    // manifest names them, the manifest and the new names before an old file
    // goes, and that before the mark goes.
    #[test]
    fn format_upgrade_syncs_before_each_step_that_builds_on_it() {
        block_on(async {
            let dir = fixture("store");
            test_trace::watch(dir.path());
            convert(&dir).await.unwrap();
            assert_eq!(
                test_trace::steps(dir.path()),
                [
                    "sync vlog/vlog.log.upgrade.2",
                    "sync sst/sstable_000003.sst.tmp",
                    "sync sst/sstable_000004.sst.tmp",
                    "sync vlog",
                    "sync sst",
                    "save sst/MANIFEST",
                    "sync sst",
                    "rename to vlog/vlog.log.2",
                    "sync vlog",
                    "delete vlog/vlog.log",
                    "delete sst/sstable_000001.sst",
                    "delete sst/sstable_000002.sst",
                    "sync vlog",
                    "sync sst",
                    "save sst/MANIFEST",
                ]
            );
        })
    }

    #[test]
    fn format_upgrade_an_aborted_conversion_keeps_the_old_store_and_runs_again() {
        block_on(async {
            let dir = fixture("store");
            let manifest = std::fs::read(manifest_path(&dir)).unwrap();
            let temporary = dir.path().join("sst").join("MANIFEST.tmp");
            test_fault::fail_writes_of(&temporary);
            let opened = engine_split(dir.path()).await;
            test_fault::allow_writes_of(&temporary);
            let err = opened.map(drop).unwrap_err();
            assert!(!err.is::<DamagedData>(), "{err:#}");
            assert!(format!("{err:#}").contains(&manifest_path(&dir).display().to_string()), "{err:#}");
            assert_eq!(std::fs::read(manifest_path(&dir)).unwrap(), manifest);
            for id in [1, 2] {
                assert!(FileManager::path_in(&dir.path().join("sst"), id).exists());
            }

            let values = std::fs::read(vlog_path(&dir)).unwrap();
            let engine = engine_split(dir.path()).await.unwrap();
            assert_shared_values(&engine).await;
            assert_files(&dir, &loaded(&dir).await, &[(1, b""), (2, &values)]);
        })
    }

    // Each kind of damage that shows without a checksum stops the
    // conversion over its file and leaves the store as it was.
    #[test]
    fn format_upgrade_a_value_beyond_the_value_log_stops_the_conversion() {
        block_on(async {
            let dir = fixture("store");
            let manifest = std::fs::read(manifest_path(&dir)).unwrap();
            std::fs::OpenOptions::new().write(true).open(vlog_path(&dir)).unwrap().set_len(0).unwrap();
            let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
            assert_eq!(path, vlog_path(&dir));
            assert!(text.contains("a value of 4096 bytes at offset 0 lies beyond the end of the value log"), "{text}");
            assert_eq!(std::fs::read(manifest_path(&dir)).unwrap(), manifest);

            let dir = fixture("store-gc");
            let second = generation_path(&vlog_path(&dir), 2);
            std::fs::rename(&second, generation_path(&vlog_path(&dir), 5)).unwrap();
            let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
            assert_eq!(path, second);
            assert!(text.contains("the value log is missing, but an SSTable names a value in it"), "{text}");
        })
    }

    #[test]
    fn format_upgrade_an_unreadable_table_stops_the_conversion() {
        block_on(async {
            let dir = fixture("store");
            let manifest = std::fs::read(manifest_path(&dir)).unwrap();
            let table = dir.path().join("sst").join("sstable_000001.sst");
            let intact = std::fs::read(&table).unwrap();
            let mut garbled = intact.clone();
            garbled[..64].fill(0xFF);
            std::fs::write(&table, garbled).unwrap();
            let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
            assert_eq!(path, table);
            assert!(text.contains("SSTable 1 cannot be read ("), "{text}");

            std::fs::write(&table, intact).unwrap();
            test_fault::fail_next_reads(&table, libc::EIO, 1);
            let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
            assert_eq!(path, table);
            assert!(text.contains("SSTable 1 cannot be read (Input/output error"), "{text}");

            std::fs::remove_file(&table).unwrap();
            let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
            assert_eq!(path, table);
            assert!(text.contains("SSTable 1 is listed in the manifest but missing"), "{text}");
            assert_eq!(std::fs::read(manifest_path(&dir)).unwrap(), manifest);
        })
    }

    #[test]
    fn format_upgrade_an_unusable_manifest_stops_the_conversion() {
        block_on(async {
            let dir = fixture("store");
            let json = String::from_utf8(std::fs::read(manifest_path(&dir)).unwrap()).unwrap();
            let flushed = json.replace("\"flushed_lsn\": 11", "\"flushed_lsn\": 9223372036854775808");
            assert_ne!(flushed, json);
            for (manifest, what) in [
                (&json[..json.len() - 9], "the manifest cannot be read (EOF while parsing"),
                (flushed.as_str(), "the manifest holds the flushed LSN 9223372036854775808"),
            ] {
                std::fs::write(manifest_path(&dir), manifest).unwrap();
                let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
                assert_eq!(path, manifest_path(&dir));
                assert!(text.contains(what), "{text}");
                assert_eq!(std::fs::read(manifest_path(&dir)).unwrap(), manifest.as_bytes());
            }
        })
    }

    // A manifest of neither format is what is damaged, not the value log of
    // the previous format beside it.
    #[test]
    fn format_upgrade_a_manifest_of_no_format_stops_before_the_value_log_opens() {
        block_on(async {
            for manifest in [b"not json".to_vec(), vec![0; 512]] {
                let dir = fixture("store");
                let values = std::fs::read(vlog_path(&dir)).unwrap();
                std::fs::write(manifest_path(&dir), &manifest).unwrap();
                let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
                assert_eq!(path, manifest_path(&dir));
                assert!(text.contains("the manifest cannot be read (unknown format)"), "{text}");
                assert!(std::fs::read(vlog_path(&dir)).unwrap() == values);
            }
        })
    }

    // A value log the device cannot read is damage, one the operating system
    // refuses otherwise an error with its path; so is a value.
    #[test]
    fn format_upgrade_an_unreadable_value_log_stops_the_conversion() {
        block_on(async {
            let dir = fixture("store");
            test_fault::fail_next_reads(&vlog_path(&dir), libc::EIO, 1);
            let (path, text) = damage(convert(&dir).await.unwrap_err());
            assert_eq!(path, vlog_path(&dir));
            assert!(text.contains("the value log cannot be read (Input/output error"), "{text}");
            test_fault::fail_next_reads(&vlog_path(&dir), libc::ENOMEM, 1);
            let err = convert(&dir).await.unwrap_err();
            assert!(!err.is::<DamagedData>(), "{err:#}");
            assert!(format!("{err:#}").contains(&vlog_path(&dir).display().to_string()), "{err:#}");

            let log = copy_generation(vlog_path(&dir), &dir.path().join("copy"), 2).unwrap();
            assert_eq!((log.len, log.new_id), (4096, 2));
            assert_eq!(log.read(4000, 96).unwrap(), [b'b'; 96]);
            for (offset, len) in [(4000, 97), (u64::MAX, 1)] {
                let (path, text) = damage(log.read(offset, len).unwrap_err());
                assert_eq!(path, vlog_path(&dir));
                assert!(text.contains("lies beyond the end of the value log"), "{text}");
            }
            test_fault::fail_next_reads(&vlog_path(&dir), libc::EIO, 1);
            let (_, text) = damage(log.read(0, 1).unwrap_err());
            assert!(text.contains("the value of 1 bytes at offset 0 cannot be read (Input/output error"), "{text}");
        })
    }

    // A value log longer than the buffer is copied whole.
    #[test]
    fn format_upgrade_copies_a_value_log_of_any_length() {
        let dir = TempDir::new().unwrap();
        let (from, to) = (dir.path().join("vlog"), dir.path().join("copy"));
        let content: Vec<u8> = (0..2 * COPY_BUFFER_LEN + 7).map(|i| (i % 251) as u8).collect();
        for len in [0, COPY_BUFFER_LEN, content.len()] {
            std::fs::write(&from, &content[..len]).unwrap();
            assert_eq!(copy_generation(from.clone(), &to, 3).unwrap().len, len as u64);
            assert!(std::fs::read(&to).unwrap() == [&vlog::header(3)[..], &content[..len]].concat(), "{len} bytes");
        }
    }

    #[test]
    fn format_upgrade_converted_pointers_carry_the_checksum_of_their_value() {
        block_on(async {
            let dir = fixture("store");
            drop(engine_split(dir.path()).await.unwrap());
            let mut pointers = Vec::new();
            for table in loaded(&dir).await.levels.iter().flatten() {
                let file = std::fs::read(FileManager::path_in(&dir.path().join("sst"), table.file_id)).unwrap();
                for entry in SSTableReader::open(file).unwrap().iter() {
                    match entry.unwrap().1 {
                        DataBlockValue::Pointer(pointer) if pointer.file_id > 0 => pointers.push(pointer),
                        DataBlockValue::Pointer(sentinel) => assert_eq!(sentinel.checksum, 0),
                        DataBlockValue::Inline { .. } => {}
                    }
                }
            }
            assert_eq!(pointers.len(), 1);
            assert_eq!((pointers[0].file_id, pointers[0].value_offset), (2, 16));

            let second = generation_path(&vlog_path(&dir), 2);
            flip_bit(&second, pointers[0].value_offset as usize + 100);
            let engine = engine_split(dir.path()).await.unwrap();
            let (path, text) = damage(engine.get(b"big").await.unwrap_err());
            assert_eq!(path, second);
            assert!(text.contains("does not match its checksum"), "{text}");
            assert_reads(&engine, &[(b"a", Some(b"alpha"))]).await;
        })
    }

    // A cleanup of the previous version may have deleted the value log an
    // empty value names.
    #[test]
    fn format_upgrade_converts_an_empty_value_whose_value_log_is_gone() {
        let convert = |value_len| {
            let pointer = legacy::ValuePointer { file_id: 3, value_offset: 40, value_len, expire_at: 7 };
            let (user_key, timestamp) = (b"k".to_vec(), Timestamp::new(5));
            let entry = legacy::Entry { user_key, timestamp, value: legacy::DataBlockValue::Pointer(pointer) };
            convert_entries(vec![entry], &HashMap::new(), Path::new("vlog.log"))
        };
        let empty = ValuePointer { value_offset: 40, expire_at: 7, file_id: 3, value_len: 0, checksum: 0 };
        let key = InternalKey::new(b"k".to_vec(), Timestamp::new(5)).encode();
        assert_eq!(convert(0).unwrap(), [(key, DataBlockValue::Pointer(empty))]);
        let (path, text) = damage(convert(1).unwrap_err());
        assert_eq!(path, Path::new("vlog.log.3"));
        assert!(text.contains("the value log is missing, but an SSTable names a value in it"), "{text}");
    }

    async fn assert_collected_store(dir: &TempDir, values: &[u8]) {
        let engine = engine_split(dir.path()).await.unwrap();
        assert_shared_values(&engine).await;
        let (big2, big3) = (vlog_value(b'c'), vlog_value(b'd'));
        assert_reads(&engine, &[(b"big", None), (b"big2", Some(&big2)), (b"big3", Some(&big3))]).await;
        let manifest = loaded(dir).await;
        assert_eq!(manifest.levels[0].iter().map(|table| table.file_id).collect::<Vec<_>>(), [8, 9, 10, 11]);
        assert_files(dir, &manifest, &[(1, b""), (4, values)]);
    }

    #[test]
    fn format_upgrade_a_conversion_stopped_after_any_step_completes_on_the_next_start() {
        block_on(async {
            const STEPS: u32 = 13;
            let whole = fixture("store-gc");
            test_stop_after(whole.path(), STEPS + 1);
            engine_split(whole.path()).await.unwrap();
            assert_eq!(test_go_on(whole.path()), 1, "a copy, four tables, the manifest, a name, five deletions, the mark");

            for steps in 1..=STEPS {
                let dir = fixture("store-gc");
                let old = std::fs::read(manifest_path(&dir)).unwrap();
                let values = std::fs::read(generation_path(&vlog_path(&dir), 2)).unwrap();
                test_stop_after(dir.path(), steps);
                let err = engine_split(dir.path()).await.map(drop).unwrap_err();
                test_go_on(dir.path());
                assert!(!err.is::<DamagedData>(), "{err:#}");
                let replaced = steps > 5;
                assert_eq!(std::fs::read(manifest_path(&dir)).unwrap() != old, replaced, "after {steps} steps");
                assert_collected_store(&dir, &values).await;
            }
        })
    }

    /// Fails unless opening the store in `dir` stops over the value log
    /// `lost` and leaves every file as it is.
    async fn assert_stops_over_lost(dir: &TempDir, lost: &Path) {
        let names = || ["vlog", "sst"].map(|part| file_names(&dir.path().join(part)).unwrap());
        let manifest = || std::fs::read(manifest_path(dir)).unwrap();
        let before = (names(), manifest());
        let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
        assert_eq!(path, lost);
        assert!(text.contains("the value log is missing, but the store has a manifest"), "{text}");
        assert!(text.ends_with(crate::storage::STORE_FILE_REMEDY), "{text}");
        assert!((names(), manifest()) == before, "a stopped start changes nothing");
    }

    // After the conversion every value lies in a later generation. Without
    // it the store does not open, whether or not the first one is there;
    // with it back every value is, and the empty first one may be away.
    #[test]
    fn value_log_generation_a_converted_store_stops_without_its_values() {
        block_on(async {
            let dir = fixture("store");
            drop(engine_split(dir.path()).await.unwrap());
            let (first, second) = (vlog_path(&dir), generation_path(&vlog_path(&dir), 2));
            let aside = dir.path().join("aside");
            std::fs::rename(&second, &aside).unwrap();
            assert_stops_over_lost(&dir, &second).await;
            std::fs::remove_file(&first).unwrap();
            assert_stops_over_lost(&dir, &second).await;
            // Nothing renames a copy once the conversion is finished.
            let copy = copy_path(&first, 2);
            std::fs::write(&copy, b"x").unwrap();
            assert_stops_over_lost(&dir, &second).await;
            std::fs::remove_file(&copy).unwrap();

            std::fs::rename(&aside, &second).unwrap();
            let engine = engine_split(dir.path()).await.unwrap();
            assert_shared_values(&engine).await;
            assert_reads(&engine, &[(b"big", Some(&vlog_value(b'b')))]).await;
        })
    }

    // A conversion stopped after any of its steps goes on; one whose new
    // value log is gone by both its names stops before it deletes an old
    // file.
    #[test]
    fn value_log_generation_a_stopped_conversion_goes_on_unless_its_copy_is_lost() {
        block_on(async {
            for steps in 1..=13 {
                let dir = fixture("store-gc");
                let values = std::fs::read(generation_path(&vlog_path(&dir), 2)).unwrap();
                test_stop_after(dir.path(), steps);
                engine_split(dir.path()).await.map(drop).unwrap_err();
                test_go_on(dir.path());

                let lost = generation_path(&vlog_path(&dir), 4);
                let found = [copy_path(&vlog_path(&dir), 4), lost.clone()].into_iter().find(|path| path.exists()).unwrap();
                if steps > 5 {
                    let aside = dir.path().join("aside");
                    std::fs::rename(&found, &aside).unwrap();
                    assert_stops_over_lost(&dir, &lost).await;
                    std::fs::rename(&aside, &found).unwrap();
                }
                assert_collected_store(&dir, &values).await;
            }
        })
    }

    #[test]
    fn format_upgrade_converts_later_generations_and_a_store_without_its_first() {
        block_on(async {
            let dir = fixture("store-gc");
            let values = std::fs::read(generation_path(&vlog_path(&dir), 2)).unwrap();
            assert_collected_store(&dir, &values).await;

            // Two generations of an unfinished cleanup keep their distance.
            let dir = fixture("store-gc");
            std::fs::write(vlog_path(&dir), b"dead").unwrap();
            drop(engine_split(dir.path()).await.unwrap());
            assert_files(&dir, &loaded(&dir).await, &[(1, b""), (3, b"dead"), (4, &values)]);

            let dir = TempDir::new().unwrap();
            std::fs::create_dir(dir.path().join("vlog")).unwrap();
            std::fs::write(vlog_path(&dir), [b'x'; 100]).unwrap();
            engine_split(dir.path()).await.unwrap();
            assert_eq!(std::fs::read(vlog_path(&dir)).unwrap(), vlog::header(1));
            assert_eq!(std::fs::read(dir.path().join("vlog/vlog.log.unreferenced.1")).unwrap(), [b'x'; 100]);
        })
    }

    // Without a manifest no value log is deleted: one that could not open
    // goes aside, never over another file, the others stay as they are, and
    // so does what an interrupted conversion left.
    #[test]
    fn format_upgrade_sets_value_logs_aside_that_cannot_open_without_a_manifest() {
        block_on(async {
            let dir = TempDir::new().unwrap();
            let logs = dir.path().join("vlog");
            std::fs::create_dir(&logs).unwrap();
            let second = [&vlog::header(2)[..], b"kept"].concat();
            let files: [(&str, &[u8], &str); 10] = [
                ("vlog.log", &[b'x'; 100], "vlog.log.unreferenced.1"),
                ("vlog.log.2", &second, "vlog.log.2"),
                ("vlog.log.3", &vlog::header(2), "vlog.log.unreferenced.3.2"),
                ("vlog.log.4", b"", "vlog.log.4"),
                ("vlog.log.5", &[0; 16], "vlog.log.5"),
                ("vlog.log.6", &[0; 17], "vlog.log.unreferenced.6"),
                ("vlog.log.7", &[b'x'; 16], "vlog.log.unreferenced.7"),
                ("vlog.log.unreferenced.3", b"earlier", "vlog.log.unreferenced.3"),
                ("vlog.log.unreferenced.3.1", b"later", "vlog.log.unreferenced.3.1"),
                ("vlog.log.upgrade.9", b"copy", "vlog.log.upgrade.9"),
            ];
            for (name, content, _) in files {
                std::fs::write(logs.join(name), content).unwrap();
            }
            let mut expected = files.map(|(_, content, name)| (name.to_string(), content.to_vec()));
            expected.sort();

            let log = LogLines::capture();
            test_trace::watch(dir.path());
            for _ in 0..2 {
                assert_eq!(convert(&dir).await.unwrap(), None);
                let names = file_names(&logs).unwrap();
                let found: Vec<_> = names.into_iter().map(|name| (name.clone(), std::fs::read(logs.join(name)).unwrap())).collect();
                assert_eq!(found, expected);
                assert_eq!(test_trace::steps(dir.path()), ["sync vlog"]);
            }
            let aside = ["1", "3.2", "6", "7"].map(|end| logs.join(format!("vlog.log.unreferenced.{end}")).display().to_string());
            let line = format!(
                "WARN luradb::engines::lsm::format_upgrade: set aside 4 value log files that no SSTable in {} points to, as {}",
                dir.path().join("sst").display(),
                aside.join(", ")
            );
            assert_eq!(log.with("set aside"), [line]);

            let engine = engine_split(dir.path()).await.unwrap();
            assert_eq!(engine.version().vlog_ids(), [1, 2, 4, 5]);
        })
    }

    // The SSTable directory of a store is empty for one start, as when its
    // volume is not mounted: back in place, its values are there.
    #[test]
    fn format_upgrade_a_store_whose_tables_come_back_still_has_its_values() {
        block_on(async {
            let dir = TempDir::new().unwrap();
            let engine = engine_split(dir.path()).await.unwrap();
            engine.put(b"a", &vlog_value(b'a')).await.unwrap();
            engine.shutdown().await;
            drop(engine);
            let (sst, away) = (dir.path().join("sst"), dir.path().join("away"));
            std::fs::rename(&sst, &away).unwrap();
            std::fs::create_dir(&sst).unwrap();

            let engine = engine_split(dir.path()).await.unwrap();
            assert_reads(&engine, &[(b"a", None)]).await;
            drop(engine);
            std::fs::remove_dir_all(&sst).unwrap();
            std::fs::rename(&away, &sst).unwrap();
            let engine = engine_split(dir.path()).await.unwrap();
            assert_reads(&engine, &[(b"a", Some(&vlog_value(b'a')))]).await;
        })
    }

    /// Writes each of `files`, paths below `dir` with their content.
    fn leave(dir: &TempDir, files: &[(&str, &str)]) {
        for (path, content) in files {
            std::fs::write(dir.path().join(path), content).unwrap();
        }
    }

    fn assert_left(dir: &TempDir, files: &[(&str, &str)]) {
        for (path, content) in files {
            assert_eq!(std::fs::read_to_string(dir.path().join(path)).ok().as_deref(), Some(*content), "{path}");
        }
    }

    // Read loosely, `sstable_00.sst` and `vlog.log.01` would be files of the
    // old store.
    #[test]
    fn foreign_file_conversion_leaves_foreign_files_alone() {
        block_on(async {
            let dir = fixture("store");
            let foreign = [
                ("sst/sstable_42.sst", "foreign"),
                ("sst/sstable_00.sst", "foreign"),
                ("sst/notes.tmp", "notes"),
                ("vlog/vlog.log.03", "copy"),
                ("vlog/vlog.log.01", "copy"),
                ("vlog/notes.tmp", "notes"),
            ];
            leave(&dir, &foreign);
            for _ in 0..2 {
                let engine = engine_split(dir.path()).await.unwrap();
                assert_left(&dir, &foreign);
                assert_reads(&engine, &[(b"a", Some(b"alpha")), (b"big", Some(&vlog_value(b'b')))]).await;
            }
        })
    }

    // Neither before the new manifest nor after it, when the clearing up
    // renames the copies.
    #[test]
    fn foreign_file_conversion_does_not_rename_a_foreign_upgrade_file() {
        block_on(async {
            let foreign = [("vlog/vlog.log.upgrade.04", "foreign")];
            for replaced in [false, true] {
                let dir = fixture("store-gc");
                if replaced {
                    test_stop_after(dir.path(), 6);
                    engine_split(dir.path()).await.map(drop).unwrap_err();
                    test_go_on(dir.path());
                    assert!(loaded(&dir).await.upgrade.is_some());
                    assert!(copy_path(&vlog_path(&dir), 4).exists());
                }
                leave(&dir, &foreign);
                let engine = engine_split(dir.path()).await.unwrap();
                assert_left(&dir, &foreign);
                let fourth = std::fs::read(generation_path(&vlog_path(&dir), 4)).unwrap();
                assert!(fourth.starts_with(&vlog::header(4)));
                let values = [vlog_value(b'c'), vlog_value(b'd')];
                assert_reads(&engine, &[(b"big2", Some(&values[0])), (b"big3", Some(&values[1]))]).await;
            }
        })
    }

    #[test]
    fn generation_limit_a_conversion_that_would_overflow_stops() {
        block_on(async {
            let dir = fixture("store");
            let manifest = std::fs::read(manifest_path(&dir)).unwrap();
            let high = generation_path(&vlog_path(&dir), 2_147_483_648);
            std::fs::write(&high, b"").unwrap();
            let (path, text) = damage(engine_split(dir.path()).await.map(drop).unwrap_err());
            assert_eq!(path, high);
            assert!(text.contains("value log generation 2147483648 is too high to renumber"), "{text}");
            assert!(text.contains("; remove the file if it does not belong to this store; otherwise restore a backup"), "{text}");
            assert_eq!(std::fs::read(manifest_path(&dir)).unwrap(), manifest);
            assert_eq!(file_names(&dir.path().join("vlog")).unwrap(), ["vlog.log", "vlog.log.2147483648"]);

            let dir = fixture("store");
            std::fs::write(generation_path(&vlog_path(&dir), 2_147_483_647), b"").unwrap();
            for _ in 0..2 {
                let engine = engine_split(dir.path()).await.unwrap();
                assert_reads(&engine, &[(b"big", Some(&vlog_value(b'b')))]).await;
                assert!(generation_path(&vlog_path(&dir), 4_294_967_294).exists());
            }
        })
    }

    // Level 0 reads its last table first: the deepest level comes first,
    // within a level the table with the larger keys.
    #[test]
    fn format_upgrade_orders_the_tables_by_age() {
        let table = |id: u64, key: u8| format!(r#"{{"file_id": {id}, "smallest_key": [{key}]}}"#);
        let levels = [
            [table(8, 9), table(9, 1)].join(","),
            [table(5, 1), table(6, 7), table(7, 3)].join(","),
            [table(1, 2), table(2, 4)].join(","),
        ];
        let json = format!(r#"{{"levels": [[{}]], "version": 1}}"#, levels.join("],["));
        let old: legacy::Manifest = serde_json::from_str(&json).unwrap();
        let order: Vec<u64> = oldest_first(&old).into_iter().map(|table| table.file_id).collect();
        assert_eq!(order, [2, 1, 6, 7, 5, 8, 9]);
        let empty: legacy::Manifest = serde_json::from_str(r#"{"levels": [], "version": 1}"#).unwrap();
        assert!(oldest_first(&empty).is_empty());
    }

    // A store without a table converts, too.
    #[test]
    fn format_upgrade_converts_a_store_without_tables() {
        block_on(async {
            let dir = TempDir::new().unwrap();
            std::fs::create_dir_all(dir.path().join("vlog")).unwrap();
            std::fs::create_dir_all(dir.path().join("sst")).unwrap();
            std::fs::write(vlog_path(&dir), b"").unwrap();
            std::fs::write(manifest_path(&dir), br#"{"levels": [], "version": 1}"#).unwrap();
            assert_eq!(convert(&dir).await.unwrap(), Some(UpgradeReport { tables: 0 }));
            assert_eq!(loaded(&dir).await.version, 1);
            let engine = engine_split(dir.path()).await.unwrap();
            engine.put(b"a", &vlog_value(b'a')).await.unwrap();
            flush_new_table(&engine).await;
            drop(engine);
            let engine = engine_split(dir.path()).await.unwrap();
            assert_reads(&engine, &[(b"a", Some(&vlog_value(b'a')))]).await;
        })
    }

    // The room check counts the files of an old store, and apart from them
    // what an interrupted conversion left; a converted store has neither.
    #[test]
    fn format_upgrade_sizes_an_old_store_and_what_is_left_beside_it() {
        block_on(async {
            let dir = fixture("store-gc");
            let sst = dir.path().join("sst");
            let size = || size_to_convert(&vlog_path(&dir), &sst);
            let whole = StoreSize { tables: 4, generations: 1, sstables: 376 + 240 + 568 + 184, value_logs: 12_288, ..StoreSize::default() };
            assert_eq!(size(), Some(StoreSize { ..whole }));

            test_stop_after(dir.path(), 2);
            convert(&dir).await.unwrap_err();
            test_go_on(dir.path());
            std::fs::write(sst.join("sstable_000009.sst.tmp"), [0; 5]).unwrap();
            std::fs::write(dir.path().join("vlog/vlog.log.unreferenced.1"), [0; 7]).unwrap();
            let first = std::fs::metadata(FileManager::path_in(&sst, 8)).unwrap().len();
            let left = StoreSize { left_sstables: first + 5, left_value_logs: 16 + 12_288, ..whole };
            assert_eq!(size(), Some(left));

            convert(&dir).await.unwrap();
            assert_eq!(size(), None);
            assert_eq!(size_to_convert(&vlog_path(&dir), &dir.path().join("absent")), None);
        })
    }
}

#[cfg(test)]
pub(crate) use test_stop::{step, test_go_on, test_stop_after};

#[cfg(test)]
mod test_stop {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static STOPS: Mutex<Option<HashMap<PathBuf, u32>>> = Mutex::new(None);

    /// Conversions of stores below `root` fail after `steps` durable steps,
    /// counted over all of them, until [`test_go_on`].
    pub(crate) fn test_stop_after(root: &Path, steps: u32) {
        STOPS.lock().unwrap().get_or_insert_default().insert(root.to_path_buf(), steps);
    }

    /// The steps that were left when the stop was not reached.
    pub(crate) fn test_go_on(root: &Path) -> u32 {
        STOPS.lock().unwrap().get_or_insert_default().remove(root).expect("a stop")
    }

    pub(crate) fn step(dir: &Path) -> anyhow::Result<()> {
        let mut stops = STOPS.lock().unwrap();
        let Some((_, left)) = stops.iter_mut().flatten().find(|(root, _)| dir.starts_with(root)) else { return Ok(()) };
        *left -= 1;
        anyhow::ensure!(*left > 0, "test stop");
        Ok(())
    }
}
