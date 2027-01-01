//! Manifest file for LSM-Tree metadata.
//!
//! The manifest tracks which SSTables exist at which levels,
//! enabling recovery after crashes.
//!
//! The file is a log: the magic, then records of a length, a CRC-32 and a
//! [`Record`]. The first record is a snapshot, the change from an empty
//! manifest; each later one is the change a save made.

use crate::core::engine_runtime::{self, spawn_io};
use crate::core::wal::MAX_LSN;
use crate::engines::lsm::key::{InternalKey, Timestamp};
use crate::storage::file_manager::parse_sstable_id;
use crate::storage::{legacy, DamagedData};
use rkyv::util::AlignedVec;
use rkyv::{rancor, Archive, Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use anyhow::{bail, Result, Context};
use compio::fs::OpenOptions;
use compio::io::AsyncWriteAtExt;
use tokio::sync::{Mutex, OwnedMutexGuard};

const MAGIC: [u8; 8] = *b"LURAMAN\x01";

/// Bytes of a record before its payload: length and CRC-32.
const RECORD_HEADER_LEN: usize = 8;

/// The records may take this much more than twice the snapshot before a save
/// writes the file anew as one.
const MANIFEST_REWRITE_SLACK: u64 = 64 * 1024;

/// Metadata for a single SSTable.
#[derive(Debug, Clone, Archive, Serialize, Deserialize, PartialEq)]
pub struct SSTableMetadata {
    /// File ID of the SSTable
    pub file_id: u64,

    /// Level where this SSTable resides (0 = L0, 1 = L1, etc.)
    pub level: usize,

    /// Smallest key in this SSTable (for range queries)
    pub smallest_key: Vec<u8>,

    /// Largest key in this SSTable (for range queries)
    pub largest_key: Vec<u8>,

    /// Total size of the SSTable in bytes
    pub file_size: u64,

    /// Highest MVCC write timestamp (raw HLC value) stored in this SSTable.
    /// Read at startup to seed the HLC; the inverted key
    /// order makes it underivable from `largest_key`. 0 for a table whose
    /// manifest was written before this field.
    pub max_timestamp: u64,
}

/// Marks a store whose conversion from the previous data format has to clear
/// up: the files below these numbers are the old ones.
#[derive(Debug, Clone, Copy, Archive, Serialize, Deserialize, PartialEq)]
pub struct UpgradeMarks {
    pub first_generation: u32,
    pub first_sstable: u64,
}

/// The change one record makes: the tables it removes, then those it adds,
/// in ascending position.
#[derive(Debug, Archive, Serialize, Deserialize)]
pub(crate) struct ManifestEdit {
    pub version: u64,
    pub flushed_lsn: u64,
    pub removed: Vec<u64>,
    pub added: Vec<AddedTable>,
    /// Only in a snapshot.
    pub upgrade: Option<UpgradeMarks>,
}

/// A table at its place in the manifest once the change is made.
#[derive(Debug, Archive, Serialize, Deserialize)]
pub(crate) struct AddedTable {
    pub level: u32,
    pub position: u64,
    pub table: SSTableMetadata,
}

impl ManifestEdit {
    /// What turns `old` into `new`, as long as the tables they share keep
    /// their order.
    fn between(old: &Manifest, new: &Manifest) -> Self {
        fn tables(manifest: &Manifest) -> impl Iterator<Item = (usize, usize, &SSTableMetadata)> {
            let levels = manifest.levels.iter().enumerate();
            levels.flat_map(|(level, tables)| tables.iter().enumerate().map(move |(position, table)| (level, position, table)))
        }
        let places = |manifest| -> HashMap<u64, (usize, &SSTableMetadata)> {
            tables(manifest).map(|(level, _, table)| (table.file_id, (level, table))).collect()
        };
        let (held, kept) = (places(old), places(new));
        let removed = tables(old).filter(|(level, _, table)| kept.get(&table.file_id) != Some(&(*level, *table)));
        let added = tables(new).filter(|(level, _, table)| held.get(&table.file_id) != Some(&(*level, *table)));
        Self {
            version: new.version,
            flushed_lsn: new.flushed_lsn,
            removed: removed.map(|(_, _, table)| table.file_id).collect(),
            added: added
                .map(|(level, position, table)| AddedTable {
                    level: level as u32,
                    position: position as u64,
                    table: table.clone(),
                })
                .collect(),
            upgrade: None,
        }
    }

    /// The first record of a file that holds `manifest`.
    fn snapshot(manifest: &Manifest) -> Self {
        Self { upgrade: manifest.upgrade, ..Self::between(&Manifest::new(), manifest) }
    }

    /// Makes the change in `manifest`; says what contradicts it otherwise.
    fn apply(self, manifest: &mut Manifest) -> std::result::Result<(), String> {
        if self.version < manifest.version {
            return Err("lowers the version".to_string());
        }
        for id in self.removed {
            let place = manifest.levels.iter_mut().find_map(|tables| {
                let position = tables.iter().position(|table| table.file_id == id)?;
                Some((tables, position))
            });
            let Some((tables, position)) = place else {
                return Err(format!("removes SSTable {id}, which is not listed"));
            };
            tables.remove(position);
        }
        for AddedTable { level, position, table } in self.added {
            let (level, position) = (level as usize, position as usize);
            if manifest.levels.len() <= level {
                manifest.levels.resize(level + 1, Vec::new());
            }
            if position > manifest.levels[level].len() {
                return Err(format!("places SSTable {} beyond the end of level {level}", table.file_id));
            }
            manifest.levels[level].insert(position, table);
        }
        manifest.version = self.version;
        manifest.flushed_lsn = self.flushed_lsn;
        manifest.upgrade = manifest.upgrade.or(self.upgrade);
        Ok(())
    }
}

/// What one record holds.
#[derive(Archive, Serialize, Deserialize)]
struct Record {
    edit: ManifestEdit,
    /// [`Manifest::generations`] once the change is made.
    generations: Vec<u32>,
}

/// The size of the archive of a [`ManifestEdit`] or a [`Record`] is a
/// multiple of this.
const ARCHIVE_ALIGN: usize = align_of::<rkyv::Archived<ManifestEdit>>();

/// Ends the payload of a [`Record`]. A payload without this byte, whose
/// length is a multiple of [`ARCHIVE_ALIGN`], is a [`ManifestEdit`] alone:
/// it was written before the manifest listed the generations.
const LISTS_GENERATIONS: u8 = 1;

impl Record {
    fn new(edit: ManifestEdit, manifest: &Manifest) -> Self {
        Self { edit, generations: manifest.generations.iter().copied().collect() }
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let mut payload = rkyv::to_bytes::<rancor::Error>(self).context("Failed to serialize manifest")?;
        payload.push(LISTS_GENERATIONS);
        framed(&payload)
    }

    fn decode(payload: &[u8]) -> std::result::Result<Self, rancor::Error> {
        let aligned = |archive: &[u8]| {
            let mut aligned: AlignedVec = AlignedVec::with_capacity(archive.len());
            aligned.extend_from_slice(archive);
            aligned
        };
        let (archive, end) = payload.split_at(payload.len() - payload.len() % ARCHIVE_ALIGN);
        if end == [LISTS_GENERATIONS] {
            return rkyv::from_bytes(&aligned(archive));
        }
        Ok(Self { edit: rkyv::from_bytes(&aligned(payload))?, generations: Vec::new() })
    }

    /// [`ManifestEdit::apply`], and lists the generations.
    fn apply(self, manifest: &mut Manifest) -> std::result::Result<(), String> {
        self.edit.apply(manifest)?;
        manifest.generations = self.generations.into_iter().collect();
        Ok(())
    }
}

/// `payload` behind the header of a record.
fn framed(payload: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(payload.len()).context("Failed to serialize manifest")?;
    Ok([&len.to_le_bytes()[..], &crc32fast::hash(payload).to_le_bytes(), payload].concat())
}

/// A manifest file as [`read_log`] finds it.
struct Log {
    manifest: Manifest,
    /// The end of the last complete record.
    end: usize,
    /// The length of the first record.
    snapshot_len: usize,
}

/// Reads the manifest in `bytes`, up to a record that an interrupted save
/// left incomplete; says what is wrong with the file otherwise.
fn read_log(bytes: &[u8]) -> std::result::Result<Log, String> {
    if !bytes.starts_with(&MAGIC) {
        return Err("unknown format".to_string());
    }
    let mut log = Log { manifest: Manifest::new(), end: MAGIC.len(), snapshot_len: 0 };
    for n in 1.. {
        let rest = &bytes[log.end..];
        if n > 1 && rest.iter().all(|byte| *byte == 0) {
            break;
        }
        let fault = |fault: &str| format!("record {n} {fault}");
        let mismatch = || format!("checksum mismatch in record {n}");
        let Some((len, checksum, payload)) = split_record(rest) else {
            // A snapshot is synced before the file gets its name.
            if n == 1 {
                return Err(fault("cannot be decoded"));
            }
            break;
        };
        let Some(payload) = payload.get(..len) else {
            if n == 1 || has_prefix_with(payload, checksum) {
                return Err(mismatch());
            }
            break;
        };
        if crc32fast::hash(payload) != checksum {
            return Err(mismatch());
        }
        let record = Record::decode(payload).map_err(|_| fault("cannot be decoded"))?;
        record.apply(&mut log.manifest).map_err(|contradiction| fault(&contradiction))?;
        log.end += RECORD_HEADER_LEN + len;
        if n == 1 {
            log.snapshot_len = log.end - MAGIC.len();
        }
    }
    check_tables(&log.manifest)?;
    Ok(log)
}

/// The length and the CRC-32 in the header of the record that opens `bytes`,
/// and what follows the header.
fn split_record(bytes: &[u8]) -> Option<(usize, u32, &[u8])> {
    let (len, rest) = bytes.split_first_chunk::<4>()?;
    let (checksum, rest) = rest.split_first_chunk::<4>()?;
    Some((u32::from_le_bytes(*len) as usize, u32::from_le_bytes(*checksum), rest))
}

/// Whether `bytes` start with a payload of CRC-32 `checksum`: the record is
/// complete and its length is what is damaged.
fn has_prefix_with(bytes: &[u8], checksum: u32) -> bool {
    let mut hasher = crc32fast::Hasher::new();
    bytes.iter().any(|byte| {
        hasher.update(std::slice::from_ref(byte));
        hasher.clone().finalize() == checksum
    })
}

/// Says which table of `manifest` contradicts the others or itself.
fn check_tables(manifest: &Manifest) -> std::result::Result<(), String> {
    let mut listed = HashSet::new();
    for (level, tables) in manifest.levels.iter().enumerate() {
        for table in tables {
            let id = table.file_id;
            if !listed.insert(id) {
                return Err(format!("SSTable {id} is listed twice"));
            }
            if table.level != level {
                return Err(format!("SSTable {id} is listed at level {level} but records level {}", table.level));
            }
            if table.smallest_key > table.largest_key {
                return Err(format!("SSTable {id} has a smallest key above its largest key"));
            }
        }
    }
    Ok(())
}

/// Whether a file of `len` bytes has outgrown its first record of
/// `snapshot_len` bytes.
fn outgrown(len: u64, snapshot_len: u64) -> bool {
    len > 2 * snapshot_len + MANIFEST_REWRITE_SLACK
}

/// The manifest contains all metadata about SSTables in the system.
#[derive(Debug, Clone, Default)]
pub struct Manifest {
    /// All SSTables organized by level
    /// levels[0] = L0, levels[1] = L1, etc.
    pub levels: Vec<Vec<SSTableMetadata>>,

    /// Sequence number for manifest versions
    pub version: u64,

    /// The LSN up to which every record of this instance's write-ahead log
    /// is in the SSTables listed here; recovery replays only the records
    /// above it.
    pub flushed_lsn: u64,

    /// Set while files of the store's previous data format may be left.
    pub upgrade: Option<UpgradeMarks>,

    /// The value log generations that hold values of the tables listed here:
    /// a start stops if the file of one is gone. Those of tables written
    /// before the manifest listed any are missing until a cleanup of the
    /// value log has rewritten these tables.
    pub generations: BTreeSet<u32>,
}

impl Manifest {
    /// Creates a new empty manifest.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes `gone` off the listed generations and adds `named`, whose files
    /// and names must be durable. A file of `gone` may go once this is saved.
    pub fn update_generations(&mut self, gone: &[u32], named: impl IntoIterator<Item = u32>) {
        let before = self.generations.clone();
        self.generations.retain(|id| !gone.contains(id));
        self.generations.extend(named);
        if self.generations != before {
            self.version += 1;
        }
    }

    /// The levels without the empty ones at the end.
    fn filled_levels(&self) -> &[Vec<SSTableMetadata>] {
        let filled = self.levels.iter().rposition(|tables| !tables.is_empty()).map_or(0, |last| last + 1);
        &self.levels[..filled]
    }

    /// Raises [`Self::flushed_lsn`] to `lsn`; never lowers it.
    pub fn raise_flushed_lsn(&mut self, lsn: u64) {
        if lsn > self.flushed_lsn {
            self.flushed_lsn = lsn;
            self.version += 1;
        }
    }

    /// Adds an SSTable to the manifest.
    pub fn add_sstable(&mut self, metadata: SSTableMetadata) {
        let level = metadata.level;

        // Ensure levels vector is large enough
        while self.levels.len() <= level {
            self.levels.push(Vec::new());
        }

        self.levels[level].push(metadata);
        self.version += 1;
    }

    /// Inserts SSTables at the front of a level, keeping their order among
    /// themselves.
    ///
    /// L0 is read newest-last, so tables that are older than everything the
    /// level already holds go here instead of through [`Self::add_sstable`].
    pub fn prepend_sstables(&mut self, level: usize, metas: Vec<SSTableMetadata>) {
        if metas.is_empty() {
            return;
        }

        while self.levels.len() <= level {
            self.levels.push(Vec::new());
        }

        self.levels[level].splice(0..0, metas);
        self.version += 1;
    }

    /// Removes an SSTable from the manifest.
    pub fn remove_sstable(&mut self, level: usize, file_id: u64) -> Option<SSTableMetadata> {
        if level < self.levels.len() {
            if let Some(pos) = self.levels[level].iter().position(|meta| meta.file_id == file_id) {
                self.version += 1;
                return Some(self.levels[level].remove(pos));
            }
        }
        None
    }

    /// Returns all SSTables at a given level.
    pub fn get_level(&self, level: usize) -> &[SSTableMetadata] {
        if level < self.levels.len() {
            &self.levels[level]
        } else {
            &[]
        }
    }

    /// Returns the total number of SSTables across all levels.
    pub fn total_sstables(&self) -> usize {
        self.levels.iter().map(|level| level.len()).sum()
    }

    /// Finds the SSTables of `level` whose internal keys overlap the range
    /// from the newest possible version of `start_user_key` to the oldest one
    /// of `end_user_key`.
    ///
    /// Both bounds come from internal key order, not user-key order: stamped,
    /// `k` sorts after its extensions such as `k0`.
    pub fn find_overlapping_sstables(
        &self,
        level: usize,
        start_user_key: &[u8],
        end_user_key: &[u8],
    ) -> Vec<SSTableMetadata> {
        if level >= self.levels.len() {
            return Vec::new();
        }

        let start = InternalKey::new(start_user_key.to_vec(), Timestamp::new(u64::MAX)).encode();
        let end = InternalKey::new(end_user_key.to_vec(), Timestamp::new(0)).encode();

        self.levels[level]
            .iter()
            .filter(|meta| !(meta.largest_key < start || meta.smallest_key > end))
            .cloned()
            .collect()
    }
}

/// Manages reading and writing the manifest to disk.
pub struct ManifestManager {
    /// Path to the manifest file
    manifest_path: PathBuf,
    /// A save's I/O task holds the lock to its end, even when the caller is
    /// dropped.
    saved: Arc<Mutex<Saved>>,
    /// [`Saved::flushed_lsn`], read without waiting for a save.
    flushed_lsn: Arc<AtomicU64>,
}

#[derive(Default)]
struct Saved {
    /// Highest `Manifest.version` durably saved so far.
    /// `version` only grows under the caller's manifest write lock, so a
    /// save at or below this is a stale snapshot losing a race against a
    /// newer save already on disk -- guards against a lost update between
    /// concurrent flush/compaction/GC saves.
    version: u64,
    /// What the file is known to hold; `None` before the first load or save
    /// and after a failed save.
    durable: Option<Durable>,
    /// The flushed LSN of the last manifest loaded or durably saved.
    flushed_lsn: Arc<AtomicU64>,
}

impl Saved {
    /// The file holds `durable`, and that survives a power loss.
    fn set(&mut self, durable: Durable) {
        self.version = durable.manifest.version;
        self.flushed_lsn.store(durable.manifest.flushed_lsn, Ordering::Release);
        self.durable = Some(durable);
    }
}

struct Durable {
    manifest: Manifest,
    /// The end of the last record; an interrupted save may have left bytes
    /// behind it.
    len: u64,
    snapshot_len: u64,
}

impl Durable {
    /// The record that turns the file into `manifest`, and what it then
    /// holds; `None` if it has to be written anew.
    fn append(mut self, manifest: &Manifest) -> Result<Option<(Vec<u8>, Self)>> {
        let record = Record::new(ManifestEdit::between(&self.manifest, manifest), manifest);
        let encoded = record.encode()?;
        self.len += encoded.len() as u64;
        let same = record.apply(&mut self.manifest).is_ok()
            && self.manifest.filled_levels() == manifest.filled_levels()
            && self.manifest.upgrade == manifest.upgrade;
        Ok((same && !outgrown(self.len, self.snapshot_len)).then_some((encoded, self)))
    }
}

impl ManifestManager {
    /// Creates a new manifest manager.
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        let manifest_path = base_dir.as_ref().join("MANIFEST");
        let saved = Saved::default();
        let flushed_lsn = Arc::clone(&saved.flushed_lsn);
        Self { manifest_path, saved: Arc::new(Mutex::new(saved)), flushed_lsn }
    }

    /// The flushed LSN of the manifest on disk; 0 before the first load or
    /// save.
    pub fn flushed_lsn(&self) -> u64 {
        self.flushed_lsn.load(Ordering::Acquire)
    }

    /// The directory the manifest is renamed into.
    pub fn dir(&self) -> &Path {
        self.manifest_path.parent().unwrap_or(Path::new(""))
    }

    /// The manifest file.
    pub fn path(&self) -> &Path {
        &self.manifest_path
    }

    /// Whether the manifest file is there; fails if the operating system
    /// does not tell.
    pub fn exists(&self) -> Result<bool> {
        self.manifest_path.try_exists().with_context(|| self.unreadable())
    }

    /// The damage of a store whose manifest is gone while its SSTables are
    /// there; `None` with a manifest and for a new store.
    pub fn missing_beside_sstables(&self) -> Result<Option<DamagedData>> {
        if self.exists()? {
            return Ok(None);
        }
        let listed = std::fs::read_dir(self.dir());
        #[cfg(test)]
        let listed = crate::storage::test_fault::check_read(self.dir()).and(listed);
        let entries = match listed {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            entries => entries.with_context(|| self.unreadable())?,
        };
        for entry in entries {
            let name = entry.with_context(|| self.unreadable())?.file_name();
            if name.to_str().and_then(parse_sstable_id).is_some() {
                let what = "the manifest is missing, but its directory holds SSTable files";
                return Ok(Some(DamagedData::store_file(&self.manifest_path, what)));
            }
        }
        Ok(None)
    }

    fn unreadable(&self) -> String {
        format!("cannot read the manifest {}", self.manifest_path.display())
    }

    /// The bytes of the manifest file, `None` without one.
    pub(crate) async fn read(&self) -> Result<Option<Vec<u8>>> {
        let path = self.manifest_path.clone();
        match spawn_io(async move { compio::fs::read(path).await }).await {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            bytes => bytes.map(Some).with_context(|| self.unreadable()),
        }
    }

    /// The damage of a manifest that is unusable for `reason`.
    pub(crate) fn damage(&self, reason: impl std::fmt::Display) -> anyhow::Error {
        DamagedData::store_file(&self.manifest_path, format!("the manifest cannot be read ({reason})")).into()
    }

    /// Fails with [`DamagedData`] for a flushed LSN above [`MAX_LSN`].
    pub(crate) fn check_flushed_lsn(&self, flushed: u64) -> Result<()> {
        if flushed <= MAX_LSN {
            return Ok(());
        }
        let what =
            format!("the manifest holds the flushed LSN {flushed}, above {MAX_LSN}, the highest LSN a log can reach");
        Err(DamagedData::store_file(&self.manifest_path, what).into())
    }

    /// The log in `bytes`, the content of the manifest file.
    fn parse(&self, bytes: &[u8]) -> Result<Log> {
        let log = read_log(bytes).map_err(|reason| self.damage(reason))?;
        self.check_flushed_lsn(log.manifest.flushed_lsn)?;
        Ok(log)
    }

    /// The manifest in `bytes`, the content of its file.
    pub(crate) fn decode(&self, bytes: &[u8]) -> Result<Manifest> {
        Ok(self.parse(bytes)?.manifest)
    }

    /// Loads the manifest from disk and seeds the stale-save guard from its
    /// version. `None` is a new store: no manifest and no SSTables. Fails
    /// with [`DamagedData`] if the manifest is missing beside SSTables, its
    /// content is none, contradicts itself or has a flushed LSN above
    /// [`MAX_LSN`]. The record an interrupted save left incomplete at the end
    /// does not count: what it was to save is in the write-ahead log.
    pub async fn load(&self) -> Result<Option<Manifest>> {
        let Some(bytes) = self.read().await? else {
            return self.missing_beside_sstables()?.map_or(Ok(None), |damaged| Err(damaged.into()));
        };
        if legacy::is_manifest(&bytes) {
            let path = self.manifest_path.display();
            bail!("the manifest {path} has the previous format; opening its store converts it");
        }
        let log = self.parse(&bytes)?;
        if log.end < bytes.len() {
            tracing::info!(
                "the manifest {} ends in an incomplete record from an interrupted save; the next save removes it",
                self.manifest_path.display()
            );
        }

        let manifest = log.manifest;
        let durable = Durable { manifest: manifest.clone(), len: log.end as u64, snapshot_len: log.snapshot_len as u64 };
        self.saved.lock().await.set(durable);
        Ok(Some(manifest))
    }

    /// Saves the manifest to disk: appends what changed since the last save,
    /// or writes the file anew if that is not known or the changes have
    /// outgrown the snapshot.
    ///
    /// A no-op if `manifest.version` is at or below the last version saved
    /// here: the newer state is already persisted, so overwriting it with
    /// this stale snapshot would be the bug, not skipping it.
    pub async fn save(&self, manifest: &Manifest) -> Result<()> {
        let mut saved = Arc::clone(&self.saved).lock_owned().await;
        if manifest.version <= saved.version {
            tracing::debug!(
                version = manifest.version,
                last_saved_version = saved.version,
                "skipping stale manifest save"
            );
            return Ok(());
        }
        // Taken: after a failed save the file's end is not known.
        let append = match saved.durable.take() {
            Some(durable) => durable.append(manifest)?,
            None => None,
        };
        let Some((record, durable)) = append else {
            return self.write_anew(saved, manifest).await;
        };

        let path = self.manifest_path.clone();
        // One I/O task that holds the guard: it runs to its end even if the
        // caller is dropped.
        spawn_io(async move {
            append_record(&path, durable.len - record.len() as u64, record).await?;
            #[cfg(test)]
            crate::storage::test_trace::record(&path, "save");
            saved.set(durable);
            Ok(())
        })
        .await
    }

    /// Replaces the file with a snapshot of `manifest`, whatever its version.
    pub(crate) async fn replace(&self, manifest: &Manifest) -> Result<()> {
        let saved = Arc::clone(&self.saved).lock_owned().await;
        self.write_anew(saved, manifest).await
    }

    async fn write_anew(&self, mut saved: OwnedMutexGuard<Saved>, manifest: &Manifest) -> Result<()> {
        saved.durable = None;
        let temp_path = self.manifest_path.with_extension("tmp");
        let manifest_path = self.manifest_path.clone();
        let manifest = manifest.clone();
        let snapshot = Record::new(ManifestEdit::snapshot(&manifest), &manifest).encode()?;

        // One I/O task from the temporary file to the rename or its removal,
        // holding the guard: it runs to its end even if the caller is
        // dropped, and the next save cannot touch the temporary file before.
        spawn_io(async move {
            let data = [&MAGIC[..], &snapshot].concat();
            let (len, snapshot_len) = (data.len() as u64, snapshot.len() as u64);
            if let Err(e) = replace_file(&temp_path, &manifest_path, data).await {
                crate::storage::file_manager::remove_temporary(&temp_path).await;
                return Err(e);
            }
            #[cfg(test)]
            crate::storage::test_trace::record(&manifest_path, "save");
            saved.set(Durable { manifest, len, snapshot_len });
            Ok(())
        })
        .await
    }
}

/// Writes `record` at `end` of the file `path`, in place of whatever an
/// interrupted save left there, and syncs it.
async fn append_record(path: &Path, end: u64, record: Vec<u8>) -> Result<()> {
    #[cfg(test)]
    {
        use crate::storage::test_fault;
        test_fault::check(path).and_then(|()| test_fault::check_write(path)).context("Failed to write manifest")?;
    }
    let mut options = OpenOptions::new();
    options.write(true);
    let file = engine_runtime::open(path.to_path_buf(), options).await.context("Failed to open manifest")?;
    file.set_len(end).context("Failed to cut manifest")?;
    let file = Arc::new(file);
    engine_runtime::write_all_at(&file, record, end).await.context("Failed to write manifest")?;
    #[cfg(test)]
    crate::storage::test_fault::check_sync(path).context("Failed to sync manifest")?;
    engine_runtime::sync(&file, true).await.context("Failed to sync manifest")
}

/// Writes `data` into `temp_path`, renames it to `path` and makes the name
/// durable.
async fn replace_file(temp_path: &Path, path: &Path, data: Vec<u8>) -> Result<()> {
    #[cfg(test)]
    crate::storage::test_fault::check(temp_path).context("Failed to create temporary manifest")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(temp_path)
        .await
        .context("Failed to create temporary manifest")?;

    file.write_all_at(data, 0).await.0.context("Failed to write manifest")?;
    #[cfg(test)]
    crate::storage::test_fault::check_sync(temp_path).context("Failed to sync manifest")?;
    file.sync_all().await.context("Failed to sync manifest")?;

    compio::fs::rename(temp_path, path).await.context("Failed to rename manifest")?;

    let dir = crate::storage::or_current(path.parent().unwrap_or(Path::new("")));
    #[cfg(test)]
    crate::storage::test_fault::check_sync(dir).context("Failed to sync the directory of the manifest")?;
    let mut options = OpenOptions::new();
    options.read(true);
    let dir = engine_runtime::open(dir.to_path_buf(), options).await.context("Failed to open the directory of the manifest")?;
    engine_runtime::sync(&Arc::new(dir), false).await.context("Failed to sync the directory of the manifest")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::TempDir;

    /// `edit` as a record of a file that does not list the generations yet.
    fn encode_record(edit: &ManifestEdit) -> Result<Vec<u8>> {
        framed(&rkyv::to_bytes::<rancor::Error>(edit)?)
    }

    /// Writes the manifest in `dir` as it was before it listed the value log
    /// generations.
    pub(crate) async fn drop_the_list_of_generations(dir: &Path) {
        let manifest = ManifestManager::new(dir).load().await.unwrap().unwrap();
        let snapshot = encode_record(&ManifestEdit::snapshot(&manifest)).unwrap();
        std::fs::write(dir.join("MANIFEST"), [&MAGIC[..], &snapshot].concat()).unwrap();
    }

    // The list goes with every kind of save. A file written without one
    // loads, and its next save adds the list in a record behind the others.
    #[test]
    fn value_log_generation_list_is_part_of_every_save() {
        let listed = |dir: &TempDir| load_from(dir.path()).unwrap().unwrap().generations.into_iter().collect::<Vec<_>>();
        let records = |dir: &TempDir| record_ends(&std::fs::read(manifest_file(dir)).unwrap()).len();
        let dir = TempDir::new().unwrap();
        let manager = ManifestManager::new(dir.path());
        let mut manifest = Manifest::new();
        manifest.add_sstable(meta(1));
        manifest.update_generations(&[], [1, 3]);
        block_on_save(&manager, &manifest).unwrap();
        assert_eq!((listed(&dir), records(&dir)), (vec![1, 3], 1));
        manifest.update_generations(&[1, 2], [4]);
        block_on_save(&manager, &manifest).unwrap();
        assert_eq!((listed(&dir), records(&dir)), (vec![3, 4], 2));
        let version = manifest.version;
        manifest.update_generations(&[1], [3]);
        assert_eq!(manifest.version, version, "nothing to save");

        engine_runtime::block_on(drop_the_list_of_generations(dir.path()));
        let bytes = std::fs::read(manifest_file(&dir)).unwrap();
        let manager = ManifestManager::new(dir.path());
        let mut manifest = engine_runtime::block_on(manager.load()).unwrap().unwrap();
        assert_eq!((manifest.total_sstables(), manifest.version), (1, version));
        assert!(manifest.generations.is_empty());
        manifest.update_generations(&[], [5]);
        block_on_save(&manager, &manifest).unwrap();
        assert!(std::fs::read(manifest_file(&dir)).unwrap().starts_with(&bytes));
        assert_eq!((listed(&dir), records(&dir)), (vec![5], 2));
    }

    // The list ends in a byte of its own: a record of every length of it
    // decodes as what it is, and so does one without.
    #[test]
    fn value_log_generation_list_tells_a_record_with_it_from_one_without() {
        for (tables, generations) in [(0, 0), (1, 1), (2, 2), (3, 7), (40, 9)] {
            let mut manifest = Manifest::new();
            (0..tables).for_each(|id| manifest.add_sstable(wide_meta(id)));
            manifest.update_generations(&[], 1..=generations);
            let edit = || ManifestEdit::snapshot(&manifest);
            let with = Record::new(edit(), &manifest).encode().unwrap();
            let without = encode_record(&edit()).unwrap();
            assert_eq!((with.len() % ARCHIVE_ALIGN, without.len() % ARCHIVE_ALIGN), (1, 0));
            for (record, listed) in [(with, generations), (without, 0)] {
                let decoded = Record::decode(&record[RECORD_HEADER_LEN..]).unwrap();
                assert_eq!(decoded.edit.added.len(), tables as usize);
                assert_eq!(decoded.generations, (1..=listed).collect::<Vec<_>>());
            }
        }
    }

    #[test]
    fn test_manifest_basic() {
        let mut manifest = Manifest::new();

        let meta = SSTableMetadata {
            file_id: 1,
            level: 0,
            smallest_key: b"a".to_vec(),
            largest_key: b"z".to_vec(),
            file_size: 1024,
            max_timestamp: 0,
        };

        manifest.add_sstable(meta.clone());

        assert_eq!(manifest.total_sstables(), 1);
        assert_eq!(manifest.get_level(0).len(), 1);
        assert_eq!(manifest.get_level(0)[0], meta);
    }

    #[test]
    fn test_manifest_remove() {
        let mut manifest = Manifest::new();

        manifest.add_sstable(SSTableMetadata {
            file_id: 1,
            level: 0,
            smallest_key: b"a".to_vec(),
            largest_key: b"z".to_vec(),
            file_size: 1024,
            max_timestamp: 0,
        });

        manifest.add_sstable(SSTableMetadata {
            file_id: 2,
            level: 0,
            smallest_key: b"b".to_vec(),
            largest_key: b"y".to_vec(),
            file_size: 2048,
            max_timestamp: 0,
        });

        assert_eq!(manifest.total_sstables(), 2);

        let removed = manifest.remove_sstable(0, 1);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().file_id, 1);

        assert_eq!(manifest.total_sstables(), 1);
    }

    #[test]
    fn test_manifest_find_overlapping() {
        let mut manifest = Manifest::new();

        // Add SSTables with different key ranges
        manifest.add_sstable(SSTableMetadata {
            file_id: 1,
            level: 1,
            smallest_key: InternalKey::new(b"a".to_vec(), Timestamp::new(10)).encode(),
            largest_key: InternalKey::new(b"d".to_vec(), Timestamp::new(10)).encode(),
            file_size: 1024,
            max_timestamp: 0,
        });

        manifest.add_sstable(SSTableMetadata {
            file_id: 2,
            level: 1,
            smallest_key: InternalKey::new(b"e".to_vec(), Timestamp::new(10)).encode(),
            largest_key: InternalKey::new(b"h".to_vec(), Timestamp::new(10)).encode(),
            file_size: 1024,
            max_timestamp: 0,
        });

        manifest.add_sstable(SSTableMetadata {
            file_id: 3,
            level: 1,
            smallest_key: InternalKey::new(b"i".to_vec(), Timestamp::new(10)).encode(),
            largest_key: InternalKey::new(b"z".to_vec(), Timestamp::new(10)).encode(),
            file_size: 1024,
            max_timestamp: 0,
        });

        // Find overlapping with range [c, f]
        let overlapping = manifest.find_overlapping_sstables(1, b"c", b"f");
        assert_eq!(overlapping.len(), 2); // Should find file 1 and 2

        assert!(overlapping.iter().any(|m| m.file_id == 1));
        assert!(overlapping.iter().any(|m| m.file_id == 2));
    }

    #[test]
    fn test_manifest_manager() -> Result<()> {
        crate::core::engine_runtime::block_on(async {
            let temp_dir = TempDir::new()?;
            let manager = ManifestManager::new(temp_dir.path());

            // Create and save manifest
            let mut manifest = Manifest::new();
            manifest.add_sstable(SSTableMetadata {
                file_id: 42,
                level: 1,
                smallest_key: b"key1".to_vec(),
                largest_key: b"key999".to_vec(),
                file_size: 4096,
                max_timestamp: 0,
            });

            manager.save(&manifest).await?;

            // Load it back
            let loaded = manager.load().await?.unwrap();

            assert_eq!(loaded.total_sstables(), 1);
            assert_eq!(loaded.get_level(1)[0].file_id, 42);

            Ok(())
        })
    }

    fn meta(file_id: u64) -> SSTableMetadata {
        SSTableMetadata {
            file_id,
            level: 0,
            smallest_key: b"a".to_vec(),
            largest_key: b"z".to_vec(),
            file_size: 1,
            max_timestamp: 0,
        }
    }

    // Interleaving: an older snapshot (v_n) saved after a newer one (v_{n+1})
    // must not overwrite it -- v_{n+1} is a superset of v_n's mutations.
    #[test]
    fn test_save_rejects_stale_version_after_interleaving() -> Result<()> {
        crate::core::engine_runtime::block_on(async {
            let temp_dir = TempDir::new()?;
            let manager = ManifestManager::new(temp_dir.path());

            let mut manifest = Manifest::new();
            manifest.add_sstable(meta(1)); // version 1
            let stale = manifest.clone();

            manifest.add_sstable(meta(2)); // version 2
            let newer = manifest.clone();

            // The newer snapshot lands first, then the stale one races in.
            manager.save(&newer).await?;
            manager.save(&stale).await?;

            let on_disk = ManifestManager::new(temp_dir.path()).load().await?.unwrap();
            assert_eq!(on_disk.version, newer.version);
            assert_eq!(on_disk.total_sstables(), 2, "the stale save must not have overwritten file 2");

            Ok(())
        })
    }

    // load() must seed the guard from the version on disk -- a fresh
    // ManifestManager (as after a restart) rejects a stale save just as the
    // instance that wrote that version would.
    #[test]
    fn test_load_seeds_guard_against_stale_save_after_reopen() -> Result<()> {
        crate::core::engine_runtime::block_on(async {
            let temp_dir = TempDir::new()?;
            let manager = ManifestManager::new(temp_dir.path());

            let mut manifest = Manifest::new();
            manifest.add_sstable(meta(1)); // version 1
            manager.save(&manifest).await?;

            let reopened = ManifestManager::new(temp_dir.path());
            let loaded = reopened.load().await?.unwrap();
            assert_eq!(loaded.version, 1);

            // Same version as what's already on disk, but different content --
            // constructed directly (not via add_sstable) so staleness comes from
            // the version alone, not a mutation this manager never saw.
            let stale = Manifest { levels: vec![vec![meta(99)]], version: 1, ..Manifest::new() };
            reopened.save(&stale).await?;

            let on_disk = ManifestManager::new(temp_dir.path()).load().await?.unwrap();
            assert_eq!(on_disk.total_sstables(), 1, "the stale post-reopen save must be a no-op");
            assert_eq!(on_disk.get_level(0)[0].file_id, 1);

            Ok(())
        })
    }

    // A save whose caller is dropped once its I/O has started (a cancelled
    // request, a shutdown) still finishes before the next save starts:
    // the newer save succeeds and is what ends up on disk.
    #[test]
    fn a_save_dropped_mid_io_does_not_race_the_next_save() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let mut manifest = Manifest::new();
        manifest.add_sstable(meta(1)); // version 1
        let older = manifest.clone();
        manifest.add_sstable(meta(2)); // version 2
        let newer = manifest.clone();

        crate::core::engine_runtime::block_on(async {
            let manager = ManifestManager::new(temp_dir.path());
            let mut dropped = Box::pin(manager.save(&older));
            assert!(futures::poll!(dropped.as_mut()).is_pending(), "the first poll starts the I/O");
            drop(dropped);
            manager.save(&newer).await
        })?;

        let on_disk = crate::core::engine_runtime::block_on(ManifestManager::new(temp_dir.path()).load())?.unwrap();
        assert_eq!(on_disk.version, newer.version);
        assert_eq!(on_disk.total_sstables(), 2);
        Ok(())
    }

    // The stale-save guard outlives a dropped save: once its I/O has put a
    // version on disk, an older snapshot saved afterwards is still skipped.
    #[test]
    fn a_save_dropped_mid_io_still_guards_against_stale_saves() -> Result<()> {
        let temp_dir = TempDir::new()?;
        let mut manifest = Manifest::new();
        manifest.add_sstable(meta(1)); // version 1
        let stale = manifest.clone();
        manifest.add_sstable(meta(2)); // version 2
        let newer = manifest.clone();

        crate::core::engine_runtime::block_on(async {
            let manager = ManifestManager::new(temp_dir.path());
            let mut dropped = Box::pin(manager.save(&newer));
            assert!(futures::poll!(dropped.as_mut()).is_pending(), "the first poll starts the I/O");
            drop(dropped);
            let written = async {
                while !temp_dir.path().join("MANIFEST").exists() {
                    compio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            compio::time::timeout(Duration::from_secs(10), written).await.expect("the dropped save wrote no manifest");
            manager.save(&stale).await
        })?;

        let on_disk = crate::core::engine_runtime::block_on(ManifestManager::new(temp_dir.path()).load())?.unwrap();
        assert_eq!(on_disk.version, newer.version);
        assert_eq!(on_disk.total_sstables(), 2, "the stale save must have been skipped");
        Ok(())
    }

    // A save whose sync fails deletes its temporary file and leaves the
    // manifest on disk as it was. A manager that has neither loaded nor saved
    // writes the file anew.
    #[test]
    fn test_a_failed_save_leaves_no_temporary_file() -> Result<()> {
        crate::core::engine_runtime::block_on(async {
            let temp_dir = TempDir::new()?;
            let mut manifest = Manifest::new();
            manifest.add_sstable(meta(1));
            ManifestManager::new(temp_dir.path()).save(&manifest).await?;

            let manager = ManifestManager::new(temp_dir.path());
            manifest.add_sstable(meta(2));
            let temp_path = temp_dir.path().join("MANIFEST.tmp");
            crate::storage::test_fault::fail_syncs_of(&temp_path);
            let saved = manager.save(&manifest).await;
            crate::storage::test_fault::allow_syncs_of(&temp_path);
            assert!(saved.is_err());
            assert!(!temp_path.exists());
            assert_eq!(ManifestManager::new(temp_dir.path()).load().await?.unwrap().total_sstables(), 1);
            Ok(())
        })
    }

    /// What [`ManifestManager::load`] finds in `dir`.
    fn load_from(dir: &Path) -> Result<Option<Manifest>> {
        crate::core::engine_runtime::block_on(ManifestManager::new(dir).load())
    }

    // SSTables without the manifest beside them are damage; a temporary file
    // of an unfinished write is none, and its directory a new store.
    #[test]
    fn damaged_manifest_missing_beside_sstables_stops_the_load() {
        let dir = TempDir::new().unwrap();
        let temporary = dir.path().join("sstable_000003.sst.tmp");
        std::fs::write(&temporary, b"x").unwrap();
        assert!(load_from(dir.path()).unwrap().is_none());

        std::fs::rename(&temporary, dir.path().join("sstable_000003.sst")).unwrap();
        let err = load_from(dir.path()).unwrap_err();
        let damaged = err.downcast_ref::<DamagedData>().expect("DamagedData");
        assert_eq!(damaged.path, dir.path().join("MANIFEST"));
        let text = damaged.to_string();
        let what = "the manifest is missing, but its directory holds SSTable files";
        assert!(text.contains(what), "{text}");
        assert!(text.ends_with(&format!("; {}", crate::storage::STORE_FILE_REMEDY)), "{text}");
    }

    #[test]
    fn damaged_manifest_unparseable_stops_the_load() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("MANIFEST");
        std::fs::write(&path, b"not json").unwrap();
        let err = load_from(dir.path()).unwrap_err();
        assert_eq!(err.downcast_ref::<DamagedData>().expect("DamagedData").path, path);
        assert!(err.to_string().contains("the manifest cannot be read (unknown format)"), "{err}");
    }

    /// A table of level 0 with 20-byte keys.
    fn wide_meta(file_id: u64) -> SSTableMetadata {
        SSTableMetadata { smallest_key: vec![b'a'; 20], largest_key: vec![b'z'; 20], ..meta(file_id) }
    }

    fn manifest_file(dir: &TempDir) -> PathBuf {
        dir.path().join("MANIFEST")
    }

    fn block_on_save(manager: &ManifestManager, manifest: &Manifest) -> Result<()> {
        engine_runtime::block_on(manager.save(manifest))
    }

    /// Fails unless the manifest in `dir` loads as `expected`.
    fn assert_loads(dir: &TempDir, expected: &Manifest) {
        let loaded = load_from(dir.path()).unwrap().unwrap();
        assert_eq!(loaded.filled_levels(), expected.filled_levels());
        assert_eq!((loaded.version, loaded.flushed_lsn), (expected.version, expected.flushed_lsn));
    }

    /// The offset behind each record of the file `bytes`, which consists of
    /// the magic and whole records.
    fn record_ends(bytes: &[u8]) -> Vec<usize> {
        assert!(bytes.starts_with(&MAGIC));
        let (mut at, mut ends) = (MAGIC.len(), Vec::new());
        while at < bytes.len() {
            let (len, checksum, payload) = split_record(&bytes[at..]).unwrap();
            assert_eq!(crc32fast::hash(&payload[..len]), checksum);
            at += RECORD_HEADER_LEN + len;
            ends.push(at);
        }
        ends
    }

    #[test]
    fn manifest_log_a_save_appends_only_the_change() {
        let dir = TempDir::new().unwrap();
        let manager = ManifestManager::new(dir.path());
        let mut manifest = Manifest::new();
        for id in 0..1000 {
            manifest.add_sstable(wide_meta(id));
        }
        block_on_save(&manager, &manifest).unwrap();

        let mut before = std::fs::read(manifest_file(&dir)).unwrap();
        let changes: [fn(&mut Manifest); 5] = [
            |manifest| manifest.add_sstable(wide_meta(1000)),
            |manifest| drop(manifest.remove_sstable(0, 500).unwrap()),
            |manifest| manifest.raise_flushed_lsn(77),
            |manifest| manifest.prepend_sstables(0, vec![wide_meta(1001), wide_meta(1002)]),
            |manifest| manifest.add_sstable(SSTableMetadata { level: 2, ..wide_meta(1003) }),
        ];
        for change in changes {
            change(&mut manifest);
            block_on_save(&manager, &manifest).unwrap();
            let after = std::fs::read(manifest_file(&dir)).unwrap();
            assert!(after.starts_with(&before));
            let grown = after.len() - before.len();
            assert!((1..=1024).contains(&grown), "{grown} bytes");
            assert_loads(&dir, &manifest);
            before = after;
        }
    }

    // A manager that loaded the file appends to it, too.
    #[test]
    fn manifest_log_a_save_after_a_load_appends() {
        let dir = TempDir::new().unwrap();
        let mut manifest = Manifest::new();
        manifest.add_sstable(meta(1));
        let writer = ManifestManager::new(dir.path());
        block_on_save(&writer, &manifest).unwrap();
        let before = std::fs::read(manifest_file(&dir)).unwrap();

        let manager = ManifestManager::new(dir.path());
        engine_runtime::block_on(manager.load()).unwrap();
        let lengths = |manager: &ManifestManager| {
            let saved = manager.saved.try_lock().unwrap();
            saved.durable.as_ref().map(|durable| (durable.len, durable.snapshot_len))
        };
        assert_eq!(lengths(&manager), Some((before.len() as u64, before.len() as u64 - 8)));
        assert_eq!(lengths(&writer), lengths(&manager));
        manifest.add_sstable(meta(2));
        block_on_save(&manager, &manifest).unwrap();
        let after = std::fs::read(manifest_file(&dir)).unwrap();
        assert!(after.starts_with(&before));
        assert_eq!(record_ends(&after).len(), 2);
        assert_loads(&dir, &manifest);
    }

    // Tables in another order than the saved ones, which no record can
    // express, and a mark taken away write the file anew.
    #[test]
    fn manifest_log_a_change_no_record_expresses_is_written_as_a_snapshot() {
        let dir = TempDir::new().unwrap();
        let manager = ManifestManager::new(dir.path());
        let marks = UpgradeMarks { first_generation: 2, first_sstable: 7 };
        let mut manifest = Manifest { upgrade: Some(marks), ..Manifest::new() };
        manifest.add_sstable(meta(1));
        manifest.add_sstable(meta(2));
        block_on_save(&manager, &manifest).unwrap();
        manifest.add_sstable(meta(3));
        block_on_save(&manager, &manifest).unwrap();
        assert_eq!(load_from(dir.path()).unwrap().unwrap().upgrade, Some(marks), "a record keeps the mark");

        let changes: [fn(&mut Manifest); 2] = [|manifest| manifest.levels[0].reverse(), |manifest| manifest.upgrade = None];
        for change in changes {
            change(&mut manifest);
            manifest.version += 1;
            block_on_save(&manager, &manifest).unwrap();
            assert_eq!(record_ends(&std::fs::read(manifest_file(&dir)).unwrap()).len(), 1);
            assert_loads(&dir, &manifest);
            assert_eq!(load_from(dir.path()).unwrap().unwrap().upgrade, manifest.upgrade);
        }
    }

    /// Three saves, each of another table: the file and the manifests.
    fn three_saves(dir: &TempDir) -> (Vec<u8>, Vec<Manifest>) {
        let manager = ManifestManager::new(dir.path());
        let mut manifest = Manifest::new();
        let mut saved = Vec::new();
        for id in 1..=3 {
            manifest.add_sstable(meta(id));
            block_on_save(&manager, &manifest).unwrap();
            saved.push(manifest.clone());
        }
        (std::fs::read(manifest_file(dir)).unwrap(), saved)
    }

    // What an interrupted save can leave behind the last whole record: a
    // part of the next one, cut in its header or its payload, or zeros where
    // the file system saved the length before the data.
    #[test]
    fn manifest_log_a_torn_tail_is_cut_before_the_next_save() {
        let dir = TempDir::new().unwrap();
        let (bytes, saved) = three_saves(&dir);
        let ends = record_ends(&bytes);
        let zeros = |from: usize, count: usize| [&bytes[..from], &vec![0; count]].concat();
        let torn = [
            (bytes[..bytes.len() - 3].to_vec(), 2),
            (bytes[..ends[1] + 1].to_vec(), 2),
            (bytes[..ends[1] + 7].to_vec(), 2),
            (bytes[..ends[1] + 8].to_vec(), 2),
            (zeros(ends[2], 4096), 3),
            (zeros(ends[2], 1), 3),
            (zeros(ends[1], ends[2] - ends[1]), 2),
        ];
        for (file, whole) in torn {
            std::fs::write(manifest_file(&dir), &file).unwrap();
            let log = crate::storage::test_log::LogLines::capture();
            let manager = ManifestManager::new(dir.path());
            let mut manifest = engine_runtime::block_on(manager.load()).unwrap().unwrap();
            assert_eq!(manifest.levels, saved[whole - 1].levels, "{} bytes", file.len());
            let line = format!(
                "the manifest {} ends in an incomplete record from an interrupted save; the next save removes it",
                manifest_file(&dir).display()
            );
            assert_eq!(log.with(&line).len(), 1);

            manifest.add_sstable(meta(4));
            block_on_save(&manager, &manifest).unwrap();
            let after = std::fs::read(manifest_file(&dir)).unwrap();
            assert!(after.starts_with(&bytes[..ends[whole - 1]]));
            assert_eq!(record_ends(&after).len(), whole + 1);
            assert_loads(&dir, &manifest);
        }

        std::fs::write(manifest_file(&dir), &bytes).unwrap();
        let log = crate::storage::test_log::LogLines::capture();
        load_from(dir.path()).unwrap();
        assert!(log.with("incomplete record").is_empty());
    }

    /// What the load of the manifest file `bytes` says is wrong with it.
    fn fault_of(bytes: &[u8]) -> String {
        let dir = TempDir::new().unwrap();
        std::fs::write(manifest_file(&dir), bytes).unwrap();
        let err = load_from(dir.path()).unwrap_err();
        let damaged = err.downcast_ref::<DamagedData>().unwrap_or_else(|| panic!("no DamagedData: {err:#}"));
        assert_eq!(damaged.path, manifest_file(&dir));
        let fault = damaged.what.strip_prefix("the manifest cannot be read (").and_then(|what| what.strip_suffix(')'));
        fault.unwrap_or_else(|| panic!("{}", damaged.what)).to_string()
    }

    // A damaged record is damage wherever it stands, also the last one, and
    // whatever part of it: a length that now reaches beyond the file is no
    // interrupted save. A snapshot is never incomplete.
    #[test]
    fn manifest_log_a_damaged_record_before_the_end_is_damaged_data() {
        let dir = TempDir::new().unwrap();
        let (bytes, _) = three_saves(&dir);
        let ends = record_ends(&bytes);
        let flipped = |at: usize| {
            let mut bytes = bytes.clone();
            bytes[at] ^= 1;
            bytes
        };
        for (at, fault) in [
            (0, "unknown format"),
            (7, "unknown format"),
            (ends[0] - 1, "checksum mismatch in record 1"),
            (ends[0] + 4, "checksum mismatch in record 2"),
            (ends[0] + 8, "checksum mismatch in record 2"),
            (ends[1] + 8, "checksum mismatch in record 3"),
            (ends[2] - 1, "checksum mismatch in record 3"),
            (MAGIC.len() + 2, "checksum mismatch in record 1"),
            (ends[0] + 2, "checksum mismatch in record 2"),
            (ends[1] + 2, "checksum mismatch in record 3"),
        ] {
            assert_eq!(fault_of(&flipped(at)), fault, "byte {at}");
        }
        assert_eq!(fault_of(b""), "unknown format");
        assert_eq!(fault_of(&bytes[..8]), "record 1 cannot be decoded");
        assert_eq!(fault_of(&[&bytes[..8], &[0; 64]].concat()), "record 1 cannot be decoded");
        assert_eq!(fault_of(&bytes[..ends[0] - 1]), "checksum mismatch in record 1");
        let no_edit = [&3u32.to_le_bytes()[..], &crc32fast::hash(b"abc").to_le_bytes(), b"abc"].concat();
        assert_eq!(fault_of(&[&bytes[..], &no_edit].concat()), "record 4 cannot be decoded");
    }

    /// Version, removed ids and added tables with their position.
    type Edit = (u64, Vec<u64>, Vec<(u64, SSTableMetadata)>);

    /// A manifest file of `edits`.
    fn log_of(edits: Vec<Edit>) -> Vec<u8> {
        let records = edits.into_iter().map(|(version, removed, added)| {
            let added = added.into_iter().map(|(position, table)| AddedTable { level: 0, position, table }).collect();
            encode_record(&ManifestEdit { version, flushed_lsn: 0, removed, added, upgrade: None }).unwrap()
        });
        std::iter::once(MAGIC.to_vec()).chain(records).flatten().collect()
    }

    #[test]
    fn manifest_log_rejects_contradicting_tables() {
        let first = || (1, vec![], vec![(0, meta(1))]);
        let elsewhere = SSTableMetadata { level: 2, ..meta(2) };
        let reversed = SSTableMetadata { smallest_key: b"z".to_vec(), largest_key: b"a".to_vec(), ..meta(2) };
        let cases = [
            (vec![first(), (2, vec![], vec![(1, meta(1))])], "SSTable 1 is listed twice"),
            (vec![first(), (2, vec![], vec![(1, elsewhere)])], "SSTable 2 is listed at level 0 but records level 2"),
            (vec![first(), (2, vec![], vec![(1, reversed)])], "SSTable 2 has a smallest key above its largest key"),
            (vec![first(), (2, vec![9], vec![])], "record 2 removes SSTable 9, which is not listed"),
            (vec![first(), (2, vec![], vec![(2, meta(2))])], "record 2 places SSTable 2 beyond the end of level 0"),
            (vec![(2, vec![], vec![]), (1, vec![], vec![])], "record 2 lowers the version"),
        ];
        for (edits, fault) in cases {
            assert_eq!(fault_of(&log_of(edits)), fault);
        }
        let single_key = SSTableMetadata { largest_key: b"a".to_vec(), ..meta(2) };
        let dir = TempDir::new().unwrap();
        std::fs::write(manifest_file(&dir), log_of(vec![first(), (1, vec![1], vec![(0, single_key)])])).unwrap();
        assert_eq!(load_from(dir.path()).unwrap().unwrap().levels[0][0].file_id, 2);
    }

    #[test]
    fn manifest_log_rewrites_itself_when_the_changes_outgrow_the_snapshot() {
        assert!(!outgrown(2 * 100 + 65_536, 100));
        assert!(outgrown(2 * 100 + 65_537, 100));

        // In memory: 3000 syncs of a disk take seconds.
        let dir = TempDir::new_in("/dev/shm").unwrap();
        let manager = ManifestManager::new(dir.path());
        let mut manifest = Manifest::new();
        for id in 0..10 {
            manifest.add_sstable(wide_meta(id));
        }
        let (mut largest, mut rewrites, mut last) = (0, 0, 0);
        engine_runtime::block_on(async {
            manager.save(&manifest).await.unwrap();
            for i in 0..3000 {
                if i % 2 == 0 {
                    manifest.add_sstable(wide_meta(10));
                } else {
                    manifest.remove_sstable(0, 10).unwrap();
                }
                manager.save(&manifest).await.unwrap();
                let len = std::fs::metadata(manifest_file(&dir)).unwrap().len();
                rewrites += u32::from(len < last);
                largest = largest.max(len);
                last = len;
            }
        });
        let bytes = std::fs::read(manifest_file(&dir)).unwrap();
        let snapshot_len = (record_ends(&bytes)[0] - MAGIC.len()) as u64;
        assert!(largest <= 2 * snapshot_len + 65_536, "{largest} bytes over a snapshot of {snapshot_len}");
        assert!(rewrites > 0 && largest > 60_000, "{rewrites} rewrites, {largest} bytes at most");
        assert_loads(&dir, &manifest);
    }

    // A write or sync that failed leaves the end of the file unknown: the
    // next save writes it anew.
    #[test]
    fn manifest_log_a_failed_save_is_rewritten_by_the_next() {
        use crate::storage::test_fault;
        let dir = TempDir::new().unwrap();
        let faults: [fn(&Path); 3] = [
            |dir| test_fault::fail_next_writes(&dir.join("MANIFEST"), libc::EIO, 1),
            |dir| test_fault::fail_next_syncs_in(dir, 1),
            |dir| test_fault::fail_writes_in(dir),
        ];
        let manager = ManifestManager::new(dir.path());
        let mut manifest = Manifest::new();
        manifest.add_sstable(meta(1));
        block_on_save(&manager, &manifest).unwrap();
        for (fail, id) in faults.into_iter().zip(2..) {
            fail(dir.path());
            manifest.add_sstable(meta(id));
            assert!(block_on_save(&manager, &manifest).is_err());
            test_fault::allow_writes_in(dir.path());
            block_on_save(&manager, &manifest).unwrap();
            assert_eq!(record_ends(&std::fs::read(manifest_file(&dir)).unwrap()).len(), 1);
            assert_loads(&dir, &manifest);
        }
    }

    // A new file counts only once its name is durable.
    #[test]
    fn manifest_log_a_rewrite_syncs_its_directory() {
        use crate::storage::test_fault;
        let dir = TempDir::new().unwrap();
        let manager = ManifestManager::new(dir.path());
        let mut manifest = Manifest::new();
        manifest.add_sstable(meta(1));
        test_fault::fail_syncs_of(dir.path());
        let saved = block_on_save(&manager, &manifest);
        test_fault::allow_syncs_of(dir.path());
        assert!(format!("{:#}", saved.unwrap_err()).contains("directory of the manifest"));
        block_on_save(&manager, &manifest).unwrap();
        assert_loads(&dir, &manifest);
    }

    #[test]
    fn manifest_log_the_previous_format_is_an_error_but_no_damage() {
        let dir = TempDir::new().unwrap();
        for json in [&b"{}"[..], b"\n  {\"levels\": []}"] {
            std::fs::write(manifest_file(&dir), json).unwrap();
            let err = load_from(dir.path()).unwrap_err();
            assert!(!err.is::<DamagedData>(), "{err:#}");
            let path = manifest_file(&dir);
            let text = format!("the manifest {} has the previous format; opening its store converts it", path.display());
            assert_eq!(err.to_string(), text);
        }
    }

    #[test]
    fn wal_lsn_limit_flushed_lsn_above_the_highest_lsn_stops_the_load() {
        let dir = TempDir::new().unwrap();
        let load_with = |flushed_lsn| {
            let manifest = Manifest { version: 1, flushed_lsn, ..Manifest::new() };
            crate::core::engine_runtime::block_on(ManifestManager::new(dir.path()).save(&manifest)).unwrap();
            load_from(dir.path())
        };
        assert_eq!(load_with(MAX_LSN).unwrap().unwrap().flushed_lsn, MAX_LSN);
        for (flushed_lsn, shown) in [(MAX_LSN + 1, "9223372036854775808"), (u64::MAX, "18446744073709551615")] {
            let err = load_with(flushed_lsn).unwrap_err();
            let damaged = err.downcast_ref::<DamagedData>().expect("DamagedData");
            assert_eq!(damaged.path, dir.path().join("MANIFEST"));
            assert_eq!(
                damaged.what,
                format!("the manifest holds the flushed LSN {shown}, above 9223372036854775807, the highest LSN a log can reach")
            );
            assert_eq!(damaged.remedy, crate::storage::STORE_FILE_REMEDY);
        }
    }

    // A path the operating system does not resolve is neither damage nor a
    // new store; a directory that does not exist yet is a new one.
    #[test]
    fn damaged_manifest_unreachable_is_an_error_not_a_new_store() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let manager = ManifestManager::new(&file);
        let failures = [
            load_from(&file).map(drop).unwrap_err(),
            manager.exists().map(drop).unwrap_err(),
            manager.missing_beside_sstables().map(drop).unwrap_err(),
        ];
        for err in failures {
            assert!(!err.is::<DamagedData>(), "{err:#}");
            let text = format!("cannot read the manifest {}", file.join("MANIFEST").display());
            assert!(format!("{err:#}").contains(&text), "{err:#}");
        }

        crate::storage::test_fault::fail_next_reads(dir.path(), libc::EACCES, 1);
        let unlistable = load_from(dir.path()).unwrap_err();
        std::fs::create_dir(dir.path().join("MANIFEST")).unwrap();
        let directory = load_from(dir.path()).unwrap_err();
        for err in [unlistable, directory] {
            assert!(!err.is::<DamagedData>(), "{err:#}");
            let text = format!("cannot read the manifest {}", dir.path().join("MANIFEST").display());
            assert!(format!("{err:#}").contains(&text), "{err:#}");
        }
        assert!(load_from(&dir.path().join("absent")).unwrap().is_none());
    }

    // Normal path: sequential, non-racing saves each carry a higher version
    // than the last and must both actually write.
    #[test]
    fn test_sequential_saves_both_persist() -> Result<()> {
        crate::core::engine_runtime::block_on(async {
            let temp_dir = TempDir::new()?;
            let manager = ManifestManager::new(temp_dir.path());

            let mut manifest = Manifest::new();
            manifest.add_sstable(meta(1)); // version 1
            manager.save(&manifest).await?;

            manifest.add_sstable(meta(2)); // version 2
            manager.save(&manifest).await?;

            let on_disk = manager.load().await?.unwrap();
            assert_eq!(on_disk.version, 2);
            assert_eq!(on_disk.total_sstables(), 2);

            Ok(())
        })
    }
}
