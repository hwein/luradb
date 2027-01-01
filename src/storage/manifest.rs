//! Manifest file for LSM-Tree metadata.
//!
//! The manifest tracks which SSTables exist at which levels,
//! enabling recovery after crashes.

use crate::core::engine_runtime::spawn_io;
use crate::core::wal::MAX_LSN;
use crate::engines::lsm::key::{InternalKey, Timestamp};
use crate::storage::file_manager::parse_sstable_id;
use crate::storage::DamagedData;
use serde::{Serialize, Deserialize};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use anyhow::{Result, Context};
use compio::fs::OpenOptions;
use compio::io::AsyncWriteAtExt;
use tokio::sync::Mutex;

/// Metadata for a single SSTable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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
    /// order makes it underivable from `largest_key`. Manifests written
    /// before this field load as 0.
    #[serde(default)]
    pub max_timestamp: u64,
}

/// The manifest contains all metadata about SSTables in the system.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Manifest {
    /// All SSTables organized by level
    /// levels[0] = L0, levels[1] = L1, etc.
    pub levels: Vec<Vec<SSTableMetadata>>,

    /// Sequence number for manifest versions
    pub version: u64,

    /// The LSN up to which every record of this instance's write-ahead log
    /// is in the SSTables listed here; recovery replays only the records
    /// above it. Manifests written before this field load as 0.
    #[serde(default)]
    pub flushed_lsn: u64,
}

impl Manifest {
    /// Creates a new empty manifest.
    pub fn new() -> Self {
        Self {
            levels: Vec::new(),
            version: 0,
            flushed_lsn: 0,
        }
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
    /// Highest `Manifest.version` durably saved so far.
    /// `version` only grows under the caller's manifest write lock, so a
    /// save at or below this is a stale snapshot losing a race against a
    /// newer save already on disk -- guards against a lost update between
    /// concurrent flush/compaction/GC saves. A save's I/O task holds the
    /// lock until its rename, even when the caller is dropped.
    last_saved_version: Arc<Mutex<u64>>,
}

impl ManifestManager {
    /// Creates a new manifest manager.
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        let manifest_path = base_dir.as_ref().join("MANIFEST");
        Self { manifest_path, last_saved_version: Arc::new(Mutex::new(0)) }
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

    /// Loads the manifest from disk and seeds the stale-save guard from its
    /// version. `None` is a new store: no manifest and no SSTables. Fails
    /// with [`DamagedData`] if the manifest is missing beside SSTables, its
    /// content is none or its flushed LSN is above [`MAX_LSN`].
    pub async fn load(&self) -> Result<Option<Manifest>> {
        let path = self.manifest_path.clone();
        let data = match spawn_io(async move { compio::fs::read(path).await }).await {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return self.missing_beside_sstables()?.map_or(Ok(None), |damaged| Err(damaged.into()));
            }
            data => data.with_context(|| self.unreadable())?,
        };
        let manifest: Manifest = serde_json::from_slice(&data).map_err(|e| {
            DamagedData::store_file(&self.manifest_path, format!("the manifest cannot be read ({e})"))
        })?;
        let flushed = manifest.flushed_lsn;
        if flushed > MAX_LSN {
            let what =
                format!("the manifest holds the flushed LSN {flushed}, above {MAX_LSN}, the highest LSN a log can reach");
            return Err(DamagedData::store_file(&self.manifest_path, what).into());
        }

        *self.last_saved_version.lock().await = manifest.version;

        Ok(Some(manifest))
    }

    /// Saves the manifest to disk atomically.
    ///
    /// A no-op if `manifest.version` is at or below the last version saved
    /// here: the newer state is already persisted, so overwriting it with
    /// this stale snapshot would be the bug, not skipping it.
    pub async fn save(&self, manifest: &Manifest) -> Result<()> {
        let mut last_saved = Arc::clone(&self.last_saved_version).lock_owned().await;
        if manifest.version <= *last_saved {
            tracing::debug!(
                version = manifest.version,
                last_saved_version = *last_saved,
                "skipping stale manifest save"
            );
            return Ok(());
        }

        let temp_path = self.manifest_path.with_extension("tmp");
        let manifest_path = self.manifest_path.clone();
        let version = manifest.version;

        // Serialize to JSON
        let data = serde_json::to_vec_pretty(manifest)
            .context("Failed to serialize manifest")?;

        // One I/O task from the temporary file to the rename or its removal,
        // holding the guard: it runs to its end even if the caller is
        // dropped, and the next save cannot touch the temporary file before.
        spawn_io(async move {
            let saved: Result<()> = async {
                #[cfg(test)]
                crate::storage::test_fault::check(&temp_path).context("Failed to create temporary manifest")?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&temp_path)
                    .await
                    .context("Failed to create temporary manifest")?;

                file.write_all_at(data, 0).await.0.context("Failed to write manifest")?;
                #[cfg(test)]
                crate::storage::test_fault::check_sync(&temp_path).context("Failed to sync manifest")?;
                file.sync_all().await.context("Failed to sync manifest")?;

                // Atomic rename
                compio::fs::rename(&temp_path, &manifest_path)
                    .await
                    .context("Failed to rename manifest")
            }
            .await;
            if saved.is_err() {
                crate::storage::file_manager::remove_temporary(&temp_path).await;
                return saved;
            }
            #[cfg(test)]
            crate::storage::test_trace::record(&manifest_path, "save");

            *last_saved = version;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::TempDir;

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
            let stale = Manifest { levels: vec![vec![meta(99)]], version: 1, flushed_lsn: 0 };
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
            while !temp_dir.path().join("MANIFEST").exists() {
                compio::time::sleep(Duration::from_millis(1)).await;
            }
            manager.save(&stale).await
        })?;

        let on_disk = crate::core::engine_runtime::block_on(ManifestManager::new(temp_dir.path()).load())?.unwrap();
        assert_eq!(on_disk.version, newer.version);
        assert_eq!(on_disk.total_sstables(), 2, "the stale save must have been skipped");
        Ok(())
    }

    // A save whose sync fails deletes its temporary file and leaves the
    // manifest on disk as it was.
    #[test]
    fn test_a_failed_save_leaves_no_temporary_file() -> Result<()> {
        crate::core::engine_runtime::block_on(async {
            let temp_dir = TempDir::new()?;
            let manager = ManifestManager::new(temp_dir.path());
            let mut manifest = Manifest::new();
            manifest.add_sstable(meta(1));
            manager.save(&manifest).await?;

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
        assert!(err.to_string().contains("the manifest cannot be read (expected"), "{err}");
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
