//! `vlog` module
//!
//! The Value Log (vLog) is an append-only file that stores large values
//! separately from the LSM-Tree index (WiscKey optimisation).
//!
//! Values below the inline threshold live directly in the MemTable;
//! everything larger is written here and referenced via a `ValuePointer`.
//!
//! The log is split into *generations*: exactly one generation is
//! active and takes appends, older ones are sealed and read-only until the
//! Janitor has copied their live values forward. A pointer therefore carries
//! the generation id (`file_id`) it was written to, and reads resolve it
//! through the generation map of the reader's own engine version.

use crate::core::engine_runtime;
use crate::storage::manifest::ManifestManager;
use crate::storage::DamagedData;
use anyhow::Context;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum VLogError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Partial write: expected {expected} bytes, wrote {wrote}")]
    PartialWrite { expected: usize, wrote: usize },
    /// The Janitor sealed this generation; the writer retries against the
    /// generation that is active now.
    #[error("Value log generation {id} is sealed")]
    Sealed { id: u32 },
    #[error("Unknown value log generation {id}")]
    UnknownGeneration { id: u32 },
    #[error("cannot open the value log {}: {error}", .path.display())]
    Open { path: PathBuf, error: std::io::Error },
}

/// Bytes of the header each generation starts with; its first value follows.
pub const HEADER_LEN: usize = 16;

const MAGIC: [u8; 8] = *b"LURAVLG\x01";

/// The header of generation `id`: the magic, the id and the CRC-32 of both.
pub fn header(id: u32) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[..8].copy_from_slice(&MAGIC);
    header[8..12].copy_from_slice(&id.to_le_bytes());
    let checksum = crc32fast::hash(&header[..12]);
    header[12..].copy_from_slice(&checksum.to_le_bytes());
    header
}

/// Why `found` is not the header of generation `id`, if it is not.
fn header_fault(found: &[u8; HEADER_LEN], id: u32) -> Option<String> {
    let [.., a, b, c, d, _, _, _, _] = *found;
    let found_id = u32::from_le_bytes([a, b, c, d]);
    if !found.starts_with(&MAGIC) {
        Some("unknown format".to_string())
    } else if *found != header(found_id) {
        Some("checksum mismatch in the header".to_string())
    } else if found_id != id {
        Some(format!("it is generation {found_id}, expected {id}"))
    } else {
        None
    }
}

/// What a file that is to be a generation starts with.
enum Start {
    Header,
    /// A crash cut its creation off: it is at most a header long and has none
    /// yet. The header is synced before the first value goes behind it.
    Torn,
    /// Anything else, and what is wrong with it.
    Fault(String),
}

impl Start {
    /// The start of `file`, `len` bytes long, as generation `id`.
    fn of(file: &std::fs::File, len: u64, id: u32) -> std::io::Result<Self> {
        let mut found = [0; HEADER_LEN];
        if len >= HEADER_LEN as u64 {
            file.read_exact_at(&mut found, 0)?;
        }
        if len <= HEADER_LEN as u64 && found == [0; HEADER_LEN] {
            return Ok(Self::Torn);
        }
        Ok(header_fault(&found, id).map_or(Self::Header, Self::Fault))
    }
}

/// Whether [`VLog::open`] takes the file `path` as generation `id`.
pub(crate) fn opens_as(path: &Path, id: u32) -> std::io::Result<bool> {
    let file = std::fs::File::open(path)?;
    let start = Start::of(&file, file.metadata()?.len(), id)?;
    Ok(!matches!(start, Start::Fault(_)))
}

/// Append-only Value Log — one generation.
pub struct VLog {
    /// Write handle; appends write positionally on the engine ring.
    file: Arc<std::fs::File>,
    /// Read-only descriptor for positional reads: no cursor, no lock, any
    /// thread at once.
    reader: std::fs::File,
    /// Generation id, stamped into every `ValuePointer` written here.
    id: u32,
    /// Sealed generations reject appends but stay readable.
    sealed: AtomicBool,
    /// Monotonically increasing write cursor (byte offset of the next append).
    offset: AtomicU64,
    /// Filesystem path of the backing file (needed by the Janitor for GC).
    path: PathBuf,
    /// Test-only count of reads handed to the blocking pool.
    #[cfg(test)]
    offloaded: AtomicU64,
}

/// Cold reads on the blocking pool at a time, process-wide: enough to keep a
/// fast SSD's queue full, far below the pool's 512 threads that WAL commits
/// and file writes need as well.
const COLD_READ_LIMIT: usize = 64;

static COLD_READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(COLD_READ_LIMIT);

impl VLog {
    /// Opens or creates the canonical vLog, which is always generation 1. A
    /// start creates it only for a new store or after the Janitor deleted it,
    /// see [`refuse_damaged_store`].
    pub async fn new(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        Self::open(path, 1).await
    }

    /// Opens or creates the generation `id` vLog at `path`; fails with
    /// [`DamagedData`] if the file is not that generation.
    ///
    /// If the file already exists the cursor is positioned at the end so
    /// subsequent appends do not overwrite existing data.
    pub async fn open(path: impl AsRef<Path>, id: u32) -> anyhow::Result<Self> {
        let vlog = Self::open_file(path, id).await?;
        vlog.ensure_header().await?;
        Ok(vlog)
    }

    /// [`Self::open`] without a look at the header or writing one.
    #[cfg(test)]
    pub(crate) async fn open_unchecked(path: impl AsRef<Path>, id: u32) -> Result<Self, VLogError> {
        Self::open_file(path, id).await
    }

    /// Checks the header, or writes it into a file whose creation did not get
    /// that far, once the name of the file is durable: an SSTable may name
    /// any generation with a header.
    async fn ensure_header(&self) -> anyhow::Result<()> {
        let failed = |error| VLogError::Open { path: self.path.clone(), error };
        let len = self.size();
        match Start::of(&self.reader, len, self.id).map_err(failed)? {
            Start::Header => return Ok(()),
            Start::Torn => {}
            Start::Fault(fault) => {
                let what = format!("the value log cannot be read ({fault})");
                return Err(DamagedData::store_file(&self.path, what).into());
            }
        }
        crate::storage::sync_dirs(&[self.path.parent().unwrap_or(Path::new(""))]).await?;
        if len > 0 {
            tracing::info!(
                "the value log {} has an incomplete header from an interrupted start; it starts empty",
                self.path.display()
            );
            self.file.set_len(0).map_err(failed)?;
        }
        engine_runtime::write_all_at(&self.file, header(self.id).to_vec(), 0).await.map_err(failed)?;
        engine_runtime::sync(&self.file, true).await.map_err(failed)?;
        self.offset.store(HEADER_LEN as u64, Ordering::SeqCst);
        Ok(())
    }

    async fn open_file(path: impl AsRef<Path>, id: u32) -> Result<Self, VLogError> {
        let path = path.as_ref().to_path_buf();
        let opened = async {
            let mut options = compio::fs::OpenOptions::new();
            options.write(true).create(true).read(true);
            let file = engine_runtime::open(path.clone(), options).await?;
            let initial_size = file.metadata()?.len();
            Ok((file, initial_size, std::fs::File::open(&path)?))
        };
        let (file, initial_size, reader) =
            opened.await.map_err(|error| VLogError::Open { path: path.clone(), error })?;

        Ok(Self {
            file: Arc::new(file),
            reader,
            id,
            sealed: AtomicBool::new(false),
            offset: AtomicU64::new(initial_size),
            path,
            #[cfg(test)]
            offloaded: AtomicU64::new(0),
        })
    }

    /// Generation id of this log.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Seals this generation: further appends fail with [`VLogError::Sealed`],
    /// reads keep working.
    pub fn seal(&self) {
        self.sealed.store(true, Ordering::SeqCst);
    }

    pub fn is_sealed(&self) -> bool {
        self.sealed.load(Ordering::SeqCst)
    }

    /// Appends `value` to the log and returns its start offset.
    ///
    /// The returned offset together with `value.len()` and [`Self::id`] form a
    /// `ValuePointer` that the SSTable stores to identify this value later.
    pub async fn append(&self, value: &[u8]) -> Result<u64, VLogError> {
        if self.is_sealed() {
            return Err(VLogError::Sealed { id: self.id });
        }
        if value.is_empty() {
            return Ok(self.offset.load(Ordering::SeqCst));
        }
        #[cfg(test)]
        crate::storage::test_fault::check_write(&self.path)?;

        let offset = self.offset.fetch_add(value.len() as u64, Ordering::SeqCst);
        // Done before the pointer is handed out: reads go through `reader`,
        // not this handle.
        engine_runtime::write_all_at(&self.file, value.to_vec(), offset).await?;
        Ok(offset)
    }

    /// Makes every append that returned so far durable (`fdatasync`).
    pub async fn sync(&self) -> Result<(), VLogError> {
        #[cfg(test)]
        crate::storage::test_fault::check_sync(&self.path)?;
        engine_runtime::sync(&self.file, true).await?;
        #[cfg(test)]
        crate::storage::test_trace::record(&self.path, "sync");
        Ok(())
    }

    /// Returns the current size of the vLog in bytes.
    pub fn size_bytes(&self) -> u64 {
        self.offset.load(Ordering::Relaxed)
    }

    /// Reads `len` bytes starting at `offset`, positionally on this
    /// generation's own descriptor. Blocks the calling thread until the
    /// bytes are there; see [`Self::read_async`].
    pub fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, VLogError> {
        #[cfg(test)]
        crate::storage::test_fault::check_read(&self.path)?;
        let mut buf = vec![0u8; len];
        self.reader.read_exact_at(&mut buf, offset)?;
        Ok(buf)
    }

    /// Reads like [`Self::read`], but never waits for the disk on the calling
    /// thread: what the page cache holds is read in place, the rest on the
    /// blocking pool, by at most [`COLD_READ_LIMIT`] reads at a time.
    pub async fn read_async(self: &Arc<Self>, offset: u64, len: usize) -> Result<Vec<u8>, VLogError> {
        #[cfg(test)]
        crate::storage::test_fault::check_read(&self.path)?;
        let mut buf = vec![0u8; len];
        let cached = self.read_cached(&mut buf, offset);
        if cached == len {
            return Ok(buf);
        }
        self.read_rest(buf, offset, cached).await
    }

    /// Fills `buf[cached..]` from `offset + cached` on the blocking pool;
    /// `buf[..cached]` is already in place.
    async fn read_rest(self: &Arc<Self>, mut buf: Vec<u8>, offset: u64, cached: usize) -> Result<Vec<u8>, VLogError> {
        // Waits here, not in the pool: a read dropped meanwhile takes no thread.
        let permit = COLD_READS.acquire().await.map_err(|e| VLogError::Io(std::io::Error::other(e)))?;
        #[cfg(test)]
        self.offloaded.fetch_add(1, Ordering::Relaxed);
        let vlog = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            vlog.reader.read_exact_at(&mut buf[cached..], offset + cached as u64)?;
            Ok(buf)
        })
        .await
        .map_err(|e| VLogError::Io(std::io::Error::other(e)))?
    }

    /// Fills `buf` from `offset` as far as the page cache holds it, without
    /// blocking (`RWF_NOWAIT`); the bytes read, 0 on any error. A gap in the
    /// cache starts the kernel's readahead, so the call can return more than
    /// the cache held before it.
    fn read_cached(&self, buf: &mut [u8], offset: u64) -> usize {
        let iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        // SAFETY: `iov` describes `buf`, which outlives the call.
        let read = unsafe {
            libc::preadv2(self.reader.as_raw_fd(), &iov, 1, offset as libc::off_t, libc::RWF_NOWAIT)
        };
        usize::try_from(read).unwrap_or(0)
    }

    /// Returns the current logical size of the vLog in bytes.
    ///
    /// This equals the header plus the payload bytes that have been appended,
    /// which the Janitor uses to estimate the dead-byte ratio.
    pub fn size(&self) -> u64 {
        self.offset.load(Ordering::Relaxed)
    }

    /// Returns the filesystem path of this vLog file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Path of generation `id`: generation 1 is the canonical `base` path itself
/// (so pre-generation stores open unchanged), later ones are `<base>.<id>`.
pub fn generation_path(base: &Path, id: u32) -> PathBuf {
    if id <= 1 {
        return base.to_path_buf();
    }
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".{id}"));
    PathBuf::from(name)
}

/// The id that ends the name of a generation file as [`generation_path`]
/// writes it: 2 to `u32::MAX`, without a sign or a leading zero.
pub(crate) fn parse_generation(suffix: &str) -> Option<u32> {
    let id: u32 = suffix.parse().ok()?;
    (id >= 2 && id.to_string() == suffix).then_some(id)
}

/// The Janitor cannot number another generation.
#[derive(Error, Debug)]
#[error(
    "value log cleanup of {} is not possible: generation {} is the highest a value log can have; take a backup and \
     restore it into an empty data directory",
    .base.display(),
    u32::MAX
)]
pub(crate) struct NoGenerationLeft {
    pub base: PathBuf,
}

/// Ids of all generation files present next to `base`, ascending. Only a name
/// [`generation_path`] writes counts, see [`parse_generation`]. Generation 1
/// is always included: [`VLog::new`] creates the canonical file for a new
/// store and anew after the Janitor deleted it.
pub fn discover_generations(base: &Path) -> anyhow::Result<Vec<u32>> {
    let mut ids = vec![1u32];
    let dir = match base.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let prefix = match base.file_name().and_then(|n| n.to_str()) {
        Some(name) => format!("{name}."),
        None => return Ok(ids),
    };
    let unlistable = || format!("cannot list the value log directory {}", dir.display());
    let entries = match std::fs::read_dir(dir) {
        // No directory yet: only generation 1.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(ids),
        entries => entries.with_context(unlistable)?,
    };
    for entry in entries {
        let name = entry.with_context(unlistable)?.file_name();
        ids.extend(name.to_str().and_then(|n| n.strip_prefix(&prefix)).and_then(parse_generation));
    }
    ids.sort_unstable();
    Ok(ids)
}

/// What is wrong with a store that lacks the value log its manifest needs.
pub(crate) const MISSING_VALUE_LOG: &str = "the value log is missing, but the store has a manifest";

/// Fails with [`DamagedData`] if the store has SSTables but no manifest, or a
/// manifest but neither its canonical value log nor a later generation. Call
/// it before [`VLog::new`], which would create the missing file. Which
/// generations the SSTables need is in the manifest's list.
pub fn refuse_damaged_store(vlog_path: &Path, manifest: &ManifestManager) -> anyhow::Result<()> {
    if !manifest.exists()? {
        return manifest.missing_beside_sstables()?.map_or(Ok(()), |damaged| Err(damaged.into()));
    }
    let there =
        vlog_path.try_exists().with_context(|| format!("cannot open the value log {}", vlog_path.display()))?;
    if there || discover_generations(vlog_path)?.len() > 1 {
        return Ok(());
    }
    Err(DamagedData::store_file(vlog_path, MISSING_VALUE_LOG).into())
}

/// The error of a failed read of `len` bytes at `offset` of the value log
/// `path`: [`DamagedData`] if they lie beyond its end or the device cannot
/// read them.
pub(crate) fn read_failure(path: &Path, offset: u64, len: usize, error: VLogError) -> anyhow::Error {
    let what = match &error {
        VLogError::Io(e) if e.kind() == ErrorKind::UnexpectedEof => {
            format!("a value of {len} bytes at offset {offset} lies beyond the end of the value log")
        }
        VLogError::Io(e) if e.raw_os_error() == Some(libc::EIO) => {
            format!("the value of {len} bytes at offset {offset} cannot be read ({e})")
        }
        _ => return error.into(),
    };
    DamagedData::store_file(path, what).into()
}

/// `value`, read at `offset` of the value log `path`; [`DamagedData`] unless
/// `checksum`, which its pointer carries, is its CRC-32.
pub(crate) fn checked_value(path: &Path, offset: u64, value: Vec<u8>, checksum: u32) -> anyhow::Result<Vec<u8>> {
    if crc32fast::hash(&value) == checksum {
        return Ok(value);
    }
    let what = format!("the value of {} bytes at offset {offset} does not match its checksum", value.len());
    Err(DamagedData::store_file(path, what).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    // Only the spelling of `generation_path` counts, over the whole range.
    #[test]
    fn foreign_generation_name_is_not_a_value_log_generation() {
        let dir = tempfile::TempDir::new().unwrap();
        let base = dir.path().join("luradb.vlog");
        let endings =
            ["", ".0", ".1", ".2", ".03", ".+4", ".5x", ".06", ".4294967295", ".4294967296", ".upgrade.7"];
        for ending in endings {
            std::fs::write(dir.path().join(format!("luradb.vlog{ending}")), b"").unwrap();
        }
        std::fs::write(dir.path().join("lock"), b"").unwrap();
        assert_eq!(discover_generations(&base).unwrap(), [1, 2, 4294967295]);
    }

    // A sealed generation rejects appends but stays readable.
    #[test]
    fn test_sealed_vlog_rejects_append_but_reads() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let vlog = VLog::open(dir.path().join("vlog"), 1).await.unwrap();
            let offset = vlog.append(b"payload").await.unwrap();

            vlog.seal();
            assert!(vlog.is_sealed());
            match vlog.append(b"more").await {
                Err(VLogError::Sealed { id: 1 }) => {}
                other => panic!("expected Sealed, got {other:?}"),
            }
            assert_eq!(vlog.read(offset, 7).unwrap(), b"payload");
            assert_eq!(vlog.size(), 16 + 7, "the rejected append must not move the cursor");
        })
    }

    // Generation 1 keeps the canonical path so pre-generation stores open
    // unchanged; later generations get the `.<id>` suffix.
    #[test]
    fn test_generation_paths_and_discovery() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let base = dir.path().join("luradb.vlog");
            assert_eq!(generation_path(&base, 1), base);
            assert_eq!(generation_path(&base, 3), dir.path().join("luradb.vlog.3"));

            // Only the canonical file → generation 1 alone.
            VLog::new(&base).await.unwrap();
            assert_eq!(discover_generations(&base).unwrap(), vec![1]);

            VLog::open(generation_path(&base, 2), 2).await.unwrap();
            // Neither an unrelated file nor a non-numeric suffix is a generation.
            VLog::new(dir.path().join("other.vlog")).await.unwrap();
            VLog::new(dir.path().join("luradb.vlog.tmp")).await.unwrap();
            assert_eq!(discover_generations(&base).unwrap(), vec![1, 2]);
        })
    }

    // A generation gets its header only once its name is durable, so the next
    // open repeats a sync that failed; one with a header needs none.
    #[test]
    fn value_checksum_a_generation_with_a_header_has_a_durable_name() {
        use crate::storage::{test_fault, test_trace};
        engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("vlog.2");
            test_fault::fail_syncs_of(dir.path());
            let opened = VLog::open(&path, 2).await;
            test_fault::allow_syncs_of(dir.path());
            let text = format!("{:#}", opened.err().expect("the directory does not sync"));
            assert!(text.starts_with(&format!("sync {}: ", dir.path().display())), "{text}");
            assert_eq!(std::fs::read(&path).unwrap(), b"");

            test_trace::watch(dir.path());
            for _ in 0..2 {
                assert_eq!(VLog::open(&path, 2).await.unwrap().size(), 16);
                assert_eq!(test_trace::steps(dir.path()), ["sync ."]);
            }
            assert_eq!(std::fs::read(&path).unwrap(), header(2));
        })
    }

    // A directory that cannot be listed is an error; one that does not exist
    // yet holds generation 1 alone.
    #[test]
    fn damaged_vlog_unlistable_directory_is_an_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let err = discover_generations(&file.join("vlog")).unwrap_err();
        assert!(!err.is::<DamagedData>(), "{err:#}");
        let text = format!("cannot list the value log directory {}", file.display());
        assert!(format!("{err:#}").contains(&text), "{err:#}");
        assert_eq!(discover_generations(&dir.path().join("absent").join("vlog")).unwrap(), [1]);
    }

    /// The damage [`refuse_damaged_store`] finds.
    fn refused(vlog_path: &Path, manifest: &ManifestManager) -> DamagedData {
        let err = refuse_damaged_store(vlog_path, manifest).unwrap_err();
        err.downcast::<DamagedData>().expect("DamagedData")
    }

    // A manifest without a value log, and SSTables without a manifest, are
    // refused before anything is created. A new store passes, and so does
    // one whose first generation the Janitor deleted.
    #[test]
    fn damaged_vlog_lost_files_are_refused_before_the_value_log_is_created() {
        let dir = tempfile::TempDir::new().unwrap();
        let manager = ManifestManager::new(dir.path());
        let (vlog, manifest) = (dir.path().join("vlog"), dir.path().join("MANIFEST"));
        assert_eq!(manager.path(), manifest);
        refuse_damaged_store(&vlog, &manager).unwrap();
        let absent = dir.path().join("absent");
        refuse_damaged_store(&absent.join("vlog"), &ManifestManager::new(&absent)).unwrap();

        let saved = crate::storage::manifest::Manifest { version: 1, ..Default::default() };
        engine_runtime::block_on(manager.save(&saved)).unwrap();
        let damaged = refused(&vlog, &manager);
        assert_eq!(damaged.path, vlog);
        let text = damaged.to_string();
        assert!(text.contains("the value log is missing, but the store has a manifest"), "{text}");
        assert!(text.ends_with(&format!("; {}", crate::storage::STORE_FILE_REMEDY)), "{text}");
        assert!(!vlog.exists());

        let second = generation_path(&vlog, 2);
        std::fs::write(&second, b"").unwrap();
        refuse_damaged_store(&vlog, &manager).unwrap();
        std::fs::remove_file(&second).unwrap();
        std::fs::write(&vlog, b"").unwrap();
        refuse_damaged_store(&vlog, &manager).unwrap();

        std::fs::remove_file(&vlog).unwrap();
        let aside = dir.path().join("aside");
        std::fs::rename(&manifest, &aside).unwrap();
        std::fs::write(dir.path().join("sstable_000001.sst"), b"x").unwrap();
        assert_eq!(refused(&vlog, &manager).path, manifest);
        assert!(!vlog.exists());
        std::fs::rename(&aside, &manifest).unwrap();
        assert_eq!(refused(&vlog, &manager).path, vlog);
    }

    // What the operating system refuses is an error that names the file, not
    // damage.
    #[test]
    fn damaged_vlog_unreachable_files_are_an_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let manager = ManifestManager::new(dir.path());
        let saved = crate::storage::manifest::Manifest { version: 1, ..Default::default() };
        engine_runtime::block_on(manager.save(&saved)).unwrap();

        let below_a_file = file.join("vlog");
        for (manager, what) in [
            (ManifestManager::new(&file), "cannot read the manifest".to_string()),
            (manager, format!("cannot open the value log {}", below_a_file.display())),
        ] {
            let err = refuse_damaged_store(&below_a_file, &manager).unwrap_err();
            assert!(!err.is::<DamagedData>(), "{err:#}");
            assert!(format!("{err:#}").contains(&what), "{err:#}");
        }

        let err = engine_runtime::block_on(VLog::new(dir.path())).err().expect("a directory is no value log");
        assert!(err.to_string().starts_with(&format!("cannot open the value log {}: ", dir.path().display())), "{err}");
    }

    // A value beyond the end and a device error are damage of the value log;
    // any other failure stays what it is.
    #[test]
    fn damaged_vlog_read_failures_tell_damage_from_other_errors() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("vlog");
        let vlog = engine_runtime::block_on(VLog::new(&path)).unwrap();
        let text = |error: VLogError| {
            let failure = read_failure(&path, 7, 5, error);
            let damaged = failure.downcast_ref::<DamagedData>().map(|damaged| damaged.path.clone());
            (damaged, failure.to_string())
        };
        let (damaged, beyond) = text(vlog.read(12, 5).unwrap_err());
        assert_eq!(damaged.as_deref(), Some(path.as_path()));
        assert!(beyond.contains("a value of 5 bytes at offset 7 lies beyond the end of the value log"), "{beyond}");
        let os_error = |errno| VLogError::Io(std::io::Error::from_raw_os_error(errno));
        let (damaged, unreadable) = text(os_error(libc::EIO));
        assert_eq!(damaged.as_deref(), Some(path.as_path()));
        assert!(unreadable.contains("the value of 5 bytes at offset 7 cannot be read (Input/output error"), "{unreadable}");
        for other in [os_error(libc::ENOMEM), VLogError::UnknownGeneration { id: 7 }] {
            let expected = other.to_string();
            assert_eq!(text(other), (None, expected));
        }
    }

    // Reads are positional on the generation's own
    // descriptor -- two threads read one generation at once, each gets
    // exactly its bytes, and neither moves the append cursor.
    #[test]
    fn test_two_threads_read_one_generation_at_once() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let vlog = Arc::new(VLog::new(dir.path().join("vlog")).await.unwrap());
            let mut entries = Vec::new();
            for i in 0..64u8 {
                let value = vec![i; 100 + i as usize];
                entries.push((vlog.append(&value).await.unwrap(), value));
            }
            let entries = Arc::new(entries);
            let size = vlog.size();

            let readers: Vec<_> = (0..2)
                .map(|t| {
                    let vlog = Arc::clone(&vlog);
                    let entries = Arc::clone(&entries);
                    std::thread::spawn(move || {
                        for round in 0..200 {
                            let (offset, value) = &entries[(round * 7 + t * 13) % entries.len()];
                            assert_eq!(&vlog.read(*offset, value.len()).unwrap(), value);
                        }
                    })
                })
                .collect();
            for reader in readers {
                reader.join().unwrap();
            }

            assert_eq!(vlog.size(), size);
            assert_eq!(vlog.append(b"next").await.unwrap(), size, "appends continue at the cursor");
        })
    }

    // `read_async` returns exactly the appended bytes, and a read past the
    // end is an error, never a short value.
    #[test]
    fn test_read_async_returns_the_appended_bytes() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let vlog = Arc::new(VLog::new(dir.path().join("vlog")).await.unwrap());
            let value: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
            let offset = vlog.append(&value).await.unwrap();
            assert_eq!(vlog.read_async(offset, value.len()).await.unwrap(), value);
            assert!(vlog.read_async(vlog.size(), 1).await.is_err());
        })
    }

    // With the first `cached` bytes already in the buffer, `read_rest` reads
    // the remainder from where they end. The value sits behind other bytes
    // and the rest of the buffer holds a byte the value never contains, so a
    // wrong file offset or buffer range changes the result.
    #[test]
    fn test_read_rest_continues_where_the_cached_part_ends() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let vlog = Arc::new(VLog::new(dir.path().join("vlog")).await.unwrap());
            vlog.append(b"prefix before the value").await.unwrap();
            let value: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
            let offset = vlog.append(&value).await.unwrap();
            vlog.append(b"suffix after the value").await.unwrap();

            let cached = value.len() / 2;
            let mut buf = vec![0xFF; value.len()];
            buf[..cached].copy_from_slice(&value[..cached]);
            let read = vlog.read_rest(buf, offset, cached).await.unwrap();
            assert_eq!(read, value);
        })
    }

    // Past the end nothing is cached, so the read needs the blocking pool.
    // With every permit taken it waits for one without a thread, and a read
    // dropped while it waits never takes one.
    #[test]
    fn test_a_cold_read_waits_for_a_permit_before_it_takes_a_thread() {
        crate::core::engine_runtime::block_on(async {
            use futures::FutureExt;
            let dir = tempfile::TempDir::new().unwrap();
            let vlog = Arc::new(VLog::new(dir.path().join("vlog")).await.unwrap());
            vlog.append(b"payload").await.unwrap();

            let all = COLD_READS.acquire_many(COLD_READ_LIMIT as u32).await.unwrap();
            assert!(vlog.read_async(vlog.size(), 1).now_or_never().is_none(), "the read waits for a permit");
            assert_eq!(vlog.offloaded.load(Ordering::Relaxed), 0, "a read dropped while it waits takes no thread");

            drop(all);
            assert!(vlog.read_async(vlog.size(), 1).await.is_err());
            assert_eq!(vlog.offloaded.load(Ordering::Relaxed), 1);
        })
    }
}
