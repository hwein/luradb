//! Read-path implementation with MVCC support.
//!
//! This module implements the read logic for the LSM-Tree with snapshot isolation.
//! It searches through multiple levels: MemTable → Immutable MemTables → SSTables.

use crate::engines::lsm::block_cache::StripedBlockCache;
use crate::engines::lsm::hlc::HLCTimestamp;
use crate::engines::lsm::key::{InternalKey, Timestamp};
use crate::engines::lsm::memtable::Value;
use crate::engines::lsm::version::Version;
use crate::storage::format::{self, CachedValue, VersionState};
use crate::storage::sstable::SSTableReader;
use crate::storage::vlog::{checked_value, read_failure, VLog, VLogError};
use anyhow::Result;
use std::sync::Arc;
use std::sync::atomic::{self, AtomicUsize};
use std::collections::{BinaryHeap, BTreeSet};
use std::cmp::{Ordering, Reverse};
use std::ops::ControlFlow;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_expired(expire_at: Option<u64>) -> bool {
    // invariant: no write path ever produces Some(0) (put/put_with_ttl/WAL
    // replay) -- unwrap_or(0) safely means "no TTL" for format::is_expired.
    format::is_expired(expire_at.unwrap_or(0), now_secs())
}

/// Physical (millisecond) component of an MVCC write timestamp — the HLC
/// packs it into the high 48 bits (`last_modified_at`).
fn hlc_physical_ms(ts: Timestamp) -> u64 {
    HLCTimestamp::new(ts.as_u64()).physical()
}

/// The generation `file_id` of `version`, which holds a value of `len` bytes;
/// `None` for an empty value: a cleanup may have deleted the one it names.
fn value_log(version: &Version, file_id: u32, len: usize) -> Result<Option<&Arc<VLog>>, VLogError> {
    if len == 0 {
        return Ok(None);
    }
    version.vlog.get(&file_id).map(Some).ok_or(VLogError::UnknownGeneration { id: file_id })
}

/// A read plus the stamp of the version it found; a tombstoned or expired
/// version is no visible version, so `Absent` carries stamp 0.
fn with_stamp(result: GetResult, expire_at: u64, ts: Timestamp) -> (GetResult, u64, u64) {
    let stamp = if matches!(result, GetResult::Absent) { 0 } else { ts.as_u64() };
    (result, expire_at, stamp)
}

#[cfg(test)]
thread_local! {
    /// Versions [`LsmReader::scan_with_metadata`] read from its sources on this thread.
    static SCANNED_VERSIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Versions [`LsmReader::scan_with_metadata`] read from its sources on the
/// calling thread so far.
#[cfg(test)]
pub(crate) fn scanned_versions() -> u64 {
    SCANNED_VERSIONS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn count_scanned_version() {
    SCANNED_VERSIONS.with(|n| n.set(n.get() + 1));
}

/// A snapshot for MVCC reads.
///
/// A snapshot captures a consistent view of the database at a specific point in time.
/// All reads within this snapshot will only see data that was committed before the
/// snapshot timestamp.
#[derive(Debug, Clone)]
pub struct Snapshot {
    timestamp: Timestamp,
}

impl Snapshot {
    /// Creates a new snapshot with the given timestamp.
    pub fn new(timestamp: Timestamp) -> Self {
        Self { timestamp }
    }

    /// Returns the snapshot timestamp.
    pub fn timestamp(&self) -> Timestamp {
        self.timestamp
    }

    /// Checks if a given timestamp is visible in this snapshot.
    ///
    /// A timestamp is visible if it is less than or equal to the snapshot timestamp.
    pub fn is_visible(&self, ts: Timestamp) -> bool {
        ts.as_u64() <= self.timestamp.as_u64()
    }
}

/// Reader for the LSM-Tree with MVCC support.
///
/// This reader performs point lookups and scans across multiple levels of the LSM-Tree,
/// applying MVCC filtering to return only the appropriate version for a given snapshot.
pub struct LsmReader<'a> {
    /// Every source of this read, vLog generations included.
    version: Arc<Version>,

    /// Shared S3-FIFO block cache — checked before every SSTable block read.
    cache: Arc<StripedBlockCache>,

    /// The engine's writes in flight: reads skip the versions of a batch
    /// being applied. `newest_version` does not — it only tells the TTL
    /// sweeper and the log replay a key's highest stamp, and such a version
    /// is in the log already and becomes visible.
    write_stamps: &'a WriteStamps,
}

/// Three-valued result of a KV point read: a live value, an
/// explicit NULL (key present, no bytes), or nothing at all. Replaces the
/// former `Option<Vec<u8>>` returned by `get`/`get_with_snapshot` — `Null` is
/// only ever produced inside the KV engine (via `set_null`); every caller
/// outside it treats `Null` defensively like `Absent` via
/// [`GetResult::into_option`].
#[derive(Debug, Clone, PartialEq)]
pub enum GetResult {
    Absent,
    Null,
    Present(Vec<u8>),
}

impl GetResult {
    /// Collapses `Null` into `Absent` — for callers where a NULL version can
    /// never occur (JSON/rel never write it; only the KV engine's `set_null` does).
    pub fn into_option(self) -> Option<Vec<u8>> {
        match self {
            GetResult::Present(v) => Some(v),
            GetResult::Null | GetResult::Absent => None,
        }
    }
}

/// A value plus the metadata the SHM snapshot builder needs.
///
/// Unlike [`LsmReader::get`], a VLog-backed value is *not* dereferenced: the
/// pointer is only flagged via `from_vlog` and `data` is left empty. Callers
/// that need the actual bytes of a VLog value fall back to a normal read.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueWithMetadata {
    pub data: Vec<u8>,
    pub expire_at: u64,
    pub from_vlog: bool,
    /// Key is explicitly NULL: `data` is empty, `from_vlog` is false.
    pub is_null: bool,
    /// Unix milliseconds of this version's write (`last_modified_at`) — the
    /// HLC physical component of its MVCC timestamp.
    pub last_modified_ms: u64,
    /// This version's MVCC write stamp — unique per version, so it serves as
    /// the key's version tag.
    pub stamp: u64,
}

impl<'a> LsmReader<'a> {
    /// A reader over `version`'s sources.
    pub(crate) fn new(version: Arc<Version>, cache: Arc<StripedBlockCache>, write_stamps: &'a WriteStamps) -> Self {
        Self { version, cache, write_stamps }
    }

    /// Newest MemTable version of `user_key` at `snapshot`, plus the snapshot
    /// the SSTables are then read at. A version of a batch being applied
    /// does not count: the key resolves again just below the batch's stamp.
    fn newest_in_memtables(&self, user_key: &[u8], snapshot: &Snapshot) -> (Option<(Value, Timestamp)>, Snapshot) {
        let mut snapshot = snapshot.clone();
        loop {
            let newest = self
                .version
                .memtables_newest_first()
                .find_map(|memtable| memtable.get_with_ts(user_key, snapshot.timestamp()));
            match newest {
                Some((_, ts)) if self.write_stamps.is_applying(ts) => {
                    snapshot = Snapshot::new(Timestamp::new(ts.as_u64() - 1));
                }
                newest => return (newest, snapshot),
            }
        }
    }

    /// Resolves a vLog pointer through this reader's own version, never
    /// through a live registry: a generation retired meanwhile stays open for
    /// as long as the version holds it. Fails for bytes that do not match
    /// `checksum`.
    async fn read_vlog(&self, file_id: u32, offset: u64, len: usize, checksum: u32) -> Result<Vec<u8>> {
        let Some(vlog) = value_log(&self.version, file_id, len)? else { return Ok(Vec::new()) };
        let value = vlog.read_async(offset, len).await.map_err(|e| read_failure(vlog.path(), offset, len, e))?;
        checked_value(vlog.path(), offset, value, checksum)
    }

    /// Performs a point lookup with MVCC support.
    ///
    /// Sources are searched newest-first ([`Version::memtables_newest_first`]
    /// then [`Version::sstables_newest_first`]); each yields its newest
    /// version <= snapshot timestamp, so the first hit decides for good —
    /// unless it belongs to a batch being applied, see
    /// [`Self::newest_in_memtables`].
    /// Returns None if the key is absent or that version is a tombstone.
    pub async fn get(&self, user_key: &[u8], snapshot: &Snapshot) -> Result<GetResult> {
        Ok(self.get_with_expiry(user_key, snapshot).await?.0)
    }

    /// Like [`Self::get`], but also returns `expire_at` (absolute Unix
    /// seconds, 0 = no TTL — only meaningful when the result is `Present`;
    /// `set_null` never carries a TTL) — used by the backup export.
    /// Same newest-first source order and MVCC/TTL/tombstone semantics as
    /// `get`, VLog pointers are dereferenced.
    pub async fn get_with_expiry(&self, user_key: &[u8], snapshot: &Snapshot) -> Result<(GetResult, u64)> {
        let (result, expire_at, _) = self.get_with_stamp(user_key, snapshot).await?;
        Ok((result, expire_at))
    }

    /// Like [`Self::get_with_expiry`], plus the write stamp of the version
    /// read (0 when the result is `Absent`) — the KV `ETag`.
    pub async fn get_with_stamp(&self, user_key: &[u8], snapshot: &Snapshot) -> Result<(GetResult, u64, u64)> {
        let (newest, snapshot) = self.newest_in_memtables(user_key, snapshot);
        if let Some((value, ts)) = newest {
            let (result, expire_at) = self.get_from_memtable(value).await?;
            return Ok(with_stamp(result, expire_at, ts));
        }
        for sstable in self.version.sstables_newest_first() {
            if let Some((result, expire_at, ts)) = self.get_from_sstable(sstable, user_key, &snapshot).await? {
                return Ok(with_stamp(result, expire_at, ts));
            }
        }
        Ok((GetResult::Absent, 0, 0))
    }

    /// Result of a MemTable version plus `expire_at` (0 unless `Present`),
    /// shared by [`Self::get`] and [`Self::get_with_expiry`].
    async fn get_from_memtable(&self, value: Value) -> Result<(GetResult, u64)> {
        match value {
            Value::Inline(v, expire_at) => {
                if is_expired(expire_at) { return Ok((GetResult::Absent, 0)); }
                Ok((GetResult::Present(v), expire_at.unwrap_or(0)))
            }
            Value::Pointer { file_id, offset, len, expire_at, checksum } => {
                if is_expired(expire_at) { return Ok((GetResult::Absent, 0)); }
                let v = self.read_vlog(file_id, offset, len, checksum).await?;
                Ok((GetResult::Present(v), expire_at.unwrap_or(0)))
            }
            Value::Null => Ok((GetResult::Null, 0)),
            Value::Tombstone => Ok((GetResult::Absent, 0)),
        }
    }

    /// Gets a value from an SSTable with MVCC filtering. Returns the result
    /// plus `expire_at` (0 unless `Present`) and the version's stamp, so
    /// [`Self::get`], [`Self::get_with_expiry`] and [`Self::get_with_stamp`]
    /// share one lookup.
    ///
    /// Checks the block cache before reading from the SSTable's in-memory data.
    /// Handles both inline entries (no VLog access) and pointer entries (VLog read).
    async fn get_from_sstable(
        &self,
        sstable: &SSTableReader,
        user_key: &[u8],
        snapshot: &Snapshot,
    ) -> Result<Option<(GetResult, u64, Timestamp)>> {
        let search_key = InternalKey::new(user_key.to_vec(), snapshot.timestamp());
        let encoded_key = search_key.encode();

        let maybe_value = sstable.get_with_cache_and_ts(&encoded_key, &self.cache)?;

        // Zero-copy until here: the value is materialized exactly once, after
        // the visible version has been found.
        match maybe_value {
            None => Ok(None),
            Some((CachedValue::Tombstone, ts)) => Ok(Some((GetResult::Absent, 0, ts))),
            Some((CachedValue::Null, ts)) => Ok(Some((GetResult::Null, 0, ts))),
            Some((CachedValue::VLogPointer { file_id, value_offset, value_len, expire_at, checksum }, ts)) => {
                if format::is_expired(expire_at, now_secs()) {
                    return Ok(Some((GetResult::Absent, 0, ts)));
                }
                let value = self.read_vlog(file_id, value_offset, value_len as usize, checksum).await?;
                Ok(Some((GetResult::Present(value), expire_at, ts)))
            }
            Some((value, ts)) => {
                let expire_at = value.expire_at();
                if format::is_expired(expire_at, now_secs()) {
                    return Ok(Some((GetResult::Absent, 0, ts)));
                }
                Ok(Some((GetResult::Present(value.to_owned_bytes()), expire_at, ts)))
            }
        }
    }

    /// Like [`Self::get`], but returns the newest visible value with metadata
    /// (VLog status, expiry) and never dereferences the VLog.
    ///
    /// Same newest-first source order and MVCC/TTL/tombstone semantics as
    /// `get`; a VLog hit yields `from_vlog = true` with empty `data`.
    pub async fn get_with_metadata(
        &self,
        user_key: &[u8],
        snapshot: &Snapshot,
    ) -> Result<Option<ValueWithMetadata>> {
        let (newest, snapshot) = self.newest_in_memtables(user_key, snapshot);
        if let Some((value, ts)) = newest {
            return Ok(Self::meta_from_memtable(value, ts));
        }
        for sstable in self.version.sstables_newest_first() {
            if let Some(result) = self.meta_from_sstable(sstable, user_key, &snapshot)? {
                return Ok(result);
            }
        }
        Ok(None)
    }

    /// MemTable variant of the metadata lookup, for a version stamped `ts`.
    /// Sync (no VLog read); `None` = tombstone/expired.
    fn meta_from_memtable(value: Value, ts: Timestamp) -> Option<ValueWithMetadata> {
        match value {
            Value::Inline(v, expire_at) => {
                if is_expired(expire_at) { return None; }
                Some(ValueWithMetadata { data: v, expire_at: expire_at.unwrap_or(0), from_vlog: false, is_null: false, last_modified_ms: hlc_physical_ms(ts), stamp: ts.as_u64() })
            }
            Value::Pointer { expire_at, .. } => {
                if is_expired(expire_at) { return None; }
                Some(ValueWithMetadata { data: Vec::new(), expire_at: expire_at.unwrap_or(0), from_vlog: true, is_null: false, last_modified_ms: hlc_physical_ms(ts), stamp: ts.as_u64() })
            }
            Value::Null => {
                Some(ValueWithMetadata { data: Vec::new(), expire_at: 0, from_vlog: false, is_null: true, last_modified_ms: hlc_physical_ms(ts), stamp: ts.as_u64() })
            }
            Value::Tombstone => None,
        }
    }

    /// SSTable variant of the metadata lookup. Sync (no VLog read); a VLog
    /// pointer is flagged, not resolved.
    fn meta_from_sstable(
        &self,
        sstable: &SSTableReader,
        user_key: &[u8],
        snapshot: &Snapshot,
    ) -> Result<Option<Option<ValueWithMetadata>>> {
        let search_key = InternalKey::new(user_key.to_vec(), snapshot.timestamp());
        let encoded_key = search_key.encode();

        let maybe_value = sstable.get_with_cache_and_ts(&encoded_key, &self.cache)?;
        Ok(maybe_value.map(|(value, ts)| Self::meta_from_stored(value, ts)))
    }

    /// Metadata of a stored SSTable version stamped `ts`; `None` =
    /// tombstone/expired. A VLog pointer is flagged, not resolved.
    fn meta_from_stored(value: CachedValue, ts: Timestamp) -> Option<ValueWithMetadata> {
        match value {
            CachedValue::Tombstone => None,
            CachedValue::Null => {
                Some(ValueWithMetadata { data: Vec::new(), expire_at: 0, from_vlog: false, is_null: true, last_modified_ms: hlc_physical_ms(ts), stamp: ts.as_u64() })
            }
            CachedValue::VLogPointer { expire_at, .. } => {
                if format::is_expired(expire_at, now_secs()) {
                    return None;
                }
                Some(ValueWithMetadata { data: Vec::new(), expire_at, from_vlog: true, is_null: false, last_modified_ms: hlc_physical_ms(ts), stamp: ts.as_u64() })
            }
            value => {
                let expire_at = value.expire_at();
                if format::is_expired(expire_at, now_secs()) {
                    return None;
                }
                Some(ValueWithMetadata { data: value.to_owned_bytes(), expire_at, from_vlog: false, is_null: false, last_modified_ms: hlc_physical_ms(ts), stamp: ts.as_u64() })
            }
        }
    }

    /// Hands every live entry under `prefix` visible at `snapshot` to `emit`,
    /// as [`Self::get_with_metadata`] reads each one, until `emit` breaks. One
    /// k-way merge over the sources, so a break also ends the reading.
    /// Entries come in encoded key order, which can put a key after the keys
    /// it is a prefix of (`ab` before `a`). Synchronous and without yield
    /// points: meant for a thread that may block.
    pub fn scan_with_metadata<'s>(
        &'s self,
        prefix: &'s [u8],
        snapshot: &'s Snapshot,
        mut emit: impl FnMut(&[u8], ValueWithMetadata) -> ControlFlow<()>,
    ) -> Result<()> {
        let write_stamps = self.write_stamps;
        let encoded_prefix = InternalKey::encode_prefix(prefix);
        let encoded_prefix = encoded_prefix.as_ref();
        let mut sources: Vec<Box<dyn Iterator<Item = Result<ScanVersion>> + '_>> = Vec::new();
        for memtable in self.version.memtables_newest_first() {
            let versions = memtable
                .iter_from(encoded_prefix)
                .take_while(move |(encoded_key, _)| encoded_key.starts_with(encoded_prefix))
                .filter_map(move |(encoded_key, value)| {
                    let key = InternalKey::decode(&encoded_key)?;
                    let ts = key.timestamp();
                    // A version of a batch being applied does not decide, see
                    // `newest_in_memtables`.
                    let decides = snapshot.is_visible(ts) && !write_stamps.is_applying(ts);
                    decides.then(|| Ok((key.into_user_key(), ts, Self::meta_from_memtable(value, ts))))
                });
            sources.push(Box::new(versions));
        }
        for sstable in self.version.sstables_newest_first() {
            let versions = sstable
                .prefix_versions(prefix, Some(snapshot.timestamp().inverted()))
                .map(|version| version.map(|(user_key, ts, value)| (user_key, ts, Self::meta_from_stored(value.into(), ts))));
            sources.push(Box::new(versions));
        }

        let mut heads = BinaryHeap::with_capacity(sources.len());
        for (rank, source) in sources.iter_mut().enumerate() {
            if let Some(head) = next_head(source, rank)? {
                heads.push(Reverse(head));
            }
        }
        // The first head of a user key decides it, see the order of `ScanHead`;
        // remembering only the last key relies on a key's versions being adjacent.
        let mut decided: Option<Vec<u8>> = None;
        while let Some(Reverse(head)) = heads.pop() {
            if let Some(next) = next_head(&mut sources[head.rank], head.rank)? {
                heads.push(Reverse(next));
            }
            if decided.as_ref() == Some(&head.user_key) {
                continue;
            }
            if let Some(meta) = head.meta {
                if emit(&head.user_key, meta).is_break() {
                    return Ok(());
                }
            }
            decided = Some(head.user_key);
        }
        Ok(())
    }

    /// Every key's newest version visible at `snapshot`, in key order, with
    /// its stamp and expiry: tombstones, NULLs and expired versions as they
    /// are, value-log values read in. Synchronous: meant for an instance no
    /// one else uses.
    pub fn export_raw<'s>(&'s self, snapshot: &'s Snapshot) -> Result<RawScan<'s>> {
        let write_stamps = self.write_stamps;
        let mut sources: Vec<Box<dyn Iterator<Item = Result<ScanVersion<Stored>>> + 's>> = Vec::new();
        for memtable in self.version.memtables_newest_first() {
            let versions = memtable.iter().filter_map(move |(encoded_key, value)| {
                let key = InternalKey::decode(&encoded_key)?;
                let ts = key.timestamp();
                let decides = snapshot.is_visible(ts) && !write_stamps.is_applying(ts);
                decides.then(|| Ok((key.into_user_key(), ts, Stored::from(value))))
            });
            sources.push(Box::new(versions));
        }
        for sstable in self.version.sstables_newest_first() {
            let versions = sstable
                .prefix_versions(&[], Some(snapshot.timestamp().inverted()))
                .map(|version| version.map(|(user_key, ts, value)| (user_key, ts, Stored::from(CachedValue::from(value)))));
            sources.push(Box::new(versions));
        }
        let mut heads = BinaryHeap::with_capacity(sources.len());
        for (rank, source) in sources.iter_mut().enumerate() {
            if let Some(head) = next_head(source, rank)? {
                heads.push(Reverse(head));
            }
        }
        Ok(RawScan { version: &self.version, sources, heads, decided: None })
    }

    /// Newest version of `user_key` as (write stamp, liveness) — the TTL
    /// sweeper's authoritative re-check. Same newest-first
    /// source order as [`Self::get_with_metadata`] and no VLog access, but it
    /// reports an expired or tombstoned version instead of collapsing both
    /// into the same `None` an absent key yields.
    pub async fn newest_version(
        &self,
        user_key: &[u8],
        snapshot: &Snapshot,
    ) -> Result<Option<(Timestamp, VersionState)>> {
        let now = now_secs();
        for memtable in self.version.memtables_newest_first() {
            if let Some((value, ts)) = memtable.get_with_ts(user_key, snapshot.timestamp()) {
                return Ok(Some((ts, value.version_state(now))));
            }
        }

        let encoded_key = InternalKey::new(user_key.to_vec(), snapshot.timestamp()).encode();
        for sstable in self.version.sstables_newest_first() {
            if let Some((value, ts)) = sstable.get_with_cache_and_ts(&encoded_key, &self.cache)? {
                return Ok(Some((ts, value.version_state(now))));
            }
        }
        Ok(None)
    }
}

/// A source version as [`LsmReader::scan_with_metadata`] merges it: user key,
/// write stamp, metadata (`None` = a tombstone or an expired version).
type ScanVersion<M = Option<ValueWithMetadata>> = (Vec<u8>, Timestamp, M);

/// The next version of one scan source; `rank` is the source's place in
/// newest-first order.
struct ScanHead<M = Option<ValueWithMetadata>> {
    user_key: Vec<u8>,
    ts: Timestamp,
    meta: M,
    rank: usize,
}

impl<M> Ord for ScanHead<M> {
    /// Encoded key order, as each source yields its versions; the versions of
    /// one user key newest source first, as the point reads decide.
    fn cmp(&self, other: &Self) -> Ordering {
        if self.user_key == other.user_key {
            return self.rank.cmp(&other.rank);
        }
        InternalKey::cmp_parts((&self.user_key, self.ts), (&other.user_key, other.ts))
    }
}

impl<M> PartialOrd for ScanHead<M> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<M> PartialEq for ScanHead<M> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl<M> Eq for ScanHead<M> {}

/// Reads the next version of scan source `rank` as its merge head.
fn next_head<M>(
    source: &mut impl Iterator<Item = Result<ScanVersion<M>>>,
    rank: usize,
) -> Result<Option<ScanHead<M>>> {
    let Some(version) = source.next() else { return Ok(None) };
    #[cfg(test)]
    count_scanned_version();
    let (user_key, ts, meta) = version?;
    Ok(Some(ScanHead { user_key, ts, meta, rank }))
}

/// A key's newest version as [`LsmReader::export_raw`] yields it, to be
/// written elsewhere with [`LsmStorageEngine::import_raw`] under the same
/// stamp.
///
/// [`LsmStorageEngine::import_raw`]: crate::engines::lsm::LsmStorageEngine::import_raw
#[derive(Debug, Clone, PartialEq)]
pub struct RawEntry {
    pub key: Vec<u8>,
    pub stamp: u64,
    pub value: RawValue,
    /// Unix seconds, 0 = no expiry; a past one marks an expired version.
    pub expire_at: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RawValue {
    Bytes(Vec<u8>),
    Null,
    Tombstone,
}

/// A stored version before its value-log bytes are read.
enum Stored {
    Value(Vec<u8>, u64),
    Pointer { file_id: u32, offset: u64, len: usize, expire_at: u64, checksum: u32 },
    Null,
    Tombstone,
}

impl From<Value> for Stored {
    fn from(value: Value) -> Self {
        match value {
            Value::Inline(bytes, expire_at) => Stored::Value(bytes, expire_at.unwrap_or(0)),
            Value::Pointer { file_id, offset, len, expire_at, checksum } => {
                Stored::Pointer { file_id, offset, len, expire_at: expire_at.unwrap_or(0), checksum }
            }
            Value::Null => Stored::Null,
            Value::Tombstone => Stored::Tombstone,
        }
    }
}

impl From<CachedValue> for Stored {
    fn from(value: CachedValue) -> Self {
        match value {
            CachedValue::Tombstone => Stored::Tombstone,
            CachedValue::Null => Stored::Null,
            CachedValue::VLogPointer { file_id, value_offset, value_len, expire_at, checksum } => {
                Stored::Pointer { file_id, offset: value_offset, len: value_len as usize, expire_at, checksum }
            }
            value => Stored::Value(value.to_owned_bytes(), value.expire_at()),
        }
    }
}

/// The merge behind [`LsmReader::export_raw`].
pub struct RawScan<'s> {
    version: &'s Version,
    sources: Vec<Box<dyn Iterator<Item = Result<ScanVersion<Stored>>> + 's>>,
    heads: BinaryHeap<Reverse<ScanHead<Stored>>>,
    decided: Option<Vec<u8>>,
}

impl RawScan<'_> {
    fn resolve(&self, head: ScanHead<Stored>) -> Result<RawEntry> {
        let (value, expire_at) = match head.meta {
            Stored::Value(bytes, expire_at) => (RawValue::Bytes(bytes), expire_at),
            Stored::Pointer { file_id, offset, len, expire_at, checksum } => {
                let bytes = match value_log(self.version, file_id, len)? {
                    Some(vlog) => {
                        let bytes = vlog.read(offset, len).map_err(|e| read_failure(vlog.path(), offset, len, e))?;
                        checked_value(vlog.path(), offset, bytes, checksum)?
                    }
                    None => Vec::new(),
                };
                (RawValue::Bytes(bytes), expire_at)
            }
            Stored::Null => (RawValue::Null, 0),
            Stored::Tombstone => (RawValue::Tombstone, 0),
        };
        Ok(RawEntry { key: head.user_key, stamp: head.ts.as_u64(), value, expire_at })
    }
}

impl Iterator for RawScan<'_> {
    type Item = Result<RawEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Reverse(head) = self.heads.pop()?;
            match next_head(&mut self.sources[head.rank], head.rank) {
                Ok(Some(next)) => self.heads.push(Reverse(next)),
                Ok(None) => {}
                Err(e) => return Some(Err(e)),
            }
            if self.decided.as_ref() == Some(&head.user_key) {
                continue;
            }
            self.decided = Some(head.user_key.clone());
            return Some(self.resolve(head));
        }
    }
}

/// A versioned entry in the LSM-Tree.
///
/// This represents a single version of a key-value pair with its timestamp.
#[derive(Debug, Clone)]
pub struct VersionedEntry {
    pub key: Vec<u8>,
    pub timestamp: Timestamp,
    pub value: Option<Vec<u8>>, // None for tombstones
}

impl VersionedEntry {
    /// Creates a new versioned entry.
    pub fn new(key: Vec<u8>, timestamp: Timestamp, value: Option<Vec<u8>>) -> Self {
        Self { key, timestamp, value }
    }

    /// Returns true if this entry is a tombstone.
    pub fn is_tombstone(&self) -> bool {
        self.value.is_none()
    }

    /// Returns the internal key for this entry.
    pub fn internal_key(&self) -> InternalKey {
        InternalKey::new(self.key.clone(), self.timestamp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_visibility() {
        let snapshot = Snapshot::new(Timestamp::new(100));

        assert!(snapshot.is_visible(Timestamp::new(50)));
        assert!(snapshot.is_visible(Timestamp::new(100)));
        assert!(!snapshot.is_visible(Timestamp::new(150)));
    }

    #[test]
    fn test_versioned_entry() {
        let entry = VersionedEntry::new(
            b"key1".to_vec(),
            Timestamp::new(100),
            Some(b"value1".to_vec()),
        );

        assert!(!entry.is_tombstone());
        assert_eq!(entry.internal_key().user_key(), b"key1");

        let tombstone = VersionedEntry::new(
            b"key2".to_vec(),
            Timestamp::new(200),
            None,
        );

        assert!(tombstone.is_tombstone());
    }
}

/// A merge iterator that combines multiple sorted iterators into a single
/// deduplicated stream, respecting MVCC visibility rules.
///
/// This iterator:
/// 1. Merges entries from multiple sources (MemTables, SSTables)
/// 2. Ensures entries are emitted in sorted order (by InternalKey)
/// 3. Deduplicates entries with the same user key (emits only the newest visible version)
/// 4. Filters entries based on snapshot visibility
pub struct MergeIterator<I>
where
    I: Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>>,
{
    /// Min-heap of iterators with their current entry
    /// We use Reverse to make BinaryHeap a min-heap
    heap: BinaryHeap<std::cmp::Reverse<HeapEntry<I>>>,

    /// Snapshot for MVCC filtering
    snapshot: Snapshot,

    /// Last emitted user key (for deduplication)
    last_user_key: Option<Vec<u8>>,
}

/// An entry in the merge heap, containing an iterator and its current value.
struct HeapEntry<I>
where
    I: Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>>,
{
    /// The current entry from this iterator
    current: (Vec<u8>, Timestamp, Option<Vec<u8>>),

    /// The iterator itself
    iterator: I,

    /// Source priority (lower is higher priority)
    /// Used to break ties when keys are equal: prefer newer sources
    source_priority: usize,
}

impl<I> PartialEq for HeapEntry<I>
where
    I: Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>>,
{
    fn eq(&self, other: &Self) -> bool {
        self.current.0 == other.current.0 && self.current.1 == other.current.1
    }
}

impl<I> Eq for HeapEntry<I>
where
    I: Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>>,
{
}

impl<I> PartialOrd for HeapEntry<I>
where
    I: Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>>,
{
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<I> Ord for HeapEntry<I>
where
    I: Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>>,
{
    fn cmp(&self, other: &Self) -> Ordering {
        // Compare by internal key (user_key + timestamp)
        let self_key = InternalKey::new(self.current.0.clone(), self.current.1);
        let other_key = InternalKey::new(other.current.0.clone(), other.current.1);

        match self_key.cmp(&other_key) {
            Ordering::Equal => {
                // If keys are equal, use source priority (lower is better/newer)
                self.source_priority.cmp(&other.source_priority)
            }
            other => other,
        }
    }
}

impl<I> MergeIterator<I>
where
    I: Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>>,
{
    /// Creates a new merge iterator.
    ///
    /// # Arguments
    /// * `iterators` - A vector of (iterator, source_priority) pairs
    /// * `snapshot` - The snapshot for MVCC visibility
    pub fn new(iterators: Vec<(I, usize)>, snapshot: Snapshot) -> Result<Self> {
        let mut heap = BinaryHeap::new();

        for (mut iterator, source_priority) in iterators {
            if let Some(result) = iterator.next() {
                let current = result?;
                heap.push(std::cmp::Reverse(HeapEntry {
                    current,
                    iterator,
                    source_priority,
                }));
            }
        }

        Ok(Self {
            heap,
            snapshot,
            last_user_key: None,
        })
    }

    /// Advances `entry`'s source, returning the prior head. Re-heaps on a new
    /// item; drops the entry on end-of-source or error (the error propagates,
    /// no re-heap).
    fn advance_source(
        &mut self,
        mut entry: HeapEntry<I>,
    ) -> Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)> {
        match entry.iterator.next() {
            Some(Ok(current)) => {
                let prev = std::mem::replace(&mut entry.current, current);
                self.heap.push(std::cmp::Reverse(entry));
                Ok(prev)
            }
            Some(Err(e)) => Err(e),
            None => Ok(entry.current),
        }
    }

    /// Advances the iterator and returns the next unique, visible entry.
    ///
    /// Pops the smallest entry, filters by MVCC visibility, deduplicates by
    /// user key, then advances the source (see [`Self::advance_source`]).
    fn next_entry(&mut self) -> Option<Result<VersionedEntry>> {
        while let Some(std::cmp::Reverse(entry)) = self.heap.pop() {
            // Skip entries not visible in this snapshot.
            if !self.snapshot.is_visible(entry.current.1) {
                match self.advance_source(entry) {
                    Ok(_) => continue,
                    Err(e) => return Some(Err(e)),
                }
            }

            // Skip a user key already emitted (its newest version won).
            if self.last_user_key.as_ref() == Some(&entry.current.0) {
                match self.advance_source(entry) {
                    Ok(_) => continue,
                    Err(e) => return Some(Err(e)),
                }
            }

            // New user key: record it BEFORE advancing (observable on error),
            // then emit the prior head (tombstones included).
            self.last_user_key = Some(entry.current.0.clone());
            return match self.advance_source(entry) {
                Ok((user_key, timestamp, value)) => {
                    Some(Ok(VersionedEntry::new(user_key, timestamp, value)))
                }
                Err(e) => Some(Err(e)),
            };
        }

        None
    }
}

impl<I> Iterator for MergeIterator<I>
where
    I: Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>>,
{
    type Item = Result<VersionedEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_entry()
    }
}

#[cfg(test)]
mod merge_iterator_tests {
    use super::*;

    /// Helper to create a simple iterator from a vec
    fn vec_iter(
        data: Vec<(Vec<u8>, u64, Option<Vec<u8>>)>,
    ) -> impl Iterator<Item = Result<(Vec<u8>, Timestamp, Option<Vec<u8>>)>> {
        data.into_iter()
            .map(|(k, ts, v)| Ok((k, Timestamp::new(ts), v)))
    }

    #[test]
    fn test_merge_iterator_basic() -> Result<()> {
        // Two iterators with non-overlapping keys
        let iter1 = vec_iter(vec![
            (b"key1".to_vec(), 100, Some(b"value1".to_vec())),
            (b"key3".to_vec(), 100, Some(b"value3".to_vec())),
        ]);

        let iter2 = vec_iter(vec![
            (b"key2".to_vec(), 100, Some(b"value2".to_vec())),
            (b"key4".to_vec(), 100, Some(b"value4".to_vec())),
        ]);

        let snapshot = Snapshot::new(Timestamp::new(150));
        let mut merge_iter = MergeIterator::new(vec![(iter1, 0), (iter2, 1)], snapshot)?;

        // Should get all keys in sorted order
        let entry1 = merge_iter.next().unwrap()?;
        assert_eq!(entry1.key, b"key1");

        let entry2 = merge_iter.next().unwrap()?;
        assert_eq!(entry2.key, b"key2");

        let entry3 = merge_iter.next().unwrap()?;
        assert_eq!(entry3.key, b"key3");

        let entry4 = merge_iter.next().unwrap()?;
        assert_eq!(entry4.key, b"key4");

        assert!(merge_iter.next().is_none());

        Ok(())
    }

    #[test]
    fn test_merge_iterator_deduplication() -> Result<()> {
        // Two iterators with overlapping keys - should deduplicate
        let iter1 = vec_iter(vec![
            (b"key1".to_vec(), 200, Some(b"newer".to_vec())), // Newer version
        ]);

        let iter2 = vec_iter(vec![
            (b"key1".to_vec(), 100, Some(b"older".to_vec())), // Older version
        ]);

        let snapshot = Snapshot::new(Timestamp::new(250));
        let mut merge_iter = MergeIterator::new(vec![(iter1, 0), (iter2, 1)], snapshot)?;

        // Should only get the newer version
        let entry = merge_iter.next().unwrap()?;
        assert_eq!(entry.key, b"key1");
        assert_eq!(entry.value, Some(b"newer".to_vec()));

        assert!(merge_iter.next().is_none());

        Ok(())
    }

    #[test]
    fn test_merge_iterator_mvcc_filtering() -> Result<()> {
        let iter1 = vec_iter(vec![
            (b"key1".to_vec(), 100, Some(b"v1".to_vec())),
            (b"key2".to_vec(), 200, Some(b"v2".to_vec())), // Not visible
        ]);

        let snapshot = Snapshot::new(Timestamp::new(150));
        let mut merge_iter = MergeIterator::new(vec![(iter1, 0)], snapshot)?;

        // Should only get key1 (key2's timestamp is beyond snapshot)
        let entry = merge_iter.next().unwrap()?;
        assert_eq!(entry.key, b"key1");

        assert!(merge_iter.next().is_none());

        Ok(())
    }

    #[test]
    fn test_merge_iterator_tombstone() -> Result<()> {
        let iter1 = vec_iter(vec![
            (b"key1".to_vec(), 100, None), // Tombstone
        ]);

        let snapshot = Snapshot::new(Timestamp::new(150));
        let mut merge_iter = MergeIterator::new(vec![(iter1, 0)], snapshot)?;

        let entry = merge_iter.next().unwrap()?;
        assert_eq!(entry.key, b"key1");
        assert!(entry.is_tombstone());

        Ok(())
    }

    // Note: advancing a source onto an Err must propagate it without
    // re-inserting the entry into the heap (the block moved into advance_source).
    #[test]
    fn test_merge_iterator_propagates_error() -> Result<()> {
        let iter = vec![
            Ok((b"key1".to_vec(), Timestamp::new(100), Some(b"v1".to_vec()))),
            Err(anyhow::anyhow!("boom")),
        ]
        .into_iter();

        let snapshot = Snapshot::new(Timestamp::new(150));
        let mut merge_iter = MergeIterator::new(vec![(iter, 0)], snapshot)?;

        assert!(merge_iter.next().expect("must yield a result").is_err());
        Ok(())
    }

    // Note: same user key AND timestamp in two sources — the lower
    // source_priority (newer source) wins the tiebreak.
    #[test]
    fn test_merge_iterator_source_priority_tiebreak() -> Result<()> {
        let iter_new = vec_iter(vec![(b"k".to_vec(), 100, Some(b"new".to_vec()))]);
        let iter_old = vec_iter(vec![(b"k".to_vec(), 100, Some(b"old".to_vec()))]);

        let snapshot = Snapshot::new(Timestamp::new(150));
        let mut merge_iter = MergeIterator::new(vec![(iter_new, 0), (iter_old, 1)], snapshot)?;

        let entry = merge_iter.next().unwrap()?;
        assert_eq!(entry.key, b"k");
        assert_eq!(entry.value, Some(b"new".to_vec()));
        assert!(merge_iter.next().is_none());
        Ok(())
    }
}

/// Stamps of the writes that drew theirs and have not applied yet.
#[derive(Debug, Default)]
pub(crate) struct WriteStamps {
    open: parking_lot::Mutex<BTreeSet<u64>>,

    /// Batches inserting into the MemTable right now; 0 spares the readers
    /// the look into `open`.
    applying: AtomicUsize,

    /// Notified whenever a stamp leaves `open`.
    released: tokio::sync::Notify,

    /// Test-only count of every `register`.
    #[cfg(test)]
    registered: AtomicUsize,
}

impl WriteStamps {
    /// Registers a write at the stamp `stamp` draws, until the returned guard
    /// drops. Drawn and registered under one lock, so whoever draws a stamp
    /// under [`Self::lock`] finds every smaller one registered or done. A
    /// draw that yields none is retried like in
    /// [`SnapshotRegistry::acquire_at`].
    pub async fn register(&self, mut stamp: impl FnMut() -> Option<Timestamp>) -> WriteStamp<'_> {
        #[cfg(test)]
        self.registered.fetch_add(1, atomic::Ordering::Relaxed);
        loop {
            {
                let mut open = self.open.lock();
                if let Some(timestamp) = stamp() {
                    let fresh = open.insert(timestamp.as_u64());
                    debug_assert!(fresh, "registered stamps are unique");
                    return WriteStamp { stamps: self, timestamp, applying: false };
                }
            }
            tokio::task::yield_now().await;
        }
    }

    /// Keeps writes from drawing a stamp while the guard is held.
    pub fn lock(&self) -> impl Drop + '_ {
        self.open.lock()
    }

    /// Returns once no write stamped below `ts` is registered.
    pub async fn released_below(&self, ts: Timestamp) {
        loop {
            // Enabled before the check: a release in between still wakes it.
            let mut released = std::pin::pin!(self.released.notified());
            released.as_mut().enable();
            if self.open.lock().range(..ts.as_u64()).next().is_none() {
                return;
            }
            #[cfg(test)]
            let released =
                crate::engines::lsm::engine::within_hang_limit(released, "a write stamp is never released");
            released.await;
        }
    }

    /// Whether `ts` stamps a batch being applied right now; while one is, true
    /// for any other write in flight too, which is not confirmed yet either.
    /// Call it only once a MemTable version stamped `ts` was found: the
    /// insert's release then covers the count raised before it.
    pub fn is_applying(&self, ts: Timestamp) -> bool {
        self.applying.load(atomic::Ordering::Acquire) > 0 && self.open.lock().contains(&ts.as_u64())
    }

    /// Test-only: writes registered right now.
    #[cfg(test)]
    pub fn open_count(&self) -> usize {
        self.open.lock().len()
    }

    /// Test-only: `register` calls so far.
    #[cfg(test)]
    pub fn registered_count(&self) -> usize {
        self.registered.load(atomic::Ordering::Relaxed)
    }
}

/// RAII guard of a stamp registered in [`WriteStamps`].
#[derive(Debug)]
pub(crate) struct WriteStamp<'a> {
    stamps: &'a WriteStamps,
    pub timestamp: Timestamp,
    applying: bool,
}

impl WriteStamp<'_> {
    /// Hides the MemTable versions with this stamp from readers until the
    /// guard drops; call it before the first insert.
    pub fn begin_apply(&mut self) {
        self.stamps.applying.fetch_add(1, atomic::Ordering::SeqCst);
        self.applying = true;
    }
}

impl Drop for WriteStamp<'_> {
    fn drop(&mut self) {
        // The stamp first: once the count hides this batch no longer, another
        // batch raising it must not hide this one again.
        self.stamps.open.lock().remove(&self.timestamp.as_u64());
        if self.applying {
            self.stamps.applying.fetch_sub(1, atomic::Ordering::Release);
        }
        self.stamps.released.notify_waiters();
    }
}

/// Tracks active MVCC snapshots to compute the compaction low watermark.
///
/// The *low watermark* is the timestamp of the oldest active snapshot.
/// A tombstone whose timestamp is strictly less than the low watermark can be
/// safely garbage-collected: every currently active snapshot already observes
/// the key as deleted, so the tombstone entry is no longer needed.
#[derive(Clone, Debug, Default)]
pub struct SnapshotRegistry {
    active: Arc<parking_lot::Mutex<BTreeSet<u64>>>,

    /// Test-only count of every `acquire_at`.
    #[cfg(test)]
    acquires: Arc<std::sync::atomic::AtomicU64>,
}

impl SnapshotRegistry {
    /// Creates a new, empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a snapshot at the stamp `stamp` draws and returns an RAII
    /// guard that deregisters it on drop.
    ///
    /// `stamp` runs under the lock [`Self::low_watermark`] takes, so a
    /// compaction either sees the snapshot or chose its inputs before the
    /// stamp existed. Every stamp must be unique, e.g. drawn from the clock.
    /// A draw that yields none is retried after a yield to the runtime,
    /// without the lock: nothing waits for the clock while holding it.
    pub async fn acquire_at(&self, mut stamp: impl FnMut() -> Option<Timestamp>) -> RegistrySnapshot {
        #[cfg(test)]
        self.acquires.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ts = loop {
            {
                let mut active = self.active.lock();
                if let Some(ts) = stamp() {
                    let fresh = active.insert(ts.as_u64());
                    debug_assert!(fresh, "registered stamps are unique");
                    break ts;
                }
            }
            tokio::task::yield_now().await;
        };
        RegistrySnapshot {
            active: Arc::clone(&self.active),
            ts_raw: ts.as_u64(),
            inner: Snapshot::new(ts),
        }
    }

    /// Returns the timestamp of the oldest active snapshot, or  when no
    /// snapshots are currently registered.
    ///
    /// This value is used by the compaction filter: tombstones with a timestamp
    /// strictly below the low watermark are safe to drop.
    pub fn low_watermark(&self) -> Option<Timestamp> {
        self.active
            .lock()
            .iter()
            .next()
            .copied()
            .map(Timestamp::new)
    }

    /// Test-only: `acquire_at` calls so far.
    #[cfg(test)]
    pub(crate) fn acquire_count(&self) -> u64 {
        self.acquires.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test-only: snapshots registered right now.
    #[cfg(test)]
    pub(crate) fn active_count(&self) -> usize {
        self.active.lock().len()
    }

    /// Test-only: whether some thread holds the registry lock right now.
    #[cfg(test)]
    pub(crate) fn is_locked(&self) -> bool {
        self.active.is_locked()
    }
}

/// RAII guard for a snapshot registered in [].
///
/// Automatically deregisters the snapshot on drop.
#[derive(Debug)]
pub struct RegistrySnapshot {
    active: Arc<parking_lot::Mutex<BTreeSet<u64>>>,
    ts_raw: u64,
    inner: Snapshot,
}

impl RegistrySnapshot {
    /// Returns a reference to the underlying [] for MVCC reads.
    pub fn snapshot(&self) -> &Snapshot {
        &self.inner
    }
}

impl Drop for RegistrySnapshot {
    fn drop(&mut self) {
        self.active.lock().remove(&self.ts_raw);
    }
}

#[cfg(test)]
mod snapshot_registry_tests {
    use super::*;

    fn acquire(reg: &SnapshotRegistry, stamp: impl FnMut() -> Option<Timestamp>) -> RegistrySnapshot {
        futures::executor::block_on(reg.acquire_at(stamp))
    }

    #[test]
    fn test_low_watermark_empty() {
        let reg = SnapshotRegistry::new();
        assert!(reg.low_watermark().is_none());
    }

    #[test]
    fn test_low_watermark_single() {
        let reg = SnapshotRegistry::new();
        let _s = acquire(&reg, || Some(Timestamp::new(42)));
        assert_eq!(reg.low_watermark().unwrap().as_u64(), 42);
    }

    #[test]
    fn test_low_watermark_multiple() {
        let reg = SnapshotRegistry::new();
        let _s1 = acquire(&reg, || Some(Timestamp::new(100)));
        let _s2 = acquire(&reg, || Some(Timestamp::new(50)));
        let _s3 = acquire(&reg, || Some(Timestamp::new(200)));
        assert_eq!(reg.low_watermark().unwrap().as_u64(), 50);
    }

    #[test]
    fn test_deregistration_on_drop() {
        let reg = SnapshotRegistry::new();
        {
            let _s = acquire(&reg, || Some(Timestamp::new(77)));
            assert_eq!(reg.low_watermark().unwrap().as_u64(), 77);
        }
        assert!(reg.low_watermark().is_none());
    }

    // A draw that yields no stamp is retried until one does; only that stamp
    // is registered.
    #[test]
    fn test_acquire_at_retries_until_a_stamp_is_drawn() {
        let reg = SnapshotRegistry::new();
        let mut draws = 0;
        let s = acquire(&reg, || {
            draws += 1;
            (draws == 3).then(|| Timestamp::new(42))
        });
        assert_eq!(draws, 3);
        assert_eq!(s.snapshot().timestamp().as_u64(), 42);
        assert_eq!(reg.low_watermark().unwrap().as_u64(), 42);
        assert_eq!(reg.active_count(), 1);
    }

    #[test]
    fn test_low_watermark_advances_after_oldest_drops() {
        let reg = SnapshotRegistry::new();
        let s1 = acquire(&reg, || Some(Timestamp::new(10)));
        let _s2 = acquire(&reg, || Some(Timestamp::new(20)));
        assert_eq!(reg.low_watermark().unwrap().as_u64(), 10);
        drop(s1);
        assert_eq!(reg.low_watermark().unwrap().as_u64(), 20);
    }
}
