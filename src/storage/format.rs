use memmap2::Mmap;
use rkyv::util::AlignedVec;
use rkyv::{rancor, Archive, Deserialize, Serialize};
use std::mem::offset_of;
use std::sync::Arc;

/// SSTable `ValuePointer` sentinels for the two "no vLog data" states:
/// a real vLog offset can never reach the top of the `u64` range
/// (no file grows that large), so both values are free to use as markers.
/// Both carry `file_id == 0`.
pub const TOMBSTONE_OFFSET: u64 = u64::MAX;
pub const NULL_OFFSET: u64 = u64::MAX - 1;

/// The single expiry check: `expire_at` is 0 (no TTL) or a
/// Unix timestamp (seconds); every read/compaction path delegates here
/// instead of repeating `expire_at != 0 && expire_at <= now`.
pub fn is_expired(expire_at: u64, now: u64) -> bool {
    expire_at != 0 && expire_at <= now
}

/// Liveness classification of one stored version at a given `now`,
/// built below for [`DataBlockValue`]/[`CachedValue`] and, where
/// `Value` is defined, for the MemTable's own representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionState { Live, Expired, Tombstone } // NULL counts as Live

#[derive(Archive, Deserialize, Serialize, Debug, PartialEq)]
#[rkyv(attr(repr(C)))] // Force C layout on Archived type
#[repr(C)]
pub struct ValuePointer {
    pub value_offset: u64,
    /// Unix timestamp (seconds) after which this entry expires. 0 = no expiry.
    pub expire_at: u64,
    pub file_id: u32,
    pub value_len: u32,
    /// CRC-32 of the value's bytes; 0 in the two sentinels, which name none.
    pub checksum: u32,
}

impl ValuePointer {
    pub const TOMBSTONE: Self = Self::sentinel(TOMBSTONE_OFFSET);
    pub const NULL: Self = Self::sentinel(NULL_OFFSET);

    const fn sentinel(value_offset: u64) -> Self {
        Self { value_offset, expire_at: 0, file_id: 0, value_len: 0, checksum: 0 }
    }

    /// The value log generation that holds the value's bytes; `None` without
    /// any, as for an empty value, whose generation may be gone.
    pub fn generation(&self) -> Option<u32> {
        (self.file_id != 0 && self.value_len > 0).then_some(self.file_id)
    }
}

#[derive(Archive, Deserialize, Serialize, Debug, PartialEq, Copy, Clone)]
#[rkyv(attr(repr(C)))] // Force C layout on Archived type
#[repr(C)]
pub struct BlockHandle {
    pub offset: u64,
    pub size: u64,
    /// CRC-32 of the block's bytes.
    pub checksum: u32,
}

impl BlockHandle {
    /// The handle of the block `bytes` at `offset`.
    pub fn of(offset: u64, bytes: &[u8]) -> Self {
        Self { offset, size: bytes.len() as u64, checksum: crc32fast::hash(bytes) }
    }
}

#[derive(Archive, Deserialize, Serialize, Debug, PartialEq)]
#[rkyv(attr(repr(C)))] // Force C layout on Archived type
#[repr(C)]
pub struct SSTableFooter {
    pub index_handle: BlockHandle,
    pub bloom_filter_handle: BlockHandle,
    /// CRC-32 of the archived handles.
    pub checksum: u32,
}

impl SSTableFooter {
    /// The archived footer over the two handles, its checksum included.
    pub fn encode(index_handle: BlockHandle, bloom_filter_handle: BlockHandle) -> Result<AlignedVec, rancor::Error> {
        let mut footer = Self { index_handle, bloom_filter_handle, checksum: 0 };
        let bytes = rkyv::to_bytes::<rancor::Error>(&footer)?;
        footer.checksum = crc32fast::hash(&bytes[..offset_of!(ArchivedSSTableFooter, checksum)]);
        rkyv::to_bytes(&footer)
    }

    /// Whether `bytes`, an archived footer, match their checksum.
    pub fn is_intact(bytes: &[u8]) -> bool {
        let Some((handles, rest)) = bytes.split_at_checked(offset_of!(ArchivedSSTableFooter, checksum)) else {
            return false;
        };
        rest.starts_with(&crc32fast::hash(handles).to_le_bytes())
    }
}

#[derive(Archive, Deserialize, Serialize, Debug, PartialEq)]
#[rkyv(attr(repr(C)))] // Force C layout on Archived type
#[repr(C)]
pub struct IndexBlock {
    pub entries: Vec<(Vec<u8>, BlockHandle)>, // (key, block_handle)
}

/// Value stored in a DataBlock entry: either a VLog pointer (large values)
/// or inline bytes (small values below the vLog threshold).
#[derive(Archive, Deserialize, Serialize, Debug, PartialEq)]
pub enum DataBlockValue {
    Pointer(ValuePointer),
    Inline { data: Vec<u8>, expire_at: u64 },
}

impl DataBlockValue {
    /// Classifies this version's liveness at `now`: the
    /// tombstone sentinel is `Tombstone`; everything else (including the
    /// NULL sentinel, `expire_at == 0`) follows [`is_expired`].
    pub fn version_state(&self, now: u64) -> VersionState {
        match self {
            DataBlockValue::Pointer(vp) if vp.file_id == 0 && vp.value_offset == TOMBSTONE_OFFSET => {
                VersionState::Tombstone
            }
            DataBlockValue::Pointer(vp) => {
                if is_expired(vp.expire_at, now) { VersionState::Expired } else { VersionState::Live }
            }
            DataBlockValue::Inline { expire_at, .. } => {
                if is_expired(*expire_at, now) { VersionState::Expired } else { VersionState::Live }
            }
        }
    }
}

#[derive(Archive, Deserialize, Serialize, Debug, PartialEq)]
pub struct DataBlock {
    pub entries: Vec<(Vec<u8>, DataBlockValue)>, // (key, value)
}

#[derive(Archive, Deserialize, Serialize, Debug, PartialEq)]
#[rkyv(attr(repr(C)))] // Force C layout on Archived type
#[repr(C)]
pub struct BloomFilter {
    /// Bit array for the bloom filter
    pub data: Vec<u8>,

    /// Number of hash functions used
    pub num_hashes: u32,
}

/// A cached data block: either a zero-copy view into a
/// memory-mapped SSTable or owned aligned bytes (non-mmap fallback).
/// Cloning is cheap — an `Arc` clone plus offsets, never a data copy.
#[derive(Debug, Clone)]
pub enum CachedBlock {
    Mapped {
        mmap: Arc<Mmap>,
        offset: usize,
        len: usize,
    },
    Owned(Arc<AlignedVec>),
}

impl CachedBlock {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            CachedBlock::Mapped { mmap, offset, len } => &mmap[*offset..*offset + *len],
            CachedBlock::Owned(bytes) => bytes.as_slice(),
        }
    }

    /// Cache weight in bytes.
    pub fn len(&self) -> usize {
        match self {
            CachedBlock::Mapped { len, .. } => *len,
            CachedBlock::Owned(bytes) => bytes.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Result of a point lookup: either a zero-copy reference
/// into a cached block or an owned value. `Send + Sync`, no lifetimes —
/// the backing `Arc` keeps the block alive as long as the value exists.
#[derive(Debug, Clone)]
pub enum CachedValue {
    /// Zero-copy: bytes live inside a cached block; `offset`/`len` address
    /// the value relative to the block's bytes.
    Cached {
        block: CachedBlock,
        offset: usize,
        len: usize,
        expire_at: u64,
    },
    /// Value must be fetched from the value log (no VLog read at this layer).
    VLogPointer {
        file_id: u32,
        value_offset: u64,
        value_len: u32,
        expire_at: u64,
        /// CRC-32 of the value's bytes.
        checksum: u32,
    },
    /// Owned bytes (MemTable hits — already in RAM, not rkyv-formatted).
    Owned { data: Vec<u8>, expire_at: u64 },
    /// Key is explicitly NULL: present, no bytes.
    Null,
    /// The key was deleted.
    Tombstone,
}

impl CachedValue {
    /// Bytes of the value: zero-copy slice for `Cached`, reference for
    /// `Owned`; `None` for `VLogPointer` (caller reads the VLog) and
    /// `Tombstone`.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CachedValue::Cached { block, offset, len, .. } => {
                Some(&block.as_bytes()[*offset..*offset + *len])
            }
            CachedValue::Owned { data, .. } => Some(data),
            CachedValue::VLogPointer { .. } | CachedValue::Tombstone | CachedValue::Null => None,
        }
    }

    /// Expiry timestamp (0 = no expiry).
    pub fn expire_at(&self) -> u64 {
        match self {
            CachedValue::Cached { expire_at, .. }
            | CachedValue::VLogPointer { expire_at, .. }
            | CachedValue::Owned { expire_at, .. } => *expire_at,
            CachedValue::Tombstone | CachedValue::Null => 0,
        }
    }

    /// Materializes the value as owned bytes — the single copy at the end of
    /// the lookup path. Panics for `VLogPointer`/`Tombstone`/`Null` (callers
    /// must resolve those first).
    pub fn to_owned_bytes(&self) -> Vec<u8> {
        self.as_bytes()
            .expect("to_owned_bytes on VLogPointer/Tombstone/Null — resolve first")
            .to_vec()
    }

    /// Classifies this version's liveness at `now`: mirrors
    /// [`DataBlockValue::version_state`] for the cached read-path
    /// representation.
    pub fn version_state(&self, now: u64) -> VersionState {
        match self {
            CachedValue::Tombstone => VersionState::Tombstone,
            CachedValue::Null => VersionState::Live,
            _ => {
                if is_expired(self.expire_at(), now) { VersionState::Expired } else { VersionState::Live }
            }
        }
    }
}

impl From<DataBlockValue> for CachedValue {
    /// An owned SSTable value in the read-path form, sentinels resolved.
    fn from(value: DataBlockValue) -> Self {
        match value {
            DataBlockValue::Pointer(vp) if vp.file_id == 0 && vp.value_offset == TOMBSTONE_OFFSET => {
                CachedValue::Tombstone
            }
            DataBlockValue::Pointer(vp) if vp.file_id == 0 && vp.value_offset == NULL_OFFSET => CachedValue::Null,
            DataBlockValue::Pointer(vp) => CachedValue::VLogPointer {
                file_id: vp.file_id,
                value_offset: vp.value_offset,
                value_len: vp.value_len,
                expire_at: vp.expire_at,
                checksum: vp.checksum,
            },
            DataBlockValue::Inline { data, expire_at } => CachedValue::Owned { data, expire_at },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // expire_at == 0 (no TTL), == now (expired), > now (not yet).
    #[test]
    fn test_is_expired_boundaries() {
        assert!(!is_expired(0, 100));
        assert!(is_expired(100, 100));
        assert!(!is_expired(101, 100));
    }

    fn cached(bytes: &[u8], offset: usize, len: usize) -> CachedValue {
        let mut block = AlignedVec::with_capacity(bytes.len());
        block.extend_from_slice(bytes);
        CachedValue::Cached {
            block: CachedBlock::Owned(Arc::new(block)),
            offset,
            len,
            expire_at: 7,
        }
    }

    // 1./2. Cached: as_bytes slices the block, to_owned_bytes copies it.
    #[test]
    fn test_cached_value_slice_and_materialize() {
        let cv = cached(b"xxhelloyy", 2, 5);
        assert_eq!(cv.as_bytes(), Some(&b"hello"[..]));
        assert_eq!(cv.to_owned_bytes(), b"hello".to_vec());
        assert_eq!(cv.expire_at(), 7);
    }

    // 3./4. VLogPointer and Tombstone expose no bytes.
    #[test]
    fn test_pointer_and_tombstone_have_no_bytes() {
        let vp = CachedValue::VLogPointer {
            file_id: 1,
            value_offset: 42,
            value_len: 8,
            expire_at: 0,
            checksum: 0,
        };
        assert_eq!(vp.as_bytes(), None);
        assert_eq!(CachedValue::Tombstone.as_bytes(), None);
        assert_eq!(CachedValue::Tombstone.expire_at(), 0);
    }

    // The fields follow each other without a gap; what fills the pointer up
    // to its alignment comes behind them.
    #[test]
    fn value_checksum_pointer_has_no_padding_between_fields() {
        let pointer = ValuePointer {
            value_offset: 0x0102030405060708,
            expire_at: 0x1112131415161718,
            file_id: 0x21222324,
            value_len: 0x31323334,
            checksum: 0x41424344,
        };
        let expected = [
            &0x0102030405060708u64.to_le_bytes()[..],
            &0x1112131415161718u64.to_le_bytes(),
            &0x21222324u32.to_le_bytes(),
            &0x31323334u32.to_le_bytes(),
            &0x41424344u32.to_le_bytes(),
            &[0; 4],
        ]
        .concat();
        assert_eq!(rkyv::to_bytes::<rancor::Error>(&pointer).unwrap().as_slice(), expected);
        assert_eq!(std::mem::size_of::<ValuePointer>(), 32);
    }

    #[test]
    fn value_log_generation_of_a_pointer_to_no_bytes_is_none() {
        let pointer = |file_id, value_len| ValuePointer { value_offset: 16, expire_at: 0, file_id, value_len, checksum: 0 };
        assert_eq!(pointer(3, 1).generation(), Some(3));
        for no_bytes in [pointer(3, 0), pointer(0, 1), ValuePointer::TOMBSTONE, ValuePointer::NULL] {
            assert_eq!(no_bytes.generation(), None, "{no_bytes:?}");
        }
    }

    // 5. Mmap-backed CachedBlock slices the mapped file.
    #[test]
    fn test_cached_block_mapped_and_owned() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("block.bin");
        std::fs::write(&path, b"0123456789").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mmap = Arc::new(unsafe { memmap2::MmapOptions::new().map(&file).unwrap() });

        let mapped = CachedBlock::Mapped { mmap, offset: 2, len: 5 };
        assert_eq!(mapped.as_bytes(), b"23456");
        assert_eq!(mapped.len(), 5);

        let mut aligned = AlignedVec::new();
        aligned.extend_from_slice(b"owned");
        let owned = CachedBlock::Owned(Arc::new(aligned));
        assert_eq!(owned.as_bytes(), b"owned");

        let cv = CachedValue::Cached { block: mapped, offset: 1, len: 3, expire_at: 0 };
        assert_eq!(cv.as_bytes(), Some(&b"345"[..]));
        assert_eq!(cv.to_owned_bytes(), b"345".to_vec());
    }
}
