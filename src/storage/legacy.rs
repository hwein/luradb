//! The data files as they were before they carried checksums: SSTables, value
//! pointers, keys and the JSON manifest. Read only, to convert the stores of
//! earlier versions.

use crate::engines::lsm::key::Timestamp;
use anyhow::{anyhow, bail, Result};
use rkyv::util::AlignedVec;
use rkyv::{rancor, Archive, Archived};
use serde::Deserialize;
use std::ops::Range;

#[derive(Archive, Debug, PartialEq)]
#[rkyv(attr(repr(C)))]
#[repr(C)]
pub struct ValuePointer {
    pub file_id: u32,
    pub value_offset: u64,
    pub value_len: u32,
    pub expire_at: u64,
}

#[derive(Archive, Debug, PartialEq)]
#[rkyv(attr(repr(C)))]
#[repr(C)]
pub struct BlockHandle {
    pub offset: u64,
    pub size: u64,
}

#[derive(Archive, Debug, PartialEq)]
#[rkyv(attr(repr(C)))]
#[repr(C)]
pub struct SSTableFooter {
    pub index_handle: BlockHandle,
    pub bloom_filter_handle: BlockHandle,
    /// Always 0.
    pub checksum: u64,
}

#[derive(Archive, Debug, PartialEq)]
#[rkyv(attr(repr(C)))]
#[repr(C)]
pub struct IndexBlock {
    pub entries: Vec<(Vec<u8>, BlockHandle)>,
}

#[derive(Archive, Debug, PartialEq)]
pub enum DataBlockValue {
    Pointer(ValuePointer),
    Inline { data: Vec<u8>, expire_at: u64 },
}

#[derive(Archive, Debug, PartialEq)]
pub struct DataBlock {
    pub entries: Vec<(Vec<u8>, DataBlockValue)>,
}

/// One version of a key in an SSTable.
#[derive(Debug, PartialEq)]
pub struct Entry {
    pub user_key: Vec<u8>,
    pub timestamp: Timestamp,
    pub value: DataBlockValue,
}

/// Every entry of the SSTable with the content `raw`, in file order.
pub fn table_entries(raw: Vec<u8>) -> Result<Vec<Entry>> {
    let mut bytes: AlignedVec = AlignedVec::with_capacity(raw.len());
    bytes.extend_from_slice(&raw);
    // Before the entries are copied out, which take as much again.
    drop(raw);

    let Some(footer_end) = bytes.len().checked_sub(8) else { bail!("SSTable data too short") };
    let footer_offset = u64::from_le_bytes(bytes[footer_end..].try_into()?) as usize;
    if footer_offset > footer_end {
        bail!("Invalid footer offset");
    }
    let footer = rkyv::access::<Archived<SSTableFooter>, rancor::Error>(&bytes[footer_offset..footer_end])
        .map_err(|e| anyhow!("Footer validation failed: {e}"))?;
    let index = section(&footer.index_handle, bytes.len()).ok_or_else(|| anyhow!("Invalid index block offset/size"))?;
    let index = rkyv::access::<Archived<IndexBlock>, rancor::Error>(&bytes[index])
        .map_err(|e| anyhow!("Index validation failed: {e}"))?;

    let mut entries = Vec::new();
    let mut last_key: &[u8] = &[];
    for handle in index.entries.iter().map(|entry| &entry.1) {
        let block = section(handle, bytes.len()).ok_or_else(|| anyhow!("Invalid data block offset/size"))?;
        let block = rkyv::access::<Archived<DataBlock>, rancor::Error>(&bytes[block])
            .map_err(|e| anyhow!("DataBlock validation failed: {e}"))?;
        for entry in block.entries.iter() {
            let key = entry.0.as_slice();
            // Without a checksum the order is what tells garbled keys.
            if key < last_key {
                bail!("its keys are out of order");
            }
            last_key = key;
            let (user_key, timestamp) = split_key(key).ok_or_else(|| anyhow!("a key is shorter than its timestamp"))?;
            entries.push(Entry { user_key: user_key.to_vec(), timestamp, value: owned(&entry.1) });
        }
    }
    Ok(entries)
}

/// The bytes `handle` names in a file of `len` bytes.
fn section(handle: &ArchivedBlockHandle, len: usize) -> Option<Range<usize>> {
    let start = u64::from(handle.offset) as usize;
    let end = start.checked_add(u64::from(handle.size) as usize)?;
    (end <= len).then_some(start..end)
}

/// The user key and the timestamp of an encoded key, which is the one
/// followed by the other, inverted.
fn split_key(encoded: &[u8]) -> Option<(&[u8], Timestamp)> {
    let (user_key, timestamp) = encoded.split_last_chunk::<8>()?;
    Some((user_key, Timestamp::from_be_bytes(*timestamp)))
}

fn owned(value: &ArchivedDataBlockValue) -> DataBlockValue {
    match value {
        ArchivedDataBlockValue::Pointer(pointer) => DataBlockValue::Pointer(ValuePointer {
            file_id: u32::from(pointer.file_id),
            value_offset: u64::from(pointer.value_offset),
            value_len: u32::from(pointer.value_len),
            expire_at: u64::from(pointer.expire_at),
        }),
        ArchivedDataBlockValue::Inline { data, expire_at } => {
            DataBlockValue::Inline { data: data.to_vec(), expire_at: u64::from(*expire_at) }
        }
    }
}

/// Whether the manifest file `bytes` is a JSON one.
pub fn is_manifest(bytes: &[u8]) -> bool {
    bytes.trim_ascii_start().starts_with(b"{")
}

/// An SSTable as the JSON manifest lists it.
#[derive(Debug, Deserialize)]
pub struct SSTableMetadata {
    pub file_id: u64,
    pub smallest_key: Vec<u8>,
    /// 0 in manifests written before the field.
    #[serde(default)]
    pub max_timestamp: u64,
}

/// The JSON manifest: its levels, tables of level 0 oldest first.
#[derive(Debug, Deserialize)]
pub struct Manifest {
    pub levels: Vec<Vec<SSTableMetadata>>,
    pub version: u64,
    /// 0 in manifests written before the field.
    #[serde(default)]
    pub flushed_lsn: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn fixture(store: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lsm-v0").join(store)
    }

    fn manifest(store: &str) -> Manifest {
        serde_json::from_slice(&std::fs::read(fixture(store).join("sst/MANIFEST")).unwrap()).unwrap()
    }

    /// The entries of the tables of `store`, level by level; a pointer with
    /// the value it names, a tombstone and a NULL with their offset alone.
    fn entries(store: &str) -> Vec<Vec<(Vec<u8>, String)>> {
        let dir = fixture(store);
        let shown = |value| match value {
            DataBlockValue::Inline { data, expire_at } => format!("{} until {expire_at}", String::from_utf8(data).unwrap()),
            DataBlockValue::Pointer(pointer) if pointer.file_id == 0 => format!("-{}", u64::MAX - pointer.value_offset),
            DataBlockValue::Pointer(pointer) => {
                let name = if pointer.file_id == 1 { "vlog.log".to_string() } else { format!("vlog.log.{}", pointer.file_id) };
                let log = std::fs::read(dir.join("vlog").join(name)).unwrap();
                let start = pointer.value_offset as usize;
                let value = &log[start..start + pointer.value_len as usize];
                assert!(value.iter().all(|byte| *byte == value[0]));
                format!("{} x {} until {}", value[0] as char, value.len(), pointer.expire_at)
            }
        };
        let tables = manifest(store).levels.into_iter().flatten();
        tables
            .map(|meta| {
                let raw = std::fs::read(dir.join(format!("sst/sstable_{:06}.sst", meta.file_id))).unwrap();
                let entries = table_entries(raw).unwrap();
                assert_eq!(entries.iter().map(|entry| entry.timestamp.as_u64()).max(), Some(meta.max_timestamp));
                entries.into_iter().map(|entry| (entry.user_key, shown(entry.value))).collect()
            })
            .collect()
    }

    fn listed(entries: &[(&[u8], &str)]) -> Vec<(Vec<u8>, String)> {
        entries.iter().map(|(key, value)| (key.to_vec(), value.to_string())).collect()
    }

    #[test]
    fn legacy_tables_read_back_every_entry() {
        let level0 = listed(&[(b"a", "alpha until 0"), (b"gone", "-0"), (b"nulled", "-1"), (b"ttl", "later until 4102444800")]);
        let level1 = listed(&[
            (b"ab", "ab-value until 0"),
            (b"a", "old-alpha until 0"),
            (b"big", "b x 4096 until 0"),
            (b"gone", "x until 0"),
            (b"k\xFE\x01", "fe until 0"),
            (b"k", "plain until 0"),
            (b"k\xFF", "ff until 0"),
        ]);
        assert_eq!(entries("store"), [level0.clone(), level1.clone()]);
        let collected = listed(&[(b"big2", "c x 4096 until 0"), (b"big", "-0")]);
        assert_eq!(entries("store-gc"), [level0, collected, listed(&[(b"big3", "d x 4096 until 0")]), level1]);
    }

    #[test]
    fn legacy_manifest_fields_are_read_and_default_to_0() {
        let manifest = manifest("store");
        assert_eq!((manifest.version, manifest.flushed_lsn), (7, 11));
        let bare = r#"{"levels": [[{"file_id": 3, "smallest_key": [1]}]], "version": 7}"#;
        let bare: Manifest = serde_json::from_str(bare).unwrap();
        assert_eq!((bare.version, bare.flushed_lsn), (7, 0));
        assert_eq!((bare.levels[0][0].file_id, bare.levels[0][0].max_timestamp), (3, 0));
    }

    // Equal keys are in order.
    #[test]
    fn legacy_tables_may_hold_a_key_twice() {
        let mut table = std::fs::read(fixture("data-dir").join("rel_sstables/shard_0/sstable_000000.sst")).unwrap();
        let prefix = b"ROW:ebada5168620c5fe:";
        let rows = |table: &[u8]| -> Vec<Entry> {
            table_entries(table.to_vec()).unwrap().into_iter().filter(|entry| entry.user_key.starts_with(prefix)).collect()
        };
        let encoded_len = rows(&table)[0].user_key.len() + 8;
        let places: Vec<usize> = (0..table.len()).filter(|at| table[*at..].starts_with(prefix)).collect();
        table.copy_within(places[0]..places[0] + encoded_len, places[1]);
        let rows = rows(&table);
        assert_eq!((rows.len(), &rows[0].user_key), (3, &rows[1].user_key));
    }

    fn table_index_offset(table: &[u8]) -> usize {
        let footer = u64::from_le_bytes(*table.last_chunk().unwrap()) as usize;
        u64::from_le_bytes(table[footer..footer + 8].try_into().unwrap()) as usize
    }

    // A cut or garbled table is an error, never a panic: its length, the
    // footer, a section beyond the file, one that ends with it, a block.
    #[test]
    fn legacy_tables_reject_what_does_not_parse() {
        let intact = std::fs::read(fixture("store").join("sst/sstable_000001.sst")).unwrap();
        let error = |bytes: &[u8]| table_entries(bytes.to_vec()).unwrap_err().to_string();
        assert_eq!(error(&intact[..7]), "SSTable data too short");
        assert_eq!(error(&[0xFF; 8]), "Invalid footer offset");
        assert!(error(&[0; 8]).starts_with("Footer validation failed"));
        let mut garbled = intact.clone();
        garbled[..64].fill(0xFF);
        assert_eq!(error(&garbled), "its keys are out of order");
        let index = table_index_offset(&intact);
        garbled[..index].fill(0xFF);
        assert!(error(&garbled).starts_with("DataBlock validation failed"));

        let footer = u64::from_le_bytes(*intact.last_chunk().unwrap()) as usize;
        let mut beyond = intact.clone();
        beyond[footer..footer + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(error(&beyond), "Invalid index block offset/size");

        let handle = |offset: u64, size: u64| ArchivedBlockHandle { offset: offset.into(), size: size.into() };
        assert_eq!(section(&handle(4, 6), 10), Some(4..10));
        assert_eq!(section(&handle(4, 7), 10), None);
        assert_eq!(section(&handle(u64::MAX, 2), 10), None);
        assert_eq!(split_key(&[0xFF; 7]), None);
        assert_eq!(split_key(&[0xFF; 8]), Some((&[][..], Timestamp::new(0))));
    }
}
