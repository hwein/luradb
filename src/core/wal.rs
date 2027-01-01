#[cfg(test)]
use crate::core::storage_thread::{
    apply_unsafe_end_marker, ensure_header, mark_unsafe_end, unmark_unsafe_end, unsafe_end_marker, Faults,
};
use crate::core::storage_thread::{StorageHandle, WalMark, WalPermit, WalSegments, WalTarget};
use crate::storage::write_failures::IoFailures;
use crate::storage::{DamagedData, NEWER_DATA_REMEDY, WAL_REMEDY};
#[cfg(test)]
use crate::storage::write_failures::WriteFailures;
use anyhow::Context;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, BufReader};
#[cfg(test)]
use tokio::io::AsyncWriteExt;
#[cfg(test)]
use tokio::sync::{mpsc, oneshot};

/// The first bytes of every log this version writes, followed by the LSN of
/// the last record before the log's first one (`u64`, big-endian): the LSNs
/// go on across restarts. Its records carry checksums, see [`frame_record`].
/// Earlier versions refuse such a log. The last byte is the version of the
/// log format; a higher one names a newer version, see [`newer_header`].
pub const WAL_MAGIC: [u8; 8] = *b"LURAWAL\x04";
pub const WAL_HEADER_LEN: u64 = WAL_MAGIC.len() as u64 + 8;
/// The header of the previous version: laid out like this one's, before
/// records without a checksum, `[lsn:u64][record]`.
pub(crate) const UNCHECKED_WAL_MAGIC: [u8; 8] = *b"LURAWAL\x03";
/// The header of the format before that: the magic alone, LSNs from 1 after
/// each clean stop. A log with none of these headers has the first format,
/// whose first byte is a record type from 1 to 4.
const PREVIOUS_WAL_MAGIC: [u8; 8] = *b"LURAWAL\x02";

/// The header of a log whose first record follows `start_lsn`.
pub fn wal_header(start_lsn: u64) -> [u8; WAL_HEADER_LEN as usize] {
    let mut header = [0; WAL_HEADER_LEN as usize];
    header[..WAL_MAGIC.len()].copy_from_slice(&WAL_MAGIC);
    header[WAL_MAGIC.len()..].copy_from_slice(&start_lsn.to_be_bytes());
    header
}

/// What a header of this version or of the previous one says.
pub(crate) struct Header {
    pub(crate) start_lsn: u64,
    /// The records behind it carry checksums.
    pub(crate) checked: bool,
}

/// Reads a whole header; `None` for one of any other format.
pub(crate) fn parse_header(header: &[u8; WAL_HEADER_LEN as usize]) -> Option<Header> {
    let (magic, start) = header.split_at(WAL_MAGIC.len());
    let checked = magic == WAL_MAGIC;
    (checked || magic == UNCHECKED_WAL_MAGIC)
        .then(|| Header { start_lsn: u64::from_be_bytes(start.try_into().expect("8 bytes")), checked })
}

/// Whether a file of `len` bytes that starts with `head`, at most a header's
/// length of it, holds nothing but what a crash leaves of a header: no byte,
/// a part of one of this version or of the previous one, or zeros.
pub(crate) fn is_unfinished_header(head: &[u8], len: u64) -> bool {
    let magic = &head[..head.len().min(WAL_MAGIC.len())];
    let torn = len < WAL_HEADER_LEN && [WAL_MAGIC, UNCHECKED_WAL_MAGIC].iter().any(|whole| whole.starts_with(magic));
    torn || (len <= WAL_HEADER_LEN && head.iter().all(|byte| *byte == 0))
}

/// The bytes [`frame_record`] adds to a record.
pub(crate) const RECORD_FRAME_LEN: usize = 25;
/// Those of them before the record.
const RECORD_HEAD_LEN: usize = RECORD_FRAME_LEN - 1;
/// The byte behind each record. It is not zero, so zeros at a log's end are
/// never the end of a whole record.
pub(crate) const RECORD_END: u8 = 0xA5;

/// Appends `payload`, whose CRC-32 is `payload_crc`, to `out` in its frame,
/// `[crc:u32][len:u32][lsn:u64][write:u64][payload][end:u8]`, big-endian.
/// `write` is the byte of the file at which the write that holds the record
/// starts; `crc` covers the bytes from `len` to the end of the payload.
pub(crate) fn frame_record(out: &mut Vec<u8>, lsn: u64, write: u64, payload_crc: u32, payload: &[u8]) {
    let mut head = [0; RECORD_HEAD_LEN - 4];
    head[..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    head[4..12].copy_from_slice(&lsn.to_be_bytes());
    head[12..].copy_from_slice(&write.to_be_bytes());
    let mut crc = crc32fast::Hasher::new();
    crc.update(&head);
    crc.combine(&crc32fast::Hasher::new_with_initial_len(payload_crc, payload.len() as u64));
    out.extend_from_slice(&crc.finalize().to_be_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(payload);
    out.push(RECORD_END);
}

/// The head of a record's frame, see [`frame_record`].
struct Frame {
    crc: u32,
    len: u32,
    lsn: u64,
    write: u64,
}

impl Frame {
    fn parse(head: &[u8; RECORD_HEAD_LEN]) -> Self {
        let u32_at = |at: usize| u32::from_be_bytes(head[at..at + 4].try_into().expect("4 bytes"));
        let u64_at = |at: usize| u64::from_be_bytes(head[at..at + 8].try_into().expect("8 bytes"));
        Self { crc: u32_at(0), len: u32_at(4), lsn: u64_at(8), write: u64_at(16) }
    }

    /// The length of the record with its frame.
    fn size(&self) -> usize {
        RECORD_FRAME_LEN + self.len as usize
    }

    /// Whether `record`, [`Self::size`] bytes, is as it was written.
    fn is_intact(&self, record: &[u8]) -> bool {
        self.is_intact_behind(0, record)
    }

    /// Whether `record` is as it was written but for at most the first
    /// `lost` bytes of its checksum.
    fn is_intact_behind(&self, lost: usize, record: &[u8]) -> bool {
        let Some((end, checked)) = record[4..].split_last() else { return false };
        *end == RECORD_END && crc32fast::hash(checked).to_be_bytes()[lost..] == self.crc.to_be_bytes()[lost..]
    }
}

/// The highest LSN a log can reach: a start that finds one above it stops, so
/// that the counter cannot overflow.
pub const MAX_LSN: u64 = i64::MAX as u64;

/// Where the single-file log of an earlier version waits for recovery once
/// its segment directory has taken its place: `<path>.migrating`.
pub const MIGRATING_SUFFIX: &str = ".migrating";

/// Segment `n` of the log directory `dir`.
pub fn segment_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("{n:08}.wal"))
}

/// The number of the segment named `name`: eight digits and `.wal`.
fn segment_number(name: &OsStr) -> Option<u64> {
    let digits = name.to_str()?.strip_suffix(".wal")?;
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The segments of the log directory `dir`, oldest first;
/// [`missing_segment`] finds a gap in their numbers.
pub(crate) fn segments_in(dir: &Path) -> std::io::Result<Vec<(u64, PathBuf)>> {
    let mut segments = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(n) = segment_number(&entry.file_name()) {
            segments.push((n, entry.path()));
        }
    }
    segments.sort();
    Ok(segments)
}

/// The first gap in the numbers of `segments`, those of the log directory
/// `dir`. Segments go oldest first, each removal synced: no crash leaves one.
pub(crate) fn missing_segment(dir: &Path, segments: &[(u64, PathBuf)]) -> Option<DamagedData> {
    let pair = segments.windows(2).find(|pair| pair[1].0 != pair[0].0 + 1)?;
    let missing = segment_path(dir, pair[0].0 + 1);
    let what = format!("the segment {} of the write-ahead log is missing", missing.display());
    Some(DamagedData { path: dir.to_path_buf(), what, remedy: WAL_REMEDY.to_string() })
}

/// `path` with every symlink of its last component followed, also to a
/// target that does not exist: the place of the log's directory.
pub(crate) fn log_location(path: &Path) -> std::io::Result<PathBuf> {
    let mut location = path.to_path_buf();
    // Linux's MAXSYMLINKS.
    for _ in 0..40 {
        match std::fs::read_link(&location) {
            Ok(target) => location = location.parent().unwrap_or(Path::new("")).join(target),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::InvalidInput | std::io::ErrorKind::NotFound) => {
                return Ok(location);
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(format!("{} has more than 40 symlink hops", path.display())))
}

/// The single-file log of an earlier version beside the log directory at
/// `path`, if a migration left it there.
pub(crate) fn migrating_log(path: &Path) -> std::io::Result<Option<PathBuf>> {
    let mut name = log_location(path)?.into_os_string();
    name.push(MIGRATING_SUFFIX);
    let migrating = PathBuf::from(name);
    Ok(migrating.try_exists()?.then_some(migrating))
}

/// The version in `head`, the start of a log file, if a newer version than
/// this one wrote it.
pub(crate) fn newer_header(head: &[u8]) -> Option<u8> {
    let (version, name) = head.get(..WAL_MAGIC.len())?.split_last()?;
    (WAL_MAGIC.starts_with(name) && *version > WAL_MAGIC[7]).then_some(*version)
}

/// The error over the log file `path` of the newer log format `version`.
fn newer_log(path: &Path, version: u8) -> DamagedData {
    let what = format!(
        "the write-ahead log was written by a newer LuraDB version (log format {version}, this version writes {})",
        WAL_MAGIC[7]
    );
    DamagedData { path: path.to_path_buf(), what, remedy: NEWER_DATA_REMEDY.to_string() }
}

/// Fails with [`DamagedData`] if a newer version wrote any file of the logs
/// at `paths`: a segment, or the single file of an earlier version, also one
/// moved aside. Changes nothing; a missing file is none.
pub(crate) fn refuse_newer_logs(paths: &[&Path]) -> anyhow::Result<()> {
    use std::io::Read;
    for path in paths {
        let unreadable = || format!("read the write-ahead log {}", path.display());
        let location = log_location(path).with_context(unreadable)?;
        let mut files = Vec::from_iter(migrating_log(path).with_context(unreadable)?);
        if location.is_dir() {
            files.extend(segments_in(&location).with_context(unreadable)?.into_iter().map(|(_, segment)| segment));
        } else {
            files.push(location);
        }
        for file in files {
            let mut head = Vec::new();
            let opened = std::fs::File::open(&file);
            match opened.and_then(|log| log.take(WAL_MAGIC.len() as u64).read_to_end(&mut head)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                read => read.with_context(|| format!("read {}", file.display()))?,
            };
            if let Some(version) = newer_header(&head) {
                return Err(newer_log(&file, version).into());
            }
        }
    }
    Ok(())
}

/// Hard ceiling on any single length-prefixed WAL field (a key or a value)
/// read during recovery. Without it, a corrupt tail turns garbage bytes into
/// a u32 length up to 4 GiB and `read_len_prefixed` allocates that much
/// before `read_exact` ever reaches EOF. In a log with checksums it bounds
/// the fields of a record whose checksum matches.
///
/// Derived, not guessed, from the largest a legitimate write path can hand
/// to one field: axum's default per-request body cap is 2 MiB (see
/// `api/mod.rs`), the JSON bulk import's explicit override
/// (`json.bulk_body_limit_bytes`) defaults to 64 MiB, and the IPC/SHM
/// command ring (`CLIENT_RING_SIZE`) is 4 MiB -- all well above the
/// engines' 512 KiB default value limit, which every engine (kv/json/rel)
/// checks a value against before it ever reaches the WAL. 64 MiB (the JSON bulk body cap) is the largest of these; 96 MiB
/// gives it headroom no legitimate write can reach.
pub const WAL_MAX_FIELD_LEN: usize = 96 * 1024 * 1024;

/// [`recover`] reads the log through a buffer of this size: its fields are
/// 1 to 8 bytes each, and a read per field made recovery slow.
const RECOVERY_READ_BUFFER: usize = 1024 * 1024;

/// The log as [`recover`] reads it.
type LogReader = BufReader<File>;

#[derive(Error, Debug)]
pub enum WalError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("A partial write to the WAL was detected. Expected to write {expected} bytes, but only wrote {wrote}. The WAL is now in an inconsistent state.")]
    PartialWrite { expected: usize, wrote: usize },
    /// The log holds what no crash leaves behind; see [`Self::into_anyhow`].
    #[error(transparent)]
    Damaged(DamagedData),
}

impl WalError {
    /// The error as `anyhow` carries it, with [`DamagedData`] itself as the
    /// error: `?` would hide it from the exit code.
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            WalError::Damaged(damaged) => anyhow::Error::new(damaged),
            e => anyhow::Error::new(e),
        }
    }
}

/// Represents a single, parsed entry from the Write-Ahead Log.
#[derive(Debug, PartialEq, Eq)]
pub enum WalEntry {
    Set {
        timestamp: u64,
        key: Vec<u8>,
        value: Vec<u8>,
        /// Unix seconds after which this entry expires; 0 means no expiry.
        expire_at: u64,
    },
    Delete {
        timestamp: u64,
        key: Vec<u8>,
        /// An op of a BATCH record (type 3), not a single DELETE record
        /// (type 2): batch ops share one stamp and replay in order.
        in_batch: bool,
    },
    SetNull {
        timestamp: u64,
        key: Vec<u8>,
    },
}

impl WalEntry {
    /// The key the entry writes.
    pub fn key(&self) -> &[u8] {
        match self {
            WalEntry::Set { key, .. } | WalEntry::Delete { key, .. } | WalEntry::SetNull { key, .. } => key,
        }
    }

    /// The stamp the entry writes under.
    pub fn timestamp(&self) -> u64 {
        match self {
            WalEntry::Set { timestamp, .. }
            | WalEntry::Delete { timestamp, .. }
            | WalEntry::SetNull { timestamp, .. } => *timestamp,
        }
    }
}

/// How a log frames its records.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// Not at all, in the first format.
    None,
    /// `[lsn:u64][record]`, in the two formats after it.
    Lsn,
    /// [`frame_record`], in this version's.
    Checked,
}

/// The end of a log that a crash cut off and the reader left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SkippedEnd {
    pub(crate) segment: PathBuf,
    /// Where the first unreadable record starts.
    pub(crate) offset: u64,
    /// LSN of the record read last, or the start LSN of the header.
    pub(crate) last_lsn: u64,
    pub(crate) bytes: u64,
}

/// A skipped end the server log has a warning about; only
/// [`warn_skipped_end`] makes one.
#[derive(Debug, Clone)]
pub(crate) struct WarnedEnd {
    end: SkippedEnd,
}

impl WarnedEnd {
    #[cfg(test)]
    pub(crate) fn end(&self) -> &SkippedEnd {
        &self.end
    }

    pub(crate) fn message(&self) -> String {
        skipped_end_message(&self.end)
    }
}

pub(crate) fn skipped_end_message(end: &SkippedEnd) -> String {
    let SkippedEnd { segment, offset, last_lsn, bytes } = end;
    format!(
        "The write-ahead log segment {} holds {bytes} unreadable bytes from byte {offset} on, after LSN {last_lsn}; \
         the start skipped them and removes them when it cuts the log back.",
        segment.display()
    )
}

/// Logs that the start skipped `end`.
pub(crate) fn warn_skipped_end(end: SkippedEnd) -> WarnedEnd {
    let warned = WarnedEnd { end };
    tracing::warn!("{}", warned.message());
    warned
}

/// A log as [`recover`] reads it, one entry at a time: it holds one record
/// in memory, never the log. Only an unreadable record in the last segment
/// makes it read the rest of that segment at once.
pub struct WalReader {
    /// `None` once the log is read to its end, or for a missing one.
    file: Option<LogReader>,
    framing: Framing,
    /// The log's header has a start LSN.
    lsns_continue: bool,
    /// The file read now, a segment or a single file.
    path: PathBuf,
    /// The start LSN in its header.
    start_lsn: u64,
    /// LSN of the record before the one read last in the same file.
    before: Option<u64>,
    /// LSN of the record read last.
    lsn: u64,
    max_lsn: u64,
    /// The entries of the record read last not handed out yet.
    record: std::vec::IntoIter<(u64, WalEntry)>,
    /// The segment read now, named in its errors; `None` for a single file.
    segment: Option<PathBuf>,
    /// The segments after it, oldest first.
    rest: VecDeque<PathBuf>,
    /// In a log with checksums, where the next record of the file starts.
    at: u64,
    /// The length of that file.
    end: u64,
    /// The record read last with its frame, in a log with checksums; kept
    /// for the next ones and never shortened.
    buf: Vec<u8>,
    skipped: Option<SkippedEnd>,
}

impl WalReader {
    fn empty() -> Self {
        Self {
            file: None,
            framing: Framing::None,
            lsns_continue: false,
            path: PathBuf::new(),
            start_lsn: 0,
            before: None,
            lsn: 0,
            max_lsn: 0,
            record: Vec::new().into_iter(),
            segment: None,
            rest: VecDeque::new(),
            at: WAL_HEADER_LEN,
            end: 0,
            buf: Vec::new(),
            skipped: None,
        }
    }

    /// The next entry with the LSN of its record, `None` at the end of the
    /// log; the ops of a batch share one LSN. After an error the log reads
    /// as ended.
    pub async fn next(&mut self) -> Option<Result<(u64, WalEntry), WalError>> {
        if let Some(entry) = self.record.next() {
            return Some(Ok(entry));
        }
        let next = loop {
            match self.next_record().await {
                Ok(None) => {
                    let Some(segment) = self.rest.pop_front() else { break Ok(None) };
                    if let Err(e) = self.open_segment(segment).await {
                        break Err(e);
                    }
                }
                next => break next,
            }
        };
        match next {
            Ok(Some(entries)) => {
                self.max_lsn = self.max_lsn.max(self.lsn);
                self.record = entries.into_iter();
                self.record.next().map(Ok)
            }
            Ok(None) => {
                self.file = None;
                None
            }
            Err(e) => {
                self.file = None;
                self.rest.clear();
                Some(Err(self.in_segment(e)))
            }
        }
    }

    /// Opens the next segment, `path`; its header must start at the last LSN
    /// of the segment before, or of none for the first. The last one with an
    /// unfinished header reads as ended.
    async fn open_segment(&mut self, path: PathBuf) -> Result<(), WalError> {
        let first = self.segment.is_none();
        self.segment = Some(path.clone());
        self.path = path;
        let mut file = BufReader::with_capacity(RECOVERY_READ_BUFFER, File::open(&self.path).await?);
        (self.at, self.end) = (WAL_HEADER_LEN, file.get_ref().metadata().await?.len());
        let mut head = Vec::new();
        (&mut file).take(WAL_HEADER_LEN).read_to_end(&mut head).await?;
        if let Some(version) = newer_header(&head) {
            return Err(WalError::Damaged(newer_log(&self.path, version)));
        }
        if self.rest.is_empty() && is_unfinished_header(&head, self.end) {
            return Ok(());
        }
        let Some(Header { start_lsn, checked }) = head.first_chunk().and_then(parse_header) else {
            return Err(invalid_data("the segment has no header of this version"));
        };
        self.start_at(start_lsn)?;
        self.framing = if checked { Framing::Checked } else { Framing::Lsn };
        if first {
            (self.lsns_continue, self.max_lsn) = (true, start_lsn);
        } else if start_lsn != self.max_lsn {
            return self.leave_out_unconfirmed_segment(&mut file).await;
        }
        self.file = Some(file);
        Ok(())
    }

    /// Skips the segment opened last, whose header does not go on from the
    /// segment before, if a crash can have left it: its header still says 0,
    /// as a checkpoint prepares it, because the first write, whose sync
    /// makes the right one durable, was never confirmed. A second write or a
    /// further segment proves that it was.
    async fn leave_out_unconfirmed_segment(&mut self, file: &mut LogReader) -> Result<(), WalError> {
        let checked = self.framing == Framing::Checked;
        if self.start_lsn == 0 && self.rest.is_empty() {
            let confirmed = checked && later_write(&read_from(file, self.at).await?, self.at, 0).is_some();
            if !confirmed {
                self.skip_from_here(self.max_lsn);
                return Ok(());
            }
        }
        let what = format!(
            "the segment starts after LSN {}, but the segment before it ends at LSN {}",
            self.start_lsn, self.max_lsn
        );
        Err(if checked { self.damaged(what) } else { invalid_data(&what) })
    }

    /// Ends the log at `self.at`; `last_lsn` is the LSN before it.
    fn skip_from_here(&mut self, last_lsn: u64) {
        let (segment, offset) = (self.path.clone(), self.at);
        self.skipped = Some(SkippedEnd { segment, offset, last_lsn, bytes: self.end - offset });
        self.file = None;
    }

    /// Takes `start` as the start LSN of the file at `self.path`.
    fn start_at(&mut self, start: u64) -> Result<(), WalError> {
        if start > MAX_LSN {
            return Err(self.damaged(format!(
                "the log starts after LSN {start}, above {MAX_LSN}, the highest LSN a log can reach"
            )));
        }
        (self.start_lsn, self.before) = (start, None);
        Ok(())
    }

    /// Checks the LSN of a record read in full, in a log that frames its
    /// records.
    fn check_lsn(&self) -> Result<(), WalError> {
        let (lsn, start) = (self.lsn, self.start_lsn);
        if lsn > MAX_LSN {
            return Err(self.damaged(format!(
                "a record has the LSN {lsn}, above {MAX_LSN}, the highest LSN a log can reach"
            )));
        }
        let Some(before) = self.before.filter(|_| self.lsns_continue) else { return Ok(()) };
        if lsn <= before {
            return Err(self.damaged(format!(
                "a record has the LSN {lsn}, but the record before it has the LSN {before}; the LSNs of a log only rise"
            )));
        }
        if before <= start && lsn > start {
            return Err(self.damaged(format!(
                "a record has the LSN {lsn} behind a record at or below the header's LSN {start}; a log holds records \
                 up to its header's LSN only as the rest of a cut back"
            )));
        }
        Ok(())
    }

    fn damaged(&self, what: String) -> WalError {
        WalError::Damaged(DamagedData { path: self.path.clone(), what, remedy: WAL_REMEDY.to_string() })
    }

    /// `e` with the name of the segment it happened in, of the same kind.
    fn in_segment(&self, e: WalError) -> WalError {
        match (&self.segment, e) {
            (Some(path), WalError::Io(e)) => {
                WalError::Io(std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))
            }
            (_, e) => e,
        }
    }

    /// The entries of the next record, `None` at the end of the log.
    ///
    /// In a log whose header has a start LSN the LSNs of a file rise; gaps
    /// are allowed. Records up to the header's LSN are the rest of a cut back
    /// that a crash stopped between the new header and the cut, so none above
    /// it follows them. Only a record read in full is checked. Logs of
    /// earlier formats are not checked for the order of their LSNs.
    async fn next_record(&mut self) -> Result<Option<Vec<(u64, WalEntry)>>, WalError> {
        let mut entries = Vec::new();
        let read = match self.framing {
            Framing::Checked => self.read_checked(&mut entries).await?,
            _ => self.read_unchecked(&mut entries).await?,
        };
        if !read {
            return Ok(None);
        }
        if self.framing != Framing::None {
            self.check_lsn()?;
            self.before = Some(self.lsn);
        }
        Ok(Some(entries))
    }

    /// Adds the entries of the next record of a log without checksums;
    /// `false` at its end, which can only fall before a record.
    async fn read_unchecked(&mut self, entries: &mut Vec<(u64, WalEntry)>) -> Result<bool, WalError> {
        let Some(file) = self.file.as_mut() else { return Ok(false) };
        let entry_type = if self.framing == Framing::Lsn {
            let Some(frame) = read_next::<8>(file).await? else { return Ok(false) };
            self.lsn = u64::from_be_bytes(frame);
            file.read_u8().await?
        } else {
            let Some([entry_type]) = read_next::<1>(file).await? else { return Ok(false) };
            self.lsn += 1;
            entry_type
        };
        read_record(file, entry_type, self.lsn, entries).await?;
        Ok(true)
    }

    /// Adds the entries of the next record of a log with checksums; `false`
    /// at its end, be it one a crash cut off.
    async fn read_checked(&mut self, entries: &mut Vec<(u64, WalEntry)>) -> Result<bool, WalError> {
        let Some(file) = self.file.as_mut() else { return Ok(false) };
        if self.at == self.end {
            return Ok(false);
        }
        let Some(frame) = read_intact(file, self.end - self.at, &mut self.buf).await? else {
            self.end_at_unreadable_record().await?;
            return Ok(false);
        };
        self.lsn = frame.lsn;
        let mut payload = &self.buf[RECORD_HEAD_LEN..frame.size() - 1];
        let parsed = match payload.read_u8().await {
            Ok(entry_type) => read_record(&mut payload, entry_type, self.lsn, entries).await,
            Err(e) => Err(e.into()),
        };
        if parsed.is_err() || !payload.is_empty() {
            return Err(self.damaged(format!("the record at byte {} has a matching checksum but cannot be read", self.at)));
        }
        self.at += frame.size() as u64;
        Ok(true)
    }

    /// Ends the log before the unreadable record at `self.at` if a crash cut
    /// it off; otherwise the record is damage.
    ///
    /// A crash hits only the last write of the last segment, the one not
    /// confirmed yet: the hub starts a write only once the one before it is
    /// synced, and leaves a segment only with a safe end. An intact record of
    /// a write that starts behind the record proves that the record's own was
    /// confirmed. A later record of the same write proves nothing, as the
    /// pages of a write reach the disk in any order, nor does one up to the
    /// header's LSN, the rest of a cut back.
    async fn end_at_unreadable_record(&mut self) -> Result<(), WalError> {
        let at = self.at;
        if !self.rest.is_empty() {
            return Err(self.damaged(format!(
                "the record at byte {at} is unreadable, but only the last segment can end in an unfinished write"
            )));
        }
        let Some(file) = self.file.as_mut() else { return Ok(()) };
        let unread = read_from(file, at).await?;
        if let Some(write) = later_write(&unread, at, self.start_lsn) {
            return Err(self.damaged(format!(
                "the record at byte {at} is unreadable, and an intact write starts behind it at byte {write}"
            )));
        }
        let last_lsn = self.before.unwrap_or(self.start_lsn);
        if !is_cut_off(&unread, at) {
            return Err(self.damaged(format!(
                "the last write of the log at byte {at}, after LSN {last_lsn}, is complete but fails its checksum: \
                 a crash hit it while it was being written, or the disk damaged it later"
            )));
        }
        self.skip_from_here(last_lsn);
        Ok(())
    }

    /// The end of the log the reader skipped, once [`Self::next`] returned
    /// `None`.
    pub(crate) fn skipped_end(&self) -> Option<SkippedEnd> {
        self.skipped.clone()
    }

    /// Whether the record read last carried a checksum.
    pub(crate) fn has_checksums(&self) -> bool {
        self.framing == Framing::Checked
    }

    /// The highest LSN read so far, at least the start LSN of the header;
    /// the log's highest once [`Self::next`] returned `None`.
    pub fn max_lsn(&self) -> u64 {
        self.max_lsn
    }

    /// The log's LSNs go on from those of the logs before it, as this
    /// version writes them. A log of an earlier format numbers its records
    /// from 1 after each clean stop, so they say nothing about what the
    /// SSTables hold.
    pub fn lsns_continue(&self) -> bool {
        self.lsns_continue
    }
}

/// Opens the write-ahead log at `path` for recovery; a missing log reads as
/// an empty one.
///
/// A log that starts with [`WAL_MAGIC`] frames its records as
/// [`frame_record`] does, one with the header of either format before that
/// frames every record with its LSN, `[lsn:u64][type:u8]...`; a log of the
/// first format has no header, and its records get the LSNs 1 to n in file
/// order. One with the header of a newer version is [`WalError::Damaged`].
pub async fn recover(path: impl AsRef<Path>) -> Result<WalReader, WalError> {
    let mut reader = WalReader { path: path.as_ref().to_path_buf(), ..WalReader::empty() };
    let mut file = match File::open(path.as_ref()).await {
        Ok(f) => BufReader::with_capacity(RECOVERY_READ_BUFFER, f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(reader),
        Err(e) => return Err(e.into()),
    };

    let Some(magic) = read_next::<8>(&mut file).await? else { return Ok(reader) };
    if let Some(version) = newer_header(&magic) {
        return Err(WalError::Damaged(newer_log(&reader.path, version)));
    }
    reader.framing = match magic {
        WAL_MAGIC => Framing::Checked,
        UNCHECKED_WAL_MAGIC | PREVIOUS_WAL_MAGIC => Framing::Lsn,
        _ => Framing::None,
    };
    if matches!(magic, WAL_MAGIC | UNCHECKED_WAL_MAGIC) {
        // A header cut short before or inside its start LSN came from a
        // crash while it was written, into a file without records.
        let mut start = [0; 8];
        let mut filled = 0;
        while filled < start.len() {
            match file.read(&mut start[filled..]).await? {
                0 => return Ok(reader),
                n => filled += n,
            }
        }
        reader.start_at(u64::from_be_bytes(start))?;
        reader.max_lsn = reader.start_lsn;
        reader.lsns_continue = true;
        reader.end = file.get_ref().metadata().await?.len();
    }
    if reader.framing == Framing::None {
        file.seek(SeekFrom::Start(0)).await?;
    }
    reader.file = Some(file);
    Ok(reader)
}

/// Opens the log directory `dir` for recovery: its segments, oldest first,
/// read as one log. A missing directory reads as an empty log, as does a
/// single segment with a header a crash left unfinished; any other segment
/// without the header of this version or the previous one fails the read, as
/// do, in one of the previous version, a torn record and a start other than
/// the end of the segment before. Each error names the segment.
///
/// A missing segment, an LSN above [`MAX_LSN`], a record out of order, an
/// unreadable record of a confirmed write, a segment of this version that
/// does not start where the one before ends and one with the header of a
/// newer version are [`WalError::Damaged`]. No
/// crash is: records up to the header's LSN are read as the rest of a cut
/// back it interrupted, last segments without records behind another, as a
/// checkpoint prepares them, are left out, and the end it cut off is skipped
/// ([`WalReader::skipped_end`]). Nothing is removed.
pub async fn recover_dir(dir: impl AsRef<Path>) -> Result<WalReader, WalError> {
    let dir = dir.as_ref();
    let mut reader = WalReader::empty();
    let mut segments = match segments_in(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(reader),
        segments => segments?,
    };
    if let Some(damaged) = missing_segment(dir, &segments) {
        return Err(WalError::Damaged(damaged));
    }
    while let [_, .., (_, last)] = &segments[..] {
        if std::fs::metadata(last)?.len() > WAL_HEADER_LEN {
            break;
        }
        segments.pop();
    }
    reader.rest = segments.into_iter().map(|(_, path)| path).collect();
    if let Some(first) = reader.rest.pop_front() {
        if let Err(e) = reader.open_segment(first).await {
            return Err(reader.in_segment(e));
        }
    }
    Ok(reader)
}

/// The logs recovery reads for the log configured at `path`, in order: the
/// single file of an earlier version a migration to segments left beside
/// it, then the segment directory — or the single file a local committer
/// writes there.
pub async fn recover_path(path: &Path) -> Result<Vec<WalReader>, WalError> {
    let mut logs = Vec::with_capacity(2);
    if let Some(migrating) = migrating_log(path)? {
        logs.push(recover(migrating).await?);
    }
    logs.push(if path.is_dir() { recover_dir(path).await? } else { recover(path).await? });
    Ok(logs)
}

/// Every entry of a log and its highest LSN, read in full.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Recovered {
    pub(crate) entries: Vec<(u64, WalEntry)>,
    pub(crate) max_lsn: u64,
}

/// Tests only: every log [`recover_path`] opens, read to its end.
#[cfg(test)]
pub(crate) async fn recover_all(path: impl AsRef<Path>) -> Result<Recovered, WalError> {
    let (mut entries, mut max_lsn) = (Vec::new(), 0);
    for mut reader in recover_path(path.as_ref()).await? {
        while let Some(entry) = reader.next().await {
            entries.push(entry?);
        }
        max_lsn = max_lsn.max(reader.max_lsn());
    }
    Ok(Recovered { entries, max_lsn })
}

/// Tests only: `records` as one write that starts at byte `at` of its log.
#[cfg(test)]
pub(crate) fn one_write(at: u64, records: &[(u64, &[u8])]) -> Vec<u8> {
    let mut write = Vec::new();
    for (lsn, record) in records {
        frame_record(&mut write, *lsn, at, crc32fast::hash(record), record);
    }
    write
}

/// Tests only: `records` from byte `at` of their log on, each a write of its
/// own.
#[cfg(test)]
pub(crate) fn writes_from(at: u64, records: &[(u64, &[u8])]) -> Vec<u8> {
    records.iter().fold(Vec::new(), |mut writes, record| {
        writes.extend(one_write(at + writes.len() as u64, std::slice::from_ref(record)));
        writes
    })
}

/// Tests only: `records` in the frame of the earlier formats with LSNs.
#[cfg(test)]
pub(crate) fn unchecked_frames(records: &[(u64, &[u8])]) -> Vec<u8> {
    records.iter().flat_map(|(lsn, record)| [&lsn.to_be_bytes(), *record].concat()).collect()
}

/// Tests only: the records of `log`, a whole one of this version, with their
/// LSNs.
#[cfg(test)]
pub(crate) fn records_of(log: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let (mut records, mut left) = (Vec::new(), &log[WAL_HEADER_LEN as usize..]);
    while let Some(head) = left.first_chunk() {
        let frame = Frame::parse(head);
        records.push((frame.lsn, left[RECORD_HEAD_LEN..frame.size() - 1].to_vec()));
        left = &left[frame.size()..];
    }
    records
}

/// Reads the record a file goes on with into the start of `buf`, which only
/// grows; `None` if it is unreadable. The file has `left` bytes left.
async fn read_intact(file: &mut LogReader, left: u64, buf: &mut Vec<u8>) -> std::io::Result<Option<Frame>> {
    if left < RECORD_FRAME_LEN as u64 {
        return Ok(None);
    }
    buf.resize(buf.len().max(RECORD_HEAD_LEN), 0);
    file.read_exact(&mut buf[..RECORD_HEAD_LEN]).await?;
    let frame = Frame::parse(buf.first_chunk().expect("a whole head"));
    // Before the buffer grows: a damaged length can say up to 4 GiB.
    if left.checked_sub(frame.size() as u64).is_none() {
        return Ok(None);
    }
    buf.resize(buf.len().max(frame.size()), 0);
    file.read_exact(&mut buf[RECORD_HEAD_LEN..frame.size()]).await?;
    Ok(frame.is_intact(&buf[..frame.size()]).then_some(frame))
}

/// The bytes of the file from `at` on.
async fn read_from(file: &mut LogReader, at: u64) -> std::io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(at)).await?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).await?;
    Ok(bytes)
}

/// Where behind the first of `bytes`, which start at byte `at` of their
/// file, a write starts that holds an intact record with an LSN above
/// `start_lsn`, be it its first one or not. Every byte is tried: a damaged
/// length hides no record.
fn later_write(bytes: &[u8], at: u64, start_lsn: u64) -> Option<u64> {
    (1..bytes.len()).find_map(|skip| {
        let (bytes, record_at) = (&bytes[skip..], at + skip as u64);
        let frame = Frame::parse(bytes.first_chunk()?);
        let record = bytes.get(..frame.size())?;
        let later = (at + 1..=record_at).contains(&frame.write);
        (later && frame.lsn > start_lsn && frame.is_intact(record)).then_some(frame.write)
    })
}

/// A disk writes a sector as a whole or not at all.
const SECTOR: usize = 512;

/// Whether `unread`, from the unreadable record at byte `at` to the end of
/// the file, looks as a crash leaves a write: the file ends within a record,
/// or a sector of it was never written and reads as zeros.
fn is_cut_off(unread: &[u8], at: u64) -> bool {
    let ends = end_bytes(unread);
    if unread.len() < RECORD_FRAME_LEN || ends.iter().any(|end| *end >= unread.len()) {
        return true;
    }
    let zeros = |bytes: &[u8]| bytes.iter().all(|byte| *byte == 0);
    let to_next_sector = SECTOR - at as usize % SECTOR;
    let (first, others) = unread.split_at(to_next_sector.min(unread.len()));
    // Zeros over the whole checksum, or over a part of it and nothing else of
    // the record is wrong.
    if zeros(first) && (first.len() >= 4 || is_first_intact_behind(first.len(), unread)) {
        return true;
    }
    let mut sectors = others.chunks_exact(SECTOR);
    // A part of a sector counts only where the end byte of a record must be:
    // elsewhere a record may hold zeros.
    let last = sectors.remainder();
    sectors.any(zeros) || (zeros(last) && ends.iter().any(|end| *end >= unread.len() - last.len()))
}

/// Whether the record `unread` starts with lies in it and is as it was
/// written but for at most the first `lost` bytes of its checksum.
fn is_first_intact_behind(lost: usize, unread: &[u8]) -> bool {
    let Some(frame) = unread.first_chunk().map(Frame::parse) else { return false };
    unread.get(..frame.size()).is_some_and(|record| frame.is_intact_behind(lost, record))
}

/// Where the end byte of each record in `unread` must be, by the lengths in
/// their frames, as long as `unread` holds checksum and length of the next;
/// the last one can lie behind `unread`. Any other byte there than
/// [`RECORD_END`] or the zero of one never written shows that the length is
/// wrong: nothing tells where a further record starts.
fn end_bytes(unread: &[u8]) -> Vec<usize> {
    let (mut ends, mut record) = (Vec::new(), 0);
    // Each round passes at least one byte.
    for _ in 0..unread.len() {
        let Some(len) = unread.get(record + 4..record + 8) else { break };
        let end = record + RECORD_HEAD_LEN + u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
        ends.push(end);
        if unread.get(end).is_some_and(|byte| ![0, RECORD_END].contains(byte)) {
            break;
        }
        record = end + 1;
    }
    ends
}

/// The next `N` bytes of the log, `None` at its end; fewer than `N` bytes
/// before the end are a torn header or, in a log without checksums, a torn
/// record.
async fn read_next<const N: usize>(file: &mut LogReader) -> Result<Option<[u8; N]>, WalError> {
    let mut buf = [0; N];
    let mut filled = 0;
    while filled < N {
        match file.read(&mut buf[filled..]).await? {
            0 if filled == 0 => return Ok(None),
            0 => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()),
            n => filled += n,
        }
    }
    Ok(Some(buf))
}

/// Reads the rest of one record of `entry_type` and adds its entries with `lsn`.
async fn read_record<R: AsyncRead + Unpin>(
    file: &mut R,
    entry_type: u8,
    lsn: u64,
    entries: &mut Vec<(u64, WalEntry)>,
) -> Result<(), WalError> {
    match entry_type {
        // SET: [ts:u64][key_len:u32][key][value_len:u32][value][expire_at:u64]
        1 => {
            let timestamp = file.read_u64().await?;
            let key = read_len_prefixed(file).await?;
            let value = read_len_prefixed(file).await?;
            let expire_at = file.read_u64().await?;
            entries.push((lsn, WalEntry::Set { timestamp, key, value, expire_at }));
        }
        // DELETE: [ts:u64][key_len:u32][key]
        2 => {
            let timestamp = file.read_u64().await?;
            let key = read_len_prefixed(file).await?;
            entries.push((lsn, WalEntry::Delete { timestamp, key, in_batch: false }));
        }
        // BATCH: [ts:u64][count:u32] then per op [op:u8][key]([value][expire_at]).
        // All or nothing: a batch with a checksum is replayed or skipped as a
        // whole, a torn one without fails recovery.
        3 => {
            let timestamp = file.read_u64().await?;
            let count = file.read_u32().await?;
            for _ in 0..count {
                let op = file.read_u8().await?;
                let key = read_len_prefixed(file).await?;
                match op {
                    1 => {
                        let value = read_len_prefixed(file).await?;
                        let expire_at = file.read_u64().await?;
                        entries.push((lsn, WalEntry::Set { timestamp, key, value, expire_at }));
                    }
                    2 => entries.push((lsn, WalEntry::Delete { timestamp, key, in_batch: true })),
                    _ => return Err(invalid_entry_error()),
                }
            }
        }
        // SET_NULL: [ts:u64][key_len:u32][key]; type 3 is the batch record above
        4 => {
            let timestamp = file.read_u64().await?;
            let key = read_len_prefixed(file).await?;
            entries.push((lsn, WalEntry::SetNull { timestamp, key }));
        }
        _ => return Err(invalid_entry_error()),
    }
    Ok(())
}

async fn read_len_prefixed<R: AsyncRead + Unpin>(file: &mut R) -> Result<Vec<u8>, WalError> {
    let len = file.read_u32().await? as usize;
    if len > WAL_MAX_FIELD_LEN {
        return Err(field_too_long_error(len));
    }
    let mut buf = vec![0; len];
    file.read_exact(&mut buf).await?;
    Ok(buf)
}

fn invalid_entry_error() -> WalError {
    WalError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "Invalid WAL entry type found during recovery",
    ))
}

fn invalid_data(message: &str) -> WalError {
    WalError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, message.to_string()))
}

fn field_too_long_error(len: usize) -> WalError {
    WalError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("WAL field length {len} exceeds maximum of {WAL_MAX_FIELD_LEN} bytes"),
    ))
}

#[cfg(test)]
enum CommitRequest {
    /// `checksum` is the CRC-32 of `data`.
    Append { data: Vec<u8>, checksum: u32, responder: AppendResponder },
    Control(Control),
}

/// Requests that end a group: they run after the appends queued before them.
#[cfg(test)]
enum Control {
    Truncate { responder: oneshot::Sender<Result<(), WalError>> },
    SetLsnStart { lsn: u64, responder: oneshot::Sender<()> },
    HeadLsn { responder: oneshot::Sender<u64> },
}

/// A Write-Ahead Log with Group Commit for high-throughput durability.
///
/// `Remote` hands all I/O to the storage hub, which writes and fdatasyncs
/// `engine`'s file on its io_uring ring. `Local` (tests only) runs a tokio::fs
/// committer task with the same semantics: one writer per file, one fsync per
/// group, one LSN source per file. `append`'s empty-input shortcut is
/// identical in both modes.
enum WalMode {
    #[cfg(test)]
    Local(mpsc::Sender<CommitRequest>),
    Remote { handle: StorageHandle, engine: WalTarget },
}

pub struct WriteAheadLog {
    inner: WalMode,
    io: IoFailures,
}

/// A slot reserved in the queue to the log; [`Self::send`] fills it.
pub struct Permit<'a>(PermitMode<'a>);

enum PermitMode<'a> {
    #[cfg(test)]
    Local(mpsc::Permit<'a, CommitRequest>),
    Remote(WalPermit<'a>),
}

impl Permit<'_> {
    /// Queues `data` as one record and waits until it is durable; returns the
    /// offset and the LSN of the record. The record's place in the queue, and
    /// so its LSN, is fixed by this call, not by the reservation. `data` is
    /// never empty: the frame alone is no record. Its checksum is computed
    /// here, not on the storage thread, which every engine shares.
    pub async fn send(self, data: Vec<u8>) -> Result<(u64, u64), WalError> {
        let checksum = crc32fast::hash(&data);
        match self.0 {
            #[cfg(test)]
            PermitMode::Local(permit) => {
                let (responder, response) = oneshot::channel();
                permit.send(CommitRequest::Append { data, checksum, responder });
                response.await.map_err(|_| broken_pipe_error())?
            }
            PermitMode::Remote(permit) => permit.send(data, checksum).await.map_err(wal_remote_err),
        }
    }
}

impl WriteAheadLog {
    /// Tests only: creates a new WAL or opens an existing one at the given
    /// path, written by a local committer task instead of the storage hub.
    #[cfg(test)]
    pub async fn new(path: impl AsRef<Path>) -> Result<Self, WalError> {
        Self::with_capacity(path, crate::config::StorageConfig::default().wal_queue_capacity).await
    }

    /// Tests only: [`Self::new`] with a queue of `capacity` records.
    #[cfg(test)]
    pub async fn with_capacity(path: impl AsRef<Path>, capacity: usize) -> Result<Self, WalError> {
        let io = IoFailures::default();
        let wal = LocalWal::open(path.as_ref(), &io).await?;
        let (sender, receiver) = mpsc::channel(capacity);
        compio::runtime::spawn(run_committer(wal, receiver)).detach();

        Ok(Self { inner: WalMode::Local(sender), io })
    }

    /// Routes all I/O of `engine`'s WAL through the storage hub. The hub owns
    /// the file; this WAL keeps no file handle of its own.
    pub fn with_storage_handle(handle: StorageHandle, engine: WalTarget) -> Self {
        let io = handle.io_failures().clone();
        Self { inner: WalMode::Remote { handle, engine }, io }
    }

    /// Where the log's failed writes are reported; the engine writing to it
    /// reports its own there too.
    pub fn io_failures(&self) -> &IoFailures {
        &self.io
    }

    /// Waits for a slot in the queue to the log. A writer reserves before it
    /// draws the stamp its record carries: the wait for a full queue comes
    /// before the stamp, and [`Permit::send`] places the record right after it.
    pub async fn reserve(&self) -> Result<Permit<'_>, WalError> {
        match &self.inner {
            #[cfg(test)]
            WalMode::Local(sender) => {
                Ok(Permit(PermitMode::Local(sender.reserve().await.map_err(|_| broken_pipe_error())?)))
            }
            WalMode::Remote { handle, engine } => {
                Ok(Permit(PermitMode::Remote(handle.reserve_wal(*engine).await.map_err(wal_remote_err)?)))
            }
        }
    }

    /// Appends a new entry to the WAL and waits for it to be durably flushed.
    ///
    /// Returns the file offset at which this entry was written and its LSN;
    /// an empty entry writes nothing and returns `(0, 0)`.
    /// Concurrent callers are automatically batched into a single fsync.
    pub async fn append(&self, data: &[u8]) -> Result<(u64, u64), WalError> {
        if data.is_empty() {
            return Ok((0, 0));
        }
        self.reserve().await?.send(data.to_vec()).await
    }

    /// Gives the next record an LSN after `lsn`; never moves the counter
    /// back. Recovery sends the log's highest LSN before the first append.
    pub async fn set_lsn_start(&self, lsn: u64) -> Result<(), WalError> {
        match &self.inner {
            #[cfg(test)]
            WalMode::Local(sender) => {
                let (responder, response) = oneshot::channel();
                sender
                    .send(CommitRequest::Control(Control::SetLsnStart { lsn, responder }))
                    .await
                    .map_err(|_| broken_pipe_error())?;
                response.await.map_err(|_| broken_pipe_error())
            }
            WalMode::Remote { handle, engine } => handle.set_lsn_start(*engine, lsn).await.map_err(wal_remote_err),
        }
    }

    /// The LSN of the last record durable in the log, after every append
    /// queued before this call.
    pub async fn head_lsn(&self) -> Result<u64, WalError> {
        match &self.inner {
            #[cfg(test)]
            WalMode::Local(sender) => {
                let (responder, response) = oneshot::channel();
                sender
                    .send(CommitRequest::Control(Control::HeadLsn { responder }))
                    .await
                    .map_err(|_| broken_pipe_error())?;
                response.await.map_err(|_| broken_pipe_error())
            }
            WalMode::Remote { handle, engine } => handle.wal_head_lsn(*engine).await.map_err(wal_remote_err),
        }
    }

    /// Where the log ends, after every append queued before this call.
    pub async fn mark(&self) -> Result<WalMark, WalError> {
        match &self.inner {
            #[cfg(test)]
            WalMode::Local(_) => Err(no_checkpoint_error()),
            WalMode::Remote { handle, engine } => handle.wal_mark(*engine).await.map_err(wal_remote_err),
        }
    }

    /// The log's segments, after every append queued before this call.
    pub async fn segments(&self) -> Result<WalSegments, WalError> {
        match &self.inner {
            #[cfg(test)]
            WalMode::Local(_) => Err(no_checkpoint_error()),
            WalMode::Remote { handle, engine } => handle.wal_segments(*engine).await.map_err(wal_remote_err),
        }
    }

    /// Goes on in the next segment, unless the current one holds no record.
    pub async fn rotate(&self) -> Result<(), WalError> {
        match &self.inner {
            #[cfg(test)]
            WalMode::Local(_) => Err(no_checkpoint_error()),
            WalMode::Remote { handle, engine } => handle.wal_rotate(*engine).await.map_err(wal_remote_err),
        }
    }

    /// Drops the segments before `segment` from the log directory `dir`;
    /// the SSTables must hold every record in them.
    pub async fn drop_segments_before(&self, dir: &Path, segment: u64) -> Result<(), WalError> {
        match &self.inner {
            #[cfg(test)]
            WalMode::Local(_) => Err(no_checkpoint_error()),
            WalMode::Remote { handle, engine } => {
                handle.wal_drop_before(*engine, dir, segment).await.map_err(wal_remote_err)
            }
        }
    }

    /// Truncates the WAL back to its header, effectively clearing it: one
    /// segment with the header is left. The LSNs go on where they were.
    ///
    /// This is typically done after the MemTable has been successfully
    /// recovered from the WAL at startup.
    pub async fn truncate(&self) -> Result<(), WalError> {
        match &self.inner {
            #[cfg(test)]
            WalMode::Local(sender) => {
                let (tx, rx) = oneshot::channel();
                sender
                    .send(CommitRequest::Control(Control::Truncate { responder: tx }))
                    .await
                    .map_err(|_| broken_pipe_error())?;
                rx.await.map_err(|_| broken_pipe_error())?
            }
            WalMode::Remote { handle, engine } => handle.wal_truncate(*engine).await.map_err(wal_remote_err),
        }
    }
}

/// Maps a storage-thread `anyhow` error back into the WAL's error type.
fn wal_remote_err(e: anyhow::Error) -> WalError {
    WalError::Io(std::io::Error::other(e.to_string()))
}

#[cfg(test)]
fn no_checkpoint_error() -> WalError {
    WalError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the local WAL committer takes no checkpoint",
    ))
}

#[cfg(test)]
fn broken_pipe_error() -> WalError {
    WalError::Io(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "WAL committer task has stopped",
    ))
}

/// Offset and LSN of an appended record.
#[cfg(test)]
type AppendResponder = oneshot::Sender<Result<(u64, u64), WalError>>;

/// Why a log of an earlier format takes no append: records in different
/// frames must never share a file.
#[cfg(test)]
fn appends_refused() -> std::io::Error {
    std::io::Error::other(
        "the write-ahead log still has the format of an earlier version; it takes appends once the start has truncated it",
    )
}

#[cfg(test)]
struct LocalWal {
    file: File,
    path: PathBuf,
    /// Where a failed cut records `offset` for the next open.
    marker: PathBuf,
    offset: u64,
    /// LSN of the last record written; the next append gets the one after it.
    lsn: u64,
    /// The file has the header of an earlier format or none, and takes no
    /// append until a truncate writes this version's.
    awaits_truncate: bool,
    /// Bytes a failed append left past `offset`, or the unsafe-end marker,
    /// may still be there; the next append cuts first.
    unsafe_end: bool,
    /// How a sync of the file failed: the server stops as soon as the end
    /// of the failed group is safe for the next open.
    failed_sync: Option<String>,
    write_failures: WriteFailures,
    faults: Faults,
}

#[cfg(test)]
impl LocalWal {
    async fn open(path: &Path, io: &IoFailures) -> Result<Self, WalError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        apply_unsafe_end_marker(path, &file).map_err(|e| std::io::Error::other(format!("{e:#}")))?;
        let header = ensure_header(&file)?;

        let mut file = File::from_std(file);
        let offset = file.metadata().await?.len();
        file.seek(SeekFrom::Start(offset)).await?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            marker: unsafe_end_marker(path),
            offset,
            lsn: header.as_ref().map_or(0, |header| header.start_lsn),
            awaits_truncate: !header.is_some_and(|header| header.checked),
            unsafe_end: false,
            failed_sync: None,
            write_failures: WriteFailures::new(io),
            faults: Faults::default(),
        })
    }

    /// A failed write or sync cuts the file back to the cursor, which stays
    /// where it was. A failed sync stops the server once the end is safe:
    /// the file cut back or the cursor in the marker; until then the next
    /// group makes it safe first. A failed write that stops the server
    /// ([`WriteFailures::stops_for`]) stops it after the cut.
    async fn write_at_cursor(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.awaits_truncate {
            return Err(appends_refused());
        }
        if self.unsafe_end {
            let cut = self.cut_to_cursor().await;
            if let Err((failed, _)) = &cut {
                self.log_failed_cut(failed);
            }
            if cut.as_ref().map_or_else(|(_, secured)| *secured, |()| true) {
                if let Some(stop) = self.stop_after_failed_sync() {
                    return Err(stop);
                }
            }
            cut.map_err(|(failed, _)| failed)?;
        }
        let written = match self.faults.write.take() {
            Some(errno) => Err(std::io::Error::from_raw_os_error(errno)),
            None => {
                async {
                    self.file.seek(std::io::SeekFrom::Start(self.offset)).await?;
                    self.file.write_all(data).await?;
                    self.file.flush().await
                }
                .await
            }
        };
        let stops = match &written {
            Ok(()) => {
                self.write_failures.succeeded();
                false
            }
            Err(e) => self.write_failures.stops_for(&self.path, e),
        };
        let result = match written {
            Ok(()) => {
                let synced = if std::mem::take(&mut self.faults.sync) {
                    Err(std::io::Error::other("injected fsync failure"))
                } else {
                    self.file.sync_all().await
                };
                if let Err(e) = &synced {
                    self.failed_sync.get_or_insert_with(|| e.to_string());
                }
                synced
            }
            failed => failed,
        };
        if let Err(e) = &result {
            let secured = match self.cut_to_cursor().await {
                Ok(()) => true,
                Err((failed, secured)) => {
                    self.log_failed_cut(&failed);
                    secured
                }
            };
            if stops {
                return Err(std::io::Error::other(crate::storage::fatal_write_error(&self.path, e)));
            }
            if secured {
                if let Some(stop) = self.stop_after_failed_sync() {
                    return Err(stop);
                }
            }
        }
        result
    }

    /// The file's end stays unsafe until the cut and the marker removal both
    /// succeed. `Err` says whether the next open finds the end safe all the
    /// same: the file cut, or the cursor in the marker.
    async fn cut_to_cursor(&mut self) -> Result<(), (std::io::Error, bool)> {
        self.unsafe_end = true;
        if let Err(e) = self.cut_file().await {
            let marked = !std::mem::take(&mut self.faults.mark) && mark_unsafe_end(&self.marker, self.offset).is_ok();
            return Err((e, marked));
        }
        self.unmark().map_err(|e| (e, true))?;
        self.unsafe_end = false;
        Ok(())
    }

    /// Stops the server for a failed sync, if there was one. Returns only in
    /// tests, with the stop's error.
    fn stop_after_failed_sync(&mut self) -> Option<std::io::Error> {
        let error = self.failed_sync.take()?;
        Some(std::io::Error::other(crate::storage::fatal_sync_error(&self.path, &error)))
    }

    async fn cut_file(&mut self) -> std::io::Result<()> {
        if std::mem::take(&mut self.faults.cut) {
            return Err(std::io::Error::other("injected cut failure"));
        }
        self.file.set_len(self.offset).await?;
        self.file.sync_all().await
    }

    fn unmark(&mut self) -> std::io::Result<()> {
        if std::mem::take(&mut self.faults.unmark) {
            return Err(std::io::Error::other("injected marker removal failure"));
        }
        let _probe = self.faults.probe_unmark_syncs();
        unmark_unsafe_end(&self.marker)
    }

    /// Every failed cut, marker removal included, is logged: the file's end
    /// stays unsafe until one succeeds.
    fn log_failed_cut(&self, error: &std::io::Error) {
        tracing::error!(
            "Securing the end of the write-ahead log at {} bytes failed: {error}; \
             the next append retries before it writes.",
            self.offset
        );
    }
}

/// Background task: drains the commit queue and batches writes into a single fsync per group.
#[cfg(test)]
async fn run_committer(mut wal: LocalWal, mut rx: mpsc::Receiver<CommitRequest>) {
    loop {
        // Block until at least one request arrives.
        let first = match rx.recv().await {
            Some(r) => r,
            None => return, // All senders dropped — shut down.
        };

        match first {
            CommitRequest::Control(control) => run_control(&mut wal, control).await,
            CommitRequest::Append { data, checksum, responder } => {
                commit_append_group(&mut wal, &mut rx, (data, checksum), responder).await;
            }
        }
    }
}

#[cfg(test)]
async fn run_control(wal: &mut LocalWal, control: Control) {
    match control {
        Control::Truncate { responder } => {
            let _ = responder.send(do_truncate(wal).await);
        }
        Control::SetLsnStart { lsn, responder } => {
            wal.lsn = wal.lsn.max(lsn);
            let _ = responder.send(());
        }
        Control::HeadLsn { responder } => {
            let _ = responder.send(wal.lsn);
        }
    }
}

#[cfg(test)]
async fn commit_append_group(
    wal: &mut LocalWal,
    rx: &mut mpsc::Receiver<CommitRequest>,
    first: (Vec<u8>, u32),
    responder: AppendResponder,
) {
    // Collect this append plus all currently pending appends.
    let mut group = vec![(first, responder)];
    let mut pending_control: Option<Control> = None;

    loop {
        match rx.try_recv() {
            Ok(CommitRequest::Append { data, checksum, responder }) => {
                group.push(((data, checksum), responder));
            }
            Ok(CommitRequest::Control(control)) => {
                // Stop collecting — commit the current group first, then run it.
                pending_control = Some(control);
                break;
            }
            Err(_) => break,
        }
    }

    // Frame the records, in queue order, into one combined write that starts
    // at the cursor; note each one's offset and LSN.
    let mut combined = Vec::new();
    let mut items = Vec::with_capacity(group.len());
    for ((data, checksum), _) in &group {
        let lsn = wal.lsn + items.len() as u64 + 1;
        items.push((wal.offset + combined.len() as u64, lsn));
        frame_record(&mut combined, lsn, wal.offset, *checksum, data);
    }

    // One write + one fsync for the entire group.
    match wal.write_at_cursor(&combined).await {
        Ok(()) => {
            wal.offset += combined.len() as u64;
            wal.lsn += items.len() as u64;
            for ((_, responder), item) in group.into_iter().zip(items) {
                let _ = responder.send(Ok(item));
            }
        }
        Err(e) => {
            let kind = e.kind();
            let msg = e.to_string();
            for (_, responder) in group {
                let _ = responder.send(Err(WalError::Io(std::io::Error::new(
                    kind,
                    msg.clone(),
                ))));
            }
        }
    }

    if let Some(control) = pending_control {
        run_control(wal, control).await;
    }
}

/// Cuts the log back to a header that starts after the last LSN, or
/// replaces a log of an earlier format with that header alone.
#[cfg(test)]
async fn do_truncate(wal: &mut LocalWal) -> Result<(), WalError> {
    wal.file.set_len(0).await?;
    wal.file.seek(SeekFrom::Start(0)).await?;
    wal.file.write_all(&wal_header(wal.lsn)).await?;
    wal.file.flush().await?;
    wal.awaits_truncate = false;
    wal.offset = WAL_HEADER_LEN;
    wal.file.sync_all().await?;
    if let Err(e) = wal.unmark() {
        wal.unsafe_end = true;
        wal.log_failed_cut(&e);
        return Err(e.into());
    }
    wal.unsafe_end = false;
    crate::storage::test_trace::record(&wal.path, "truncate");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engines::lsm::hlc::HybridLogicalClock;
    use std::sync::Arc;
    use tempfile::TempDir;

    /// The bytes of a log holding `records`, each a write of its own, behind
    /// a header that starts right before the first of them.
    fn log_of(records: &[(u64, &[u8])]) -> Vec<u8> {
        let header = wal_header(records.first().map_or(0, |(lsn, _)| lsn - 1));
        [&header[..], &writes_from(WAL_HEADER_LEN, records)].concat()
    }

    // N concurrent appends batch into disjoint, monotone offsets and one
    // contiguous file — the local committer's group-commit path. The LSNs
    // follow the offsets.
    #[test]
    fn test_parallel_appends_disjoint_monotone_offsets() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let wal = Arc::new(WriteAheadLog::new(dir.path().join("wal")).await.unwrap());

            let mut tasks = Vec::new();
            for _ in 0..100u32 {
                let w = Arc::clone(&wal);
                tasks.push(compio::runtime::spawn(async move { w.append(&[b'x'; 10]).await.unwrap() }));
            }
            let mut appended = Vec::new();
            for t in tasks {
                appended.push(t.await.unwrap());
            }
            appended.sort_unstable();

            assert_eq!(appended.len(), 100);
            for (i, (offset, lsn)) in appended.iter().enumerate() {
                assert_eq!(*offset, WAL_HEADER_LEN + (i as u64) * 35);
                assert_eq!(*lsn, i as u64 + 1);
            }
            drop(wal);
            assert_eq!(std::fs::read(dir.path().join("wal")).unwrap().len() as u64, WAL_HEADER_LEN + 3500);
        })
    }

    // append → truncate → append: the truncate resets the write cursor to
    // the end of the header; the LSNs go on.
    #[test]
    fn test_append_truncate_append_resets_offset() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let wal = WriteAheadLog::new(dir.path().join("wal")).await.unwrap();

            assert_eq!(wal.append(b"abcde").await.unwrap(), (16, 1));
            assert_eq!(wal.append(b"fgh").await.unwrap(), (46, 2));
            wal.truncate().await.unwrap();
            assert_eq!(wal.append(b"XY").await.unwrap(), (16, 3));

            drop(wal);
            assert_eq!(std::fs::read(dir.path().join("wal")).unwrap(), log_of(&[(3, b"XY".as_slice())]));
        })
    }

    // A Truncate arriving mid-group must land in `pending_control` (the
    // drain loop in commit_append_group), not the top-level Control arm in
    // run_committer — sequential .await calls can never reach that branch.
    //
    // Forced deterministically via tokio::join! (not tokio::spawn): join!
    // polls its arguments left-to-right to each one's first suspend point,
    // every round. On this single-threaded runtime the committer task can't
    // run at all until this task yields, which only happens after BOTH sends
    // already sit in the mpsc queue (Append, then Truncate — in that order).
    // So the committer's first recv() is guaranteed to pop the Append, and
    // commit_append_group's try_recv() drain is guaranteed to then find the
    // Truncate. No sleeps, no thread races, no flake.
    //
    // The returned offset (46, not 16) is the actual proof: it's only possible
    // if the group committed at the pre-truncate offset before truncation
    // reset it, i.e. exactly the "commit group, then truncate" contract.
    #[test]
    fn test_truncate_during_append_group_uses_pending_control() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let wal = WriteAheadLog::new(dir.path().join("wal")).await.unwrap();

            // A record behind the header so the assertion below can distinguish
            // "group committed, then truncated" from "truncated, then committed".
            assert_eq!(wal.append(b"AAAAA").await.unwrap(), (16, 1));

            let (append_result, truncate_result) =
                tokio::join!(wal.append(b"BBB"), wal.truncate());

            assert_eq!(append_result.unwrap(), (46, 2));
            truncate_result.unwrap();
            assert_eq!(std::fs::read(dir.path().join("wal")).unwrap(), wal_header(2));

            // Offset and file state stay consistent after the mid-group truncate.
            assert_eq!(wal.append(b"XY").await.unwrap(), (16, 3));
            drop(wal);
            assert_eq!(std::fs::read(dir.path().join("wal")).unwrap(), log_of(&[(3, b"XY".as_slice())]));
        })
    }

    /// Commits `records` as one group on the local committer, the way
    /// `run_committer` does; returns each append's offset and LSN in order.
    async fn commit_group(wal: &mut LocalWal, records: Vec<Vec<u8>>) -> Vec<Result<(u64, u64), WalError>> {
        let (tx, mut rx) = mpsc::channel(records.len());
        let mut receivers = Vec::new();
        for data in records {
            let (responder, receiver) = oneshot::channel();
            let checksum = crc32fast::hash(&data);
            assert!(tx.try_send(CommitRequest::Append { data, checksum, responder }).is_ok());
            receivers.push(receiver);
        }
        let Some(CommitRequest::Append { data, checksum, responder }) = rx.recv().await else {
            panic!("expected an append");
        };
        commit_append_group(wal, &mut rx, (data, checksum), responder).await;
        let mut results = Vec::new();
        for receiver in receivers {
            results.push(receiver.await.unwrap());
        }
        results
    }

    fn delete_record(key: &[u8]) -> Vec<u8> {
        raw_delete_record(key.len() as u32, key)
    }

    /// The offset of the first append's record in `results`.
    fn offset(results: &[Result<(u64, u64), WalError>]) -> u64 {
        results[0].as_ref().unwrap().0
    }

    async fn recovered_keys(path: &Path) -> Vec<String> {
        recover_all(path)
            .await
            .unwrap()
            .entries
            .into_iter()
            .map(|(_, entry)| match entry {
                WalEntry::Delete { key, .. } => String::from_utf8(key).unwrap(),
                other => panic!("expected a DELETE record, got {other:?}"),
            })
            .collect()
    }

    // A failed group cuts the file back to the cursor, keeps the cursor and
    // fails every append of the group; its LSNs go to the next group.
    #[test]
    fn test_failed_group_cuts_the_file_back_to_the_cursor() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let mut wal = LocalWal::open(&path, &IoFailures::default()).await.unwrap();
            assert_eq!(commit_group(&mut wal, vec![b"kept".to_vec()]).await[0].as_ref().unwrap(), &(16, 1));

            wal.faults.sync = true;
            let results = commit_group(&mut wal, vec![b"lost-one".to_vec(), b"lost-two".to_vec()]).await;
            assert!(results.iter().all(Result::is_err));
            assert_eq!(wal.offset, 45);
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 45);
            assert_eq!(crate::storage::test_fault::stops_under(dir.path()), std::slice::from_ref(&path), "the failed sync stops the server");

            assert_eq!(commit_group(&mut wal, vec![b"next".to_vec()]).await[0].as_ref().unwrap(), &(45, 2));
        })
    }

    // A failed group leaves nothing behind the log's end: after a long group
    // whose fsync fails and a shorter one that succeeds, recovery reads the
    // shorter one alone.
    #[test]
    fn test_failed_group_leaves_no_tail_behind_a_shorter_one() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let mut wal = LocalWal::open(&path, &IoFailures::default()).await.unwrap();

            wal.faults.sync = true;
            let long = vec![delete_record(b"lost-with-a-long-key"), delete_record(b"lost-as-well")];
            assert!(commit_group(&mut wal, long).await.iter().all(Result::is_err));
            assert_eq!(crate::storage::test_fault::stops_under(dir.path()), std::slice::from_ref(&path));

            let kept = commit_group(&mut wal, vec![delete_record(b"kept")]).await;
            assert_eq!(kept[0].as_ref().unwrap(), &(16, 1));
            assert_eq!(recovered_keys(&path).await, ["kept"]);
        })
    }

    // Test 1: a write failing on a read-only file system stops the server
    // at once; another I/O error at the third failure in a row, a success in
    // between starts the row anew; a full file system never.
    #[test]
    fn test_failed_writes_stop_on_a_read_only_file_system_or_the_third_in_a_row() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let mut wal = LocalWal::open(&path, &IoFailures::default()).await.unwrap();
            let stops = || crate::storage::test_fault::stops_under(dir.path());
            for errno in [Some(libc::ENOSPC), Some(libc::ENOSPC), Some(libc::ENOSPC), Some(libc::EIO), Some(libc::EIO), None, Some(libc::EIO), Some(libc::EIO)] {
                wal.faults.write = errno;
                assert_eq!(commit_group(&mut wal, vec![delete_record(b"key")]).await[0].is_ok(), errno.is_none());
            }
            assert!(stops().is_empty(), "a success starts the row anew");

            wal.faults.write = Some(libc::EIO);
            let failed = commit_group(&mut wal, vec![delete_record(b"key")]).await;
            assert!(failed[0].as_ref().unwrap_err().to_string().contains("data write failed on"), "{failed:?}");
            assert_eq!(stops(), std::slice::from_ref(&path));

            wal.faults.write = Some(libc::EROFS);
            assert!(commit_group(&mut wal, vec![delete_record(b"key")]).await[0].is_err());
            assert_eq!(stops(), [path.clone(), path]);
        })
    }

    // A cut that fails leaves the file's end unsafe: the next group cuts
    // first, fails while it cannot, and writes at the cursor once it can.
    #[test]
    fn test_group_after_a_failed_cut_cuts_first() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let len = || std::fs::metadata(&path).unwrap().len();
            let (mut wal, start) = wal_after_a_failed_cut(&path).await;
            let tail = len();

            wal.faults.cut = true;
            assert!(commit_group(&mut wal, vec![delete_record(b"refused")]).await[0].is_err());
            assert_eq!(len(), tail);

            let kept = commit_group(&mut wal, vec![delete_record(b"kept-two")]).await;
            assert_eq!(offset(&kept), start);
            assert_eq!(recovered_keys(&path).await, ["kept-one", "kept-two"]);
        })
    }

    /// The local committer at `path` after a group whose cut failed: the log
    /// holds `kept-one`, which ends at the returned cursor, and a tail past it.
    async fn wal_after_a_failed_cut(path: &Path) -> (LocalWal, u64) {
        let mut wal = LocalWal::open(path, &IoFailures::default()).await.unwrap();
        assert!(commit_group(&mut wal, vec![delete_record(b"kept-one")]).await[0].is_ok());
        let start = wal.offset;

        wal.faults = Faults { sync: true, cut: true, ..Faults::default() };
        assert!(commit_group(&mut wal, vec![delete_record(b"lost-with-a-long-key")]).await[0].is_err());
        assert!(std::fs::metadata(path).unwrap().len() > start);
        assert_eq!(crate::storage::test_fault::stops_under(path), [path.to_path_buf()], "the marker holds the cursor");
        (wal, start)
    }

    // A failed cut leaves the cursor in a marker beside the log; the next
    // open cuts the log back to it before recovery reads the log.
    #[test]
    fn test_open_cuts_the_log_back_to_the_cursor_a_failed_cut_left() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let marker = dir.path().join("wal.unsafe-end");
            let (wal, start) = wal_after_a_failed_cut(&path).await;
            assert_eq!(std::fs::read(&marker).unwrap(), start.to_be_bytes());
            drop(wal);

            let mut wal = LocalWal::open(&path, &IoFailures::default()).await.unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().len(), start);
            assert_eq!(wal.offset, start);
            assert!(!marker.exists());
            assert_eq!(recovered_keys(&path).await, ["kept-one"]);
            let kept = commit_group(&mut wal, vec![delete_record(b"kept-two")]).await;
            assert_eq!(offset(&kept), start);
        })
    }

    // A cut that fails again leaves the marker as it is: its cursor does not
    // change while the file's end is unsafe.
    #[test]
    fn test_a_repeated_failed_cut_keeps_the_marker() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let marker = dir.path().join("wal.unsafe-end");
            let (mut wal, _) = wal_after_a_failed_cut(&path).await;
            std::fs::write(&marker, 5u64.to_be_bytes()).unwrap();

            wal.faults.cut = true;
            assert!(commit_group(&mut wal, vec![delete_record(b"refused")]).await[0].is_err());
            assert_eq!(std::fs::read(&marker).unwrap(), 5u64.to_be_bytes());
        })
    }

    // The cut that succeeds after a failed one removes the marker.
    #[test]
    fn test_a_successful_cut_removes_the_marker() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let marker = dir.path().join("wal.unsafe-end");
            let (mut wal, start) = wal_after_a_failed_cut(&path).await;
            assert!(marker.exists());

            let kept = commit_group(&mut wal, vec![delete_record(b"kept-two")]).await;
            assert_eq!(offset(&kept), start);
            assert!(!marker.exists());
        })
    }

    // A truncate after a failed cut empties the log, removes the marker and
    // leaves the log's end safe.
    #[test]
    fn test_truncate_removes_the_marker() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let marker = dir.path().join("wal.unsafe-end");
            let (mut wal, _) = wal_after_a_failed_cut(&path).await;
            assert!(marker.exists());

            do_truncate(&mut wal).await.unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), wal_header(1));
            assert!(!marker.exists());
            assert!(!wal.unsafe_end);
        })
    }

    // A marker that cannot be removed fails the cut: no group is confirmed
    // while the marker exists, so its cursor never cuts a confirmed group.
    #[test]
    fn test_a_failed_marker_removal_fails_the_cut() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let marker = dir.path().join("wal.unsafe-end");
            let (mut wal, start) = wal_after_a_failed_cut(&path).await;

            wal.faults.unmark = true;
            assert!(commit_group(&mut wal, vec![delete_record(b"refused")]).await[0].is_err());
            assert_eq!(std::fs::metadata(&path).unwrap().len(), start);
            assert!(marker.exists());

            let kept = commit_group(&mut wal, vec![delete_record(b"kept-two")]).await;
            assert_eq!(offset(&kept), start);
            assert!(!marker.exists());
        })
    }

    // A truncate whose marker cannot be removed fails and leaves the log's
    // end unsafe; the next group removes the marker before it writes.
    #[test]
    fn test_a_failed_marker_removal_fails_the_truncate() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let marker = dir.path().join("wal.unsafe-end");
            let (mut wal, _) = wal_after_a_failed_cut(&path).await;

            wal.faults.unmark = true;
            assert!(do_truncate(&mut wal).await.is_err());
            assert!(wal.unsafe_end);
            assert!(marker.exists());

            let kept = commit_group(&mut wal, vec![delete_record(b"kept-two")]).await;
            assert_eq!(offset(&kept), WAL_HEADER_LEN);
            assert!(!marker.exists());
        })
    }

    // A removal whose directory sync fails fails the cut; the retry finds the
    // marker gone and still syncs the directory before it confirms a group.
    #[test]
    fn test_a_failed_directory_sync_after_the_marker_removal_fails_the_cut() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let marker = dir.path().join("wal.unsafe-end");
            let (mut wal, start) = wal_after_a_failed_cut(&path).await;
            assert!(marker.exists());

            wal.faults.unmark_sync = true;
            assert!(commit_group(&mut wal, vec![delete_record(b"refused")]).await[0].is_err());
            assert!(!marker.exists());
            assert!(wal.unsafe_end);

            let syncs = wal.faults.unmark_syncs.len();
            let record = delete_record(b"kept-two");
            let end = start + (RECORD_FRAME_LEN + record.len()) as u64;
            let kept = commit_group(&mut wal, vec![record]).await;
            assert_eq!(offset(&kept), start);
            assert_eq!(wal.faults.unmark_syncs.len(), syncs + 1);
            assert!(!wal.unsafe_end);
            assert_eq!(std::fs::metadata(&path).unwrap().len(), end);
        })
    }

    // Builds a raw DELETE record: [type=2][ts:u64][key_len:u32][key]. Used
    // directly (bypassing WriteAheadLog::append) to hand `recover_all()` a
    // length-prefixed field with a chosen, possibly corrupt, length.
    fn raw_delete_record(key_len_field: u32, key: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.push(2u8);
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.extend_from_slice(&key_len_field.to_be_bytes());
        raw.extend_from_slice(key);
        raw
    }

    // A length field beyond WAL_MAX_FIELD_LEN must fail recovery immediately
    // -- not attempt an allocation up to 4 GiB. No key bytes follow; the cap
    // check must reject this before read_exact ever runs.
    #[test]
    fn test_recover_rejects_wal_field_length_exceeding_cap() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            std::fs::write(&path, raw_delete_record((WAL_MAX_FIELD_LEN + 1) as u32, &[])).unwrap();

            let err = recover_all(&path).await.unwrap_err();
            assert!(
                err.to_string().contains("exceeds maximum"),
                "expected a field-too-long error, got: {err}"
            );
        })
    }

    // A field of exactly WAL_MAX_FIELD_LEN must still parse -- the cap
    // rejects lengths *above* it, never at it.
    #[test]
    fn test_recover_accepts_wal_field_length_exactly_at_cap() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let key = vec![b'k'; WAL_MAX_FIELD_LEN];
            std::fs::write(&path, raw_delete_record(WAL_MAX_FIELD_LEN as u32, &key)).unwrap();

            let entries = recover_all(&path).await.unwrap().entries;
            assert_eq!(entries.len(), 1);
            match &entries[0].1 {
                WalEntry::Delete { key: k, .. } => assert_eq!(k.len(), WAL_MAX_FIELD_LEN),
                other => panic!("expected WalEntry::Delete, got {other:?}"),
            }
        })
    }

    /// A log of the earlier format as its writer left it: a SET, a SET with
    /// an expiry, a DELETE, a SET_NULL and a BATCH of a SET and a DELETE.
    const V1_LOG: &[u8] = include_bytes!("../../tests/fixtures/wal/v1.wal");
    /// Where each record of [`V1_LOG`] starts, then its end.
    const V1_RECORD_BOUNDS: [usize; 6] = [0, 33, 65, 83, 101, 148];

    /// The entries of [`V1_LOG`], each with the number of its record as LSN.
    fn v1_log_entries() -> Vec<(u64, WalEntry)> {
        let set = |timestamp, key: &str, value: &str, expire_at| WalEntry::Set {
            timestamp,
            key: key.into(),
            value: value.into(),
            expire_at,
        };
        vec![
            (1, set(0x01a1_5efe_7360_0000, "alpha", "one", 0)),
            (2, set(0x01a1_5efe_7363_0000, "beta", "two", 0x1_26d0_f299)),
            (3, WalEntry::Delete { timestamp: 0x01a1_5efe_7365_0000, key: b"alpha".to_vec(), in_batch: false }),
            (4, WalEntry::SetNull { timestamp: 0x01a1_5efe_7367_0000, key: b"gamma".to_vec() }),
            (5, set(0x01a1_5efe_7369_0000, "clé", "🦀", 0)),
            (5, WalEntry::Delete { timestamp: 0x01a1_5efe_7369_0000, key: b"beta".to_vec(), in_batch: true }),
        ]
    }

    /// The header of the previous version before a record after `start_lsn`.
    fn unchecked_header(start_lsn: u64) -> Vec<u8> {
        [&UNCHECKED_WAL_MAGIC[..], &start_lsn.to_be_bytes()].concat()
    }

    fn write_log(dir: &TempDir, bytes: &[u8]) -> PathBuf {
        let path = dir.path().join("wal");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    // A log of the earlier format reads back unchanged, its records numbered
    // 1 to n.
    #[test]
    fn test_recover_reads_a_log_of_the_earlier_format_with_lsns_one_to_n() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let recovered = recover_all(write_log(&dir, V1_LOG)).await.unwrap();
            assert_eq!(recovered.entries, v1_log_entries());
            assert_eq!(recovered.max_lsn, 5);
        })
    }

    // The same records appended to a log of this version read back with the
    // LSNs the appends returned; a batch record holds one LSN.
    #[test]
    fn test_recover_reads_lsn_framed_records_back() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let wal = WriteAheadLog::new(&path).await.unwrap();
            for (i, bounds) in V1_RECORD_BOUNDS.windows(2).enumerate() {
                let (_, lsn) = wal.append(&V1_LOG[bounds[0]..bounds[1]]).await.unwrap();
                assert_eq!(lsn, i as u64 + 1);
            }
            drop(wal);

            assert!(std::fs::read(&path).unwrap().starts_with(&WAL_MAGIC));
            let recovered = recover_all(&path).await.unwrap();
            assert_eq!(recovered.entries, v1_log_entries());
            assert_eq!(recovered.max_lsn, 5);
        })
    }

    // A log whose first byte is a record type, 1 to 4, has the earlier format.
    #[test]
    fn test_recover_reads_a_log_starting_with_a_record_type_as_the_earlier_format() {
        crate::core::engine_runtime::block_on(async {
            let mut types = Vec::new();
            for (i, bounds) in V1_RECORD_BOUNDS.windows(2).enumerate() {
                let dir = TempDir::new().unwrap();
                let record = &V1_LOG[bounds[0]..bounds[1]];
                types.push(record[0]);

                let recovered = recover_all(write_log(&dir, record)).await.unwrap();
                let expected: Vec<_> =
                    v1_log_entries().into_iter().filter(|(lsn, _)| *lsn == i as u64 + 1).map(|(_, e)| (1, e)).collect();
                assert_eq!(recovered.entries, expected);
                assert_eq!(recovered.max_lsn, 1);
            }
            types.sort_unstable();
            types.dedup();
            assert_eq!(types, [1, 2, 3, 4]);
        })
    }

    // A missing log, an empty one, one with a header cut short and one with
    // the header alone hold no entries; the header alone gives its start LSN.
    #[test]
    fn test_recover_reads_no_entries_from_an_empty_log() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let missing = recover_all(dir.path().join("missing")).await.unwrap();
            assert!(missing.entries.is_empty());
            assert_eq!(missing.max_lsn, 0);
            for (log, max_lsn) in [(&[][..], 0), (&WAL_MAGIC[..], 0), (&wal_header(50)[..11], 0), (&wal_header(0)[..], 0), (&wal_header(50)[..], 50)] {
                let recovered = recover_all(write_log(&dir, log)).await.unwrap();
                assert!(recovered.entries.is_empty());
                assert_eq!(recovered.max_lsn, max_lsn);
            }
        })
    }

    // A log that holds records after its start LSN reads them with their
    // LSNs and reports the last, as does one whose header has no start LSN.
    #[test]
    fn test_recover_reads_the_records_after_the_start_lsn() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let log = log_of(&[(51, &V1_LOG[..33])]);
            assert_eq!(log[..WAL_HEADER_LEN as usize], wal_header(50));
            let recovered = recover_all(write_log(&dir, &log)).await.unwrap();
            assert_eq!(recovered.entries, v1_log_entries().into_iter().take(1).map(|(_, e)| (51, e)).collect::<Vec<_>>());
            assert_eq!(recovered.max_lsn, 51);

            let previous = [&PREVIOUS_WAL_MAGIC[..], &unchecked_frames(&[(51, &V1_LOG[..33])])].concat();
            let recovered = recover_all(write_log(&dir, &previous)).await.unwrap();
            assert_eq!(recovered.entries.len(), 1);
            assert_eq!(recovered.max_lsn, 51);
        })
    }

    // The reader hands out one entry at a time, the ops of a batch with the
    // LSN of their record, and knows the log's highest LSN at its end; only
    // a log whose header has a start LSN has LSNs that go on across logs.
    #[test]
    fn test_the_reader_hands_out_one_entry_at_a_time() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let records: [(u64, &[u8]); 2] = [(8, &V1_LOG[..33]), (9, &V1_LOG[101..148])];
            let unchecked = [&unchecked_header(7)[..], &unchecked_frames(&records)].concat();
            for (log, checked) in [(log_of(&records), true), (unchecked, false)] {
                let mut reader = recover(write_log(&dir, &log)).await.unwrap();
                assert!(reader.lsns_continue());
                assert_eq!(reader.max_lsn(), 7, "the start LSN before the first record");
                let mut lsns = Vec::new();
                while let Some(entry) = reader.next().await {
                    lsns.push(entry.unwrap().0);
                    assert_eq!(reader.max_lsn(), *lsns.last().unwrap());
                    assert_eq!(reader.has_checksums(), checked);
                }
                assert_eq!(lsns, [8, 9, 9]);
                assert!(reader.next().await.is_none());
            }

            let previous = [&PREVIOUS_WAL_MAGIC[..], &unchecked_frames(&records)].concat();
            assert!(!recover(write_log(&dir, &previous)).await.unwrap().lsns_continue());
            assert!(!recover(write_log(&dir, V1_LOG)).await.unwrap().lsns_continue());
        })
    }

    /// How a version before this one reads the start of a log: the previous
    /// format's header, or else a record type of the first format.
    fn read_as_previous_version(log: &[u8]) -> Result<(), WalError> {
        if log.starts_with(&PREVIOUS_WAL_MAGIC) || matches!(log.first(), None | Some(1..=4)) {
            return Ok(());
        }
        Err(invalid_entry_error())
    }

    // A version before this one refuses a log of this one: its first byte is
    // no record type.
    #[test]
    fn test_a_previous_version_refuses_a_log_of_this_version() {
        assert!(read_as_previous_version(&[&PREVIOUS_WAL_MAGIC[..], b"rest"].concat()).is_ok());
        assert!(read_as_previous_version(V1_LOG).is_ok());
        let err = read_as_previous_version(&wal_header(0)).unwrap_err();
        assert!(err.to_string().contains("Invalid WAL entry type"), "{err}");
    }

    // A record cut short at the end of a log without checksums fails
    // recovery, and so does an LSN frame cut short or without its record.
    #[test]
    fn test_recover_fails_on_a_torn_record() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let framed = [unchecked_header(0), unchecked_frames(&[(1, &V1_LOG[..33])])].concat();
            let frame_alone = [unchecked_header(0), unchecked_frames(&[(1, b"")])].concat();
            let torn: [&[u8]; 4] = [
                &V1_LOG[..V1_LOG.len() - 1],
                &framed[..framed.len() - 1],
                &frame_alone,
                &frame_alone[..20],
            ];
            for log in torn {
                let err = recover_all(write_log(&dir, log)).await.unwrap_err();
                assert!(
                    matches!(&err, WalError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                    "expected a torn record, got: {err}"
                );
            }
        })
    }

    // The local committer takes no checkpoint: a mark, the segment list, a
    // rotation and a drop all fail and leave the log as it is.
    #[test]
    fn test_the_local_committer_takes_no_checkpoint() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let wal = WriteAheadLog::new(&path).await.unwrap();
            wal.append(b"kept").await.unwrap();
            assert!(wal.mark().await.is_err());
            assert!(wal.segments().await.is_err());
            assert!(wal.rotate().await.is_err());
            assert!(wal.drop_segments_before(dir.path(), 2).await.is_err());
            assert_eq!(std::fs::read(&path).unwrap(), log_of(&[(1, b"kept")]));
        })
    }

    /// A log directory in `dir` with `segments`, each written as given.
    fn write_segments(dir: &TempDir, segments: &[Vec<u8>]) -> PathBuf {
        let log = dir.path().join("log");
        std::fs::create_dir_all(&log).unwrap();
        for (n, bytes) in (1..).zip(segments) {
            std::fs::write(segment_path(&log, n), bytes).unwrap();
        }
        log
    }

    // The segments of a directory read as one log, in the order of their
    // numbers, not of their names' listing; each starts where the one
    // before ends, an empty one included.
    #[test]
    fn test_recover_dir_reads_the_segments_in_order() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let segments = [
                log_of(&[(1, &delete_record(b"one")), (2, &delete_record(b"two"))]),
                wal_header(2).to_vec(),
                log_of(&[(3, &delete_record(b"three"))]),
            ];
            let log = write_segments(&dir, &segments);
            std::fs::write(log.join("00000003.wal.unsafe-end.tmp"), b"ignored").unwrap();
            let recovered = recover_all(&log).await.unwrap();
            assert_eq!(recovered.entries.iter().map(|(lsn, entry)| (*lsn, entry.key().to_vec())).collect::<Vec<_>>(), [
                (1, b"one".to_vec()),
                (2, b"two".to_vec()),
                (3, b"three".to_vec())
            ]);
            assert_eq!(recovered.max_lsn, 3);
            assert!(recover_dir(&log).await.unwrap().lsns_continue());
            assert!(recover_all(dir.path().join("missing")).await.unwrap().entries.is_empty());
        })
    }

    // A torn record is damage in any segment but the last, where it is the
    // end a crash cut off; both name the segment.
    #[test]
    fn test_recover_dir_names_the_segment_of_a_torn_record() {
        crate::core::engine_runtime::block_on(async {
            for torn in [1, 2] {
                let dir = TempDir::new().unwrap();
                let mut segments = vec![log_of(&[(1, &delete_record(b"one"))]), log_of(&[(2, &delete_record(b"two"))])];
                segments[torn - 1].pop();
                let log = write_segments(&dir, &segments);
                let segment = segment_path(&log, torn as u64);
                if torn == 1 {
                    assert_damaged(&log, &segment, "only the last segment can end in an unfinished write").await;
                } else {
                    let bytes = segments[1].len() as u64 - WAL_HEADER_LEN;
                    assert_skipped(&log, &segment, (WAL_HEADER_LEN, 1, bytes), &[1]).await;
                }
            }
        })
    }

    // A segment that does not start where the one before ends, one without
    // this version's header and a gap in the numbers each fail the read.
    #[test]
    fn test_recover_dir_refuses_a_broken_chain_of_segments() {
        crate::core::engine_runtime::block_on(async {
            let first = log_of(&[(1, &delete_record(b"one"))]);
            let previous = [&PREVIOUS_WAL_MAGIC[..], &unchecked_frames(&[(1, &delete_record(b"one"))])].concat();
            for (second, expected, damaged) in [
                (log_of(&[(5, &delete_record(b"far"))]), "00000002.wal: the segment starts after LSN 4", true),
                (previous, "00000002.wal: the segment has no header of this version", false),
            ] {
                let dir = TempDir::new().unwrap();
                let log = write_segments(&dir, &[first.clone(), second]);
                let err = recover_all(&log).await.unwrap_err();
                assert!(err.to_string().contains(expected), "{err}");
                assert_eq!(matches!(err, WalError::Damaged(_)), damaged, "{err}");
            }
            let dir = TempDir::new().unwrap();
            let log = write_segments(&dir, std::slice::from_ref(&first));
            std::fs::write(segment_path(&log, 3), wal_header(1)).unwrap();
            let err = recover_all(&log).await.unwrap_err();
            assert!(err.to_string().contains("00000002.wal of the write-ahead log is missing"), "{err}");
        })
    }

    #[test]
    fn wal_damage_kind_reaches_the_exit_code() {
        use anyhow::Context;
        let damaged = DamagedData { path: "/data/kv.wal/00000001.wal".into(), what: "x".into(), remedy: "y".into() };
        let io = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
        for (error, is_damage, code) in [(WalError::Damaged(damaged), true, 5), (WalError::Io(io), false, 1)] {
            let error = Err::<(), _>(error.into_anyhow()).context("recover /data/kv.wal").unwrap_err();
            assert_eq!(error.downcast_ref::<DamagedData>().is_some(), is_damage, "{error:#}");
            assert_eq!(crate::server::exit_code(&error), code, "{error:#}");
        }
    }

    /// Fails unless the log at `log` stops the read as damage of `path`, for
    /// a reason that contains `what`.
    async fn assert_damaged(log: &Path, path: &Path, what: &str) {
        let error = recover_all(log).await.expect_err(what).into_anyhow();
        let damaged = error.downcast_ref::<DamagedData>().unwrap_or_else(|| panic!("no damage, {what}: {error:#}"));
        assert_eq!(damaged.path, path, "{what}");
        let text = error.to_string();
        assert!(text.contains(what) && text.ends_with(&format!("; {WAL_REMEDY}")), "{what} missing in {text}");
    }

    /// The LSNs of the log at `log` and its highest one.
    async fn recovered_lsns(log: &Path) -> (Vec<u64>, u64) {
        let recovered = recover_all(log).await.unwrap();
        (recovered.entries.iter().map(|(lsn, _)| *lsn).collect(), recovered.max_lsn)
    }

    /// Reads the log at `log`, which must end without an error: its LSNs and
    /// the end skipped.
    async fn read_to_its_end(log: &Path) -> (Vec<u64>, Option<SkippedEnd>) {
        let mut reader = recover_path(log).await.unwrap().pop().unwrap();
        let mut lsns = Vec::new();
        while let Some(entry) = reader.next().await {
            lsns.push(entry.unwrap().0);
        }
        (lsns, reader.skipped_end())
    }

    /// Fails unless the read of the log at `log` hands out `lsns` and skips
    /// the end of `segment`: from which byte on, after which LSN and how
    /// many bytes.
    async fn assert_skipped(log: &Path, segment: &Path, (offset, last_lsn, bytes): (u64, u64, u64), lsns: &[u64]) {
        let (read, skipped) = read_to_its_end(log).await;
        assert_eq!(read, lsns);
        assert_eq!(skipped, Some(SkippedEnd { segment: segment.to_path_buf(), offset, last_lsn, bytes }));
    }

    /// `header`, then a record under each of `lsns`, in the frame of its
    /// format and each a write of its own.
    fn log_behind(header: &[u8], lsns: &[u64]) -> Vec<u8> {
        let record = delete_record(b"k");
        let records: Vec<(u64, &[u8])> = lsns.iter().map(|lsn| (*lsn, &record[..])).collect();
        let frames = if header.starts_with(&WAL_MAGIC) {
            writes_from(WAL_HEADER_LEN, &records)
        } else {
            unchecked_frames(&records)
        };
        [header, &frames].concat()
    }

    // The LSNs of a file rise, and records up to the header's LSN, the rest
    // of a cut back, have none above it behind them. An end a crash cut off
    // is no damage, whatever LSN its frame holds.
    #[test]
    fn wal_order_a_record_at_or_below_the_one_before_stops_the_read() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let rest = |lsn| format!("a record has the LSN {lsn} behind a record at or below the header's LSN 9; a log");
            let fallen = |lsn, before| {
                format!("a record has the LSN {lsn}, but the record before it has the LSN {before}; the LSNs of a log only rise")
            };
            for (lsns, what) in [
                (&[10, 3, 11][..], fallen(3, 10)),
                (&[10, 10], fallen(10, 10)),
                (&[10, 11, 10], fallen(10, 11)),
                (&[7, 5], fallen(5, 7)),
                (&[9, 9], fallen(9, 9)),
                (&[3, 11], rest(11)),
                (&[9, 10], rest(10)),
                (&[5, 10, 7], rest(10)),
            ] {
                let log = write_log(&dir, &log_behind(&wal_header(9), lsns));
                assert_damaged(&log, &log, &what).await;
            }
            for (lsns, max_lsn) in [(&[5, 9][..], 9), (&[8, 9], 9), (&[10, 11], 11), (&[10, 12], 12)] {
                let log = write_log(&dir, &log_behind(&wal_header(9), lsns));
                assert_eq!(recovered_lsns(&log).await, (lsns.to_vec(), max_lsn));
            }

            let whole = log_behind(&wal_header(9), &[10]);
            let low = writes_from(whole.len() as u64, &[(3, &delete_record(b"k"))]);
            for end in [&low[..low.len() - 1], &low[..5], &[0; 24]] {
                let log = write_log(&dir, &[&whole[..], end].concat());
                assert_skipped(&log, &log, (whole.len() as u64, 10, end.len() as u64), &[10]).await;
            }
        })
    }

    // Each segment is checked against its own header; gaps are allowed, and
    // a log of an earlier format may start again at a lower LSN.
    #[test]
    fn wal_order_segments_gaps_and_earlier_formats() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let first = log_behind(&wal_header(0), &[1, 2]);
            let log = write_segments(&dir, &[first.clone(), log_behind(&wal_header(2), &[4, 3])]);
            let what = "a record has the LSN 3, but the record before it has the LSN 4";
            assert_damaged(&log, &segment_path(&log, 2), what).await;
            let log = write_segments(&dir, &[first, log_behind(&wal_header(2), &[3, 5])]);
            assert_eq!(recovered_lsns(&log).await, (vec![1, 2, 3, 5], 5));

            let log = write_log(&dir, &log_of(&[(10, &delete_record(b"a")), (12, &delete_record(b"b"))]));
            assert_eq!(recovered_lsns(&log).await, (vec![10, 12], 12));
            let log = write_log(&dir, &log_behind(&PREVIOUS_WAL_MAGIC, &[10, 3]));
            assert_eq!(recovered_lsns(&log).await, (vec![10, 3], 10));
        })
    }

    #[test]
    fn wal_lsn_limit_above_the_highest_lsn_stops_the_read() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let below = wal_header(MAX_LSN - 1);
            for (log, lsns) in [
                (wal_header(MAX_LSN).to_vec(), vec![]),
                (log_behind(&below, &[MAX_LSN]), vec![MAX_LSN]),
                (log_behind(&PREVIOUS_WAL_MAGIC, &[MAX_LSN]), vec![MAX_LSN]),
            ] {
                assert_eq!(recovered_lsns(&write_log(&dir, &log)).await, (lsns, MAX_LSN));
            }

            let header = |lsn: u64| format!("the log starts after LSN {lsn}, above 9223372036854775807, the highest LSN a log can reach");
            let record = |lsn: u64| format!("a record has the LSN {lsn}, above 9223372036854775807, the highest LSN a log can reach");
            for (log, what) in [
                (wal_header(MAX_LSN + 1).to_vec(), header(9223372036854775808)),
                (wal_header(u64::MAX).to_vec(), header(18446744073709551615)),
                (log_behind(&below, &[MAX_LSN + 1]), record(9223372036854775808)),
                (log_behind(&below, &[u64::MAX]), record(18446744073709551615)),
                (log_behind(&PREVIOUS_WAL_MAGIC, &[MAX_LSN + 1]), record(9223372036854775808)),
            ] {
                let log = write_log(&dir, &log);
                assert_damaged(&log, &log, &what).await;
            }

            let too_high = wal_header(MAX_LSN + 1).to_vec();
            let log = write_segments(&dir, std::slice::from_ref(&too_high));
            assert_damaged(&log, &segment_path(&log, 1), &header(MAX_LSN + 1)).await;
            let second = log_behind(&too_high, &[MAX_LSN + 2]);
            let log = write_segments(&dir, &[log_behind(&wal_header(0), &[1]), second]);
            assert_damaged(&log, &segment_path(&log, 2), &header(MAX_LSN + 1)).await;
        })
    }

    // Nothing of the log is removed by a read: neither beside a gap nor an
    // empty last segment that is left out.
    #[test]
    fn wal_chain_a_missing_segment_stops_the_read_and_an_empty_last_one_is_left_out() {
        crate::core::engine_runtime::block_on(async {
            let one = log_behind(&wal_header(0), &[1]);
            let empty = |start| wal_header(start).to_vec();
            let cases = [
                (vec![(1, one.clone()), (3, log_behind(&wal_header(1), &[2]))], Err("00000002.wal")),
                (vec![(1, one.clone()), (3, empty(0))], Err("00000002.wal")),
                (vec![(2, one.clone()), (3, empty(1)), (5, empty(1)), (7, empty(1))], Err("00000004.wal")),
                (vec![(1, log_behind(&wal_header(0), &[1, 2])), (2, empty(0))], Ok((vec![1, 2], 2))),
                (vec![(1, one.clone()), (2, empty(1))], Ok((vec![1], 1))),
                (vec![(4, one.clone()), (5, empty(0)[..11].to_vec())], Ok((vec![1], 1))),
                (vec![(1, one.clone()), (2, empty(0)), (3, empty(0))], Ok((vec![1], 1))),
                (vec![(1, empty(7))], Ok((vec![], 7))),
                (vec![(1, empty(7)), (2, empty(0))], Ok((vec![], 7))),
            ];
            for (segments, expected) in cases {
                let dir = TempDir::new().unwrap();
                let log = dir.path().join("log");
                std::fs::create_dir(&log).unwrap();
                for (n, bytes) in &segments {
                    std::fs::write(segment_path(&log, *n), bytes).unwrap();
                }
                match expected {
                    Ok(read) => assert_eq!(recovered_lsns(&log).await, read),
                    Err(missing) => {
                        let what = format!("the segment {} of the write-ahead log is missing", log.join(missing).display());
                        assert_damaged(&log, &log, &what).await;
                    }
                }
                for (n, bytes) in &segments {
                    assert_eq!(&std::fs::read(segment_path(&log, *n)).unwrap(), bytes);
                }
            }

            // One byte behind the header is a torn record, not an empty segment.
            let dir = TempDir::new().unwrap();
            let log = write_segments(&dir, &[one, [&wal_header(1)[..], &[0]].concat()]);
            assert_skipped(&log, &segment_path(&log, 2), (WAL_HEADER_LEN, 1, 1), &[1]).await;

            // A missing directory is an empty log, an unreadable one is not.
            assert!(recover_dir(dir.path().join("missing")).await.unwrap().next().await.is_none());
            assert!(recover_dir(segment_path(&log, 1)).await.is_err());
        })
    }

    // A crash while the only segment was cut back left no header, a part of
    // one or zeros: the log reads as empty. Any other start of a segment, or
    // one before further records, still fails the read.
    #[test]
    fn wal_chain_an_unfinished_header_of_the_only_segment_reads_as_an_empty_log() {
        crate::core::engine_runtime::block_on(async {
            let (header, previous) = (wal_header(7), unchecked_header(7));
            let unfinished = [&[][..], &[0; 5], &[0; 16], &header[..3], &header[..8], &header[..15], &previous[..8], &previous[..15]];
            for head in unfinished {
                let dir = TempDir::new().unwrap();
                let log = write_segments(&dir, &[head.to_vec()]);
                assert_eq!(read_to_its_end(&log).await, (vec![], None), "{head:?}");
                assert_eq!(std::fs::read(segment_path(&log, 1)).unwrap(), head);
            }

            let records = log_behind(&wal_header(0), &[1]);
            let only = |head: &[u8]| vec![head.to_vec()];
            for segments in [
                only(&[0; 17]),
                only(b"XURAWAL\x05"),
                only(b"XURAWAL\x05\0\0\0\0\0\0\0\0"),
                only(&PREVIOUS_WAL_MAGIC),
                vec![header[..11].to_vec(), records.clone()],
                vec![vec![], records],
            ] {
                let dir = TempDir::new().unwrap();
                let err = recover_all(write_segments(&dir, &segments)).await.unwrap_err();
                assert!(matches!(err, WalError::Io(_)), "{err}");
                assert!(err.to_string().contains("00000001.wal: the segment has no header of this version"), "{err}");
            }
        })
    }

    /// The header of the version after this one.
    fn newer_magic() -> [u8; 8] {
        let mut magic = WAL_MAGIC;
        magic[7] += 1;
        magic
    }

    /// Fails unless `error` says that a newer version wrote the log file
    /// `path`.
    fn assert_newer(error: anyhow::Error, path: &Path) {
        let damaged = error.downcast_ref::<DamagedData>().unwrap_or_else(|| panic!("no damage: {error:#}"));
        let what = format!(
            "the write-ahead log was written by a newer LuraDB version (log format {}, this version writes {})",
            newer_magic()[7],
            WAL_MAGIC[7]
        );
        let expected = (path, what.as_str(), crate::storage::NEWER_DATA_REMEDY);
        assert_eq!((damaged.path.as_path(), damaged.what.as_str(), damaged.remedy.as_str()), expected);
    }

    #[test]
    fn wal_newer_a_header_of_a_newer_version_is_named() {
        for head in [&WAL_MAGIC[..], &UNCHECKED_WAL_MAGIC, &PREVIOUS_WAL_MAGIC, b"LURAWAL\x00", b"XURAWAL\x09", b"", b"LURAWAL"] {
            assert_eq!(newer_header(head), None, "{}", head.escape_ascii());
        }
        assert_eq!(newer_header(&newer_magic()), Some(WAL_MAGIC[7] + 1));
        assert_eq!(newer_header(b"LURAWAL\xFF and more"), Some(0xFF));

        crate::core::engine_runtime::block_on(async {
            let newer = [&newer_magic()[..], &[0; 8], b"any bytes"].concat();
            for bytes in [&newer[..], &newer[..16], &newer[..8]] {
                let dir = TempDir::new().unwrap();
                let log = write_log(&dir, bytes);
                assert_newer(recover_all(&log).await.unwrap_err().into_anyhow(), &log);
                let log = write_segments(&dir, &[bytes.to_vec()]);
                assert_newer(recover_all(&log).await.unwrap_err().into_anyhow(), &segment_path(&log, 1));
            }
            let dir = TempDir::new().unwrap();
            let log = write_segments(&dir, &[log_behind(&wal_header(0), &[1]), newer]);
            assert_newer(recover_all(&log).await.unwrap_err().into_anyhow(), &segment_path(&log, 2));
        })
    }

    // Every file of every log counts: a segment, the single file of an
    // earlier version and one moved aside, beside the target of a symlink.
    #[test]
    fn wal_newer_any_file_of_any_log_is_refused() {
        let dir = TempDir::new().unwrap();
        let single = write_log(&dir, &wal_header(0));
        let segments: Vec<Vec<u8>> = [0, 5, 7, 16].map(|len| wal_header(0)[..len].to_vec()).to_vec();
        let log = write_segments(&dir, &segments);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&log, &link).unwrap();
        let missing = dir.path().join("missing");
        let aside = dir.path().join("log.migrating");
        let refuse = || refuse_newer_logs(&[&missing, &single, &link]);
        refuse().unwrap();

        for (file, before) in [(&single, Some(wal_header(0))), (&segment_path(&log, 2), Some(wal_header(0))), (&aside, None)] {
            std::fs::write(file, newer_magic()).unwrap();
            assert_newer(refuse().unwrap_err(), file);
            assert_eq!(std::fs::read(file).unwrap(), newer_magic());
            match before {
                Some(bytes) => std::fs::write(file, bytes).unwrap(),
                None => std::fs::remove_file(file).unwrap(),
            }
            refuse().unwrap();
        }

        let unreadable = segment_path(&log, 5);
        std::fs::create_dir(&unreadable).unwrap();
        let err = refuse().unwrap_err();
        assert!(!err.is::<DamagedData>(), "{err:#}");
        assert!(format!("{err:#}").contains(&unreadable.display().to_string()), "{err:#}");
    }

    // Recovery reads the log of an earlier version a migration left beside
    // the directory first, then the segments.
    #[test]
    fn test_recover_path_reads_the_migrating_log_before_the_segments() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let log = write_segments(&dir, &[log_of(&[(6, &delete_record(b"after"))])]);
            std::fs::write(dir.path().join("log.migrating"), &V1_LOG[..33]).unwrap();
            let logs = recover_path(&log).await.unwrap();
            assert_eq!(logs.iter().map(WalReader::lsns_continue).collect::<Vec<_>>(), [false, true]);
            let recovered = recover_all(&log).await.unwrap();
            assert_eq!(recovered.entries.len(), 2);
            assert_eq!(recovered.entries[1].1.key(), b"after");
            assert_eq!(recovered.max_lsn, 6);
        })
    }

    /// A SET record of `key` and `value` without expiry.
    fn set_record(key: &[u8], value: &[u8]) -> Vec<u8> {
        let mut record = vec![1u8];
        record.extend_from_slice(&7u64.to_be_bytes());
        record.extend_from_slice(&(key.len() as u32).to_be_bytes());
        record.extend_from_slice(key);
        record.extend_from_slice(&(value.len() as u32).to_be_bytes());
        record.extend_from_slice(value);
        record.extend_from_slice(&0u64.to_be_bytes());
        record
    }

    // A record that crosses the edge of the read buffer and a value longer
    // than the buffer read back unchanged.
    #[test]
    fn test_recover_reads_records_across_and_beyond_the_read_buffer() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            // Header, frame and the SET fields before the value take 58 bytes.
            let filler = vec![b'f'; RECOVERY_READ_BUFFER - 58 - 5];
            let large: Vec<u8> = (0..2 * RECOVERY_READ_BUFFER + 3).map(|i| i as u8).collect();
            let records = [set_record(b"a", &filler), set_record(b"across", "clé".as_bytes()), set_record(b"b", &large)];
            let log = log_of(&[(1, &records[0]), (2, &records[1]), (3, &records[2])]);
            assert!(log.len() > 2 * RECOVERY_READ_BUFFER);

            let recovered = recover_all(write_log(&dir, &log)).await.unwrap();
            let set = |key: &[u8], value: &[u8]| WalEntry::Set { timestamp: 7, key: key.to_vec(), value: value.to_vec(), expire_at: 0 };
            assert_eq!(
                recovered.entries,
                [(1, set(b"a", &filler)), (2, set(b"across", "clé".as_bytes())), (3, set(b"b", &large))]
            );
            assert_eq!(recovered.max_lsn, 3);
        })
    }

    #[test]
    fn wal_frame_bytes_and_checksum() {
        let payload = b"\x02abc";
        let frame = |write| {
            let mut out = Vec::new();
            frame_record(&mut out, 7, write, crc32fast::hash(payload), payload);
            out
        };
        let bytes = frame(16);
        assert_eq!(bytes.len(), 29);
        assert_eq!(bytes[..4], crc32fast::hash(&bytes[4..28]).to_be_bytes());
        assert_eq!(bytes[4..8], 4u32.to_be_bytes());
        assert_eq!(bytes[8..16], 7u64.to_be_bytes());
        assert_eq!(bytes[16..24], 16u64.to_be_bytes());
        assert_eq!(&bytes[24..28], payload);
        assert_eq!(bytes[28], 0xA5);
        assert_ne!(frame(17)[..4], bytes[..4]);
    }

    // A SET record of a one-byte key takes 26 bytes more than its value, in
    // its frame 51.
    const SET_IN_FRAME: usize = 51;

    /// A log of one write with LSN 1 that fills it up to byte `at`, then a
    /// write with LSN 2 up to byte `end`; the values hold no zero.
    fn two_writes(at: usize, end: usize) -> Vec<u8> {
        let values = [at - WAL_HEADER_LEN as usize, end - at].map(|size| vec![b'v'; size - SET_IN_FRAME]);
        let [first, second] = values.map(|value| set_record(b"k", &value));
        let log = log_of(&[(1, &first), (2, &second)]);
        assert_eq!(log.len(), end);
        log
    }

    /// `log` with the bytes in `range` set to zero.
    fn zeroed(mut log: Vec<u8>, range: std::ops::Range<usize>) -> Vec<u8> {
        log[range].fill(0);
        log
    }

    /// `log` with the byte `at` changed.
    fn flipped(mut log: Vec<u8>, at: usize) -> Vec<u8> {
        log[at] ^= 1;
        log
    }

    #[test]
    fn wal_checksum_a_write_a_crash_cut_off_is_skipped() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let [one, two, three] = [b"one".as_slice(), b"two", b"three"].map(delete_record);
            let first = log_of(&[(1, &one)]);
            let second = one_write(first.len() as u64, &[(2, &two), (3, &three)]);
            let third_at = (first.len() + RECORD_FRAME_LEN + two.len()) as u64;
            let log = [&first[..], &second[..second.len() - 1]].concat();
            let rest = log.len() as u64 - third_at;
            let path = write_log(&dir, &log);
            assert_skipped(&path, &path, (third_at, 2, rest), &[1, 2]).await;
            assert_eq!(recover_all(&path).await.unwrap().max_lsn, 2);

            let mut too_long = [&first[..], &second].concat();
            too_long[first.len() + 4..first.len() + 8].fill(0xFF);
            for log in [[&first[..], &[0; 40]].concat(), [&first[..], &second[..5]].concat(), too_long] {
                let path = write_log(&dir, &log);
                let at = first.len() as u64;
                assert_skipped(&path, &path, (at, 1, log.len() as u64 - at), &[1]).await;
            }

            for (at, log) in [
                (100, zeroed(two_writes(100, 2200), 1024..1536)),
                (100, zeroed(two_writes(100, 1536), 1024..1536)),
                (100, zeroed(two_writes(100, 2200), 100..512)),
                (504, zeroed(two_writes(504, 2200), 504..512)),
                (505, zeroed(two_writes(505, 705), 505..512)),
                (508, flipped(zeroed(two_writes(508, 708), 508..512), 600)),
                (509, zeroed(two_writes(509, 709), 509..512)),
                (510, zeroed(two_writes(510, 710), 510..512)),
                (511, zeroed(two_writes(511, 711), 511..512)),
                (512, zeroed(two_writes(512, 2200), 512..1024)),
                (100, zeroed(two_writes(100, 1124), 1024..1124)),
                (100, zeroed(two_writes(100, 1025), 1024..1025)),
            ] {
                let path = write_log(&dir, &log);
                assert_skipped(&path, &path, (at, 1, log.len() as u64 - at), &[1]).await;
            }

            // The rest of a cut back whose length a crash did not keep.
            let old = [5, 6, 7, 10].map(|lsn| (lsn, &one[..]));
            let log = [&wal_header(10)[..], &[0; 4096 - 16], &writes_from(4096, &old)].concat();
            let path = write_log(&dir, &log);
            assert_skipped(&path, &path, (WAL_HEADER_LEN, 10, log.len() as u64 - 16), &[]).await;

            let whole = [&first[..], &second].concat();
            assert_eq!(read_to_its_end(&write_log(&dir, &whole)).await, (vec![1, 2, 3], None));
        })
    }

    #[test]
    fn wal_checksum_damage_stops_the_read() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let damaged = async |log: Vec<u8>, what: &str| {
                let path = write_log(&dir, &log);
                assert_damaged(&path, &path, what).await;
            };
            let failed = |at: usize, lsn: u64| {
                format!("the last write of the log at byte {at}, after LSN {lsn}, is complete but fails its checksum: a crash hit it")
            };
            // The first byte of a record's value, behind a key of one byte.
            let value = RECORD_HEAD_LEN + 18;
            let [one, two, three] = [b"one".as_slice(), b"two", b"six"].map(|value| set_record(b"k", value));
            let size = RECORD_FRAME_LEN + one.len();
            let (w1, w2, w3) = (16, 16 + size, 16 + 2 * size);

            let one_batch = one_write(w2 as u64, &[(2, &two), (3, &three)]);
            let log = [log_of(&[(1, &one)]), one_batch].concat();
            damaged(flipped(log.clone(), w2 + value), &failed(w2, 1)).await;
            damaged(flipped(log, w3 + value), &failed(w3, 2)).await;
            damaged(zeroed(log_of(&[(1, &one)]), w1 + value..w1 + value + 1), &failed(16, 0)).await;
            damaged(flipped(log_of(&[(1, &one)]), w2 - 1), &failed(16, 0)).await;
            damaged(flipped(log_of(&[(1, &one), (2, b"")]), w2), &failed(w2, 1)).await;

            for end in 1024 + 1..=1024 + 16 {
                damaged(flipped(two_writes(100, end), 100 + value), &failed(100, 1)).await;
            }
            // Zeros over a part of the checksum, and more than them is wrong.
            for at in 509..512 {
                let unwritten = zeroed(two_writes(at, 712), at..512);
                for wrong in [512, at + value, 711] {
                    damaged(flipped(unwritten.clone(), wrong), &failed(at, 1)).await;
                }
                damaged(flipped(two_writes(at, 712), at), &failed(at, 1)).await;
            }
            // A length too small, behind which the value reads as a length
            // beyond the end of the file.
            let mut too_short = two_writes(100, 300);
            too_short[107] -= 100;
            damaged(too_short, &failed(100, 1)).await;
            // Zeros no end byte must lie in.
            let behind = [flipped(two_writes(100, 1024), 100 + value), vec![0; 3]].concat();
            damaged(behind, &failed(100, 1)).await;

            let above_the_start = flipped(log_of(&[(11, &one), (12, &two)]), w1 + value);
            damaged(above_the_start, "an intact write starts behind it").await;
            let behind = |at, write| {
                format!("the record at byte {at} is unreadable, and an intact write starts behind it at byte {write}")
            };
            let log = log_of(&[(1, &one), (2, &two), (3, &three)]);
            damaged(flipped(log.clone(), w2 + value), &behind(w2, w3)).await;
            let mut too_long = log;
            too_long[w1 + 4..w1 + 8].fill(0xFF);
            damaged(too_long, &behind(w1, w2)).await;
            // The later write's first record is gone, its second one is not.
            let third = one_write(900, &[(3, &set_record(b"k", &[b'v'; 200])), (4, &one)]);
            let log = [two_writes(68, 900), third].concat();
            damaged(zeroed(log, 512..1024), &behind(68, 900)).await;

            let mut extra = one.clone();
            extra.push(b'x');
            for record in [&b"\x09abc"[..], b"", &extra] {
                let what = format!("the record at byte {w2} has a matching checksum but cannot be read");
                damaged(log_of(&[(1, &one), (2, record)]), &what).await;
            }

            let segments = [flipped(log_of(&[(1, &one)]), w1 + value), log_of(&[(2, &two)])];
            let log = write_segments(&dir, &segments);
            let what = "the record at byte 16 is unreadable, but only the last segment can end in an unfinished write";
            assert_damaged(&log, &segment_path(&log, 1), what).await;
        })
    }

    // Every sector of the write a crash hit is written or not, and the file
    // ends with it or at any sector edge in it: the read hands out the writes
    // before it and the first records of it, unchanged.
    #[test]
    fn wal_checksum_no_state_a_crash_leaves_is_damage() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let shapes: [&[usize]; 5] = [&[1], &[700], &[1100], &[1, 2, 3], &[300, 5, 600]];
            for at in [400, 488, 500].into_iter().chain(504..=513) {
                for lens in shapes {
                    let values: Vec<Vec<u8>> = lens.iter().map(|len| vec![b'v'; *len]).collect();
                    let records: Vec<Vec<u8>> = values.iter().map(|value| set_record(b"k", value)).collect();
                    let numbered: Vec<(u64, &[u8])> = (2..).zip(records.iter().map(Vec::as_slice)).collect();
                    let first = vec![b'v'; at - WAL_HEADER_LEN as usize - SET_IN_FRAME];
                    let log = [log_of(&[(1, &set_record(b"k", &first))]), one_write(at as u64, &numbered)].concat();
                    let expected: Vec<_> = (1..).zip(std::iter::once(&first).chain(&values).map(|v| set_entry(b"k", v))).collect();

                    let sectors = at / SECTOR..log.len().div_ceil(SECTOR);
                    for unwritten in 0..1usize << sectors.len() {
                        let mut state = log.clone();
                        for (_, sector) in sectors.clone().enumerate().filter(|(bit, _)| unwritten >> bit & 1 == 1) {
                            state[at.max(sector * SECTOR)..log.len().min((sector + 1) * SECTOR)].fill(0);
                        }
                        for end in sectors.clone().map(|sector| log.len().min((sector + 1) * SECTOR)) {
                            let what = format!("write of {lens:?} at {at}, sectors {unwritten:b} unwritten, end {end}");
                            let read = recover_all(write_log(&dir, &state[..end])).await;
                            let entries = read.unwrap_or_else(|e| panic!("{what}: {e}")).entries;
                            assert!(!entries.is_empty() && expected.starts_with(&entries), "{what}: {} entries", entries.len());
                            assert!(unwritten > 0 || end < log.len() || entries == expected, "{what}");
                        }
                    }
                }
            }
        })
    }

    // A record proves a later write if its write starts behind the unreadable
    // record and not behind itself.
    #[test]
    fn wal_checksum_a_later_write_starts_between_the_unreadable_record_and_its_own() {
        for (write, later) in [(16, None), (17, Some(17)), (100, Some(100)), (101, None)] {
            let bytes = [vec![b'v'; 100 - 16], one_write(write, &[(2, b"k")])].concat();
            assert_eq!(later_write(&bytes, 16, 1), later, "{write}");
            assert_eq!(later_write(&bytes, 16, 2), None, "{write}");
        }
    }

    // The chain of records goes on behind an end byte that is there or was
    // never written, not behind any other.
    #[test]
    fn wal_checksum_end_bytes_follow_the_records_up_to_a_wrong_one() {
        let records = one_write(0, &[(1, b"abc"), (2, b"de")]);
        assert_eq!(records.len(), 55);
        assert_eq!(end_bytes(&records), [27, 54]);
        assert_eq!(end_bytes(&zeroed(records.clone(), 27..28)), [27, 54]);
        assert_eq!(end_bytes(&flipped(records.clone(), 27)), [27]);
        assert_eq!(end_bytes(&records[..36]), [27, 54], "checksum and length are there");
        assert_eq!(end_bytes(&records[..35]), [27]);
        assert_eq!(end_bytes(&records[..27]), [27]);
    }

    #[test]
    fn wal_checksum_skipped_end_message_has_fixed_text() {
        let log = crate::storage::test_log::LogLines::capture();
        let end = SkippedEnd { segment: "/data/kv.wal/00000002.wal".into(), offset: 40, last_lsn: 9, bytes: 7 };
        let message = "The write-ahead log segment /data/kv.wal/00000002.wal holds 7 unreadable bytes from byte 40 on, \
                       after LSN 9; the start skipped them and removes them when it cuts the log back.";
        assert_eq!(skipped_end_message(&end), message);
        let warned = warn_skipped_end(end.clone());
        assert_eq!((warned.end(), warned.message().as_str()), (&end, message));
        let lines = log.with(message);
        assert!(lines.len() == 1 && lines[0].starts_with("WARN"), "{lines:?}");
    }

    /// The headers of every format, each with the bytes its frame puts
    /// before and behind a record.
    fn formats() -> [(Vec<u8>, usize, usize); 4] {
        [
            (wal_header(0).to_vec(), RECORD_HEAD_LEN, 1),
            (unchecked_header(0), 8, 0),
            (PREVIOUS_WAL_MAGIC.to_vec(), 8, 0),
            (Vec::new(), 0, 0),
        ]
    }

    /// `records`, LSNs from 1, in the format `header` starts.
    fn log_in_format(header: &[u8], records: &[&[u8]]) -> Vec<u8> {
        let numbered: Vec<(u64, &[u8])> = (1..).zip(records.iter().copied()).collect();
        let frames = if header.is_empty() {
            records.concat()
        } else if header.starts_with(&WAL_MAGIC) {
            writes_from(WAL_HEADER_LEN, &numbered)
        } else {
            unchecked_frames(&numbered)
        };
        [header, &frames].concat()
    }

    fn set_entry(key: &[u8], value: &[u8]) -> WalEntry {
        WalEntry::Set { timestamp: 7, key: key.to_vec(), value: value.to_vec(), expire_at: 0 }
    }

    // The edge of the read buffer falls on each byte of a batch and its
    // frame, both ends included; the short record behind it shows nothing of
    // the long ones read into the same buffer before.
    #[test]
    fn wal_checksum_a_record_across_the_read_buffer_edge_reads_once() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let batch = &V1_LOG[V1_RECORD_BOUNDS[4]..];
            let batch_entries = || v1_log_entries().split_off(4).into_iter().map(|(_, entry)| (2, entry));
            let short = set_record(b"s", b"x");
            for (header, before, behind) in formats() {
                for shift in 0..=before + batch.len() + behind {
                    let frames = before + behind;
                    let filler = vec![b'f'; RECOVERY_READ_BUFFER - shift - header.len() - frames - 26];
                    let log = log_in_format(&header, &[&set_record(b"a", &filler), batch, &short]);
                    let batch_at = RECOVERY_READ_BUFFER - shift + before;
                    assert_eq!(&log[batch_at..batch_at + batch.len()], batch);

                    let expected: Vec<_> = std::iter::once((1, set_entry(b"a", &filler)))
                        .chain(batch_entries())
                        .chain([(3, set_entry(b"s", b"x"))])
                        .collect();
                    let entries = recover_all(write_log(&dir, &log)).await.unwrap().entries;
                    assert!(entries == expected, "header {header:?}, edge at byte {shift}");
                }
            }
        })
    }

    #[test]
    fn wal_checksum_a_batch_longer_than_the_read_buffer_reads_once() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let puts: Vec<([u8; 1], Vec<u8>)> = [3, RECOVERY_READ_BUFFER + 1, 2 * RECOVERY_READ_BUFFER + 5]
                .into_iter()
                .zip(b"bcd")
                .map(|(len, key)| ([*key], (0..len).map(|i| i as u8).collect()))
                .collect();
            let mut batch = [&[3][..], &7u64.to_be_bytes(), &3u32.to_be_bytes()].concat();
            for (key, value) in &puts {
                // An op is laid out as a SET record without its timestamp.
                let set = set_record(key, value);
                batch.push(1);
                batch.extend_from_slice(&set[9..]);
            }
            for (header, ..) in formats() {
                let log = log_in_format(&header, &[&set_record(b"a", b"x"), &batch, &set_record(b"e", b"y")]);
                let expected: Vec<_> = std::iter::once((1, set_entry(b"a", b"x")))
                    .chain(puts.iter().map(|(key, value)| (2, set_entry(key, value))))
                    .chain([(3, set_entry(b"e", b"y"))])
                    .collect();
                let entries = recover_all(write_log(&dir, &log)).await.unwrap().entries;
                assert!(entries == expected, "header {header:?}");
            }
        })
    }

    #[test]
    fn wal_segment_switch_a_prepared_segment_with_one_unconfirmed_write() {
        crate::core::engine_runtime::block_on(async {
            let record = delete_record(b"with-a-key-long-enough-for-64-zeros-and-more");
            let first = || log_of(&[(1, &record), (2, &record)]);
            let one = || [&wal_header(0)[..], &one_write(16, &[(3, &record)])].concat();
            let half_written = [&wal_header(0)[..], &one_write(16, &[(3, &record), (4, &record)])].concat();
            let old = |start, lsns: &[u64]| {
                let records: Vec<(u64, &[u8])> = lsns.iter().map(|lsn| (*lsn, &record[..])).collect();
                [unchecked_header(start), unchecked_frames(&records)].concat()
            };
            for segments in
                [[first(), one()], [first(), zeroed(half_written, 16..80)], [old(0, &[1, 2]), old(0, &[3])]]
            {
                let dir = TempDir::new().unwrap();
                let log = write_segments(&dir, &segments);
                let bytes = segments[1].len() as u64 - WAL_HEADER_LEN;
                assert_skipped(&log, &segment_path(&log, 2), (WAL_HEADER_LEN, 2, bytes), &[1, 2]).await;
                assert_eq!(recover_all(&log).await.unwrap().max_lsn, 2);
            }

            let starts_after =
                |lsn: u64| format!("the segment starts after LSN {lsn}, but the segment before it ends at LSN 2");
            let two = [&wal_header(0)[..], &writes_from(16, &[(3, &record), (4, &record)])].concat();
            let third = log_of(&[(4, &record)]);
            let later = [one(), one_write(one().len() as u64, &[(4, &record), (5, &record)])].concat();
            let later_start = one().len();
            let later = zeroed(later, later_start..later_start + RECORD_FRAME_LEN);
            for (segments, start) in [
                (vec![first(), two], 0),
                (vec![first(), later], 0),
                (vec![first(), log_of(&[(6, &record)])], 5),
                (vec![first(), one(), third], 0),
            ] {
                let dir = TempDir::new().unwrap();
                let log = write_segments(&dir, &segments);
                assert_damaged(&log, &segment_path(&log, 2), &starts_after(start)).await;
            }

            let dir = TempDir::new().unwrap();
            let log = write_segments(&dir, &[old(0, &[1, 2]), old(5, &[6])]);
            let err = recover_all(&log).await.unwrap_err();
            assert!(matches!(&err, WalError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData), "{err}");
            assert!(err.to_string().contains(&starts_after(5)), "{err}");
        })
    }

    // After `set_lsn_start(k)` the next record carries k + 1.
    #[test]
    fn test_set_lsn_start_numbers_the_next_record_after_it() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal");
            let wal = WriteAheadLog::new(&path).await.unwrap();
            wal.set_lsn_start(41).await.unwrap();
            assert_eq!(wal.append(&delete_record(b"first")).await.unwrap(), (16, 42));
            assert_eq!(wal.append(&delete_record(b"second")).await.unwrap().1, 43);
            drop(wal);

            let recovered = recover_all(&path).await.unwrap();
            assert_eq!(recovered.entries.iter().map(|(lsn, _)| *lsn).collect::<Vec<_>>(), [42, 43]);
            assert_eq!(recovered.max_lsn, 43);
        })
    }

    // `set_lsn_start` never moves the counter back: a log cut back to its
    // header recovers no LSN, and 0 sent after the cut changes nothing.
    #[test]
    fn test_set_lsn_start_never_moves_the_counter_back() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let wal = WriteAheadLog::new(dir.path().join("wal")).await.unwrap();
            for key in [b"a", b"b", b"c"] {
                wal.append(&delete_record(key)).await.unwrap();
            }
            wal.truncate().await.unwrap();

            wal.set_lsn_start(0).await.unwrap();
            assert_eq!(wal.append(&delete_record(b"d")).await.unwrap(), (16, 4));
        })
    }

    /// A DELETE record of `key` dated `timestamp`.
    fn delete_record_at(timestamp: u64, key: &[u8]) -> Vec<u8> {
        let mut record = raw_delete_record(key.len() as u32, key);
        record[1..9].copy_from_slice(&timestamp.to_be_bytes());
        record
    }

    /// One writer's sequence on `wal`: reserve, stamp, send. Returns the
    /// stamp and the LSN.
    async fn reserve_stamp_send(wal: &WriteAheadLog, clock: &HybridLogicalClock, key: &[u8]) -> (u64, u64) {
        let permit = wal.reserve().await.unwrap();
        let stamp = clock.try_now().unwrap().as_u64();
        let (_, lsn) = permit.send(delete_record_at(stamp, key)).await.unwrap();
        (stamp, lsn)
    }

    // A writer that waits for a slot in a full queue draws its stamp after
    // the writer ahead of it has sent: the queue numbers the records in
    // stamp order.
    #[test]
    fn test_a_writer_waiting_for_the_queue_stamps_after_the_one_ahead() {
        crate::core::engine_runtime::block_on(async {
            let dir = TempDir::new().unwrap();
            let wal = WriteAheadLog::with_capacity(dir.path().join("wal"), 1).await.unwrap();
            let clock = HybridLogicalClock::new();

            let a = wal.reserve().await.unwrap();
            let mut b = std::pin::pin!(wal.reserve());
            assert!(futures::poll!(b.as_mut()).is_pending(), "the one slot is A's");

            let stamp_a = clock.try_now().unwrap().as_u64();
            let (_, lsn_a) = a.send(delete_record_at(stamp_a, b"a")).await.unwrap();
            let b = b.await.unwrap();
            let stamp_b = clock.try_now().unwrap().as_u64();
            let (_, lsn_b) = b.send(delete_record_at(stamp_b, b"b")).await.unwrap();

            assert_eq!((lsn_a, lsn_b), (1, 2));
            assert!(stamp_b > stamp_a);
        })
    }

    // Three writers reserve in a seeded random order on a queue of one slot;
    // in the log, the LSN order is the stamp order.
    #[test]
    fn test_lsn_order_is_stamp_order_for_any_reservation_order() {
        use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
        crate::core::engine_runtime::block_on(async {
            let mut rng = StdRng::seed_from_u64(0x5eed);
            for round in 0..20 {
                let dir = TempDir::new().unwrap();
                let path = dir.path().join("wal");
                let wal = Arc::new(WriteAheadLog::with_capacity(&path, 1).await.unwrap());
                let clock = Arc::new(HybridLogicalClock::new());
                let mut order = *b"abc";
                order.shuffle(&mut rng);

                let writers: Vec<_> = order
                    .into_iter()
                    .map(|key| {
                        let yields = rng.gen_range(0..3);
                        let (wal, clock) = (Arc::clone(&wal), Arc::clone(&clock));
                        compio::runtime::spawn(async move {
                            for _ in 0..yields {
                                tokio::task::yield_now().await;
                            }
                            reserve_stamp_send(&wal, &clock, &[key]).await
                        })
                    })
                    .collect();
                let mut sent = Vec::new();
                for writer in writers {
                    sent.push(writer.await.unwrap());
                }
                drop(wal);

                let logged: Vec<(u64, u64)> = recover_all(&path)
                    .await
                    .unwrap()
                    .entries
                    .into_iter()
                    .map(|(lsn, entry)| match entry {
                        WalEntry::Delete { timestamp, .. } => (timestamp, lsn),
                        other => panic!("expected a DELETE record, got {other:?}"),
                    })
                    .collect();
                sent.sort_unstable_by_key(|&(_, lsn)| lsn);
                assert_eq!(logged, sent, "round {round}");
                assert_eq!(logged.iter().map(|&(_, lsn)| lsn).collect::<Vec<_>>(), [1, 2, 3], "round {round}");
                assert!(logged.windows(2).all(|pair| pair[0].0 < pair[1].0), "round {round}: {logged:?}");
            }
        })
    }
}
