//! Restore pipeline: a full verification pass over the archive, checks of the
//! target domains, then the first write: domain preparation
//! (`fail_if_exists`/`replace`) and a streaming apply pass in archive order
//! (domains already exist by then -> indexes -> data).

use super::journal::{affected_entries, next_steps, plan_text, Header, Journal, Progress, RestoreFailed, Step};
use super::writer::{
    is_supported_format, maybe_pause, ChecksumLine, DocLine, JsonDomainLine, JsonIndexLine, KvDomainLine, KvLine,
    ManifestLine, RelDefault, RelDomainLine, RelRowLine, RelSeqLine, RelTableLine, RelViewLine,
};
use super::{manifest_too_long, BackupError, JobStop, LINE_LIMIT_KEYS, MANIFEST_LINE_BYTES};
use crate::auth::handlers::{bad_request, valid_name, INVALID_USER_NAME, USER_NOT_FOUND};
use crate::auth::middleware::split_permission_domain;
use crate::auth::{DomainPermission, UserRecord};
use crate::control::{AuthChange, ConditionalWrites, ControlPlane, DomainError, Engine, Lifecycle};
use crate::engines::json::{JsonEngine, JsonStoreError};
use crate::engines::lsm::domain::{now_secs, DomainStore};
#[cfg(test)]
use crate::engines::lsm::engine::TestHook;
use crate::engines::rel::archive::check_autoincrement_state;
use crate::engines::rel::catalog::find_writable;
use crate::engines::rel::dml::coerce_json;
use crate::engines::rel::{
    CatalogEntry, ColumnInput, ColumnType, DefaultValue, IndexInput, RelEngine, RelStoreError, TableInput, TableSchema,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use crate::core::engine_runtime;
use std::time::{Duration, Instant};

/// Poll interval while waiting for the purgers in `replace` mode. They run
/// as independent background tasks; this loop only observes their progress.
const PURGE_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Deadline for that wait. Without it a stalled purger parks the restore
/// forever and its job slot stays taken for the process lifetime; generous
/// enough that a large domain on a slow disk still finishes in time.
const PURGE_WAIT_TIMEOUT: Duration = Duration::from_secs(600);

/// Cap on the per-record errors kept in [`RestoreOutcome::errors`]. The list
/// is retained in the restore registry for the process lifetime and returned
/// in full by `GET /restores/{id}`; `failed` still counts every failure.
const MAX_REPORTED_ERRORS: usize = 100;

/// Cap on the key label of a single error entry (keys can be long).
const MAX_ERROR_KEY_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreMode {
    FailIfExists,
    Replace,
}

pub(crate) struct RestoreParams<'a> {
    pub dir: &'a Path,
    pub backup_id: &'a str,
    pub mode: RestoreMode,
    pub into_domain: Option<&'a str>,
    pub include_auth: bool,
    /// Creates the target domains or clears their engines, leads each one to
    /// the engines of the data shard that owns it here, and takes the auth
    /// records as auth changes.
    pub control: &'a ControlPlane,
    /// Ends the restore at its next checkpoint.
    pub stop: &'a JobStop,
    pub scan_batch_size: usize,
    pub scan_pause_ms: u64,
    /// The longest line after the manifest it reads.
    pub line_limit: usize,
    /// Raw line bytes at which gathered documents or rows are written, however
    /// few they are.
    pub batch_bytes: usize,
    /// `<restore_id>.restore`, created with the first step that changes a
    /// domain; the caller removes it once the restore has ended, unless the
    /// server's stop ended it.
    pub journal: Option<PathBuf>,
    /// Parks after every check, before the first write to a domain.
    #[cfg(test)]
    pub prepare_parked: Option<Arc<TestHook>>,
    /// Parks before every step that changes a domain, its journal line written.
    #[cfg(test)]
    pub step_parked: Option<Arc<TestHook>>,
    /// Parks the apply pass before its first read of the archive.
    #[cfg(test)]
    pub apply_parked: Option<Arc<TestHook>>,
    /// Parks the apply pass before every later read of the archive.
    #[cfg(test)]
    pub refill_parked: Option<Arc<TestHook>>,
}

#[derive(Debug, Default)]
pub(crate) struct RestoreOutcome {
    pub imported: u64,
    pub skipped: u64,
    pub failed: u64,
    pub errors: Vec<(String, String)>,
}

impl RestoreOutcome {
    fn fail(&mut self, key: impl Into<String>, reason: impl Into<String>) {
        self.failed += 1;
        if self.errors.len() < MAX_REPORTED_ERRORS {
            self.errors.push((short_label(key.into()), reason.into()));
        }
    }
}

/// Shortens an error entry's key label, cutting on a char boundary.
fn short_label(mut key: String) -> String {
    if key.len() > MAX_ERROR_KEY_LEN {
        let mut end = MAX_ERROR_KEY_LEN;
        while !key.is_char_boundary(end) {
            end -= 1;
        }
        key.truncate(end);
    }
    key
}

/// Runs the full restore: check the archive and every target domain without
/// writing, prepare (create or empty) every target domain, then stream-apply
/// the data. Each domain goes to the data shard that owns it on this server,
/// whatever shard count wrote the archive. KV, JSON and index entries the
/// domain refuses and auth failures are counted in the returned
/// [`RestoreOutcome`] and the job keeps going; a write that fails in the store
/// ends it. An `Err` means that the job ended before it changed a domain, or, as
/// a [`RestoreFailed`], that it aborted after that. Then the domains it created
/// are deleted again, except after [`BackupError::Stopping`]: that one comes
/// back as it is and leaves every domain and the journal to the next start.
/// Both passes read the one file opened here, whatever happens to its name
/// meanwhile.
pub(crate) async fn run_restore(params: RestoreParams<'_>) -> anyhow::Result<RestoreOutcome> {
    params.stop.check("job").await?;
    let started_at = now_secs();
    let control = params.control;
    let archive = Archive::open(&params.dir.join(format!("{}.ndjson", params.backup_id))).await?;

    let checks = ArchiveChecks {
        into_domain: params.into_domain,
        rel: control.shard_owners().find_map(|owners| owners.rel.as_deref()),
        stop: params.stop,
        scan_batch_size: params.scan_batch_size,
    };
    let mut scan = verify_and_scan(&archive, params.line_limit, Some(&checks)).await?;
    // An archive with JSON or relational data cannot be applied without that
    // engine — silently dropping it would be data loss. Its domain lines
    // alone need no engine.
    if scan.json_data && !json_enabled(control) {
        return Err(BackupError::JsonEngineDisabled.into());
    }
    if scan.rel_data && checks.rel.is_none() {
        return Err(BackupError::RelEngineDisabled.into());
    }
    let remap = build_remap(params.into_domain, &scan)?;
    if let Some(refusal) = scan.refusal.take() {
        return Err(refusal);
    }
    let to_empty = check_targets(&scan, params.mode, &remap, control, params.stop).await?;

    tracing::info!(
        "[Restore] archive '{}' passed all checks; writing starts: {}",
        params.backup_id,
        write_plan(&scan, &remap, &to_empty)
    );
    let mut journal = params.journal.as_ref().map(|path| {
        let header = Header {
            restore_id: path.file_stem().unwrap_or_default().to_string_lossy().into_owned(),
            backup_id: params.backup_id.to_string(),
            into_domain: params.into_domain.map(str::to_string),
            started_at,
        };
        Journal::new(path, header)
    });
    #[cfg(test)]
    if let Some(hook) = &params.prepare_parked {
        hook.pause().await;
    }

    let mut progress = Progress::default();
    let restored = async {
        prepare_domains(&scan, &remap, &to_empty, &params, &mut journal, &mut progress).await?;
        apply_pass(&archive, &scan, &remap, &params).await
    }
    .await;
    match restored {
        Err(cause) if !progress.is_empty() && !BackupError::is_stopping(&cause) => {
            Err(abort(cause, &progress, &params, &mut journal).await.into())
        }
        restored => restored,
    }
}

/// Deletes the domains the failed restore created, but none a client created
/// under their names since, and says what became of each domain it changed.
async fn abort(
    cause: anyhow::Error,
    progress: &Progress,
    params: &RestoreParams<'_>,
    journal: &mut Option<Journal<'_>>,
) -> RestoreFailed {
    let mut deletions = BTreeMap::new();
    for (domain, created_in) in progress.created_domains() {
        let deleted: anyhow::Result<()> = async {
            begin_step(params, journal, Step::Delete { delete: domain.to_string() }).await?;
            Ok(params.control.delete_created_domain(domain, created_in).await?)
        }
        .await;
        if let Err(e) = deleted {
            deletions.insert(domain.to_string(), e.to_string());
        }
    }
    let affected = affected_entries(progress, &deletions);
    RestoreFailed { cause, affected, next: next_steps(params.backup_id, params.into_domain) }
}

/// Writes `step` to the journal; the caller takes it only after that. The
/// server's stop holds back every step but the deletions of an abort.
async fn begin_step(
    params: &RestoreParams<'_>,
    journal: &mut Option<Journal<'_>>,
    step: Step,
) -> anyhow::Result<()> {
    if !matches!(step, Step::Delete { .. }) {
        params.stop.check("step").await?;
    }
    if let Some(journal) = journal {
        journal.record(&step).await?;
    }
    #[cfg(test)]
    if let Some(hook) = &params.step_parked {
        hook.pause().await;
    }
    Ok(())
}

fn json_enabled(control: &ControlPlane) -> bool {
    control.shard_owners().any(|owners| owners.json.is_some())
}

/// The JSON engine of the data shard that owns `domain`.
fn json_of<'c>(control: &'c ControlPlane, domain: &str) -> anyhow::Result<&'c Arc<JsonEngine>> {
    control.owners_of(domain).json.as_ref().ok_or_else(|| BackupError::JsonEngineDisabled.into())
}

/// The relational engine of the data shard that owns `domain`.
fn rel_of<'c>(control: &'c ControlPlane, domain: &str) -> anyhow::Result<&'c Arc<RelEngine>> {
    control.owners_of(domain).rel.as_ref().ok_or_else(|| BackupError::RelEngineDisabled.into())
}

/// What [`verify_and_scan`] checks beyond format and checksum.
pub(crate) struct ArchiveChecks<'a> {
    pub into_domain: Option<&'a str>,
    /// Checks the relational lines, with limits every data shard shares;
    /// without it they stay unchecked.
    pub rel: Option<&'a RelEngine>,
    /// A checkpoint every `scan_batch_size` lines.
    pub stop: &'a JobStop,
    pub scan_batch_size: usize,
}

impl ArchiveChecks<'_> {
    /// The checkpoint after the `line_count`-th line, if one is due.
    async fn checkpoint(&self, line_count: u64) -> Result<(), BackupError> {
        if line_count.is_multiple_of(self.scan_batch_size as u64) {
            self.stop.check("scan").await?;
        }
        Ok(())
    }
}

/// Checks the relational lines of an archive in order, without writing, as
/// the apply pass will find them: every target domain starts out empty there.
struct RelPrecheck<'a> {
    into_domain: Option<&'a str>,
    rel: &'a RelEngine,
    /// The tables and views so far, by domain of the archive.
    objects: HashMap<String, HashMap<String, CatalogEntry>>,
}

impl RelPrecheck<'_> {
    /// Fails with the error the apply pass would fail with at this line.
    fn check(&mut self, t: &str, value: Value) -> anyhow::Result<()> {
        match t {
            "rel-table" => {
                let line: RelTableLine = parse_line(value)?;
                let target = self.into_domain.unwrap_or(&line.domain);
                let failure = |e: &dyn std::fmt::Display| rel_failure(target, "table", &line.name, e);
                let (input, indexes) = table_input(&line).map_err(|e| failure(&e))?;
                let objects = self.objects.entry(line.domain.clone()).or_default();
                self.rel.catalog().add_restored_table(objects, target, &input, &indexes).map_err(|e| failure(&e))
            }
            "rel-view" => {
                let line: RelViewLine = parse_line(value)?;
                let target = self.into_domain.unwrap_or(&line.domain);
                let objects = self.objects.entry(line.domain.clone()).or_default();
                let added = self.rel.catalog().add_restored_view(objects, target, &line.name, &line.sql);
                added.map_err(|e| rel_failure(target, "view", &line.name, e))
            }
            "rel-row" => {
                let line: RelRowLine = parse_line(value)?;
                self.check_table(&line.domain, &line.table, |schema| self.rel.check_restored_row(schema, &line.row))
            }
            "rel-seq" => {
                let line: RelSeqLine = parse_line(value)?;
                self.check_table(&line.domain, &line.table, |schema| check_autoincrement_state(schema, line.hw))
            }
            _ => Ok(()),
        }
    }

    /// Runs `check` on `table`, which must come before its data.
    fn check_table(
        &self,
        domain: &str,
        table: &str,
        check: impl FnOnce(&TableSchema) -> Result<(), RelStoreError>,
    ) -> anyhow::Result<()> {
        let target = self.into_domain.unwrap_or(domain);
        let checked = find_writable(self.objects.get(domain), target, table).and_then(check);
        checked.map_err(|e| rel_failure(target, "table", table, e))
    }
}

pub(crate) struct ArchiveScan {
    /// Every domain of the archive with the engines it has domain lines of
    /// and, from version 3 on, their `require_conditional_writes`; domain
    /// lines of one name in several engines are one domain.
    domains: BTreeMap<String, Vec<(Engine, Option<bool>)>>,
    /// Whether the archive holds JSON or relational data lines.
    json_data: bool,
    rel_data: bool,
    /// Why the first relational line that would fail the apply pass would.
    refusal: Option<anyhow::Error>,
    /// The verified checksum, in hex.
    sha256: String,
    /// Length of the archive up to and including the checksum line.
    bytes: u64,
    /// Exposed for the "manifest fields" response of POST
    /// /backups/upload — restore itself only needs the fields above.
    pub(crate) manifest: ManifestLine,
}

/// Full read pass ahead of any write: verifies the SHA-256 checksum line
/// and, along the way, collects every kv-, json- and rel-domain line — needed
/// up front so `fail_if_exists`/`replace` and the `into_domain` single-name
/// check can run before any write in pass 2. Data lines naming an
/// undeclared domain are rejected here: the apply pass takes its target from
/// the data line, so an archive could otherwise write past those checks into
/// a live domain. With `checks`, the first relational line the apply pass
/// would fail at goes into [`ArchiveScan::refusal`]; a wrong checksum or
/// format fails the scan itself, and so does a line longer than `line_limit`,
/// reported only once the checksum has shown the archive to be intact. The
/// upload endpoint (`crate::api::backup`) passes no `checks`: beyond the
/// length of its lines, an archive need not fit this server.
pub(crate) async fn verify_and_scan(
    archive: &Archive,
    line_limit: usize,
    checks: Option<&ArchiveChecks<'_>>,
) -> anyhow::Result<ArchiveScan> {
    let mut reader = ArchiveReader::new(archive);
    let mut precheck = checks.and_then(|checks| {
        Some(RelPrecheck { into_domain: checks.into_domain, rel: checks.rel?, objects: HashMap::new() })
    });
    let mut refusal = None;

    let mut hasher = Sha256::new();
    let mut line_count: u64 = 0;
    let mut bytes: u64 = 0;
    let mut domains: BTreeMap<String, Vec<(Engine, Option<bool>)>> = BTreeMap::new();
    let mut kv_domains: Vec<String> = Vec::new();
    let mut json_domains: Vec<String> = Vec::new();
    let mut rel_domains: Vec<String> = Vec::new();
    let mut kv_refs: HashSet<String> = HashSet::new();
    let mut json_refs: HashSet<String> = HashSet::new();
    let mut rel_refs: HashSet<String> = HashSet::new();
    let mut sha256: Option<String> = None;
    let mut manifest_line: Option<ManifestLine> = None;
    let mut raw: Vec<u8> = Vec::new();
    let mut too_long: Option<BackupError> = None;

    loop {
        let line = if line_count == 0 {
            match read_line_capped(&mut reader, &mut raw, MANIFEST_LINE_BYTES, manifest_too_long).await? {
                0 => ScanLine::End,
                len => ScanLine::Line(len),
            }
        } else {
            read_scan_line(&mut reader, &mut raw, line_limit, &mut hasher).await?
        };
        match line {
            ScanLine::End => break,
            ScanLine::Line(len) => bytes += len as u64,
            ScanLine::TooLong(len) => {
                line_count += 1;
                too_long.get_or_insert_with(|| line_too_long(line_count, len, line_limit));
                if let Some(checks) = checks {
                    checks.checkpoint(line_count).await?;
                }
                continue;
            }
        }
        // The writer never emits blank lines; rejecting them keeps the
        // guarantee exact that every file byte before the checksum line went
        // into the hash.
        if raw.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(BackupError::InvalidBackupFile("blank line in backup archive".to_string()).into());
        }
        let value: Value = serde_json::from_slice(&raw).map_err(|e| {
            BackupError::InvalidBackupFile(format!("malformed line in backup archive: {e}"))
        })?;
        let t = value.get("t").and_then(|v| v.as_str()).unwrap_or("").to_string();

        if line_count == 0 {
            if t != "manifest" {
                return Err(BackupError::InvalidBackupFile(
                    "backup archive does not start with a manifest line".to_string(),
                )
                .into());
            }
            let manifest: ManifestLine = parse_line(value.clone())?;
            if !is_supported_format(manifest.format_version) {
                return Err(BackupError::UnsupportedFormatVersion(manifest.format_version).into());
            }
            manifest_line = Some(manifest);
        }

        if t == "checksum" {
            let checksum: ChecksumLine = parse_line(value)?;
            if checksum.lines != line_count {
                return Err(BackupError::InvalidBackupFile(format!(
                    "checksum line count mismatch: header says {}, file has {line_count}",
                    checksum.lines
                ))
                .into());
            }
            let computed = hex::encode(hasher.finalize_reset());
            if computed != checksum.sha256 {
                return Err(BackupError::InvalidBackupFile("checksum mismatch".to_string()).into());
            }
            // Anything after the checksum line is outside the verified
            // range and would otherwise reach the apply pass unchecked.
            if !matches!(read_scan_line(&mut reader, &mut raw, line_limit, &mut hasher).await?, ScanLine::End) {
                return Err(BackupError::InvalidBackupFile(
                    "data after the checksum line".to_string(),
                )
                .into());
            }
            if let Some(too_long) = too_long {
                return Err(too_long.into());
            }
            sha256 = Some(computed);
            break;
        }

        match t.as_str() {
            "kv-domain" => {
                let line: KvDomainLine = parse_line(value)?;
                domains.entry(line.name.clone()).or_default().push((Engine::Kv, line.require_conditional_writes));
                kv_domains.push(line.name);
            }
            "json-domain" => {
                let line: JsonDomainLine = parse_line(value)?;
                domains.entry(line.name.clone()).or_default().push((Engine::Json, line.require_conditional_writes));
                json_domains.push(line.name);
            }
            "rel-domain" => {
                let line: RelDomainLine = parse_line(value)?;
                domains.entry(line.name.clone()).or_default().push((Engine::Rel, None));
                rel_domains.push(line.name);
            }
            "kv" => collect_ref(&value, &mut kv_refs),
            "doc" | "json-index" => collect_ref(&value, &mut json_refs),
            "rel-table" | "rel-view" | "rel-row" | "rel-seq" => {
                collect_ref(&value, &mut rel_refs);
                if let (Some(precheck), None) = (&mut precheck, &refusal) {
                    refusal = precheck.check(&t, value).err();
                }
            }
            _ => {}
        }

        hasher.update(&raw);
        line_count += 1;
        if let Some(checks) = checks {
            checks.checkpoint(line_count).await?;
        }
    }

    let Some(sha256) = sha256 else {
        return Err(
            BackupError::InvalidBackupFile("backup archive is incomplete (missing checksum line)".to_string())
                .into(),
        );
    };

    for name in &kv_refs {
        if !kv_domains.contains(name) {
            return Err(BackupError::InvalidBackupFile(format!(
                "kv data for undeclared domain '{name}'"
            ))
            .into());
        }
    }
    for name in &json_refs {
        if !json_domains.contains(name) {
            return Err(BackupError::InvalidBackupFile(format!(
                "json data for undeclared domain '{name}'"
            ))
            .into());
        }
    }
    if let Some(name) = rel_refs.iter().find(|name| !rel_domains.contains(name)) {
        return Err(BackupError::InvalidBackupFile(format!("relational data for undeclared domain '{name}'")).into());
    }

    Ok(ArchiveScan {
        domains,
        json_data: !json_refs.is_empty(),
        rel_data: !rel_refs.is_empty(),
        refusal,
        sha256,
        bytes,
        manifest: manifest_line.expect("checked above: the first line is always a manifest when the checksum matched"),
    })
}

impl ArchiveScan {
    /// Whether the archive has a domain line of `domain` in `engine`.
    fn declares(&self, engine: Engine, domain: &str) -> bool {
        self.domains.get(domain).is_some_and(|engines| engines.iter().any(|(declared, _)| *declared == engine))
    }
}

/// The engine a data line writes to; `None` for every other line.
fn engine_of(t: &str) -> Option<Engine> {
    match t {
        "kv" => Some(Engine::Kv),
        "doc" | "json-index" => Some(Engine::Json),
        "rel-table" | "rel-view" | "rel-row" | "rel-seq" => Some(Engine::Rel),
        _ => None,
    }
}

fn parse_line<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, BackupError> {
    serde_json::from_value(value)
        .map_err(|e| BackupError::InvalidBackupFile(format!("malformed line in backup archive: {e}")))
}

/// Records the domain a data line writes to, so the scan can check it against
/// the declared domains.
fn collect_ref(value: &Value, refs: &mut HashSet<String>) {
    if let Some(domain) = value.get("domain").and_then(|v| v.as_str()) {
        if !refs.contains(domain) {
            refs.insert(domain.to_string());
        }
    }
}

/// An archive file, opened once for every pass over it.
pub(crate) struct Archive {
    file: Arc<std::fs::File>,
}

impl Archive {
    pub(crate) async fn open(path: &Path) -> std::io::Result<Self> {
        let mut options = compio::fs::OpenOptions::new();
        options.read(true);
        let file = engine_runtime::open(path.to_path_buf(), options).await?;
        Ok(Self { file: Arc::new(file) })
    }
}

/// One pass over an [`Archive`] from its start, read in chunks on the engine
/// ring.
struct ArchiveReader {
    file: Arc<std::fs::File>,
    pos: u64,
    buf: Vec<u8>,
    start: usize,
    #[cfg(test)]
    refill_parked: Option<Arc<TestHook>>,
}

/// Bytes read from the archive at a time.
const ARCHIVE_CHUNK: usize = 8 * 1024;

impl ArchiveReader {
    fn new(archive: &Archive) -> Self {
        Self {
            file: Arc::clone(&archive.file),
            pos: 0,
            buf: Vec::new(),
            start: 0,
            #[cfg(test)]
            refill_parked: None,
        }
    }

    /// Parks on `refill_parked` when the next [`Self::fill_buf`] reads the
    /// file, except for the first read.
    #[cfg(test)]
    async fn park_before_refill(&self) {
        if let (Some(hook), true) = (&self.refill_parked, self.pos > 0 && self.start == self.buf.len()) {
            hook.pause().await;
        }
    }

    /// The bytes not consumed yet, read on once all are; empty at the end.
    async fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.start == self.buf.len() {
            self.buf = engine_runtime::read_at(&self.file, ARCHIVE_CHUNK, self.pos).await?;
            self.pos += self.buf.len() as u64;
            self.start = 0;
        }
        Ok(&self.buf[self.start..])
    }

    fn consume(&mut self, n: usize) {
        self.start += n;
    }
}

/// Reads one `\n`-terminated line (terminator included, absent at EOF) into
/// `buf` and returns its length; 0 means end of file. A line longer than
/// `cap` is rejected with `too_long` instead of being buffered whole.
async fn read_line_capped(
    reader: &mut ArchiveReader,
    buf: &mut Vec<u8>,
    cap: usize,
    too_long: fn() -> BackupError,
) -> anyhow::Result<usize> {
    buf.clear();
    loop {
        #[cfg(test)]
        reader.park_before_refill().await;
        let (consumed, done) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                break;
            }
            match available.iter().position(|b| *b == b'\n') {
                Some(i) => {
                    buf.extend_from_slice(&available[..=i]);
                    (i + 1, true)
                }
                None => {
                    buf.extend_from_slice(available);
                    (available.len(), false)
                }
            }
        };
        reader.consume(consumed);
        if buf.len() > cap {
            return Err(too_long().into());
        }
        if done {
            break;
        }
    }
    Ok(buf.len())
}

/// What [`read_scan_line`] found; lengths include the `\n`.
#[derive(Debug, PartialEq, Eq)]
enum ScanLine {
    Line(usize),
    TooLong(usize),
    End,
}

/// Reads one line into `buf` like [`read_line_capped`]. A line longer than
/// `limit` goes into `hasher` instead, all of it, and leaves `buf` empty.
async fn read_scan_line(
    reader: &mut ArchiveReader,
    buf: &mut Vec<u8>,
    limit: usize,
    hasher: &mut Sha256,
) -> std::io::Result<ScanLine> {
    buf.clear();
    let mut len = 0;
    let mut too_long = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            break;
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let read = newline.map_or(available.len(), |i| i + 1);
        if too_long {
            hasher.update(&available[..read]);
        } else {
            buf.extend_from_slice(&available[..read]);
            if buf.len() > limit {
                too_long = true;
                hasher.update(&*buf);
                buf.clear();
            }
        }
        reader.consume(read);
        len += read;
        if newline.is_some() {
            break;
        }
    }
    Ok(match len {
        0 => ScanLine::End,
        _ if too_long => ScanLine::TooLong(len),
        _ => ScanLine::Line(len),
    })
}

/// The error for line `number`, the manifest being line 1.
fn line_too_long(number: u64, len: usize, limit: usize) -> BackupError {
    BackupError::InvalidBackupFile(format!(
        "line {number} of the backup archive takes {len} bytes, more than the {limit} bytes this server's key and \
         value size limits allow; restore the archive on a server whose limits allow it ({LINE_LIMIT_KEYS})"
    ))
}

/// The error of an apply pass that reads something else than was verified.
fn archive_changed() -> BackupError {
    BackupError::InvalidBackupFile(
        "the archive file changed during the restore; put back an unchanged copy of the backup and restore again"
            .to_string(),
    )
}

/// The longest line the apply pass accepts under `limit` with `rest` bytes of
/// the verified archive left to read.
fn second_pass_cap(rest: u64, limit: usize) -> usize {
    rest.min(limit as u64) as usize
}

/// The lines of the apply pass, checked against the verified archive.
struct VerifiedLines<'a> {
    reader: ArchiveReader,
    scan: &'a ArchiveScan,
    hasher: Sha256,
    line_limit: usize,
    /// Bytes of the verified archive not read yet.
    rest: u64,
    raw: Vec<u8>,
    /// Set once the archive is confirmed or refused.
    ended: bool,
}

struct Line {
    t: String,
    value: Value,
    /// Its length in the archive.
    len: usize,
}

impl<'a> VerifiedLines<'a> {
    fn new(archive: &Archive, scan: &'a ArchiveScan, line_limit: usize) -> Self {
        let reader = ArchiveReader::new(archive);
        Self { reader, scan, hasher: Sha256::new(), line_limit, rest: scan.bytes, raw: Vec::new(), ended: false }
    }

    /// Reads on to the checksum line, if the pass has not ended yet; every
    /// `batch_size`-th line is a checkpoint of `stop`.
    async fn read_to_end(&mut self, stop: &JobStop, batch_size: usize) -> anyhow::Result<()> {
        let mut line_count: usize = 0;
        while !self.ended {
            self.next().await?;
            line_count += 1;
            if line_count.is_multiple_of(batch_size) {
                stop.check("apply").await?;
            }
        }
        Ok(())
    }

    /// The next line; `None` at the checksum line, once everything before it
    /// is confirmed as the verified content. Fails with [`archive_changed`]
    /// at a line the first pass cannot have accepted and at a checksum other
    /// than the verified one, whatever the checksum line itself says.
    async fn next(&mut self) -> anyhow::Result<Option<Line>> {
        self.ended = true;
        let cap = second_pass_cap(self.rest, self.line_limit);
        self.rest -= read_line_capped(&mut self.reader, &mut self.raw, cap, archive_changed).await? as u64;
        // Fails for a blank line and at the end of the file, too.
        let value: Value = serde_json::from_slice(&self.raw).map_err(|_| archive_changed())?;
        let t = value.get("t").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if t == "checksum" {
            if hex::encode(self.hasher.finalize_reset()) != self.scan.sha256 {
                return Err(archive_changed().into());
            }
            return Ok(None);
        }
        self.hasher.update(&self.raw);
        if let (Some(engine), Some(domain)) = (engine_of(&t), value.get("domain").and_then(|v| v.as_str())) {
            if !self.scan.declares(engine, domain) {
                return Err(archive_changed().into());
            }
        }
        self.ended = false;
        Ok(Some(Line { t, value, len: self.raw.len() }))
    }
}

/// Validates `into_domain` (only legal when the archive
/// contains exactly one domain *name*, counting every engine together — a
/// `domain:*` export has the same name in each section) and returns the
/// `(archived_name, target_name)` substitution to apply everywhere.
fn build_remap(into_domain: Option<&str>, scan: &ArchiveScan) -> anyhow::Result<Option<(String, String)>> {
    let Some(target) = into_domain else { return Ok(None) };
    let mut names = scan.domains.keys();
    match (names.next(), names.next()) {
        (Some(only), None) => Ok(Some((only.clone(), target.to_string()))),
        _ => Err(BackupError::RemapRequiresSingleDomain.into()),
    }
}

fn remapped<'a>(remap: &'a Option<(String, String)>, archived_name: &'a str) -> &'a str {
    match remap {
        Some((from, to)) if from == archived_name => to,
        _ => archived_name,
    }
}

/// Checks, without writing, that every target domain can be created or
/// emptied: with `fail_if_exists` none may exist, a name to create must be
/// valid and have an internal prefix of its own, the engines to write to must
/// take the name, and writes must be let in. With `replace` it waits for the
/// deletion of a target to end, unless an engine that is off holds it up.
/// Returns the targets to empty, each with the
/// [`crate::control::DomainEntry::created_in`] of the domain it found there;
/// the restore creates every other one.
async fn check_targets<'a>(
    scan: &'a ArchiveScan,
    mode: RestoreMode,
    remap: &'a Option<(String, String)>,
    control: &ControlPlane,
    stop: &JobStop,
) -> anyhow::Result<BTreeMap<&'a str, u64>> {
    let directory = control.directory();
    let mut to_empty = BTreeMap::new();
    let mut to_create = Vec::new();
    let mut deleting = Vec::new();
    for (name, engines) in &scan.domains {
        let target = remapped(remap, name);
        let owners = control.owners_of(target);
        let existing = directory.get(target);
        match (mode, existing) {
            (RestoreMode::FailIfExists, Some(_)) => return Err(BackupError::DomainExists(target.to_string()).into()),
            (RestoreMode::Replace, Some(entry)) if entry.state == Lifecycle::Active => {
                engines.iter().try_for_each(|(engine, _)| owners.check_record_key(*engine, target))?;
                to_empty.insert(target, entry.created_in);
                continue;
            }
            _ => {}
        }
        control.check_name(target)?;
        control.check_prefix(target, &to_create)?;
        let enabled = owners.engines();
        enabled.iter().try_for_each(|engine| owners.check_record_key(*engine, target))?;
        to_create.push(target);
        if let Some(entry) = existing {
            if let Some(off) = entry.purging.iter().filter(|engine| !enabled.contains(engine)).min() {
                anyhow::bail!(
                    "domain '{target}' is being deleted and waits for the {} engine, which is switched off; start the \
                     server with that engine enabled, or restore a single-domain archive into another domain with \
                     into_domain",
                    off.as_str()
                );
            }
            deleting.push(target);
        }
    }
    for target in deleting {
        wait_for_purge(target, PURGE_WAIT_TIMEOUT, stop, || control.directory().get(target).is_none()).await?;
    }
    // Last: the watch may have started to refuse writes during the wait.
    control.resources().check_write()?;
    Ok(to_empty)
}

/// What the restore is about to do to each target domain, for the log;
/// `to_empty` comes from [`check_targets`].
fn write_plan(scan: &ArchiveScan, remap: &Option<(String, String)>, to_empty: &BTreeMap<&str, u64>) -> String {
    plan_text(scan.domains.iter().map(|(name, engines)| {
        let target = remapped(remap, name);
        let empties = to_empty.contains_key(target);
        (target, empties.then(|| engines.iter().map(|(engine, _)| *engine).collect()))
    }))
}

/// Clears the engines the archive has of each domain of `to_empty`, as
/// [`check_targets`] returned it, and creates every other target. Each step
/// goes into the journal before it, a create into `progress` after it, a clear
/// both before and after, unless a domain's first one is refused. A client may
/// have changed the targets since the checks: one to create that exists by now
/// fails the restore untouched, and so does one to empty that is gone or
/// another domain by now.
async fn prepare_domains(
    scan: &ArchiveScan,
    remap: &Option<(String, String)>,
    to_empty: &BTreeMap<&str, u64>,
    params: &RestoreParams<'_>,
    journal: &mut Option<Journal<'_>>,
    progress: &mut Progress,
) -> anyhow::Result<()> {
    let control = params.control;
    for (name, engines) in &scan.domains {
        let target = remapped(remap, name);
        if let Some(created_in) = to_empty.get(target) {
            replace_engines(target, *created_in, engines, params, journal, progress).await?;
            continue;
        }
        if control.directory().get(target).is_some() {
            return Err(BackupError::DomainExists(target.to_string()).into());
        }
        let mut setting = ConditionalWrites::default();
        for (engine, value) in engines {
            setting.set(*engine, value.unwrap_or(false));
        }
        begin_step(params, journal, Step::Create { create: target.to_string() }).await?;
        match control.create_domain(target, setting).await {
            Ok(entry) => progress.created(target, entry.created_in),
            Err(e) => {
                // Any other error leaves a domain of this name to its owner.
                if matches!(e, DomainError::Failed(_)) {
                    progress.create_failed(target);
                }
                return Err(e.into());
            }
        }
    }
    Ok(())
}

/// Clears each engine of `target` that `engines` names, through the control
/// plane, and waits until each enabled one is active again; the domain and
/// its other engines stay as they are. Fails once `target` is another domain
/// than the one of `created_in`. Archives before version 3 keep the engines'
/// `require_conditional_writes`.
async fn replace_engines(
    target: &str,
    created_in: u64,
    engines: &[(Engine, Option<bool>)],
    params: &RestoreParams<'_>,
    journal: &mut Option<Journal<'_>>,
    progress: &mut Progress,
) -> anyhow::Result<()> {
    let control = params.control;
    for (i, (engine, setting)) in engines.iter().enumerate() {
        begin_step(params, journal, Step::Empty { empty: target.to_string(), engine: *engine }).await?;
        progress.emptied(target, *engine, false);
        if let Err(e) = control.clear_engine(*engine, target, created_in, *setting).await {
            // These refuse the clear before it writes; any other error may come after.
            let refused = matches!(e, DomainError::NotFound(_) | DomainError::Deleting(_) | DomainError::Recreated(_));
            if refused && i == 0 {
                progress.unchanged(target);
            }
            return Err(e.into());
        }
        progress.emptied(target, *engine, true);
    }
    let owners = control.owners_of(target);
    let enabled = owners.engines();
    wait_for_purge(target, PURGE_WAIT_TIMEOUT, params.stop, || {
        let directory = control.directory();
        let Some(entry) = directory.get(target) else { return true };
        !entry.purging.iter().any(|engine| enabled.contains(engine))
            && engines
                .iter()
                .filter(|(engine, _)| enabled.contains(engine))
                .all(|(engine, _)| owners.record(*engine, target).is_some_and(|part| part.state == Lifecycle::Active))
    })
    .await?;
    match control.directory().get(target) {
        None => Err(BackupError::DomainNotFound(target.to_string()).into()),
        Some(entry) if entry.created_in != created_in => Err(DomainError::Recreated(target.to_string()).into()),
        Some(_) => Ok(()),
    }
}

/// Polls `is_gone` until the purgers finished. Bounded by `timeout`: a
/// stalled purger must not park the restore (and its job slot) for the
/// process lifetime. Every poll is a checkpoint of `stop`.
async fn wait_for_purge(
    name: &str,
    timeout: Duration,
    stop: &JobStop,
    is_gone: impl Fn() -> bool,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        stop.check("purge").await?;
        if is_gone() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(anyhow::anyhow!("domain '{name}' is still being purged"));
        }
        compio::time::sleep(PURGE_POLL_INTERVAL).await;
    }
}

/// Reads the archive a second time and applies it, checking that it still is
/// what `scan` verified. A line that cannot belong to it fails the restore
/// before it is applied, any other change at the checksum line. An error in
/// applying a line stands only if the rest of the file, read without
/// writing, confirms the archive as unchanged; the server's stop ends the
/// pass where it is and leaves such an error to the log.
async fn apply_pass(
    archive: &Archive,
    scan: &ArchiveScan,
    remap: &Option<(String, String)>,
    params: &RestoreParams<'_>,
) -> anyhow::Result<RestoreOutcome> {
    #[cfg(test)]
    if let Some(hook) = &params.apply_parked {
        hook.pause().await;
    }
    let mut lines = VerifiedLines::new(archive, scan, params.line_limit);
    #[cfg(test)]
    {
        lines.reader.refill_parked = params.refill_parked.clone();
    }
    let applied = apply_lines(&mut lines, remap, params).await;
    if let Some(cause) = applied.as_ref().err().filter(|e| !BackupError::is_stopping(e)) {
        lines.read_to_end(params.stop, params.scan_batch_size).await.inspect_err(|e| {
            if BackupError::is_stopping(e) {
                tracing::warn!("[Restore] restoring archive '{}' had failed before the stop: {cause:#}", params.backup_id);
            }
        })?;
    }
    applied
}

/// Applies each line top to bottom. Domains/indexes are already prepared, so
/// `kv-domain`/`json-domain`/`manifest` lines are no-ops here. KV writes are
/// throttled individually (a pause every `scan_batch_size` entries); JSON
/// documents are grouped into per-domain batches and imported via
/// [`JsonEngine::bulk_load`], one atomic write per batch with its index
/// entries, flushed on a domain change, a full batch (`scan_batch_size`
/// entries or `batch_bytes` of raw lines), or once the checksum is
/// confirmed. Relational rows are grouped the same way per table; relational
/// tables, views and AUTOINCREMENT marks apply one by one. Users and
/// permissions apply last, after the confirmed checksum. Every
/// `scan_batch_size`-th line and every batch is a checkpoint.
async fn apply_lines(
    lines: &mut VerifiedLines<'_>,
    remap: &Option<(String, String)>,
    params: &RestoreParams<'_>,
) -> anyhow::Result<RestoreOutcome> {
    let RestoreParams { include_auth, control, stop, scan_batch_size, scan_pause_ms, batch_bytes, .. } = *params;

    let mut outcome = RestoreOutcome::default();
    let now = now_secs();

    let mut kv_stores: HashMap<String, DomainStore> = HashMap::new();
    let mut kv_count: usize = 0;

    let mut docs = DocBatch::default();
    let mut rel_rows = RelRowBatch::default();

    let mut auth: Vec<AuthRecord> = Vec::new();
    let mut line_count: usize = 0;

    while let Some(Line { t, value, len }) = lines.next().await? {
        line_count += 1;
        if line_count.is_multiple_of(scan_batch_size) {
            stop.check("apply").await?;
        }
        match t.as_str() {
            "kv" => {
                let line: KvLine = match serde_json::from_value(value) {
                    Ok(l) => l,
                    Err(e) => {
                        outcome.fail("kv", format!("malformed kv line: {e}"));
                        continue;
                    }
                };
                let target = remapped(remap, &line.domain).to_string();
                if !kv_stores.contains_key(&target) {
                    let store = control.owners_of(&target).kv.store(&target).await?;
                    kv_stores.insert(target.clone(), store);
                }
                let store = kv_stores.get(&target).unwrap();
                apply_kv_line(store, &line, now, &mut outcome).await?;
                maybe_pause(stop, "apply", kv_count, scan_batch_size, scan_pause_ms).await?;
                kv_count += 1;
            }
            "json-index" => {
                flush_doc_batch(&mut docs, params, &mut outcome).await?;
                let line: JsonIndexLine = match serde_json::from_value(value) {
                    Ok(l) => l,
                    Err(e) => {
                        outcome.fail("json-index", format!("malformed index line: {e}"));
                        continue;
                    }
                };
                let target = remapped(remap, &line.domain).to_string();
                match json_of(control, &target)?.create_index(&target, &line.field, line.field_type).await {
                    Ok(_) => {}
                    Err(e @ (JsonStoreError::InvalidIndexField(_) | JsonStoreError::IndexAlreadyExists { .. })) => {
                        outcome.fail(format!("{target}.{}", line.field), e.to_string())
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            "doc" => {
                let line: DocLine = match serde_json::from_value(value) {
                    Ok(l) => l,
                    Err(e) => {
                        outcome.fail("doc", format!("malformed doc line: {e}"));
                        continue;
                    }
                };
                let target = remapped(remap, &line.domain).to_string();
                if docs.domain.as_deref() != Some(target.as_str()) {
                    flush_doc_batch(&mut docs, params, &mut outcome).await?;
                    docs.domain = Some(target);
                }
                docs.items.push((Some(line.key), line.content));
                docs.bytes += len;
                if docs.items.len() >= scan_batch_size.max(1) || docs.bytes >= batch_bytes {
                    flush_doc_batch(&mut docs, params, &mut outcome).await?;
                    compio::time::sleep(Duration::from_millis(scan_pause_ms)).await;
                }
            }
            "rel-domain" | "rel-table" | "rel-view" | "rel-row" | "rel-seq" => {
                flush_doc_batch(&mut docs, params, &mut outcome).await?;
                if t == "rel-row" {
                    let line: RelRowLine = parse_line(value)?;
                    let target = (remapped(remap, &line.domain).to_string(), line.table);
                    if rel_rows.target.as_ref() != Some(&target) {
                        rel_rows.flush(params, &mut outcome).await?;
                        rel_rows.target = Some(target);
                    }
                    rel_rows.rows.push(line.row);
                    rel_rows.bytes += len;
                    if rel_rows.rows.len() >= scan_batch_size.max(1) || rel_rows.bytes >= batch_bytes {
                        rel_rows.flush(params, &mut outcome).await?;
                        compio::time::sleep(Duration::from_millis(scan_pause_ms)).await;
                    }
                } else {
                    rel_rows.flush(params, &mut outcome).await?;
                    apply_rel_schema_line(&t, value, remap, control).await?;
                }
            }
            "auth-user" => {
                flush_doc_batch(&mut docs, params, &mut outcome).await?;
                rel_rows.flush(params, &mut outcome).await?;
                if include_auth {
                    match serde_json::from_value(value) {
                        Ok(record) => auth.push(AuthRecord::User(record)),
                        Err(e) => outcome.fail("auth-user", format!("malformed auth-user line: {e}")),
                    }
                }
            }
            "auth-perm" if include_auth => match serde_json::from_value(value) {
                Ok(perm) => auth.push(AuthRecord::Permission(perm)),
                Err(e) => outcome.fail("auth-perm", format!("malformed auth-perm line: {e}")),
            },
            // manifest / kv-domain / json-domain: handled in preparation.
            _ => {}
        }
    }

    flush_doc_batch(&mut docs, params, &mut outcome).await?;
    rel_rows.flush(params, &mut outcome).await?;
    for record in auth {
        match record {
            AuthRecord::User(record) => apply_auth_user(record, control, &mut outcome).await,
            AuthRecord::Permission(perm) => apply_auth_perm(perm, control, &mut outcome).await,
        }
    }
    Ok(outcome)
}

/// An auth line, held back in archive order until the checksum is confirmed.
enum AuthRecord {
    User(UserRecord),
    Permission(DomainPermission),
}

/// Documents of one domain, buffered to go to the engine as one group.
#[derive(Default)]
struct DocBatch {
    domain: Option<String>,
    items: Vec<(Option<String>, Value)>,
    /// Length of their lines in the archive.
    bytes: usize,
}

/// Relational rows of one table, buffered to go to the engine as one group.
#[derive(Default)]
struct RelRowBatch {
    /// `(domain, table)` the rows belong to.
    target: Option<(String, String)>,
    rows: Vec<Map<String, Value>>,
    /// Length of their lines in the archive.
    bytes: usize,
}

impl RelRowBatch {
    /// Inserts the buffered rows; a failure aborts the restore, since an
    /// archive of this engine must restore in full.
    async fn flush(&mut self, params: &RestoreParams<'_>, outcome: &mut RestoreOutcome) -> anyhow::Result<()> {
        let Some((domain, table)) = &self.target else { return Ok(()) };
        if self.rows.is_empty() {
            return Ok(());
        }
        params.stop.check("apply").await?;
        let rows = std::mem::take(&mut self.rows);
        self.bytes = 0;
        let inserted = rel_of(params.control, domain)
            .map_err(|e| rel_failure(domain, "table", table, e))?
            .restore_rows(domain, table, rows)
            .await
            .map_err(|e| rel_failure(domain, "table", table, e))?;
        outcome.imported += inserted;
        Ok(())
    }
}

/// The error that aborts a restore at a relational line, naming domain and
/// object, `kind` being `table` or `view`, in its one-line text.
fn rel_failure(domain: &str, kind: &str, object: &str, cause: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("relational domain '{domain}', {kind} '{object}': {cause}")
}

/// Applies a `rel-table`, `rel-view` or `rel-seq` line; `rel-domain` lines
/// were handled when the domains were prepared.
async fn apply_rel_schema_line(
    t: &str,
    value: Value,
    remap: &Option<(String, String)>,
    control: &ControlPlane,
) -> anyhow::Result<()> {
    match t {
        "rel-table" => {
            let line: RelTableLine = parse_line(value)?;
            let domain = remapped(remap, &line.domain);
            let failure = |e: &dyn std::fmt::Display| rel_failure(domain, "table", &line.name, e);
            let (input, indexes) = table_input(&line).map_err(|e| failure(&e))?;
            rel_of(control, domain)
                .map_err(|e| failure(&e))?
                .restore_table(domain, input, indexes)
                .await
                .map_err(|e| failure(&e))?;
        }
        "rel-view" => {
            let line: RelViewLine = parse_line(value)?;
            let domain = remapped(remap, &line.domain);
            let failure = |e: &dyn std::fmt::Display| rel_failure(domain, "view", &line.name, e);
            rel_of(control, domain)
                .map_err(|e| failure(&e))?
                .create_view(domain, &line.name, &line.sql)
                .await
                .map_err(|e| failure(&e))?;
        }
        "rel-seq" => {
            let line: RelSeqLine = parse_line(value)?;
            let domain = remapped(remap, &line.domain);
            let failure = |e: &dyn std::fmt::Display| rel_failure(domain, "table", &line.table, e);
            rel_of(control, domain)
                .map_err(|e| failure(&e))?
                .raise_autoincrement(domain, &line.table, line.hw)
                .await
                .map_err(|e| failure(&e))?;
        }
        _ => {}
    }
    Ok(())
}

/// The catalog input of an archived table.
fn table_input(line: &RelTableLine) -> anyhow::Result<(TableInput, Vec<IndexInput>)> {
    let mut columns = Vec::with_capacity(line.columns.len());
    for c in &line.columns {
        let col_type = ColumnType::from_sql_name(&c.col_type)
            .ok_or_else(|| anyhow::anyhow!("unknown type '{}' of column '{}'", c.col_type, c.name))?;
        let default = match &c.default {
            None => DefaultValue::None,
            Some(RelDefault::Null) => DefaultValue::Null,
            Some(RelDefault::CurrentTimestamp) => DefaultValue::CurrentTimestamp,
            Some(RelDefault::Literal { value }) => DefaultValue::Literal(coerce_json(col_type, value, &c.name)?),
        };
        columns.push(ColumnInput {
            name: c.name.clone(),
            col_type,
            nullable: c.nullable,
            primary_key: c.primary_key,
            autoincrement: c.autoincrement,
            unique: c.unique,
            default,
            references: c.references.clone(),
        });
    }
    let indexes = line
        .indexes
        .iter()
        .map(|ix| IndexInput { name: ix.name.clone(), column: ix.column.clone(), unique: ix.unique })
        .collect();
    Ok((TableInput { name: line.name.clone(), columns }, indexes))
}

/// Writes one entry. An entry the domain can never hold counts as failed; a
/// write the store refuses or fails aborts the restore.
async fn apply_kv_line(
    store: &DomainStore,
    line: &KvLine,
    now: u64,
    outcome: &mut RestoreOutcome,
) -> anyhow::Result<()> {
    let key = match hex::decode(&line.k) {
        Ok(b) => b,
        Err(e) => {
            outcome.fail(line.k.clone(), format!("bad hex key: {e}"));
            return Ok(());
        }
    };
    let value = match line.v.as_ref().map(hex::decode).transpose() {
        Ok(value) => value,
        Err(e) => {
            outcome.fail(String::from_utf8_lossy(&key), format!("bad hex value: {e}"));
            return Ok(());
        }
    };
    if value.is_some() && line.expires_at != 0 && line.expires_at <= now {
        outcome.skipped += 1;
        return Ok(());
    }
    let failure = |e: anyhow::Error| format!("key-value domain '{}': {e}", store.domain().name);
    if let Err(e) = store.check_entry(&key, value.as_deref()) {
        outcome.fail(String::from_utf8_lossy(&key), failure(e));
        return Ok(());
    }
    let written = match &value {
        None => store.set_null_unthrottled(&key).await,
        Some(value) => {
            let expire_at = (line.expires_at != 0).then_some(line.expires_at);
            store.put_unthrottled(&key, value, expire_at).await
        }
    };
    written.map_err(|e| anyhow::anyhow!(failure(e)))?;
    outcome.imported += 1;
    Ok(())
}

/// Flushes the buffered per-domain document batch via `bulk_load` on the
/// domain's owner shard. An `Err` here is an engine-level failure and aborts
/// the restore job; per-document validation issues are already folded into
/// `BulkLoadResult` and do not propagate.
async fn flush_doc_batch(
    batch: &mut DocBatch,
    params: &RestoreParams<'_>,
    outcome: &mut RestoreOutcome,
) -> anyhow::Result<()> {
    if batch.items.is_empty() {
        batch.domain = None;
        return Ok(());
    }
    params.stop.check("apply").await?;
    let dom = batch.domain.take().expect("a non-empty batch always has its domain set");
    let items = std::mem::take(&mut batch.items);
    batch.bytes = 0;
    let result = json_of(params.control, &dom)?.bulk_load(&dom, items).await?;
    outcome.imported += result.imported;
    outcome.failed += result.failed;
    let room = MAX_REPORTED_ERRORS.saturating_sub(outcome.errors.len());
    outcome.errors.extend(result.errors.into_iter().take(room));
    Ok(())
}

async fn apply_auth_user(record: UserRecord, control: &ControlPlane, outcome: &mut RestoreOutcome) {
    let name = record.name.clone();
    if !valid_name(&name) {
        outcome.fail(name, INVALID_USER_NAME);
        return;
    }
    match control.change_auth(AuthChange::UpsertUser(record)).await {
        Ok(()) => outcome.imported += 1,
        Err(e) => outcome.fail(name, e.to_string()),
    }
}

async fn apply_auth_perm(perm: DomainPermission, control: &ControlPlane, outcome: &mut RestoreOutcome) {
    let label = format!("{}:{}", perm.username, perm.domain);
    // The grant as POST …/permissions sets it, with its checks of user and
    // domain name; the domain need not exist. The archive cannot hold a user
    // with both a whole-domain grant and engine grants afterwards.
    if !control.user_exists(&perm.username).await {
        outcome.fail(label, USER_NOT_FOUND);
        return;
    }
    let (engine, domain) = split_permission_domain(&perm.domain);
    if let Err(e) = control.check_name(domain) {
        outcome.fail(label, bad_request(e));
        return;
    }
    let change =
        AuthChange::SetPermission { username: perm.username, domain: domain.to_string(), engine, access: perm.access };
    match control.change_auth(change).await {
        Ok(()) => outcome.imported += 1,
        Err(e) => outcome.fail(label, e.to_string()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::{AuthCache, PREFIX_PERM};
    use crate::backup::rel_tests::{restore_during, run_bounded, while_parked, ARCHIVE_CHANGED};
    use crate::backup::writer::{create_part, resolve_scope, run_backup, BackupParams};
    use crate::backup::{archive_line_limit, BackupManager, BackupScope, RestoreState, RESTORE_BATCH_BYTES};
    use crate::config::{BackupConfig, JsonStoreConfig, LuraConfig};
    use crate::control::testing;
    use crate::engines::json::{IndexFieldType, JsonDomainPurger};
    use crate::engines::lsm::domain::{DomainConfig, DomainPurger, DomainRegistry};
    use crate::engines::lsm::engine::{LsmEngineOptions, LsmStorageEngine};
    use crate::engines::lsm::reader::GetResult;
    use crate::engines::StorageEngine;
    use crate::metrics::{MetricsConfig, MetricsStore};
    use serde_json::json;
    use std::os::unix::fs::FileExt;
    use std::path::PathBuf;

    /// One server's engines in a temp dir: a key-value engine, a JSON engine
    /// when asked for, and a control plane over both as its one data shard.
    struct Instance {
        control: Arc<ControlPlane>,
        kv: Arc<DomainRegistry>,
        json: Option<Arc<JsonEngine>>,
        auth: Arc<AuthCache>,
        stop: JobStop,
        _dir: tempfile::TempDir,
    }

    async fn instance(with_json: bool) -> Instance {
        instance_with(DomainConfig::default(), with_json).await
    }

    async fn instance_with(config: DomainConfig, with_json: bool) -> Instance {
        let dir = tempfile::TempDir::new().unwrap();
        let kv_dir = dir.path().join("kv");
        let wal_path = kv_dir.join("wal.log");
        let fm = Arc::new(crate::storage::file_manager::FileManager::new(&kv_dir).await.unwrap());
        let mm = Arc::new(crate::storage::manifest::ManifestManager::new(&kv_dir));
        let wal = Arc::new(crate::core::wal::WriteAheadLog::new(&wal_path).await.unwrap());
        let vlog_path = kv_dir.join("vlog.log");
        let vlog = Arc::new(crate::storage::vlog::VLog::new(&vlog_path).await.unwrap());
        let engine = Arc::new(
            LsmStorageEngine::new(wal, wal_path, vlog, vlog_path, fm, mm, LsmEngineOptions::default()).await.unwrap(),
        );
        let metrics = MetricsStore::new(MetricsConfig::default());
        let kv = Arc::new(DomainRegistry::recover(engine, config, metrics).await.unwrap());
        let json = match with_json {
            true => {
                let at = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
                let config = JsonStoreConfig {
                    wal_path: at("json.wal"),
                    vlog_path: at("json.vlog"),
                    sstable_dir: at("json_sstables"),
                    ..JsonStoreConfig::default()
                };
                Some(JsonEngine::bootstrap(&config, MetricsStore::new(MetricsConfig::default())).await.unwrap())
            }
            false => None,
        };
        let bus = Arc::new(crate::core::events::GlobalEventBus::new(16, 16));
        let (control, auth) = testing::start(dir.path(), Arc::clone(&kv), json.clone(), None, bus).await;
        Instance { control, kv, json, auth, stop: JobStop::default(), _dir: dir }
    }

    impl Instance {
        async fn create(&self, name: &str) {
            self.control.create_domain(name, Default::default()).await.unwrap();
        }

        async fn store(&self, name: &str) -> DomainStore {
            self.kv.store(name).await.unwrap()
        }

        fn json(&self) -> &Arc<JsonEngine> {
            self.json.as_ref().unwrap()
        }

        /// Backs `scope` up into `out` as `id` and returns the archive's path.
        async fn backup(&self, out: &Path, id: &str, scope: BackupScope, include_auth: bool) -> PathBuf {
            self.backup_limited(out, id, scope, include_auth, default_limit()).await;
            out.join(format!("{id}.ndjson"))
        }

        /// [`Self::backup`] on a server that restores lines of up to
        /// `line_limit` bytes; its warning.
        async fn backup_limited(
            &self,
            out: &Path,
            id: &str,
            scope: BackupScope,
            include_auth: bool,
            line_limit: usize,
        ) -> Option<String> {
            let resolved = resolve_scope(&scope, &self.control).unwrap();
            let params = BackupParams {
                dir: out,
                id,
                part: create_part(out, id).unwrap(),
                scope: &scope,
                include_auth,
                schedule: None,
                resolved: &resolved,
                control: &self.control,
                stop: &self.stop,
                scan_batch_size: 500,
                scan_pause_ms: 0,
                line_limit,
            };
            run_backup(params).await.unwrap()
        }

        /// Restores the archive `id` in `out` into this instance, unthrottled.
        async fn restore(
            &self,
            out: &Path,
            id: &str,
            mode: RestoreMode,
            into_domain: Option<&str>,
            include_auth: bool,
        ) -> anyhow::Result<RestoreOutcome> {
            self.restore_throttled(out, id, mode, into_domain, include_auth, (500, 0)).await
        }

        /// [`Self::restore`] with a pause of `throttle.1` ms after every
        /// `throttle.0` entries.
        async fn restore_throttled(
            &self,
            out: &Path,
            id: &str,
            mode: RestoreMode,
            into_domain: Option<&str>,
            include_auth: bool,
            (scan_batch_size, scan_pause_ms): (usize, u64),
        ) -> anyhow::Result<RestoreOutcome> {
            let params = self.params(out, id, mode);
            run_bounded(RestoreParams { into_domain, include_auth, scan_batch_size, scan_pause_ms, ..params }).await
        }

        fn params<'a>(&'a self, out: &'a Path, id: &'a str, mode: RestoreMode) -> RestoreParams<'a> {
            RestoreParams {
                dir: out,
                backup_id: id,
                mode,
                into_domain: None,
                include_auth: false,
                control: &self.control,
                stop: &self.stop,
                scan_batch_size: 500,
                scan_pause_ms: 0,
                line_limit: default_limit(),
                batch_bytes: RESTORE_BATCH_BYTES,
                journal: None,
                prepare_parked: None,
                step_parked: None,
                apply_parked: None,
                refill_parked: None,
            }
        }

        async fn kv(&self, domain: &str, key: &str) -> GetResult {
            self.store(domain).await.get(key.as_bytes()).await.unwrap()
        }

        /// Runs the purgers of this instance until the handle drops, so a
        /// deletion in `replace` mode finishes.
        fn purging(&self) -> compio::runtime::JoinHandle<()> {
            let kv_purger = DomainPurger::new(Arc::clone(self.kv.engine()), Arc::clone(&self.kv), 100);
            let json_purger = self.json.clone().map(|json| JsonDomainPurger::new(json, 100));
            compio::runtime::spawn(async move {
                loop {
                    let _ = kv_purger.purge_tick().await;
                    if let Some(purger) = &json_purger {
                        let _ = purger.purge_tick().await;
                    }
                    compio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        }
    }

    /// Rewrites `path` from `body` plus a matching checksum line, so an
    /// edited archive verifies again (a hand-crafted archive is exactly the
    /// case the scan's own checks have to survive).
    pub(crate) fn reseal(path: &Path, body: &[impl AsRef<[u8]>]) {
        let mut content = unsealed(body);
        let checksum =
            json!({"t": "checksum", "sha256": hex::encode(Sha256::digest(&content)), "lines": body.len() as u64});
        content.extend_from_slice(format!("{checksum}\n").as_bytes());
        std::fs::write(path, content).unwrap();
    }

    /// The bytes of an archive of `body` without a checksum line.
    fn unsealed(body: &[impl AsRef<[u8]>]) -> Vec<u8> {
        body.iter().flat_map(|line| [line.as_ref(), b"\n"].concat()).collect()
    }

    /// The lines of the archive at `path` before its checksum line.
    pub(crate) fn body_of(path: &Path) -> Vec<String> {
        let content = std::fs::read_to_string(path).unwrap();
        content.lines().take_while(|line| !line.contains("\"t\":\"checksum\"")).map(String::from).collect()
    }

    fn default_limit() -> usize {
        archive_line_limit(&LuraConfig::default())
    }

    /// The error text for line `number` of `len` bytes over `limit`.
    pub(crate) fn too_long_text(number: usize, len: usize, limit: usize) -> String {
        format!(
            "line {number} of the backup archive takes {len} bytes, more than the {limit} bytes this server's key and \
             value size limits allow; restore the archive on a server whose limits allow it (lsm.max_key_length, \
             lsm.max_value_size, json.lsm.max_key_length, json.lsm.max_value_size, rel.lsm.max_key_length, \
             rel.max_row_size)"
        )
    }

    pub(crate) const MANIFEST_TOO_LONG: &str = "the manifest line of the backup archive exceeds 65536 bytes";

    /// A manifest line of `len` bytes, the `\n` it still lacks included: its
    /// `schedule` is filled up with `x`.
    pub(crate) fn manifest_of_length(id: &str, format_version: u32, len: usize) -> String {
        let manifest = |schedule: &str| {
            json!({
                "t": "manifest", "format_version": format_version, "id": id, "created_at": 1, "luradb_version": "test",
                "scope": "all", "include_auth": false, "kv_snapshot_ts": 0, "json_snapshot_ts": 0, "encoding": "hex",
                "schedule": schedule,
            })
            .to_string()
        };
        manifest(&"x".repeat(len - 1 - manifest("").len()))
    }

    /// A key-value line of `default` of `len` bytes, the `\n` it still lacks
    /// included.
    pub(crate) fn kv_line_of_length(len: usize) -> String {
        let line = |v: &str| json!({"t": "kv", "domain": "default", "k": "7a", "v": v, "expires_at": 0}).to_string();
        line(&"a".repeat(len - 1 - line("").len()))
    }

    /// Number and length of the one line in `body` that contains `part`.
    pub(crate) fn line_with(body: &[String], part: &str) -> (usize, usize) {
        let mut found = body.iter().enumerate().filter(|(_, line)| line.contains(part));
        let (i, line) = found.next().unwrap_or_else(|| panic!("no line contains {part}"));
        assert!(found.next().is_none(), "several lines contain {part}");
        (i + 1, line.len() + 1)
    }

    /// `longest_line` of the archive at `path`.
    pub(crate) fn longest_line_of(path: &Path) -> usize {
        let content = std::fs::read_to_string(path).unwrap();
        let checksum: ChecksumLine = serde_json::from_str(content.lines().last().unwrap()).unwrap();
        checksum.longest_line as usize
    }

    /// The error of a scan of the archive at `path`, if it fails.
    async fn scan_error(path: &Path, line_limit: usize) -> Option<String> {
        let archive = Archive::open(path).await.unwrap();
        verify_and_scan(&archive, line_limit, None).await.err().map(|e| e.to_string())
    }

    fn kv_line(domain: &str, key: &str, value: &str) -> String {
        json!({"t": "kv", "domain": domain, "k": hex::encode(key), "v": hex::encode(value), "expires_at": 0}).to_string()
    }

    fn present(value: &str) -> GetResult {
        GetResult::Present(value.as_bytes().to_vec())
    }

    /// The archive `bk_src` of domain `d` with the keys `a` = `1` and `b` = `2`.
    struct Archived {
        out: tempfile::TempDir,
        path: PathBuf,
        /// The lines before the checksum line: manifest, domain, `a`, `b`.
        body: Vec<String>,
    }

    async fn archived_d() -> Archived {
        let src = instance(false).await;
        src.create("d").await;
        src.store("d").await.put(b"a", b"1").await.unwrap();
        src.store("d").await.put(b"b", b"2").await.unwrap();
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_src", BackupScope::KvDomain("d".to_string()), false).await;
        let body = body_of(&path);
        assert_eq!(body.len(), 4);
        Archived { out, path, body }
    }

    impl Archived {
        fn params<'a>(&'a self, dst: &'a Instance, mode: RestoreMode) -> RestoreParams<'a> {
            dst.params(self.out.path(), "bk_src", mode)
        }

        /// The body with `line` between `a` and `b`.
        fn with_line_before_b(&self, line: &[u8]) -> Vec<Vec<u8>> {
            let mut body: Vec<Vec<u8>> = self.body.iter().map(|line| line.clone().into_bytes()).collect();
            body.insert(3, line.to_vec());
            body
        }
    }

    /// An instance with the key `old` in its domain `d`, purging until the
    /// handle drops.
    async fn target_with_old(with_json: bool) -> (Instance, compio::runtime::JoinHandle<()>) {
        let dst = instance(with_json).await;
        dst.create("d").await;
        dst.store("d").await.put(b"old", b"0").await.unwrap();
        let purging = dst.purging();
        (dst, purging)
    }

    fn assert_changed(result: anyhow::Result<RestoreOutcome>) {
        assert_eq!(result.unwrap_err().to_string(), ARCHIVE_CHANGED);
    }

    fn is_invalid_file(err: &anyhow::Error) -> bool {
        err.downcast_ref::<BackupError>().is_some_and(|e| matches!(e, BackupError::InvalidBackupFile(_)))
    }

    // 1. Roundtrip: kv:<domain> export -> restore into an empty instance ->
    //    identical content, including TTL and a set_null entry.
    #[test]
    fn test_roundtrip_kv_domain() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            let store = src.store("shop").await;
            store.put(b"order:1", b"hello").await.unwrap();
            store.put_with_ttl(b"session", b"tok", 3600).await.unwrap();
            store.set_null(b"nulled").await.unwrap();
            // Values carry no UTF-8 guarantee -- exercise a genuinely binary
            // value, including a NUL byte.
            let binary_value: &[u8] = &[0x00, 0x01, 0x02, 0xff, 0xfe, 0xfd];
            store.put(b"binary", binary_value).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_rt", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance(false).await;
            let outcome = dst.restore(out_dir.path(), "bk_rt", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!(outcome.imported, 4);
            assert_eq!(outcome.failed, 0);

            let restored = dst.store("shop").await;
            assert_eq!(restored.get(b"order:1").await.unwrap(), GetResult::Present(b"hello".to_vec()));
            assert_eq!(restored.get(b"nulled").await.unwrap(), GetResult::Null);
            assert_eq!(restored.get(b"binary").await.unwrap(), GetResult::Present(binary_value.to_vec()));
            let snapshot = dst.kv.engine().snapshot().await;
            let (result, expires_at) = restored.get_with_snapshot(b"session", snapshot.snapshot()).await.unwrap();
            assert_eq!(result, GetResult::Present(b"tok".to_vec()));
            assert!(expires_at > now_secs());
        })
    }

    #[test]
    fn prefix_collision_restore_fails_and_leaves_the_other_domain_untouched() {
        crate::core::engine_runtime::block_on(async {
            let [a, b] = testing::names_sharing_a_prefix();
            let src = instance(false).await;
            src.create(a).await;
            src.store(a).await.put(b"k", b"archived").await.unwrap();
            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_prefix", BackupScope::KvDomain(a.to_string()), false).await;

            let dst = instance(false).await;
            dst.create(b).await;
            dst.store(b).await.put(b"b", b"kept").await.unwrap();
            let refused =
                dst.restore(out_dir.path(), "bk_prefix", RestoreMode::FailIfExists, None, false).await.unwrap_err();
            assert_eq!(refused.to_string(), testing::collision_text(a, b));

            assert!(dst.control.directory().get(a).is_none());
            let store = dst.store(b).await;
            assert_eq!(store.get(b"b").await.unwrap(), GetResult::Present(b"kept".to_vec()));
            assert_eq!(store.get(b"k").await.unwrap(), GetResult::Absent);
        })
    }

    // 2. Roundtrip: json:<domain> export -> restore -> documents and index
    //    definitions survive, and search over the restored index works.
    #[test]
    fn test_roundtrip_json_domain_with_index() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("catalog").await;
            src.json().create_index("catalog", "city", IndexFieldType::String).await.unwrap();
            src.json().put_document("catalog", "d1", json!({"city": "Lyon"})).await.unwrap();
            src.json().put_document("catalog", "d2", json!({"city": "Porto"})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_json", BackupScope::JsonDomain("catalog".to_string()), false).await;

            let dst = instance(true).await;
            let outcome = dst.restore(out_dir.path(), "bk_json", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!(outcome.imported, 2);
            assert_eq!(outcome.failed, 0);

            assert_eq!(dst.json().get_indexes("catalog").unwrap().len(), 1);
            let query = crate::engines::json::SearchQuery {
                filters: std::collections::HashMap::from([(
                    "city".to_string(),
                    crate::engines::json::FilterCondition::Eq(json!("Lyon")),
                )]),
                ..Default::default()
            };
            let found = dst.json().search_documents("catalog", query).await.unwrap();
            assert_eq!(found.total, 1, "search over the restored index must find the restored document");
        })
    }

    // A restored index over a number field tells integers beyond 2^53 apart.
    #[test]
    fn exact_number_index_restore_writes_the_exact_form() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("catalog").await;
            src.json().create_index("catalog", "n", IndexFieldType::Number).await.unwrap();
            src.json().put_document("catalog", "d1", json!({"n": 9007199254740992u64})).await.unwrap();
            src.json().put_document("catalog", "d2", json!({"n": 9007199254740993u64})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_numbers", BackupScope::JsonDomain("catalog".to_string()), false).await;

            let dst = instance(true).await;
            let outcome =
                dst.restore(out_dir.path(), "bk_numbers", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!((outcome.imported, outcome.failed), (2, 0));

            let query = crate::engines::json::SearchQuery {
                filters: std::collections::HashMap::from([(
                    "n".to_string(),
                    crate::engines::json::FilterCondition::Eq(json!(9007199254740993u64)),
                )]),
                ..Default::default()
            };
            let found = dst.json().search_documents("catalog", query).await.unwrap();
            assert_eq!(found.total, 1);
            assert_eq!(found.documents[0].key, "d2");
        })
    }

    // 2b. Restore: an archive line for a legacy document that still carries
    //     a reserved top-level field (the kind of data a live write can no
    //     longer produce) counts as a per-line restore failure; the rest of
    //     the domain restores normally.
    #[test]
    fn test_restore_rejects_legacy_document_with_reserved_field() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("legacy").await;
            src.json().put_document("legacy", "ok", json!({"n": 1})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            let path =
                src.backup(out_dir.path(), "bk_legacy", BackupScope::JsonDomain("legacy".to_string()), false).await;

            // Inject a second "doc" line with a reserved top-level field
            // directly into the archive and reseal the checksum.
            let content = std::fs::read_to_string(&path).unwrap();
            let mut body: Vec<String> = content
                .lines()
                .take_while(|l| !l.contains("\"t\":\"checksum\""))
                .map(String::from)
                .collect();
            let bad_doc = json!({
                "t": "doc", "domain": "legacy", "key": "bad", "version": 1,
                "content": {"_key": "smuggled", "n": 2},
            });
            body.push(bad_doc.to_string());
            reseal(&path, &body);

            let dst = instance(true).await;
            let outcome =
                dst.restore(out_dir.path(), "bk_legacy", RestoreMode::FailIfExists, None, false).await.unwrap();

            assert_eq!(outcome.imported, 1, "the clean document still restores");
            assert_eq!(outcome.failed, 1, "the reserved-field document is a restore failure, not a crash");
            assert!(dst.json().get_document("legacy", "ok").await.unwrap().is_some());
            assert!(dst.json().get_document("legacy", "bad").await.unwrap().is_none());
        })
    }

    #[test]
    fn deep_nesting_restore_counts_a_deep_document_as_failed() {
        crate::core::engine_runtime::block_on(async {
            let nested_arrays = |n: usize| (1..n).fold(json!([]), |inner, _| json!([inner]));
            let src = instance(true).await;
            src.create("legacy").await;
            src.json().put_document("legacy", "ok", json!({"n": 1})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            let path =
                src.backup(out_dir.path(), "bk_deep", BackupScope::JsonDomain("legacy".to_string()), false).await;
            let mut body = body_of(&path);
            for (key, depth) in [("deep", 122), ("edge", 121)] {
                let line = json!({
                    "t": "doc", "domain": "legacy", "key": key, "version": 1, "content": nested_arrays(depth),
                });
                body.push(line.to_string());
            }
            reseal(&path, &body);

            let dst = instance(true).await;
            let outcome =
                dst.restore(out_dir.path(), "bk_deep", RestoreMode::FailIfExists, None, false).await.unwrap();

            assert_eq!((outcome.imported, outcome.failed), (2, 1), "{:?}", outcome.errors);
            let refused =
                "document is nested deeper than 121 levels of arrays and objects; store it with fewer nested levels";
            assert!(outcome.errors.contains(&("deep".to_string(), refused.to_string())), "{:?}", outcome.errors);
            assert!(dst.json().get_document("legacy", "deep").await.unwrap().is_none());
            let edge = dst.json().get_document("legacy", "edge").await.unwrap().unwrap();
            assert_eq!(edge.content, nested_arrays(121));
        })
    }

    // 3. Roundtrip: domain:<name> touches both engines.
    #[test]
    fn test_roundtrip_domain_scope_both_engines() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();
            src.json().put_document("shop", "d1", json!({"n": 1})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_dom", BackupScope::Domain("shop".to_string()), false).await;

            let dst = instance(true).await;
            let outcome = dst.restore(out_dir.path(), "bk_dom", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!(outcome.imported, 2, "one kv pair + one document");
            assert!(dst.kv.get_domain("shop").await.unwrap().is_some());
            assert!(dst.json().get_domain("shop").is_some());
        })
    }

    // 3b. Roundtrip: `all` scope backs up every domain (incl. the default one
    //     a start creates) of both engines in a single archive. Since
    //     `all`/`kv` always include "default", and a fresh instance always has
    //     one too, `replace` mode is used here.
    #[test]
    fn test_roundtrip_all_scope() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("shop").await;
            src.store("default").await.put(b"root-key", b"root-val").await.unwrap();
            src.store("shop").await.put(b"k", b"v").await.unwrap();
            src.create("catalog").await;
            src.json().put_document("default", "d0", json!({"n": 0})).await.unwrap();
            src.json().put_document("catalog", "d1", json!({"n": 1})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_all", BackupScope::All, false).await;

            let dst = instance(true).await;
            let _purging = dst.purging();
            let outcome = dst.restore(out_dir.path(), "bk_all", RestoreMode::Replace, None, false).await.unwrap();

            assert_eq!(outcome.imported, 4, "2 kv pairs + 2 documents");
            assert_eq!(dst.store("default").await.get(b"root-key").await.unwrap(), GetResult::Present(b"root-val".to_vec()));
            assert_eq!(dst.store("shop").await.get(b"k").await.unwrap(), GetResult::Present(b"v".to_vec()));
            assert!(dst.json().get_document("default", "d0").await.unwrap().is_some());
            assert!(dst.json().get_document("catalog", "d1").await.unwrap().is_some());
        })
    }

    // 4. Already-expired TTL entries are skipped on restore, not imported.
    #[test]
    fn test_expired_ttl_entry_is_skipped() {
        crate::core::engine_runtime::block_on(async {
            // The writer never exports an expired entry, so the archive is
            // written by hand with an expiry stamp long past.
            let out_dir = tempfile::TempDir::new().unwrap();
            let manifest = json!({
                "t": "manifest", "format_version": 2, "id": "bk_ttl", "created_at": 1_700_000_000u64,
                "luradb_version": "0.4.0", "scope": "kv:shop", "include_auth": false, "kv_snapshot_ts": 1,
                "json_snapshot_ts": 0, "encoding": "hex", "schedule": null, "shards": 1,
                "lsn_cut": {"kv": 1, "json": 0},
            });
            let domain = json!({"t": "kv-domain", "name": "shop", "created_at": 1_700_000_000u64});
            let entry = json!({
                "t": "kv", "domain": "shop", "k": hex::encode(b"soon-gone"), "v": hex::encode(b"v"),
                "expires_at": 1_700_000_001u64,
            });
            reseal(
                &out_dir.path().join("bk_ttl.ndjson"),
                &[manifest.to_string(), domain.to_string(), entry.to_string()],
            );

            let dst = instance(false).await;
            let outcome = dst.restore(out_dir.path(), "bk_ttl", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!(outcome.imported, 0);
            assert_eq!(outcome.skipped, 1);
            assert_eq!(dst.store("shop").await.get(b"soon-gone").await.unwrap(), GetResult::Absent);
        })
    }

    // 5. Checksum: a corrupted/truncated archive is rejected before any write.
    #[test]
    fn test_corrupted_checksum_rejected() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            let path = src.backup(out_dir.path(), "bk_bad", BackupScope::KvDomain("shop".to_string()), false).await;

            let mut content = std::fs::read_to_string(&path).unwrap();
            content = content.replace("\"k\":\"6b\"", "\"k\":\"6c\""); // flip the exported key's hex
            std::fs::write(&path, content).unwrap();

            let dst = instance(false).await;
            let err = dst.restore(out_dir.path(), "bk_bad", RestoreMode::FailIfExists, None, false).await.unwrap_err();
            assert!(is_invalid_file(&err));
            assert!(dst.kv.get_domain("shop").await.unwrap().is_none(), "target must stay untouched");
        })
    }

    // 5b. A truncated archive (no checksum line at all) is "incomplete" and refused.
    #[test]
    fn test_missing_checksum_line_rejected() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            let path = src.backup(out_dir.path(), "bk_trunc", BackupScope::KvDomain("shop".to_string()), false).await;
            let content = std::fs::read_to_string(&path).unwrap();
            let truncated: String = content.lines().take_while(|l| !l.contains("\"checksum\"")).collect::<Vec<_>>().join("\n");
            std::fs::write(&path, truncated + "\n").unwrap();

            let dst = instance(false).await;
            let err = dst.restore(out_dir.path(), "bk_trunc", RestoreMode::FailIfExists, None, false).await.unwrap_err();
            let incomplete = "invalid_backup_file: backup archive is incomplete (missing checksum line)";
            assert_eq!(err.to_string(), incomplete);
        })
    }

    // 6a. fail_if_exists aborts before the first write when a target domain
    //     already exists; the target is left completely unchanged.
    #[test]
    fn test_fail_if_exists_aborts_before_first_write() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k1", b"v1").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_exists", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance(false).await;
            dst.create("shop").await;
            dst.store("shop").await.put(b"pre-existing", b"untouched").await.unwrap();

            let err =
                dst.restore(out_dir.path(), "bk_exists", RestoreMode::FailIfExists, None, false).await.unwrap_err();
            assert!(err.downcast_ref::<BackupError>().is_some_and(|e| matches!(e, BackupError::DomainExists(_))));

            let store = dst.store("shop").await;
            assert_eq!(store.get(b"pre-existing").await.unwrap(), GetResult::Present(b"untouched".to_vec()));
            assert_eq!(store.get(b"k1").await.unwrap(), GetResult::Absent, "no data from the archive must land");
        })
    }

    // 6b. replace clears the target domain's part of the archive's engine,
    //     importing the archive's content only (old content is gone).
    #[test]
    fn test_replace_mode_wipes_target_first() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"new-key", b"new-val").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_replace", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance(false).await;
            dst.create("shop").await;
            dst.store("shop").await.put(b"old-key", b"old-val").await.unwrap();

            let _purging = dst.purging();
            let outcome = dst.restore(out_dir.path(), "bk_replace", RestoreMode::Replace, None, false).await.unwrap();
            assert_eq!(outcome.imported, 1);

            let store = dst.store("shop").await;
            assert_eq!(store.get(b"new-key").await.unwrap(), GetResult::Present(b"new-val".to_vec()));
            assert_eq!(store.get(b"old-key").await.unwrap(), GetResult::Absent, "replace must wipe the old content");
        })
    }

    // 6c. replace mode also wipes the JSON part of an existing target
    //     domain first (mirrors test 6b for the JSON engine's own purger).
    #[test]
    fn test_replace_mode_wipes_json_target_first() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("catalog").await;
            src.json().put_document("catalog", "new", json!({"n": 2})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_jreplace", BackupScope::JsonDomain("catalog".to_string()), false).await;

            let dst = instance(true).await;
            dst.create("catalog").await;
            dst.json().put_document("catalog", "old", json!({"n": 1})).await.unwrap();

            let _purging = dst.purging();
            let outcome = dst.restore(out_dir.path(), "bk_jreplace", RestoreMode::Replace, None, false).await.unwrap();
            assert_eq!(outcome.imported, 1);

            assert!(dst.json().get_document("catalog", "new").await.unwrap().is_some());
            assert!(dst.json().get_document("catalog", "old").await.unwrap().is_none(), "replace must wipe the old content");
        })
    }

    // 6d. replace also waits for a purge another engine still runs on the
    //     target domain: a key-value replace beside a JSON clear ends only
    //     once the JSON part is back.
    #[test]
    fn test_replace_mode_waits_for_the_purge_of_another_engine() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();
            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_kv", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance(true).await;
            let shop = dst.control.create_domain("shop", Default::default()).await.unwrap();
            dst.control.clear_engine(Engine::Json, "shop", shop.created_in, None).await.unwrap();
            let kv_purger = DomainPurger::new(Arc::clone(dst.kv.engine()), Arc::clone(&dst.kv), 100);
            let kv_purging = compio::runtime::spawn(async move {
                loop {
                    let _ = kv_purger.purge_tick().await;
                    compio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            let mut restore = std::pin::pin!(dst.restore(out_dir.path(), "bk_kv", RestoreMode::Replace, None, false));
            // Nothing purges the JSON part yet: the restore cannot end, whatever the bound.
            let early = compio::time::timeout(Duration::from_secs(2), restore.as_mut()).await;
            assert!(early.is_err(), "the restore ended while the JSON part was still being purged");

            drop(kv_purging);
            let _purging = dst.purging();
            assert_eq!(restore.await.unwrap().imported, 1);
            assert_eq!(dst.store("shop").await.get(b"k").await.unwrap(), GetResult::Present(b"v".to_vec()));
        })
    }

    // 7. into_domain remaps kv:<domain>/json:<domain>; domain:<name> remaps
    //    the name in both engines at once.
    #[test]
    fn test_into_domain_remap_single_engine() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_remap", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance(false).await;
            let outcome = dst
                .restore(out_dir.path(), "bk_remap", RestoreMode::FailIfExists, Some("shop-restored"), false)
                .await
                .unwrap();
            assert_eq!(outcome.imported, 1);
            assert!(dst.kv.get_domain("shop").await.unwrap().is_none());
            assert_eq!(dst.store("shop-restored").await.get(b"k").await.unwrap(), GetResult::Present(b"v".to_vec()));
        })
    }

    #[test]
    fn test_into_domain_remap_domain_scope_both_engines() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();
            src.json().put_document("shop", "d1", json!({"n": 1})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_remap2", BackupScope::Domain("shop".to_string()), false).await;

            let dst = instance(true).await;
            dst.restore(out_dir.path(), "bk_remap2", RestoreMode::FailIfExists, Some("shop2"), false).await.unwrap();

            assert!(dst.kv.get_domain("shop2").await.unwrap().is_some());
            assert!(dst.json().get_domain("shop2").is_some());
            assert!(dst.kv.get_domain("shop").await.unwrap().is_none());
            assert!(dst.json().get_domain("shop").is_none());
        })
    }

    // 7b. into_domain on a multi-domain archive -> RemapRequiresSingleDomain.
    #[test]
    fn test_into_domain_rejects_multi_domain_archive() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("a").await;
            src.create("b").await;
            src.store("a").await.put(b"k", b"v").await.unwrap();
            src.store("b").await.put(b"k", b"v").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_multi", BackupScope::Kv, false).await;

            let dst = instance(false).await;
            let err = dst
                .restore(out_dir.path(), "bk_multi", RestoreMode::FailIfExists, Some("only-one"), false)
                .await
                .unwrap_err();
            assert!(err.downcast_ref::<BackupError>().is_some_and(|e| matches!(e, BackupError::RemapRequiresSingleDomain)));
        })
    }

    // 8. include_auth=false (default) ignores auth lines even if present;
    //    true upserts them.
    #[test]
    fn test_include_auth_opt_in() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            let system = src.control.system_store();
            let record = UserRecord {
                name: "alice".to_string(),
                api_key_hash: "deadbeef".to_string(),
                role: crate::auth::UserRole::User,
                created_at: now_secs(),
            };
            system.put(b"__sys:auth:user:alice", &serde_json::to_vec(&record).unwrap()).await.unwrap();
            let perm = DomainPermission { username: "alice".to_string(), domain: "shop".to_string(), access: crate::auth::AccessLevel::Read };
            system
                .put(format!("{PREFIX_PERM}alice:shop").as_bytes(), &serde_json::to_vec(&perm).unwrap())
                .await
                .unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_auth", BackupScope::All, true).await;

            // A scope="all" archive always contains "default" (every start
            // creates it), so restoring into a fresh instance needs `replace`
            // -- `fail_if_exists` would legitimately reject it.
            async fn replace_restore(out_dir: &Path, include_auth: bool) -> (Instance, RestoreOutcome) {
                let dst = instance(false).await;
                let purging = dst.purging();
                let outcome = dst.restore(out_dir, "bk_auth", RestoreMode::Replace, None, include_auth).await.unwrap();
                drop(purging);
                (dst, outcome)
            }

            // Default (false): auth lines are ignored.
            let (dst, _) = replace_restore(out_dir.path(), false).await;
            assert!(dst.control.system_store().get(b"__sys:auth:user:alice").await.unwrap().is_none());

            // true: auth lines are upserted into the system store.
            let (dst, outcome) = replace_restore(out_dir.path(), true).await;
            assert!(outcome.imported >= 2, "kv default domain data + 2 auth records");
            let system = dst.control.system_store();
            let raw = system.get(b"__sys:auth:user:alice").await.unwrap().unwrap();
            let restored: UserRecord = serde_json::from_slice(&raw).unwrap();
            assert_eq!(restored.api_key_hash, "deadbeef");
            assert!(system.get(format!("{PREFIX_PERM}alice:shop").as_bytes()).await.unwrap().is_some());
            assert!(dst.kv.engine().get(b"__sys:auth:user:alice").await.unwrap().is_none(), "nothing lands in the KV engine");
        })
    }

    // 8a. An archive of format version 1, written before the system store
    //     existed — the auth lines are the same — restores its auth records
    //     into the system store.
    #[test]
    fn test_older_archive_restores_auth_into_the_system_store() {
        crate::core::engine_runtime::block_on(async {
            let out_dir = tempfile::TempDir::new().unwrap();
            let path = out_dir.path().join("bk_old.ndjson");
            let manifest = json!({
                "t": "manifest", "format_version": 1, "id": "bk_old", "created_at": 1_700_000_000u64,
                "luradb_version": "0.4.0", "scope": "kv", "include_auth": true, "kv_snapshot_ts": 1,
                "json_snapshot_ts": 0, "encoding": "hex", "schedule": null,
            });
            let user = json!({"t": "auth-user", "name": "mia", "api_key_hash": "f00d", "role": "User", "created_at": 1});
            let perm = json!({"t": "auth-perm", "username": "mia", "domain": "json:shop", "access": "Write"});
            reseal(&path, &[manifest.to_string(), user.to_string(), perm.to_string()]);

            let dst = instance(false).await;
            let outcome = dst.restore(out_dir.path(), "bk_old", RestoreMode::FailIfExists, None, true).await.unwrap();

            assert_eq!((outcome.imported, outcome.failed), (2, 0));
            let system = dst.control.system_store();
            assert!(system.get(b"__sys:auth:user:mia").await.unwrap().is_some());
            assert!(system.get(b"__sys:auth:perm:mia:json:shop").await.unwrap().is_some());
            assert!(dst.kv.engine().scan_keys(b"__sys:auth:").await.unwrap().is_empty());
            assert_eq!(dst.auth.get_user_by_name("mia").await.unwrap().api_key_hash, "f00d", "the cache knows the user");
            let json = Some(crate::control::Engine::Json);
            assert_eq!(dst.auth.effective("mia", "shop", json).await, Some(crate::auth::AccessLevel::Write));
            assert_eq!(dst.auth.effective("mia", "shop", Some(crate::control::Engine::Kv)).await, None);
        })
    }

    /// The permission keys of `dst`'s system store, without their prefix.
    async fn stored_permissions(dst: &Instance) -> Vec<String> {
        let keys = dst.control.system_store().scan_keys(PREFIX_PERM.as_bytes()).await.unwrap();
        keys.iter().map(|key| String::from_utf8_lossy(&key[PREFIX_PERM.len()..]).into_owned()).collect()
    }

    fn perm_line(domain: &str, access: &str) -> Value {
        json!({"t": "auth-perm", "username": "mia", "domain": domain, "access": access})
    }

    fn mia_line() -> Value {
        json!({"t": "auth-user", "name": "mia", "api_key_hash": "f00d", "role": "User", "created_at": 1})
    }

    // A version 2 archive, from before whole-domain grants, holds key-value
    // grants without a prefix: they come back as key-value grants only.
    #[test]
    fn a_v2_archive_grant_without_a_prefix_stays_a_key_value_grant() {
        crate::core::engine_runtime::block_on(async {
            let out_dir = tempfile::TempDir::new().unwrap();
            v2_archive(&out_dir.path().join("bk_v2.ndjson"), "kv", &[mia_line(), perm_line("shop", "Write")]);
            let dst = instance(false).await;
            let outcome = dst.restore(out_dir.path(), "bk_v2", RestoreMode::FailIfExists, None, true).await.unwrap();

            assert_eq!((outcome.imported, outcome.failed), (2, 0));
            assert_eq!(stored_permissions(&dst).await, ["mia:shop"]);
            let level = |engine| dst.auth.effective("mia", "shop", Some(engine));
            assert_eq!(level(Engine::Kv).await, Some(crate::auth::AccessLevel::Write));
            assert_eq!(level(Engine::Json).await, None);
            assert_eq!(level(Engine::Rel).await, None);
        })
    }

    // A grant on the whole domain goes into the archive under its own key
    // and comes back as one.
    #[test]
    fn a_domain_grant_goes_through_a_backup_and_back() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            let mia = serde_json::from_value(mia_line()).unwrap();
            src.control.change_auth(AuthChange::UpsertUser(mia)).await.unwrap();
            let grant = AuthChange::SetPermission {
                username: "mia".to_string(),
                domain: "shop".to_string(),
                engine: None,
                access: crate::auth::AccessLevel::Write,
            };
            src.control.change_auth(grant).await.unwrap();
            let out_dir = tempfile::TempDir::new().unwrap();
            let path = src.backup(out_dir.path(), "bk_domain_grant", BackupScope::All, true).await;
            assert!(std::fs::read_to_string(path).unwrap().contains(r#""domain":"domain:shop""#));

            let dst = instance(false).await;
            let purging = dst.purging();
            dst.restore(out_dir.path(), "bk_domain_grant", RestoreMode::Replace, None, true).await.unwrap();
            drop(purging);
            assert_eq!(stored_permissions(&dst).await, ["mia:domain:shop"]);
            assert_eq!(dst.auth.effective("mia", "shop", Some(Engine::Rel)).await, Some(crate::auth::AccessLevel::Write));
        })
    }

    // An archive with a grant on the whole domain and one on an engine of the
    // same user restores as the two requests would set them, in archive
    // order: never both kinds side by side.
    #[test]
    fn a_restore_leaves_a_user_either_a_domain_grant_or_engine_grants() {
        crate::core::engine_runtime::block_on(async {
            let cases = [
                ([perm_line("domain:shop", "Read"), perm_line("json:shop", "Write")], vec!["mia:json:shop", "mia:rel:shop", "mia:shop"]),
                ([perm_line("json:shop", "Write"), perm_line("domain:shop", "Read")], vec!["mia:domain:shop"]),
            ];
            for ([first, second], expected) in cases {
                let out_dir = tempfile::TempDir::new().unwrap();
                v2_archive(&out_dir.path().join("bk_v2.ndjson"), "kv", &[mia_line(), first, second]);
                let dst = instance(false).await;
                let outcome = dst.restore(out_dir.path(), "bk_v2", RestoreMode::FailIfExists, None, true).await.unwrap();
                assert_eq!((outcome.imported, outcome.failed), (3, 0));
                assert_eq!(stored_permissions(&dst).await, expected);
            }
        })
    }

    // 9. Cross-check: backing up with include_auth=false never even writes
    //    auth lines (writer-side gate), independent of the restore-side gate
    //    tested above.
    #[test]
    fn test_backup_include_auth_false_excludes_auth_lines() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            let record = UserRecord {
                name: "bob".to_string(),
                api_key_hash: "cafe".to_string(),
                role: crate::auth::UserRole::Admin,
                created_at: now_secs(),
            };
            src.control.system_store().put(b"__sys:auth:user:bob", &serde_json::to_vec(&record).unwrap()).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            let path = src.backup(out_dir.path(), "bk_noauth", BackupScope::All, false).await;
            let content = std::fs::read_to_string(path).unwrap();
            assert!(!content.contains("auth-user"));
        })
    }

    // 10. ID-adjacent path safety: a backup_id containing traversal
    //     characters never resolves outside `dir` (defense in depth; HTTP
    //     400 mapping is the API layer's job).
    #[test]
    fn test_run_restore_rejects_traversal_like_id_via_missing_file() {
        crate::core::engine_runtime::block_on(async {
            let dst = instance(false).await;
            let out_dir = tempfile::TempDir::new().unwrap();
            let err = dst.restore(out_dir.path(), "../../etc/passwd", RestoreMode::FailIfExists, None, false).await;
            assert!(err.is_err(), "no such archive under dir -- open() fails, nothing is read");
        })
    }

    // 11. Batch throttling: many kv entries with a small scan_batch_size and
    //     a real pause still import everything correctly.
    #[test]
    fn test_restore_respects_small_batch_size() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            let store = src.store("shop").await;
            for i in 0..5 {
                store.put(format!("k{i}").as_bytes(), b"v").await.unwrap();
            }

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_batch", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance(false).await;
            let outcome = dst
                .restore_throttled(out_dir.path(), "bk_batch", RestoreMode::FailIfExists, None, false, (2, 5))
                .await
                .unwrap();
            assert_eq!(outcome.imported, 5);
        })
    }

    // 12. Restore KV writes bypass the domain rate limiter (an admin
    //     maintenance operation): with a 1-write/s quota, all five entries
    //     still land instead of being dropped as per-entry failures.
    #[test]
    fn test_restore_bypasses_domain_rate_limiter() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            let store = src.store("shop").await;
            for i in 0..5 {
                store.put(format!("k{i}").as_bytes(), b"v").await.unwrap();
            }

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_rl", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance_with(DomainConfig { default_write_iops: 1, ..DomainConfig::default() }, false).await;
            let outcome = dst.restore(out_dir.path(), "bk_rl", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!(outcome.imported, 5, "a 1-write/s quota must not drop restore entries");
            assert_eq!(outcome.failed, 0);
        })
    }

    #[test]
    fn restore_checks_kv_value_over_the_limit_is_counted_as_failed_and_the_restore_goes_on() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            let store = src.store("shop").await;
            store.put(b"a", b"v").await.unwrap();
            store.put(b"m", &[b'm'; 1025]).await.unwrap();
            store.put(b"z", &[b'z'; 1024]).await.unwrap();
            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_limit", BackupScope::KvDomain("shop".to_string()), false).await;

            let limited = |max_value_size| instance_with(DomainConfig { max_value_size, ..DomainConfig::default() }, false);
            let dst = limited(1025).await;
            let outcome = dst.restore(out_dir.path(), "bk_limit", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!((outcome.imported, outcome.failed), (3, 0));
            assert_eq!(dst.store("shop").await.get(b"m").await.unwrap(), GetResult::Present(vec![b'm'; 1025]));

            let dst = limited(1024).await;
            let outcome = dst.restore(out_dir.path(), "bk_limit", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!((outcome.imported, outcome.failed), (2, 1));
            let refused = "key-value domain 'shop': 413 Payload Too Large: value of 1025 bytes exceeds \
                           lsm.max_value_size (1024 bytes)";
            assert_eq!(outcome.errors, [("m".to_string(), refused.to_string())]);
            let store = dst.store("shop").await;
            assert_eq!(store.get(b"m").await.unwrap(), GetResult::Absent);
            assert_eq!(store.get(b"z").await.unwrap(), GetResult::Present(vec![b'z'; 1024]));
        })
    }

    #[test]
    fn restore_checks_kv_refused_key_and_null_entry_name_the_domain() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            let store = src.store("shop").await;
            store.put(b"abcde", b"v").await.unwrap();
            store.set_null(b"abcdef").await.unwrap();
            store.put(b"abcdefg", b"v").await.unwrap();
            store.put(b"b", b"v").await.unwrap();
            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_keys", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance_with(DomainConfig { max_user_key_length: 5, ..DomainConfig::default() }, false).await;
            let outcome = dst.restore(out_dir.path(), "bk_keys", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!((outcome.imported, outcome.failed), (2, 2));
            let refused = |key: &str| {
                let reason = format!(
                    "key-value domain 'shop': 400 Bad Request: Key length {} exceeds maximum of 5 bytes",
                    key.len()
                );
                (key.to_string(), reason)
            };
            assert_eq!(outcome.errors, [refused("abcdef"), refused("abcdefg")]);
            let store = dst.store("shop").await;
            for key in ["abcde", "b"] {
                assert_eq!(store.get(key.as_bytes()).await.unwrap(), GetResult::Present(b"v".to_vec()), "{key}");
            }
            let scanned = store.scan_keys(b"").await.unwrap();
            assert_eq!(scanned, [b"abcde".to_vec(), b"b".to_vec()]);
        })
    }

    #[test]
    fn restore_checks_kv_refused_entry_into_another_domain_names_the_target() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"m", &[b'm'; 1025]).await.unwrap();
            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_into", BackupScope::KvDomain("shop".to_string()), false).await;

            let dst = instance_with(DomainConfig { max_value_size: 1024, ..DomainConfig::default() }, false).await;
            let outcome = dst
                .restore(out_dir.path(), "bk_into", RestoreMode::FailIfExists, Some("shop-restored"), false)
                .await
                .unwrap();
            assert_eq!((outcome.imported, outcome.failed), (0, 1));
            let refused = "key-value domain 'shop-restored': 413 Payload Too Large: value of 1025 bytes exceeds \
                           lsm.max_value_size (1024 bytes)";
            assert_eq!(outcome.errors, [("m".to_string(), refused.to_string())]);
        })
    }

    #[test]
    fn restore_checks_user_with_an_invalid_name_is_counted_as_failed() {
        crate::core::engine_runtime::block_on(async {
            let out_dir = tempfile::TempDir::new().unwrap();
            let user = |name: &str, hash: &str| {
                json!({"t": "auth-user", "name": name, "api_key_hash": hash, "role": "User", "created_at": 1})
            };
            let lines = [user("zoé", "a1"), user("a:b", "b2"), user("mia", "c3")];
            v2_archive(&out_dir.path().join("bk_v2.ndjson"), "kv", &lines);

            let dst = instance(false).await;
            let outcome = dst.restore(out_dir.path(), "bk_v2", RestoreMode::FailIfExists, None, true).await.unwrap();

            assert_eq!((outcome.imported, outcome.failed), (1, 2));
            let refused = |name: &str| (name.to_string(), "name must be 1-50 chars of [a-zA-Z0-9_-]".to_string());
            assert_eq!(outcome.errors, [refused("zoé"), refused("a:b")]);
            assert!(dst.auth.get_user_by_name("mia").await.is_some());
            assert!(dst.auth.get_user_by_name("zoé").await.is_none());
            assert!(dst.auth.get_user_by_name("a:b").await.is_none());
            assert_eq!(dst.control.system_store().scan_keys(b"__sys:auth:user:").await.unwrap().len(), 1);
        })
    }

    #[test]
    fn restore_checks_permission_of_an_unknown_user_or_on_an_invalid_domain_name_is_counted_as_failed() {
        crate::core::engine_runtime::block_on(async {
            let dst = instance(false).await;
            let ann = UserRecord {
                name: "ann".to_string(),
                api_key_hash: "a1".to_string(),
                role: crate::auth::UserRole::User,
                created_at: 1,
            };
            dst.control.change_auth(AuthChange::UpsertUser(ann)).await.unwrap();

            let perm = |user: &str, domain: &str, access: &str| {
                json!({"t": "auth-perm", "username": user, "domain": domain, "access": access})
            };
            let lines = [
                json!({"t": "auth-user", "name": "mia", "api_key_hash": "c3", "role": "User", "created_at": 1}),
                perm("mia", "domain:json:shop", "Read"),
                perm("mia", "a.b", "Read"),
                perm("mia", "json:shop", "Write"),
                perm("ghost", "shop", "Read"),
                perm("ghost", "a.b", "Read"),
                perm("ann", "shop", "Read"),
            ];
            let out_dir = tempfile::TempDir::new().unwrap();
            v2_archive(&out_dir.path().join("bk_v2.ndjson"), "kv", &lines);
            let outcome = dst.restore(out_dir.path(), "bk_v2", RestoreMode::FailIfExists, None, true).await.unwrap();

            assert_eq!((outcome.imported, outcome.failed), (3, 4));
            let invalid = |label: &str, name: &str| {
                let reason = format!(
                    "400 Bad Request: invalid domain name '{name}': allowed are [a-zA-Z0-9_-], 1 to 50 characters"
                );
                (label.to_string(), reason)
            };
            let unknown = |label: &str| (label.to_string(), "404 Not Found: user not found".to_string());
            assert_eq!(
                outcome.errors,
                [
                    invalid("mia:domain:json:shop", "json:shop"),
                    invalid("mia:a.b", "a.b"),
                    unknown("ghost:shop"),
                    unknown("ghost:a.b"),
                ]
            );
            assert_eq!(stored_permissions(&dst).await, ["ann:shop", "mia:json:shop"]);
        })
    }

    // 13. Lines appended after the checksum line are outside the verified
    //     range -> the whole archive is invalid, nothing is applied.
    #[test]
    fn test_data_after_checksum_line_rejected() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            let path = src.backup(out_dir.path(), "bk_trail", BackupScope::KvDomain("shop".to_string()), false).await;
            let mut content = std::fs::read_to_string(&path).unwrap();
            content.push_str("{\"t\":\"kv\",\"domain\":\"shop\",\"k\":\"6578747261\",\"v\":\"6578747261\",\"expires_at\":0}\n");
            std::fs::write(&path, content).unwrap();

            let dst = instance(false).await;
            let err = dst.restore(out_dir.path(), "bk_trail", RestoreMode::FailIfExists, None, false).await.unwrap_err();
            assert!(is_invalid_file(&err));
            assert!(dst.kv.get_domain("shop").await.unwrap().is_none(), "nothing must be applied");
        })
    }

    // 13b. Blank lines never occur in writer output; an injected one voids
    //      the byte-exact checksum guarantee and is rejected.
    #[test]
    fn test_blank_line_in_archive_rejected() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            let path = src.backup(out_dir.path(), "bk_blank", BackupScope::KvDomain("shop".to_string()), false).await;
            let content = std::fs::read_to_string(&path).unwrap();
            let mut file_lines: Vec<&str> = content.lines().collect();
            file_lines.insert(1, "");
            std::fs::write(&path, file_lines.join("\n") + "\n").unwrap();

            let dst = instance(false).await;
            let err = dst.restore(out_dir.path(), "bk_blank", RestoreMode::FailIfExists, None, false).await.unwrap_err();
            assert!(is_invalid_file(&err));
        })
    }

    // 14. An archive carrying JSON sections cannot be restored without the
    //     JSON engine -- hard error instead of silently dropping that data.
    #[test]
    fn test_restore_json_archive_without_engine_rejected() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("catalog").await;
            src.json().put_document("catalog", "d1", json!({"n": 1})).await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_nojson", BackupScope::JsonDomain("catalog".to_string()), false).await;

            let dst = instance(false).await;
            let err = dst.restore(out_dir.path(), "bk_nojson", RestoreMode::FailIfExists, None, false).await.unwrap_err();
            assert!(err.downcast_ref::<BackupError>().is_some_and(|e| matches!(e, BackupError::JsonEngineDisabled)));
        })
    }

    // 15. A data line naming a domain the archive never declares is refused:
    //     the apply pass takes its target from the data line, so such an
    //     archive would write straight into a live domain, past both the
    //     fail_if_exists and the replace handling.
    #[test]
    fn test_data_line_for_undeclared_domain_rejected() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("shop").await;
            src.store("shop").await.put(b"k", b"v").await.unwrap();

            let out_dir = tempfile::TempDir::new().unwrap();
            let path = src.backup(out_dir.path(), "bk_undecl", BackupScope::KvDomain("shop".to_string()), false).await;

            // Retarget the data line at an undeclared domain (the declaration
            // line carries `name`, not `domain`, so it stays "shop") and reseal.
            let content = std::fs::read_to_string(&path).unwrap();
            let body: Vec<String> = content
                .lines()
                .take_while(|l| !l.contains("\"t\":\"checksum\""))
                .map(|l| l.replace("\"domain\":\"shop\"", "\"domain\":\"live\""))
                .collect();
            reseal(&path, &body);

            let dst = instance(false).await;
            dst.create("live").await;
            dst.store("live").await.put(b"production", b"untouched").await.unwrap();

            let err = dst.restore(out_dir.path(), "bk_undecl", RestoreMode::FailIfExists, None, false).await.unwrap_err();
            assert!(is_invalid_file(&err));

            let store = dst.store("live").await;
            assert_eq!(store.get(b"production").await.unwrap(), GetResult::Present(b"untouched".to_vec()));
            assert_eq!(store.get(b"k").await.unwrap(), GetResult::Absent, "no archive data must land");
        })
    }

    // 16. The reported error list is capped (it is kept in RAM for the
    //     process lifetime and serialized by GET /restores/{id}), while
    //     `failed` keeps counting every record.
    #[test]
    fn test_error_list_is_capped_and_labels_shortened() {
        let mut outcome = RestoreOutcome::default();
        for i in 0..MAX_REPORTED_ERRORS + 50 {
            outcome.fail(format!("key{i}"), "boom");
        }
        assert_eq!(outcome.failed, MAX_REPORTED_ERRORS as u64 + 50);
        assert_eq!(outcome.errors.len(), MAX_REPORTED_ERRORS);

        // A 3-byte char forces the cut off the byte cap onto a char boundary.
        let mut outcome = RestoreOutcome::default();
        outcome.fail("€".repeat(1000), "boom");
        assert!(outcome.errors[0].0.len() <= MAX_ERROR_KEY_LEN);
        assert!(outcome.errors[0].0.chars().all(|c| c == '€'));
    }

    // 17. The replace-mode wait on the purger is bounded: a purge that never
    //     finishes fails the restore instead of parking it (and its job slot)
    //     for the process lifetime.
    #[test]
    fn test_purge_wait_is_bounded() {
        crate::core::engine_runtime::block_on(async {
            let err = wait_for_purge("shop", Duration::from_millis(120), &JobStop::default(), || false).await.unwrap_err();
            assert!(err.to_string().contains("still being purged"), "{err}");

            wait_for_purge("shop", Duration::from_millis(120), &JobStop::default(), || true).await.unwrap();
        })
    }

    /// An archive of format version 2, written by hand: its manifest, then
    /// `lines`.
    fn v2_archive(path: &Path, scope: &str, lines: &[Value]) {
        let manifest = json!({
            "t": "manifest", "format_version": 2, "id": "bk_v2", "created_at": 1_700_000_000u64,
            "luradb_version": "0.5.0", "scope": scope, "include_auth": false, "kv_snapshot_ts": 1,
            "json_snapshot_ts": 1, "encoding": "hex", "schedule": null, "shards": 1, "lsn_cut": {"kv": 1, "json": 1},
        });
        let body: Vec<String> = std::iter::once(&manifest).chain(lines).map(Value::to_string).collect();
        reseal(path, &body);
    }

    fn setting_of(dst: &Instance, name: &str) -> ConditionalWrites {
        dst.control.directory().get(name).expect("the domain exists").require_conditional_writes
    }

    // A version 3 archive carries require_conditional_writes of each engine
    // into the domain it creates.
    #[test]
    fn a_v3_archive_restores_the_conditional_writes_setting() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            let setting = ConditionalWrites { kv: true, json: false };
            src.control.create_domain("strict", setting).await.unwrap();
            let out_dir = tempfile::TempDir::new().unwrap();
            src.backup(out_dir.path(), "bk_rcw", BackupScope::Domain("strict".to_string()), false).await;

            let dst = instance(true).await;
            dst.restore(out_dir.path(), "bk_rcw", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!(setting_of(&dst, "strict"), setting);
            assert!(dst.kv.get_domain("strict").await.unwrap().unwrap().require_conditional_writes);
            assert!(!dst.json().get_domain("strict").unwrap().require_conditional_writes);
        })
    }

    // The domain lines of one name in a version 2 archive, one per engine,
    // become one domain, without conditional writes.
    #[test]
    fn a_v2_archive_with_domain_lines_per_engine_restores_one_domain() {
        crate::core::engine_runtime::block_on(async {
            let out_dir = tempfile::TempDir::new().unwrap();
            v2_archive(
                &out_dir.path().join("bk_v2.ndjson"),
                "domain:shop",
                &[
                    json!({"t": "kv-domain", "name": "shop", "created_at": 1}),
                    json!({"t": "kv", "domain": "shop", "k": hex::encode("clé"), "v": hex::encode(b"v"), "expires_at": 0}),
                    json!({"t": "json-domain", "name": "shop", "created_at": 1}),
                    json!({"t": "doc", "domain": "shop", "key": "d", "version": 1, "content": {"n": 1}}),
                ],
            );
            let dst = instance(true).await;
            let outcome = dst.restore(out_dir.path(), "bk_v2", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert_eq!((outcome.imported, outcome.failed), (2, 0));
            let names: Vec<_> = dst.control.directory().domains().map(|d| d.name.clone()).collect();
            assert_eq!(names, ["default", "shop"]);
            assert_eq!(setting_of(&dst, "shop"), ConditionalWrites::default());
            assert_eq!(dst.store("shop").await.get("clé".as_bytes()).await.unwrap(), GetResult::Present(b"v".to_vec()));
            assert!(dst.json().get_document("shop", "d").await.unwrap().is_some());
        })
    }

    // A domain line of an engine that is off is no reason to abort; its
    // data would be.
    #[test]
    fn a_domain_line_of_a_disabled_engine_does_not_abort_the_restore() {
        crate::core::engine_runtime::block_on(async {
            let out_dir = tempfile::TempDir::new().unwrap();
            let lines = [
                json!({"t": "kv-domain", "name": "shop", "created_at": 1}),
                json!({"t": "json-domain", "name": "shop", "created_at": 1}),
            ];
            v2_archive(&out_dir.path().join("bk_v2.ndjson"), "domain:shop", &lines);
            let dst = instance(false).await;
            dst.restore(out_dir.path(), "bk_v2", RestoreMode::FailIfExists, None, false).await.unwrap();
            assert!(dst.kv.get_domain("shop").await.unwrap().is_some());

            let doc = json!({"t": "doc", "domain": "shop", "key": "d", "version": 1, "content": {"n": 1}});
            v2_archive(&out_dir.path().join("bk_v2.ndjson"), "domain:shop", &[lines[0].clone(), lines[1].clone(), doc]);
            let err = dst.restore(out_dir.path(), "bk_v2", RestoreMode::Replace, None, false).await.unwrap_err();
            assert!(err.downcast_ref::<BackupError>().is_some_and(|e| matches!(e, BackupError::JsonEngineDisabled)));
        })
    }

    // Replacing from a version 2 archive keeps the replaced engine's
    // conditional-writes setting; a version 3 archive brings its own.
    #[test]
    fn a_replace_from_a_v2_archive_keeps_the_conditional_writes_setting() {
        crate::core::engine_runtime::block_on(async {
            let out_dir = tempfile::TempDir::new().unwrap();
            let kv_line = json!({"t": "kv", "domain": "strict", "k": hex::encode(b"k"), "v": hex::encode(b"v"), "expires_at": 0});
            v2_archive(
                &out_dir.path().join("bk_v2.ndjson"),
                "kv:strict",
                &[json!({"t": "kv-domain", "name": "strict", "created_at": 1}), kv_line],
            );
            let dst = instance(false).await;
            dst.control.create_domain("strict", ConditionalWrites { kv: true, json: true }).await.unwrap();
            let _purging = dst.purging();
            dst.restore(out_dir.path(), "bk_v2", RestoreMode::Replace, None, false).await.unwrap();
            assert_eq!(setting_of(&dst, "strict"), ConditionalWrites { kv: true, json: true });
            let store = dst.store("strict").await;
            assert!(store.domain().require_conditional_writes);
            assert_eq!(store.get(b"k").await.unwrap(), GetResult::Present(b"v".to_vec()));

            let src = instance(false).await;
            src.create("strict").await;
            src.backup(out_dir.path(), "bk_v3", BackupScope::KvDomain("strict".to_string()), false).await;
            dst.restore(out_dir.path(), "bk_v3", RestoreMode::Replace, None, false).await.unwrap();
            assert_eq!(setting_of(&dst, "strict"), ConditionalWrites { kv: false, json: true });
            assert!(!dst.store("strict").await.domain().require_conditional_writes);
        })
    }

    #[test]
    fn restore_abort_plan_names_what_the_restore_writes() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            for name in ["d", "y"] {
                src.create(name).await;
                src.store(name).await.put(b"k", b"v").await.unwrap();
            }
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_src", BackupScope::All, false).await;
            let scan = verify_and_scan(&Archive::open(&path).await.unwrap(), default_limit(), None).await.unwrap();

            let dst = instance(false).await;
            dst.create("d").await;
            let checks = check_targets(&scan, RestoreMode::Replace, &None, &dst.control, &dst.stop);
            // Upper bound against hanging only.
            let checked = compio::time::timeout(Duration::from_secs(10), checks).await;
            let to_empty = checked.expect("the checks wait for a purge").unwrap();
            assert_eq!(
                write_plan(&scan, &None, &to_empty),
                "domain 'd': empty kv; domain 'default': empty kv; domain 'y': create"
            );
        })
    }

    #[test]
    fn restore_abort_at_a_key_value_write_the_store_refuses() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let (dst, _purging) = target_with_old(false).await;
            let resources = dst.kv.engine().resources();
            let params = src.params(&dst, RestoreMode::Replace);
            let err = restore_during(params, || resources.block_for_test(false, false)).await.unwrap_err();
            let refused = resources.check_write().unwrap_err();
            assert_eq!(err.to_string(), format!("key-value domain 'd': {refused}"));
            let affected = &err.downcast_ref::<RestoreFailed>().unwrap().affected;
            assert_eq!(affected[..], ["domain 'd': engines kv were emptied and hold at most part of the archive"]);
            assert_eq!(dst.kv("d", "a").await, GetResult::Absent);
        })
    }

    #[test]
    fn restore_abort_at_an_index_the_store_refuses() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("d").await;
            src.json().create_index("d", "city", IndexFieldType::String).await.unwrap();
            let out = tempfile::TempDir::new().unwrap();
            src.backup(out.path(), "bk_src", BackupScope::JsonDomain("d".to_string()), false).await;
            let dst = instance(true).await;
            let resources = dst.json().engine().resources();
            let params = dst.params(out.path(), "bk_src", RestoreMode::FailIfExists);
            let err = restore_during(params, || resources.block_for_test(false, false)).await.unwrap_err();
            let refused = resources.check_write().unwrap_err().to_string();
            assert!(err.to_string().contains(&refused), "{err}");
            let affected = &err.downcast_ref::<RestoreFailed>().unwrap().affected;
            assert!(affected.len() == 1 && affected[0].starts_with("domain 'd': created by the restore"), "{affected:?}");
        })
    }

    #[test]
    fn restore_same_archive_applies_the_verified_file_after_a_rename() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let dst = instance(false).await;
            let outcome = restore_during(src.params(&dst, RestoreMode::FailIfExists), || {
                let other = src.out.path().join("other");
                reseal(&other, &[src.body[0].clone(), src.body[1].clone(), kv_line("d", "z", "9")]);
                std::fs::rename(&other, &src.path).unwrap();
            })
            .await
            .unwrap();
            assert_eq!((outcome.imported, outcome.failed), (2, 0));
            assert_eq!(dst.kv("d", "a").await, present("1"));
            assert_eq!(dst.kv("d", "b").await, present("2"));
            assert_eq!(dst.kv("d", "z").await, GetResult::Absent);
        })
    }

    #[test]
    fn restore_same_archive_applies_the_verified_file_after_a_delete() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let (dst, _purging) = target_with_old(false).await;
            let params = src.params(&dst, RestoreMode::Replace);
            let outcome = restore_during(params, || std::fs::remove_file(&src.path).unwrap()).await.unwrap();
            assert_eq!((outcome.imported, outcome.failed), (2, 0));
            assert_eq!(dst.kv("d", "a").await, present("1"));
            assert_eq!(dst.kv("d", "b").await, present("2"));
            assert_eq!(dst.kv("d", "old").await, GetResult::Absent);
        })
    }

    #[test]
    fn restore_same_archive_fails_on_a_file_cut_in_place() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let (dst, _purging) = target_with_old(false).await;
            let params = src.params(&dst, RestoreMode::Replace);
            assert_changed(restore_during(params, || std::fs::write(&src.path, unsealed(&src.body[..3])).unwrap()).await);
            assert_eq!(dst.kv("d", "old").await, GetResult::Absent);
            assert_eq!(dst.kv("d", "a").await, present("1"));
            assert_eq!(dst.kv("d", "b").await, GetResult::Absent);
        })
    }

    #[test]
    fn restore_same_archive_fails_before_writing_to_an_undeclared_domain() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let dst = instance(false).await;
            dst.create("live").await;
            dst.store("live").await.put(b"k", b"keep").await.unwrap();
            let mut body = src.body.clone();
            body.push(kv_line("live", "k", "evil"));
            let params = src.params(&dst, RestoreMode::FailIfExists);
            assert_changed(restore_during(params, || reseal(&src.path, &body)).await);
            assert_eq!(dst.kv("live", "k").await, present("keep"));
        })
    }

    #[test]
    fn restore_same_archive_fails_on_a_value_changed_in_place() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let (dst, _purging) = target_with_old(false).await;
            let mut body = src.body.clone();
            body[3] = kv_line("d", "b", "3");
            let params = src.params(&dst, RestoreMode::Replace);
            assert_changed(restore_during(params, || reseal(&src.path, &body)).await);
            assert_eq!(dst.kv("d", "old").await, GetResult::Absent);
            assert_eq!(dst.kv("d", "a").await, present("1"));
            assert_eq!(dst.kv("d", "b").await, present("3"));
        })
    }

    /// Puts `line` between `a` and `b` in place: the restore must stop there.
    async fn stops_at(line: &[u8]) {
        let src = archived_d().await;
        let (dst, _purging) = target_with_old(false).await;
        let body = src.with_line_before_b(line);
        let params = src.params(&dst, RestoreMode::Replace);
        assert_changed(restore_during(params, || reseal(&src.path, &body)).await);
        assert_eq!(dst.kv("d", "old").await, GetResult::Absent);
        assert_eq!(dst.kv("d", "a").await, present("1"));
        assert_eq!(dst.kv("d", "b").await, GetResult::Absent);
    }

    #[test]
    fn restore_same_archive_stops_at_a_line_that_is_no_json() {
        crate::core::engine_runtime::block_on(stops_at(b"not json"))
    }

    #[test]
    fn restore_same_archive_stops_at_a_blank_line() {
        crate::core::engine_runtime::block_on(stops_at(b""))
    }

    #[test]
    fn restore_same_archive_stops_at_a_line_that_is_no_utf8() {
        crate::core::engine_runtime::block_on(stops_at(&[0xFF, 0xFE]))
    }

    #[test]
    fn restore_same_archive_fails_before_writing_to_an_engine_the_archive_lacks() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("d").await;
            src.store("d").await.put(b"a", b"1").await.unwrap();
            src.store("d").await.put(b"b", b"2").await.unwrap();
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_src", BackupScope::KvDomain("d".to_string()), false).await;

            let dst = instance(true).await;
            dst.create("d").await;
            dst.store("d").await.put(b"old", b"0").await.unwrap();
            dst.json().put_document("d", "j", json!({"x": 1})).await.unwrap();
            let version = dst.json().get_document("d", "j").await.unwrap().unwrap().version;
            let _purging = dst.purging();
            let mut body = body_of(&path);
            body.push(json!({"t": "doc", "domain": "d", "key": "j2", "version": 1, "content": {"x": 2}}).to_string());
            let params = RestoreParams { scan_batch_size: 1, ..dst.params(out.path(), "bk_src", RestoreMode::Replace) };
            assert_changed(restore_during(params, || reseal(&path, &body)).await);
            let j = dst.json().get_document("d", "j").await.unwrap().unwrap();
            assert_eq!((j.content, j.version), (json!({"x": 1}), version));
            assert!(dst.json().get_document("d", "j2").await.unwrap().is_none());
        })
    }

    #[test]
    fn restore_same_archive_takes_no_users_after_a_change() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            let alice = json!({"name": "alice", "api_key_hash": "deadbeef", "role": "User", "created_at": 1});
            src.control.system_store().put(b"__sys:auth:user:alice", alice.to_string().as_bytes()).await.unwrap();
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_src", BackupScope::Kv, true).await;
            let mut body = body_of(&path);
            let line = body.last().unwrap();
            assert!(line.contains("auth-user") && line.contains("alice"), "{line}");
            body.push(line.replace("alice", "eve"));

            let dst = instance(false).await;
            let _purging = dst.purging();
            let params = RestoreParams { include_auth: true, ..dst.params(out.path(), "bk_src", RestoreMode::Replace) };
            assert_changed(restore_during(params, || reseal(&path, &body)).await);
            for key in ["__sys:auth:user:alice", "__sys:auth:user:eve"] {
                assert!(dst.control.system_store().get(key.as_bytes()).await.unwrap().is_none(), "{key}");
            }
        })
    }

    #[test]
    fn restore_same_archive_fails_on_a_change_during_the_second_pass() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(false).await;
            src.create("d").await;
            let store = src.store("d").await;
            for i in 0..100 {
                store.put(format!("k{i:03}").as_bytes(), &[b'v'; 100]).await.unwrap();
            }
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_src", BackupScope::KvDomain("d".to_string()), false).await;
            let content = std::fs::read_to_string(&path).unwrap();
            let line = content.find(&hex::encode("k099")).unwrap();
            let value = line + content[line..].find(&hex::encode([b'v'; 100])).unwrap();
            assert!(line > 2 * ARCHIVE_CHUNK);

            let (dst, _purging) = target_with_old(false).await;
            let hook = Arc::new(TestHook::default());
            let params = RestoreParams {
                refill_parked: Some(Arc::clone(&hook)),
                ..dst.params(out.path(), "bk_src", RestoreMode::Replace)
            };
            let change = || {
                let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                file.write_all_at(hex::encode([b'w'; 100]).as_bytes(), value as u64).unwrap();
            };
            assert_changed(while_parked(run_bounded(params), &hook, change).await);
            assert_eq!(dst.kv("d", "old").await, GetResult::Absent);
            assert_eq!(dst.kv("d", "k000").await, GetResult::Present(vec![b'v'; 100]));
        })
    }

    #[test]
    fn restore_same_archive_counts_a_kv_line_without_domain_as_before() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let mut body = src.body.clone();
            body.push(json!({"t": "kv", "k": "7a", "v": "39", "expires_at": 0}).to_string());
            reseal(&src.path, &body);
            let dst = instance(false).await;
            let outcome = run_bounded(src.params(&dst, RestoreMode::FailIfExists)).await.unwrap();
            assert_eq!((outcome.imported, outcome.failed), (2, 1));
            assert_eq!(outcome.errors.len(), 1);
            assert!(outcome.errors[0].1.starts_with("malformed kv line: missing field"), "{:?}", outcome.errors);
        })
    }

    #[test]
    fn restore_same_archive_counts_malformed_auth_lines_as_before() {
        crate::core::engine_runtime::block_on(async {
            let out = tempfile::TempDir::new().unwrap();
            let lines = [json!({"t": "auth-user"}), json!({"t": "auth-perm"}), mia_line()];
            v2_archive(&out.path().join("bk_v2.ndjson"), "kv", &lines);
            for (include_auth, expected) in [(true, (1, 2)), (false, (0, 0))] {
                let dst = instance(false).await;
                let params = dst.params(out.path(), "bk_v2", RestoreMode::FailIfExists);
                let outcome = run_bounded(RestoreParams { include_auth, ..params }).await.unwrap();
                assert_eq!((outcome.imported, outcome.failed), expected);
                for ((key, error), kind) in outcome.errors.iter().zip(["auth-user", "auth-perm"]) {
                    assert_eq!(key, kind);
                    assert!(error.starts_with(&format!("malformed {kind} line: missing field")), "{error}");
                }
            }
        })
    }

    #[test]
    fn restore_same_archive_job_reports_the_change_without_counts() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let dst = instance(false).await;
            let config = BackupConfig {
                enabled: true,
                dir: src.out.path().to_string_lossy().into_owned(),
                schedule: Vec::new(),
            };
            let mut manager = BackupManager::new(&config, Arc::clone(&dst.control), default_limit()).unwrap();
            let hook = Arc::new(TestHook::default());
            Arc::get_mut(&mut manager).unwrap().set_apply_parked(Arc::clone(&hook));
            let (id, job) = manager.start_restore("bk_src", RestoreMode::FailIfExists, None, false).await.unwrap();
            let job = compio::time::timeout(Duration::from_secs(10), job);
            let cut = || std::fs::write(&src.path, unsealed(&src.body[..3])).unwrap();
            while_parked(job, &hook, cut).await.expect("the job never ends").unwrap();

            let status = manager.get_restore_status(&id).unwrap();
            assert_eq!(status.state, RestoreState::Failed);
            assert_eq!((status.imported, status.skipped, status.failed), (0, 0, 0));
            let affected = "domain 'd': created by the restore and is being deleted, together with its permissions";
            let entry = |key: &str, text: &str| (key.to_string(), text.to_string());
            assert_eq!(
                status.errors,
                [
                    entry("_restore_", ARCHIVE_CHANGED),
                    entry("_affected_", affected),
                    entry("_next_", &next_steps("bk_src", None)),
                ]
            );
        })
    }

    #[test]
    fn restore_same_archive_keeps_the_open_batch_on_a_change() {
        crate::core::engine_runtime::block_on(async {
            let src = instance(true).await;
            src.create("d").await;
            for key in ["j1", "j2", "j3"] {
                src.json().put_document("d", key, json!({"x": 1})).await.unwrap();
            }
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_src", BackupScope::JsonDomain("d".to_string()), false).await;
            let mut body = body_of(&path);
            let j3 = body.last_mut().unwrap();
            assert!(j3.contains("\"j3\""), "{j3}");
            *j3 = j3.replace("{\"x\":1}", "{\"x\":2}");

            let (dst, _purging) = target_with_old(true).await;
            dst.json().put_document("d", "old", json!({"x": 0})).await.unwrap();
            let params = dst.params(out.path(), "bk_src", RestoreMode::Replace);
            assert_changed(restore_during(params, || reseal(&path, &body)).await);
            for key in ["old", "j1", "j2", "j3"] {
                assert!(dst.json().get_document("d", key).await.unwrap().is_none(), "{key}");
            }
        })
    }

    #[test]
    fn restore_same_archive_fails_on_a_line_beyond_the_verified_length() {
        crate::core::engine_runtime::block_on(async {
            let src = archived_d().await;
            let verified = std::fs::metadata(&src.path).unwrap().len() as usize;
            let big = kv_line("d", "big", &"x".repeat(verified));
            let changed = unsealed(&src.with_line_before_b(big.as_bytes()));
            let (dst, _purging) = target_with_old(false).await;
            let params = src.params(&dst, RestoreMode::Replace);
            assert_changed(restore_during(params, || std::fs::write(&src.path, changed).unwrap()).await);
            assert_eq!(dst.kv("d", "old").await, GetResult::Absent);
            assert_eq!(dst.kv("d", "a").await, present("1"));
            assert_eq!(dst.kv("d", "big").await, GetResult::Absent);
            assert_eq!(dst.kv("d", "b").await, GetResult::Absent);
        })
    }

    #[test]
    fn restore_same_archive_caps_lines_of_the_second_pass() {
        for (rest, cap) in [(10, 10), (101, 100), (100, 100), (u64::MAX, 100), (0, 0)] {
            assert_eq!(second_pass_cap(rest, 100), cap, "{rest}");
        }
    }

    // The lines read so far count: a line one byte longer than what is left of
    // the verified archive is refused, one that fills it is not.
    #[test]
    fn restore_same_archive_bounds_a_line_by_what_is_left_of_the_verified_length() {
        crate::core::engine_runtime::block_on(async {
            for (over, stored) in [(0, present("9")), (1, GetResult::Absent)] {
                let src = archived_d().await;
                let verified = std::fs::metadata(&src.path).unwrap().len() as usize;
                let left = verified - unsealed(&src.body[..3]).len();
                // The line and its `\n`, padded with blanks behind the object.
                let line = format!("{:<width$}", kv_line("d", "z", "9"), width = left + over - 1);
                let changed = unsealed(&src.with_line_before_b(line.as_bytes()));
                let (dst, _purging) = target_with_old(false).await;
                let params = src.params(&dst, RestoreMode::Replace);
                assert_changed(restore_during(params, || std::fs::write(&src.path, changed).unwrap()).await);
                assert_eq!(dst.kv("d", "z").await, stored, "{over} bytes over");
                assert_eq!(dst.kv("d", "b").await, GetResult::Absent);
            }
        })
    }

    /// An instance with the keys `entries` in its domain `d`.
    async fn with_d(entries: &[(&str, usize)]) -> Instance {
        let src = instance(false).await;
        src.create("d").await;
        for (key, len) in entries {
            src.store("d").await.put(key.as_bytes(), &vec![b'v'; *len]).await.unwrap();
        }
        src
    }

    fn scope_d() -> BackupScope {
        BackupScope::KvDomain("d".to_string())
    }

    const KEY_K: &str = r#""k":"6b""#;

    #[test]
    fn archive_line_backup_records_the_longest_line() {
        crate::core::engine_runtime::block_on(async {
            let src = with_d(&[("k", 2_000)]).await;
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_d", scope_d(), false).await;
            assert_eq!(longest_line_of(&path), line_with(&body_of(&path), KEY_K).1);

            src.create("e").await;
            let path = src.backup(out.path(), "bk_e", BackupScope::KvDomain("e".to_string()), false).await;
            let body = body_of(&path);
            let (_, domain_line) = line_with(&body, r#""t":"kv-domain""#);
            assert!(body.len() == 2 && body[0].len() + 1 > domain_line, "{body:?}");
            assert_eq!(longest_line_of(&path), domain_line);
        })
    }

    #[test]
    fn archive_line_backup_returns_the_warning_over_the_limit() {
        crate::core::engine_runtime::block_on(async {
            let src = with_d(&[("k", 2_000)]).await;
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_d", scope_d(), false).await;
            let (_, n) = line_with(&body_of(&path), KEY_K);

            assert_eq!(src.backup_limited(out.path(), "bk_n", scope_d(), false, n).await, None);
            let warning = format!(
                "[Backup] job 'bk_m': this backup holds a line of {n} bytes; restoring it needs size limits that allow \
                 it (lsm.max_key_length, lsm.max_value_size, json.lsm.max_key_length, json.lsm.max_value_size, \
                 rel.lsm.max_key_length, rel.max_row_size)"
            );
            assert_eq!(src.backup_limited(out.path(), "bk_m", scope_d(), false, n - 1).await, Some(warning));
            assert_eq!(scan_error(&out.path().join("bk_m.ndjson"), n).await, None);
        })
    }

    #[test]
    fn archive_line_read_scan_limits_data_lines() {
        crate::core::engine_runtime::block_on(async {
            let src = with_d(&[("k", 20_000)]).await;
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_d", scope_d(), false).await;
            let body = body_of(&path);
            let (i, n) = line_with(&body, KEY_K);
            assert!(body.iter().skip(1).enumerate().all(|(at, line)| at + 2 == i || line.len() + 1 < 1_000), "{body:?}");

            assert_eq!(scan_error(&path, n).await, None);
            for limit in [n - 1, 1_000] {
                let expected = format!("invalid_backup_file: {}", too_long_text(i, n, limit));
                assert_eq!(scan_error(&path, limit).await, Some(expected));
            }

            // The line it does not keep counts for the checkpoints as well.
            let stop = JobStop::default();
            let checks = ArchiveChecks { into_domain: None, rel: None, stop: &stop, scan_batch_size: 1 };
            let archive = Archive::open(&path).await.unwrap();
            assert!(verify_and_scan(&archive, 1_000, Some(&checks)).await.is_err());
            assert_eq!(stop.reached.lock()["scan"], body.len());
        })
    }

    #[test]
    fn archive_line_read_scan_limits_the_manifest_line() {
        crate::core::engine_runtime::block_on(async {
            let out = tempfile::TempDir::new().unwrap();
            let path = out.path().join("bk_m.ndjson");
            for (len, expected) in [(65_536, None), (65_537, Some(format!("invalid_backup_file: {MANIFEST_TOO_LONG}")))] {
                let manifest = manifest_of_length("bk_m", 3, len);
                assert_eq!(manifest.len() + 1, len);
                reseal(&path, &[manifest]);
                assert_eq!(scan_error(&path, 3_212_800).await, expected, "{len}");
            }
        })
    }

    #[test]
    fn archive_line_read_holds_at_most_the_limit() {
        crate::core::engine_runtime::block_on(async {
            const HELD: usize = 2 * (100 + ARCHIVE_CHUNK);
            let out = tempfile::TempDir::new().unwrap();
            let path = out.path().join("lines");
            let first = format!("{}\n", "x".repeat(100_000));
            std::fs::write(&path, format!("{first}y\n")).unwrap();
            let archive = Archive::open(&path).await.unwrap();

            let mut reader = ArchiveReader::new(&archive);
            let (mut buf, mut hasher) = (Vec::new(), Sha256::new());
            let line = read_scan_line(&mut reader, &mut buf, 100, &mut hasher).await.unwrap();
            assert_eq!(line, ScanLine::TooLong(100_001));
            assert!(buf.capacity() <= HELD, "{}", buf.capacity());
            assert_eq!(hasher.clone().finalize(), Sha256::digest(&first));
            let line = read_scan_line(&mut reader, &mut buf, 100, &mut hasher).await.unwrap();
            assert_eq!((line, buf.as_slice()), (ScanLine::Line(2), b"y\n".as_slice()));
            let line = read_scan_line(&mut reader, &mut buf, 100, &mut hasher).await.unwrap();
            assert_eq!(line, ScanLine::End);

            let mut buf = Vec::new();
            let refused = read_line_capped(&mut ArchiveReader::new(&archive), &mut buf, 100, manifest_too_long).await;
            assert_eq!(refused.unwrap_err().to_string(), format!("invalid_backup_file: {MANIFEST_TOO_LONG}"));
            assert!(buf.capacity() <= HELD, "{}", buf.capacity());
        })
    }

    #[test]
    fn archive_line_read_merged_lines_fail_the_checksum_first() {
        crate::core::engine_runtime::block_on(async {
            let src = with_d(&[("k", 20_000), ("k2", 1)]).await;
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_d", scope_d(), false).await;
            let content = std::fs::read_to_string(&path).unwrap();
            let mut body = body_of(&path);
            let (i, _) = line_with(&body, KEY_K);
            assert_eq!(line_with(&body, r#""k":"6b32""#).0, i + 1);
            let c = body.len();

            let k = body[i - 1].clone();
            std::fs::write(&path, content.replacen(&format!("{k}\n"), &k, 1)).unwrap();
            let mismatch =
                format!("invalid_backup_file: checksum line count mismatch: header says {c}, file has {}", c - 1);
            assert_eq!(scan_error(&path, 1_000).await, Some(mismatch));

            std::fs::write(&path, content.replacen(&k, &k.replacen("7676", "7677", 1), 1)).unwrap();
            assert_eq!(scan_error(&path, 1_000).await.as_deref(), Some("invalid_backup_file: checksum mismatch"));

            let k2 = body.remove(i);
            body[i - 1].push_str(&k2);
            reseal(&path, &body);
            let m = k.len() + k2.len() + 1;
            assert_eq!(
                scan_error(&path, 1_000).await,
                Some(format!("invalid_backup_file: {}", too_long_text(i, m, 1_000)))
            );
        })
    }

    #[test]
    fn archive_line_read_reports_trailing_data_before_the_first_longer_line() {
        crate::core::engine_runtime::block_on(async {
            let src = with_d(&[("k", 2_000), ("k2", 3_000)]).await;
            let out = tempfile::TempDir::new().unwrap();
            let path = src.backup(out.path(), "bk_d", scope_d(), false).await;
            let (i, n) = line_with(&body_of(&path), KEY_K);
            let first = format!("invalid_backup_file: {}", too_long_text(i, n, 1_000));
            assert_eq!(scan_error(&path, 1_000).await, Some(first));

            let content = std::fs::read_to_string(&path).unwrap();
            for len in [1, 1_000] {
                std::fs::write(&path, format!("{content}{}\n", "x".repeat(len))).unwrap();
                let error = scan_error(&path, 1_000).await;
                assert_eq!(error.as_deref(), Some("invalid_backup_file: data after the checksum line"), "{len}");
            }
        })
    }

    /// Restores `docs`, given as domain, key and length of the content, from a
    /// backup of `scope` over their domains with `batch_bytes` from the raw
    /// lines of the two `summed` keys plus `over`, the last document changed
    /// in place between the passes. The content's first letter by key, `None`
    /// where it is missing.
    async fn restored_docs(
        docs: &[(&str, &str, usize)],
        scope: BackupScope,
        summed: [&str; 2],
        over: usize,
    ) -> Vec<Option<char>> {
        let src = instance(true).await;
        let dst = instance(true).await;
        for (domain, key, len) in docs {
            for server in [&src, &dst] {
                if server.control.directory().get(domain).is_none() {
                    server.create(domain).await;
                }
            }
            src.json().put_document(domain, key, json!({"x": "a".repeat(*len)})).await.unwrap();
        }
        let out = tempfile::TempDir::new().unwrap();
        let path = src.backup(out.path(), "bk_src", scope, false).await;
        let mut body = body_of(&path);
        let key_part = |key: &str| format!(r#""key":"{key}""#);
        let batch_bytes = summed.iter().map(|key| line_with(&body, &key_part(key)).1).sum::<usize>() + over;
        let (_, last, len) = docs.last().unwrap();
        let (number, _) = line_with(&body, &key_part(last));
        body[number - 1] = body[number - 1].replace(&"a".repeat(*len), &"b".repeat(*len));

        let _purging = dst.purging();
        let params = RestoreParams { batch_bytes, ..dst.params(out.path(), "bk_src", RestoreMode::Replace) };
        assert_changed(restore_during(params, || reseal(&path, &body)).await);
        let mut restored = Vec::new();
        for (domain, key, _) in docs {
            let doc = dst.json().get_document(domain, key).await.unwrap();
            restored.push(doc.map(|doc| doc.content["x"].as_str().unwrap().chars().next().unwrap()));
        }
        restored
    }

    #[test]
    fn restore_batch_bytes_flushes_documents_at_the_limit() {
        crate::core::engine_runtime::block_on(async {
            let docs = [("d", "j1", 1_000), ("d", "j2", 1_000), ("d", "j3", 1_000)];
            for (over, j3) in [(0, None), (1, Some('b'))] {
                let scope = BackupScope::JsonDomain("d".to_string());
                let restored = restored_docs(&docs, scope, ["j1", "j2"], over).await;
                assert_eq!(restored, [Some('a'), Some('a'), j3], "{over} bytes over");
            }
        })
    }

    #[test]
    fn restore_batch_bytes_start_again_after_a_domain_change() {
        crate::core::engine_runtime::block_on(async {
            // `x` is longer than `y2`: counted on, it would fill the batch with `y1`.
            let docs = [("d1", "x", 1_010), ("d2", "y1", 1_000), ("d2", "y2", 1_000), ("d2", "y3", 1_000)];
            let restored = restored_docs(&docs, BackupScope::Json, ["y1", "y2"], 0).await;
            assert_eq!(restored, [Some('a'), Some('a'), Some('a'), None]);
        })
    }
}
