pub mod format;
pub mod legacy;
pub mod sstable;
pub mod vlog;
pub mod bloom;
pub mod file_manager;
pub mod manifest;
pub mod write_failures;
#[cfg(test)]
pub(crate) mod test_fault;
#[cfg(test)]
pub(crate) mod test_log;
#[cfg(test)]
pub(crate) mod test_trace;

use anyhow::Context;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Makes the renames and removals in `dir` durable; blocks the calling thread.
pub fn sync_dir(dir: &Path) -> anyhow::Result<()> {
    let dir = or_current(dir);
    let sync = || {
        #[cfg(test)]
        test_fault::check_sync(dir)?;
        std::fs::File::open(dir)?.sync_all()
    };
    sync().with_context(|| format!("sync {}", dir.display()))?;
    #[cfg(test)]
    test_trace::record(dir, "sync");
    Ok(())
}

/// `dir`, or the working directory for the parent of a bare file name.
pub(crate) fn or_current(dir: &Path) -> &Path {
    if dir.as_os_str().is_empty() { Path::new(".") } else { dir }
}

/// `dir` and the directories above it, up to the first this process cannot
/// both write, to hold the name of a directory it has just created, and
/// read, which a sync needs.
pub(crate) fn writable_chain(dir: &Path) -> Vec<&Path> {
    let above = dir.ancestors().skip(1).take_while(|dir| writable_and_readable(or_current(dir)));
    std::iter::once(dir).chain(above).collect()
}

fn writable_and_readable(dir: &Path) -> bool {
    let Ok(dir) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else { return false };
    // SAFETY: `dir` is a NUL-terminated string that outlives the call.
    let allowed = |mode| unsafe { libc::access(dir.as_ptr(), mode) == 0 };
    allowed(libc::W_OK) && allowed(libc::R_OK)
}

/// [`sync_dir`] for each of `dirs`, in order and each once, on the blocking
/// pool so the engine thread keeps serving.
pub async fn sync_dirs(dirs: &[&Path]) -> anyhow::Result<()> {
    match first_failed_sync(dirs).await? {
        Some((_, e)) => Err(e),
        None => Ok(()),
    }
}

/// [`sync_dirs`] for directories the server goes on using: a failed sync
/// stops it ([`fatal_sync_error`]).
pub async fn sync_dirs_or_stop(dirs: &[&Path]) -> anyhow::Result<()> {
    match first_failed_sync(dirs).await? {
        Some((dir, e)) => Err(fatal_sync_error(&dir, e.root_cause())),
        None => Ok(()),
    }
}

/// Syncs `dirs` as [`sync_dirs`] does, up to the first that fails.
async fn first_failed_sync(dirs: &[&Path]) -> anyhow::Result<Option<(PathBuf, anyhow::Error)>> {
    let mut unique: Vec<PathBuf> = Vec::with_capacity(dirs.len());
    for dir in dirs {
        if !unique.iter().any(|seen| seen == dir) {
            unique.push(dir.to_path_buf());
        }
    }
    let synced = tokio::task::spawn_blocking(move || {
        unique.into_iter().find_map(|dir| sync_dir(&dir).err().map(|e| (dir, e)))
    });
    Ok(synced.await?)
}

/// The exit code of a stop after a failed sync or lasting write failures.
pub const EXIT_SYNC_FAILED: u8 = 3;

/// The exit code of a start stopped by [`DamagedData`].
pub const EXIT_DAMAGED_DATA: u8 = 5;

/// Data is missing, unreadable or inconsistent: a start that needs it fails
/// the same way every time, a read of the running server ends with this
/// error.
#[derive(Debug, thiserror::Error)]
#[error("unusable data in {}: {what}; {remedy}", .path.display())]
pub struct DamagedData {
    pub path: PathBuf,
    pub what: String,
    pub remedy: String,
}

impl DamagedData {
    /// Damage of the manifest, value log or SSTable file `path`.
    pub(crate) fn store_file(path: &Path, what: impl Into<String>) -> Self {
        Self { path: path.to_path_buf(), what: what.into(), remedy: STORE_FILE_REMEDY.to_string() }
    }
}

/// The way out of a write-ahead log a newer version wrote.
pub const NEWER_DATA_REMEDY: &str = "start the LuraDB version that wrote this data or a later one; this version cannot \
    open it, but it can restore a backup archive whose format it reads into a new data directory (see \"Data the start \
    cannot use\" in packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of a data directory of a newer data format, `<v>` in place of
/// the version that set it.
pub const NEWER_DATA_FORMAT_REMEDY: &str = "start LuraDB <v> or a later version; this version cannot open it, but it can \
    restore a backup archive whose format it reads into a new data directory (see \"Data the start cannot use\" in \
    packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of an unreadable data format file.
pub const DATA_FORMAT_FILE_REMEDY: &str = "if this LuraDB version or an earlier one last ran on this data directory, \
    delete the file and start again, the start writes it anew; otherwise start the version that last ran on it (see \
    \"Data the start cannot use\" in packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of damage to a file of a store.
pub const STORE_FILE_REMEDY: &str = "put the file back if it was moved or lost in a copy; for a file under the \
    paths of [json] or [rel], [json] enabled = false or [rel] enabled = false starts the server without that engine; \
    otherwise restore backups into a server with a new data directory and keep backup.dir (see \"Data the start \
    cannot use\" in packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of damage to a write-ahead log.
pub const WAL_REMEDY: &str = "put the segment back if it was moved or lost in a copy; for a log under the paths of \
    [json] or [rel], [json] enabled = false or [rel] enabled = false starts the server without that engine; moving the \
    log directory aside, with a file <log directory>.migrating beside it if there is one, starts the server without \
    the writes in it that the data files do not hold yet, \
    which are then lost, changes to users, keys and permissions among them; otherwise restore backups into a \
    server with a new data directory and keep backup.dir (see \"Data the start cannot use\" in packaging/INSTALL.md \
    of the LuraDB source repository)";

/// [`WAL_REMEDY`] for a change of the shard count, which reads the logs of
/// disabled engines too.
pub const MIGRATION_WAL_REMEDY: &str = "the shard count is unchanged; put the segment back if it was moved or lost in \
    a copy, otherwise start the server without --migrate-shards and follow the way out its start names, with the engine \
    of that log switched on, as a start does not read the log of an engine that is off (see \"Data the start cannot \
    use\" in packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of a key of no domain in the data files while the shard count
/// changes.
pub const MIGRATION_KEY_REMEDY: &str = "the shard count is unchanged; for the new shard count, restore backups into a \
    server with a new data directory and that shard count (see \"Data the start cannot use\" in packaging/INSTALL.md of \
    the LuraDB source repository)";

/// The way out of an unreadable user or permission record.
pub const AUTH_RECORD_REMEDY: &str = "restore backups from before the damage into a server with a new data directory \
    and keep backup.dir, with include_auth to bring back users and grants, or without it and create them again by hand \
    (see \"Data the start cannot use\" in packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of an unreadable OAuth client or token record.
pub const OAUTH_RECORD_REMEDY: &str = "start with [mcp] oauth_enabled = false or [mcp] enabled = false to run without \
    OAuth sign-in; a token expires within 30 days and a client without a code within 24 hours, after which the start \
    no longer reads it; or restore backups into a server with a new data directory and keep backup.dir (see \"Data the \
    start cannot use\" in packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of an unreadable domain record of the system store or the
/// key-value engine.
pub const DOMAIN_RECORD_REMEDY: &str = "restore backups from before the damage into a server with a new data directory \
    and keep backup.dir (see \"Data the start cannot use\" in packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of an unreadable record of the JSON engine.
pub const JSON_ENGINE_REMEDY: &str = "start with [json] enabled = false to run without the JSON document engine, or \
    restore backups into a server with a new data directory and keep backup.dir (see \"Data the start cannot use\" in \
    packaging/INSTALL.md of the LuraDB source repository)";

/// The way out of an unreadable record of the relational engine.
pub const REL_ENGINE_REMEDY: &str = "start with [rel] enabled = false to run without the relational engine, or restore \
    backups into a server with a new data directory and keep backup.dir (see \"Data the start cannot use\" in \
    packaging/INSTALL.md of the LuraDB source repository)";

/// A stored record that does not parse, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnreadableRecord {
    pub key: Vec<u8>,
    pub error: String,
}

/// [`DamagedData`] over the record `key`, a `what`, of the store whose
/// SSTables lie in `path`.
pub fn unreadable_record(
    path: &Path,
    what: &str,
    key: &[u8],
    error: impl std::fmt::Display,
    remedy: &str,
) -> anyhow::Error {
    let what = format!("{what} '{}' cannot be read ({error})", key.escape_ascii());
    DamagedData { path: path.to_path_buf(), what, remedy: remedy.to_string() }.into()
}

/// The log line for an unreadable record the start writes anew from `source`.
pub fn rewritten_record(what: &str, key: &[u8], error: impl std::fmt::Display, source: &str) -> String {
    format!("{what} '{}' cannot be read ({error}); rewritten from {source}", key.escape_ascii())
}

/// Stops the server after a failed sync of a file or directory it would go
/// on using — a write-ahead log segment, a value log, a data directory, an
/// unsafe-end marker: the kernel may have dropped the pages it could not
/// write, and a second sync could then succeed without them. Writes the
/// failure to the server log and to stderr, flushes the log file and exits
/// with [`EXIT_SYNC_FAILED`]; the next start recovers from the write-ahead
/// log. In tests the stop is recorded and its error returned instead.
pub fn fatal_sync_error(path: &Path, error: &dyn std::fmt::Display) -> anyhow::Error {
    stop("sync", path, error)
}

/// Stops the server as [`fatal_sync_error`] does after writes of a data
/// file it goes on using failed for good
/// ([`write_failures::WriteFailures::stops_for`]): a restart heals a
/// passing fault of the device.
pub fn fatal_write_error(path: &Path, error: &dyn std::fmt::Display) -> anyhow::Error {
    stop("write", path, error)
}

fn stop(failed: &str, path: &Path, error: &dyn std::fmt::Display) -> anyhow::Error {
    let line = format!(
        "data {failed} failed on {}: {error}; stopping so the next start recovers from the write-ahead log",
        path.display()
    );
    tracing::error!("{line}");
    #[cfg(test)]
    {
        test_fault::record_stop(path);
        anyhow::anyhow!(line)
    }
    #[cfg(not(test))]
    {
        eprintln!("{line}");
        crate::logging::flush();
        std::process::exit(i32::from(EXIT_SYNC_FAILED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    // Write permission alone is not enough: a sync opens the directory to
    // read. Root may do both whatever the mode says.
    #[test]
    fn writable_chain_ends_below_a_directory_it_cannot_write_and_read() {
        // SAFETY: getuid takes no arguments and cannot fail.
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        let tmp = tempfile::TempDir::new().unwrap();
        let parent = tmp.path().join("a");
        let dir = parent.join("b");
        std::fs::create_dir_all(&dir).unwrap();
        let set_mode = |mode| std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).unwrap();
        let goes_on = [0o300, 0o500, 0o700].map(|mode| {
            set_mode(mode);
            let chain = writable_chain(&dir);
            set_mode(0o700);
            assert_eq!(chain[0], dir);
            chain.contains(&parent.as_path())
        });
        assert_eq!(goes_on, [false, false, true], "write only, read only, both");
    }

    // The chain goes up as long as the process can write and read; a missing
    // directory stands for one it cannot, for any user. A relative path ends
    // at the working directory.
    #[test]
    fn writable_chain_ends_below_the_first_directory_it_cannot_write() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("a").join("b");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(writable_chain(&dir)[..3], [dir.as_path(), dir.parent().unwrap(), tmp.path()]);
        let below_a_missing_one = tmp.path().join("missing").join("b");
        assert_eq!(writable_chain(&below_a_missing_one), [below_a_missing_one.as_path()]);
        assert_eq!(writable_chain(Path::new("shard_0")), [Path::new("shard_0"), Path::new("")]);
    }

    #[test]
    fn damaged_record_text_names_the_key_and_the_way_out() {
        let path = Path::new("/data/sys/sstables");
        let error = unreadable_record(path, "user record", "__sys:auth:user:zoé".as_bytes(), "bad value", "do y");
        assert_eq!(error.downcast_ref::<DamagedData>().expect("DamagedData").path, path);
        assert_eq!(
            error.to_string(),
            r"unusable data in /data/sys/sstables: user record '__sys:auth:user:zo\xc3\xa9' cannot be read (bad value); do y"
        );
    }

    #[test]
    fn damaged_record_text_of_a_rewrite() {
        let line = rewritten_record("user record", "__sys:auth:user:zoé".as_bytes(), "bad value", "[[auth.admins]]");
        assert_eq!(
            line,
            r"user record '__sys:auth:user:zo\xc3\xa9' cannot be read (bad value); rewritten from [[auth.admins]]"
        );
    }
}
