//! What a restore has changed, for its report after an abort, and its journal
//! for the report after a crash or a stop of the server:
//! `<restore_id>.restore` in the backup directory gets a line ahead of every
//! step that changes a domain. The next start only reports: a line does not
//! prove that its step ran, nor that the domain is still the one the restore
//! created.

use crate::control::Engine;
use crate::core::engine_runtime::{self, spawn_io};
use compio::fs::OpenOptions;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The first line of a journal.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Header {
    pub restore_id: String,
    pub backup_id: String,
    pub into_domain: Option<String>,
    pub started_at: u64,
}

/// A step of a restore that changes a domain; every later line of a journal.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Step {
    Create { create: String },
    Empty { empty: String, engine: Engine },
    Delete { delete: String },
}

/// The journal of a running restore; the first step creates its file.
pub(super) struct Journal<'a> {
    path: &'a Path,
    /// Taken by the first step.
    header: Option<Header>,
}

impl<'a> Journal<'a> {
    pub fn new(path: &'a Path, header: Header) -> Self {
        Self { path, header: Some(header) }
    }

    /// Writes `step`, durably. The first one creates the file and fails if
    /// there is one; later ones open it by its path, so a lost journal is an
    /// error.
    pub async fn record(&mut self, step: &Step) -> anyhow::Result<()> {
        let header = self.header.take();
        let mut options = OpenOptions::new();
        options.write(true);
        match header {
            Some(_) => options.create_new(true),
            None => options.custom_flags(libc::O_APPEND),
        };
        let mut lines = header.as_ref().map(serde_json::to_vec).transpose()?.unwrap_or_default();
        // The line break goes first: a line after one cut short stands on its own.
        lines.push(b'\n');
        serde_json::to_writer(&mut lines, step)?;
        let written = async {
            let file = Arc::new(engine_runtime::open(self.path.to_path_buf(), options).await?);
            engine_runtime::write_all_at(&file, lines, 0).await?;
            engine_runtime::sync(&file, false).await?;
            if header.is_some() {
                engine_runtime::sync(&open_dir_of(self.path).await?, false).await?;
            }
            Ok(())
        };
        written
            .await
            .map_err(|e: std::io::Error| anyhow::anyhow!("cannot write restore journal '{}': {e}", self.path.display()))
    }
}

/// Removes the journal at `path`, durably, if there is one.
pub(super) async fn remove(path: &Path) -> std::io::Result<()> {
    let file = path.to_path_buf();
    match spawn_io(async move { compio::fs::remove_file(file).await }).await {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        removed => removed?,
    }
    engine_runtime::sync(&open_dir_of(path).await?, false).await
}

async fn open_dir_of(path: &Path) -> std::io::Result<Arc<std::fs::File>> {
    let mut options = OpenOptions::new();
    options.read(true);
    Ok(Arc::new(engine_runtime::open(dir_of(path).to_path_buf(), options).await?))
}

fn dir_of(path: &Path) -> &Path {
    path.parent().expect("a journal lies in the backup directory")
}

/// The domains a restore has changed so far.
#[derive(Debug, Default)]
pub(super) struct Progress(BTreeMap<String, Change>);

#[derive(Debug)]
enum Change {
    /// With the [`crate::control::DomainEntry::created_in`] of the domain.
    Created(u64),
    /// The create failed and took down what it had created.
    CreateFailed,
    /// The engines whose clear began, each with whether it succeeded.
    Emptied(BTreeMap<Engine, bool>),
}

impl Progress {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn created(&mut self, domain: &str, created_in: u64) {
        self.0.insert(domain.to_string(), Change::Created(created_in));
    }

    pub fn create_failed(&mut self, domain: &str) {
        self.0.insert(domain.to_string(), Change::CreateFailed);
    }

    /// Notes the clear of `engine`: when it begins, and again once it is `done`.
    pub fn emptied(&mut self, domain: &str, engine: Engine, done: bool) {
        let change = self.0.entry(domain.to_string()).or_insert_with(|| Change::Emptied(BTreeMap::new()));
        if let Change::Emptied(engines) = change {
            engines.insert(engine, done);
        }
    }

    /// Takes `domain` out again: its first step was refused before any write.
    pub fn unchanged(&mut self, domain: &str) {
        self.0.remove(domain);
    }

    pub fn created_domains(&self) -> impl Iterator<Item = (&str, u64)> {
        self.0.iter().filter_map(|(domain, change)| match change {
            Change::Created(created_in) => Some((domain.as_str(), *created_in)),
            _ => None,
        })
    }
}

/// A restore that failed after its first write; reads as its cause.
#[derive(Debug, thiserror::Error)]
#[error("{cause}")]
pub(crate) struct RestoreFailed {
    pub cause: anyhow::Error,
    /// What became of each domain it changed.
    pub affected: Vec<String>,
    /// What to do now.
    pub next: String,
}

/// One entry per domain in `progress`; `deletions` holds the error of each
/// created domain that could not be deleted again.
pub(super) fn affected_entries(progress: &Progress, deletions: &BTreeMap<String, String>) -> Vec<String> {
    let entry = |(domain, change): (&String, &Change)| match change {
        Change::Created(_) => match deletions.get(domain) {
            None => format!("domain '{domain}': created by the restore and is being deleted, together with its permissions"),
            Some(e) => format!(
                "domain '{domain}': created by the restore and holds at most part of the archive; deleting it failed: {e}"
            ),
        },
        Change::CreateFailed => format!("domain '{domain}': creating it failed and its parts are being removed"),
        Change::Emptied(engines) if engines.values().all(|done| *done) => {
            format!("domain '{domain}': engines {} were emptied and hold at most part of the archive", list(engines.keys()))
        }
        Change::Emptied(engines) => may_be_emptied(domain, engines.keys()),
    };
    progress.0.iter().map(entry).collect()
}

fn may_be_emptied<'a>(domain: &str, engines: impl Iterator<Item = &'a Engine>) -> String {
    format!("domain '{domain}': engines {} may have been emptied and may hold only part of the archive", list(engines))
}

fn list<'a>(engines: impl Iterator<Item = &'a Engine>) -> String {
    engines.map(|engine| engine.as_str()).collect::<Vec<_>>().join(", ")
}

/// The way on after an abort.
pub(super) fn next_steps(backup_id: &str, into_domain: Option<&str>) -> String {
    let into = into_domain.map(|domain| format!(" and into_domain '{domain}'")).unwrap_or_default();
    format!(
        "fix the cause first; if the error lies in the archive itself, restoring it again fails the same way, so use \
         another backup. Then restore archive '{backup_id}' again with mode replace{into}. Until then, pause backup \
         schedules that cover these domains or keep a copy of the archive: a scheduled backup would save the emptied \
         state, and retention can delete this archive if it is a scheduled backup."
    )
}

/// What a restore does to each domain: the engines it empties, `None` for a
/// domain it creates.
pub(super) fn plan_text<'a>(domains: impl Iterator<Item = (&'a str, Option<BTreeSet<Engine>>)>) -> String {
    let step = |(domain, engines): (&str, Option<BTreeSet<Engine>>)| match engines {
        None => format!("domain '{domain}': create"),
        Some(engines) => format!("domain '{domain}': empty {}", list(engines.iter())),
    };
    domains.map(step).collect::<Vec<_>>().join("; ")
}

/// A restore whose journal a start found.
#[derive(Debug)]
pub(super) struct InterruptedRestore {
    path: PathBuf,
    pub header: Header,
    changes: BTreeMap<String, Interrupted>,
}

/// The last a journal says about a domain.
#[derive(Debug)]
enum Interrupted {
    Created,
    Emptied(BTreeSet<Engine>),
    Deleted,
}

impl InterruptedRestore {
    fn read(path: PathBuf) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(&path)?;
        let mut lines = content.lines();
        let header = serde_json::from_str(lines.next().unwrap_or_default())?;
        let mut changes = BTreeMap::new();
        // The step of a line cut short never ran.
        for step in lines.filter_map(|line| serde_json::from_str(line).ok()) {
            match step {
                Step::Create { create } => {
                    changes.insert(create, Interrupted::Created);
                }
                Step::Delete { delete } => {
                    changes.insert(delete, Interrupted::Deleted);
                }
                Step::Empty { empty, engine } => {
                    let change = changes.entry(empty).or_insert_with(|| Interrupted::Emptied(BTreeSet::new()));
                    if let Interrupted::Emptied(engines) = change {
                        engines.insert(engine);
                    }
                }
            }
        }
        Ok(Self { path, header, changes })
    }

    /// One entry per domain the restore may have changed.
    pub fn affected(&self) -> Vec<String> {
        let entry = |(domain, change): (&String, &Interrupted)| match change {
            Interrupted::Created => format!(
                "domain '{domain}': may have been created by the restore and may hold only part of the archive; it was \
                 not deleted"
            ),
            Interrupted::Emptied(engines) => may_be_emptied(domain, engines.iter()),
            Interrupted::Deleted => format!(
                "domain '{domain}': created by the restore; deleting it had begun, so it may be in deletion or gone"
            ),
        };
        self.changes.iter().map(entry).collect()
    }

    pub fn next(&self) -> String {
        next_steps(&self.header.backup_id, self.header.into_domain.as_deref())
    }

    /// The line for the server log.
    fn message(&self) -> String {
        let changes = self.changes.iter().map(|(domain, change)| match change {
            Interrupted::Emptied(engines) => (domain.as_str(), Some(engines.clone())),
            Interrupted::Created | Interrupted::Deleted => (domain.as_str(), None),
        });
        let affected = if self.changes.is_empty() { "none".to_string() } else { plan_text(changes) };
        format!(
            "[Restore] job '{}' (archive '{}') may have been interrupted by a server stop; affected: {affected}; {}",
            self.header.restore_id,
            self.header.backup_id,
            self.next()
        )
    }

    /// Removes its journal, durably.
    pub fn forget(&self) -> std::io::Result<()> {
        std::fs::remove_file(&self.path)?;
        std::fs::File::open(dir_of(&self.path))?.sync_all()
    }
}

/// The restores whose journals lie in `dir`, and a line for the server log
/// for each of them and for each journal that cannot be read.
pub(super) fn read_interrupted_restores(dir: &Path) -> (Vec<InterruptedRestore>, Vec<String>) {
    let (mut restores, mut messages) = (Vec::new(), Vec::new());
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return (restores, messages),
        Err(e) => {
            messages.push(format!("[Restore] cannot look for restore journals in '{}': {e}", dir.display()));
            return (restores, messages);
        }
    };
    let names = entries.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned());
    let mut names: Vec<String> = names.filter(|name| name.starts_with("rs_") && name.ends_with(".restore")).collect();
    names.sort();
    for name in names {
        match InterruptedRestore::read(dir.join(&name)) {
            Ok(restore) => {
                messages.push(restore.message());
                restores.push(restore);
            }
            Err(e) => messages.push(format!("[Restore] cannot read restore journal '{name}': {e}; it stays in place")),
        }
    }
    (restores, messages)
}

/// Logs and returns what [`read_interrupted_restores`] says about `dir`,
/// for a start without backups; every journal stays for a start with them.
pub fn log_interrupted_restores(dir: impl AsRef<Path>) -> Vec<String> {
    let (_, messages) = read_interrupted_restores(dir.as_ref());
    for message in &messages {
        tracing::warn!("{message}");
    }
    messages
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_abort_texts_name_failed_creates_and_into_domain() {
        let mut progress = Progress::default();
        for engine in [Engine::Rel, Engine::Kv] {
            progress.emptied("d", engine, false);
            progress.emptied("d", engine, true);
        }
        progress.emptied("e", Engine::Kv, true);
        progress.emptied("e", Engine::Json, false);
        progress.created("y", 7);
        progress.created("w", 3);
        progress.create_failed("x");
        let deletions = BTreeMap::from([("w".to_string(), "domain 'w' not found".to_string())]);
        assert_eq!(
            affected_entries(&progress, &deletions),
            [
                "domain 'd': engines kv, rel were emptied and hold at most part of the archive",
                "domain 'e': engines kv, json may have been emptied and may hold only part of the archive",
                "domain 'w': created by the restore and holds at most part of the archive; deleting it failed: domain \
                 'w' not found",
                "domain 'x': creating it failed and its parts are being removed",
                "domain 'y': created by the restore and is being deleted, together with its permissions",
            ]
        );
        assert_eq!(progress.created_domains().collect::<Vec<_>>(), [("w", 3), ("y", 7)]);

        let into = next_steps("bk_a", Some("t2"));
        assert!(into.contains("restore archive 'bk_a' again with mode replace and into_domain 't2'."), "{into}");
        assert_eq!(
            next_steps("bk_a", None),
            "fix the cause first; if the error lies in the archive itself, restoring it again fails the same way, so \
             use another backup. Then restore archive 'bk_a' again with mode replace. Until then, pause backup \
             schedules that cover these domains or keep a copy of the archive: a scheduled backup would save the \
             emptied state, and retention can delete this archive if it is a scheduled backup."
        );
    }

    #[test]
    fn restore_abort_removing_a_journal_fails_only_if_it_stays() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("rs_x.restore");
            remove(&path).await.unwrap();
            std::fs::write(&path, "").unwrap();
            remove(&path).await.unwrap();
            assert!(!path.exists());
            std::fs::create_dir(&path).unwrap();
            assert!(remove(&path).await.is_err());
        })
    }
}
