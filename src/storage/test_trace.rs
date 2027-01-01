//! The syncs, manifest saves, deletions and log truncations on the files
//! below a watched directory, in order: tests share the process.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[derive(Default)]
struct Trace {
    steps: Vec<String>,
    copies: Option<PathBuf>,
}

fn traces() -> &'static Mutex<HashMap<PathBuf, Trace>> {
    static TRACES: OnceLock<Mutex<HashMap<PathBuf, Trace>>> = OnceLock::new();
    TRACES.get_or_init(Default::default)
}

/// Starts an empty trace of the steps on files below `root`.
pub(crate) fn watch(root: &Path) {
    traces().lock().unwrap().insert(root.to_path_buf(), Trace::default());
}

/// [`watch`], and after step `n` copies everything below `root` to
/// `<copies>/<n>`: what a process that stops there leaves.
pub(crate) fn watch_with_copies(root: &Path, copies: &Path) {
    let trace = Trace { copies: Some(copies.to_path_buf()), ..Trace::default() };
    traces().lock().unwrap().insert(root.to_path_buf(), trace);
}

/// Appends `<step> <path relative to the root>` to the trace of every watched
/// root that holds `path`; the root itself shows as `.`.
pub(crate) fn record(path: &Path, step: &str) {
    for (root, trace) in traces().lock().unwrap().iter_mut() {
        if let Ok(relative) = path.strip_prefix(root) {
            let shown = if relative.as_os_str().is_empty() { Path::new(".") } else { relative };
            trace.steps.push(format!("{step} {}", shown.display()));
            if let Some(copies) = &trace.copies {
                let copy = copies.join(trace.steps.len().to_string());
                crate::engines::lsm::format_upgrade::tests::copy_tree(root, &copy);
            }
        }
    }
}

/// The steps recorded below `root` since [`watch`], in order.
pub(crate) fn steps(root: &Path) -> Vec<String> {
    traces().lock().unwrap().get(root).map(|trace| trace.steps.clone()).unwrap_or_default()
}
