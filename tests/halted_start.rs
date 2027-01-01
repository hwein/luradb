//! The `luradb` program on a start it must refuse: the exit code, and the
//! reason on stderr and, once the logger runs, in the log.

mod common;

use luradb::core::storage_thread::WalTarget;
use luradb::core::wal::WriteAheadLog;
use luradb::engines::lsm::engine::LsmEngineOptions;
use luradb::engines::lsm::LsmStorageEngine;
use luradb::storage::file_manager::FileManager;
use luradb::storage::manifest::ManifestManager;
use luradb::storage::vlog::VLog;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A relational store at the default paths below `dir` with an unreadable
/// catalog entry.
fn damaged_store(dir: &Path) {
    luradb::core::engine_runtime::block_on(async {
        let (wal_path, vlog_path) = (dir.join("luradb_rel.wal"), dir.join("luradb_rel.vlog"));
        let sstables = dir.join("luradb_rel_sstables");
        let (_hub, handle) = common::start_hub(&[(WalTarget::Rel, &wal_path)]);
        let wal = Arc::new(WriteAheadLog::with_storage_handle(handle, WalTarget::Rel));
        let vlog = Arc::new(VLog::new(&vlog_path).await.unwrap());
        let files = Arc::new(FileManager::new(&sstables).await.unwrap());
        let manifest = Arc::new(ManifestManager::new(&sstables));
        let options = LsmEngineOptions::default();
        let rel = LsmStorageEngine::new(wal, wal_path, vlog, vlog_path, files, manifest, options).await.unwrap();
        rel.put(b"CAT:ffffffffffffffff:x", b"not valid json").await.unwrap();
        rel.shutdown().await;
    });
}

/// Starts `luradb` in `dir` with `config`; its exit code, stdout and stderr.
fn start(dir: &Path, config: &str) -> (Option<i32>, String, String) {
    std::fs::write(dir.join("luradb.toml"), config).unwrap();
    let mut server = Command::new(env!("CARGO_BIN_EXE_luradb"))
        .args(["--config", "luradb.toml"])
        .current_dir(dir)
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Upper bound against hanging only.
    let deadline = Instant::now() + Duration::from_secs(30);
    while server.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = server.kill();
    let output = server.wait_with_output().unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (output.status.code(), text(&output.stdout), text(&output.stderr))
}

#[test]
fn halted_start_exits_with_code_5_and_reports_the_entry() {
    let dir = tempfile::TempDir::new().unwrap();
    damaged_store(dir.path());
    let config = "[server]\nport = 0\n[json]\nenabled = false\n[rel]\nenabled = true\n[multicore]\nshards = 1\n";
    let (code, log, stderr) = start(dir.path(), config);

    assert_eq!(code, Some(5), "{log}{stderr}");
    let reason = "relational catalog entry 'x' of an unknown domain";
    let errors: Vec<&str> = log.lines().filter(|line| line.contains("ERROR")).collect();
    assert!(matches!(errors[..], [error] if error.contains("unusable data in ") && error.contains(reason)), "{log}");
    assert!(stderr.starts_with("Error: unusable data in "), "{stderr}");
    assert_eq!((log.matches(reason).count(), stderr.matches(reason).count()), (1, 1), "{log}{stderr}");
}

#[test]
fn halted_start_on_the_placeholder_key_exits_with_code_1_and_creates_no_data() {
    let dir = tempfile::TempDir::new().unwrap();
    let config = "[server]\nport = 0\n[multicore]\nshards = 1\n\
                  [[auth.admins]]\nname = \"root\"\napi_key = \"@GENERATED_ON_INSTALL@\"\n";
    let (code, log, stderr) = start(dir.path(), config);

    assert_eq!(code, Some(1), "{log}{stderr}");
    let reason = "Error: invalid config in luradb.toml: [[auth.admins]] api_key of \"root\" still holds the install \
                  placeholder";
    assert!(stderr.starts_with(reason), "{stderr}");
    assert_eq!(log, "");
    let files: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(files, ["luradb.toml"]);
}
