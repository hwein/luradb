//! The `luradb` program on data its start cannot use: exit code 5, and the
//! reason once in the log and once on stderr.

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

#[test]
fn halted_start_exits_with_code_5_and_reports_the_entry() {
    let dir = tempfile::TempDir::new().unwrap();
    damaged_store(dir.path());
    let config = "[server]\nport = 0\n[json]\nenabled = false\n[rel]\nenabled = true\n[multicore]\nshards = 1\n";
    std::fs::write(dir.path().join("luradb.toml"), config).unwrap();

    let mut server = Command::new(env!("CARGO_BIN_EXE_luradb"))
        .args(["--config", "luradb.toml"])
        .current_dir(dir.path())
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
    let (log, stderr) = (String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));

    assert_eq!(output.status.code(), Some(5), "{log}{stderr}");
    let reason = "relational catalog entry 'x' of an unknown domain";
    let errors: Vec<&str> = log.lines().filter(|line| line.contains("ERROR")).collect();
    assert!(matches!(errors[..], [error] if error.contains("unusable data in ") && error.contains(reason)), "{log}");
    assert!(stderr.starts_with("Error: unusable data in "), "{stderr}");
    assert_eq!((log.matches(reason).count(), stderr.matches(reason).count()), (1, 1), "{log}{stderr}");
}
