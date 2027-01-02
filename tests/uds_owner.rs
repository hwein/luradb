//! Two-process test of a socket path that another process serves.
//!
//! The child is a re-exec of this very test binary — `<bin>
//! socket_holder_child --exact --ignored`, addressed through an env var — that
//! listens on the path. The parent must refuse the path, name the child and
//! leave its socket alone.
//!
//! Keep this binary free of tests that open and close sockets or locks: until
//! it execs, a spawned child holds every descriptor of the process, so what
//! another test has just closed would still count as in use.

use luradb::uds::prepare_uds_socket;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixListener;
use std::process::{Child, ChildStdin, Command, Stdio};

const HOLDER_ENV: &str = "LURADB_UDS_HOLDER_SOCK";

#[tokio::test]
async fn uds_owner_a_socket_served_by_another_process_is_not_taken_over() {
    let dir = tempfile::TempDir::new().unwrap();
    let p = dir.path().join("s.sock").to_string_lossy().into_owned();
    let child = HolderProcess::listening_on(&p);
    let ino = socket_ino(&p);
    let refusal = prepare_uds_socket(&p, "server.unix_socket_path").await.expect_err("the socket must be refused");
    assert_eq!(
        refusal.to_string(),
        format!(
            "{p} is in use by another process (server.unix_socket_path): the socket was opened by process {} as seen \
             from this process; stop that process, or set server.unix_socket_path to a path no other process uses; \
             under systemd, run systemctl reset-failed luradb after three failed starts",
            child.0.id()
        )
    );
    assert_eq!(socket_ino(&p), ino);
}

/// The inode of the socket `path`.
fn socket_ino(path: &str) -> u64 {
    let meta = std::fs::symlink_metadata(path).unwrap();
    assert!(meta.file_type().is_socket(), "{path} is not a socket");
    meta.ino()
}

/// Kills the child on drop, so a failing assertion cannot leak the process.
struct HolderProcess(Child, #[allow(dead_code, reason = "its end would end the child")] ChildStdin);

impl HolderProcess {
    /// This test binary again, listening on `path` once this returns.
    fn listening_on(path: &str) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["socket_holder_child", "--exact", "--ignored", "--nocapture"])
            .env(HOLDER_ENV, path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let mut holder = Self(child, stdin);
        // libtest may have begun the line with the name of the test.
        let listening = BufReader::new(stdout).lines().any(|line| line.unwrap().ends_with("listening"));
        assert!(listening, "the child ended early: {:?}", holder.0.wait());
        holder
    }
}

impl Drop for HolderProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The child of [`HolderProcess`]; a no-op in a plain `cargo test -- --ignored`.
#[test]
#[ignore]
fn socket_holder_child() {
    let Ok(path) = std::env::var(HOLDER_ENV) else { return };
    let _listener = UnixListener::bind(path).unwrap();
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "listening").unwrap();
    stdout.flush().unwrap();
    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
}
