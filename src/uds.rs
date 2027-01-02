//! Unix Domain Socket transport.
//!
//! Serves the same Axum router as the TCP listener. Local processes skip the
//! kernel TCP/IP stack entirely; peers whose UID is in `auth.trusted_uids`
//! are authenticated via kernel-verified peer credentials (no API key).

use crate::auth::middleware::TrustedPeer;
use crate::server::serve_connection;
use crate::server::timing::ServerTiming;
use axum::extract::connect_info::ConnectInfo;
use axum::http::Extensions;
use axum::Router;
use hyper_util::rt::TokioIo;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{unix::UCred, UnixListener, UnixStream};
use tokio::sync::watch;

/// Connection info attached to every UDS request (kernel-verified peer creds).
#[derive(Clone, Debug)]
pub struct UdsConnectInfo {
    pub peer_cred: Option<UCred>,
    pub peer_addr: Arc<tokio::net::unix::SocketAddr>,
}

/// Filesystem mode of every socket file.
const SOCKET_MODE: u32 = 0o660;

/// The way out of a start that keeps failing under systemd.
const RESET_FAILED: &str = "under systemd, run systemctl reset-failed luradb after three failed starts";

/// The socket file bound at the start. [`SocketFile::remove`] deletes only
/// this one and belongs before the listener closes: until then no other file
/// can get its inode.
#[derive(Debug)]
pub struct SocketFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl SocketFile {
    /// Best-effort removal on shutdown.
    pub fn remove(&self) {
        let path = self.path.display();
        let removed = match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino => {
                std::fs::remove_file(&self.path)
            }
            Ok(_) => {
                tracing::warn!("[uds] {path} is no longer the socket this server created; left in place");
                return;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(e) => Err(e),
        };
        if let Err(e) = removed {
            tracing::warn!("[uds] could not remove socket file {path}: {e}");
        }
    }
}

/// Validates the path, replaces a socket file only when connecting to it is refused,
/// binds the listener, and applies `SOCKET_MODE`. Errors name `setting`, the
/// config key of the path.
pub async fn prepare_uds_socket(path: &str, setting: &str) -> anyhow::Result<(UnixListener, SocketFile)> {
    let p = Path::new(path);
    anyhow::ensure!(p.is_absolute(), "{setting} must be absolute: {path}");
    let parent = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{setting} has no parent directory: {path}"))?;
    anyhow::ensure!(parent.is_dir(), "parent directory of {setting} does not exist: {}", parent.display());
    // Only ever remove a leftover socket — never a foreign file at a misconfigured path.
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        anyhow::ensure!(meta.file_type().is_socket(), "{setting} exists and is not a socket: {path}");
        ensure_unserved(path, setting).await?;
        std::fs::remove_file(p)?;
    }
    let listener = UnixListener::bind(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    let meta = std::fs::symlink_metadata(p)?;
    Ok((listener, SocketFile { path: p.to_path_buf(), dev: meta.dev(), ino: meta.ino() }))
}

/// Fails unless a connection to the socket is refused, as nobody listens on it then.
async fn ensure_unserved(path: &str, setting: &str) -> anyhow::Result<()> {
    let state = match UnixStream::connect(path).await {
        Ok(stream) => holder(stream.peer_cred().ok().and_then(|c| c.pid()).unwrap_or(0)),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => return Ok(()),
        Err(e) if e.kind() == ErrorKind::WouldBlock => "its connection queue is full".to_string(),
        Err(e) => anyhow::bail!(
            "cannot tell whether another process serves {path} ({setting}): {e}; check the owner and mode of {path} \
             and remove it only if no process uses it; {RESET_FAILED}"
        ),
    };
    anyhow::bail!(
        "{path} is in use by another process ({setting}): {state}; stop that process, or set {setting} to a path no \
         other process uses; {RESET_FAILED}"
    )
}

/// The process that called `listen` on a socket, by the number the kernel
/// gives for it in this PID namespace, 0 for none.
fn holder(pid: i32) -> String {
    if pid > 0 {
        format!("the socket was opened by process {pid} as seen from this process")
    } else {
        "the socket was opened by a process not visible from this process (another PID namespace)".to_string()
    }
}

/// Accept loop serving the router over UDS until `shutdown` flips, then
/// drains in-flight connections (5s cap) before returning — callers may
/// only shut the storage engines down after this future completes.
///
/// Trusted-UID detection happens here (not in the auth middleware): the
/// kernel-provided `UCred` is only available at accept time, and a request
/// extension cannot be forged by clients.
#[allow(clippy::disallowed_methods, reason = "runs on the frontend runtime")]
pub async fn serve_uds(
    listener: UnixListener,
    router: Router,
    trusted_uids: Arc<Vec<u32>>,
    auth_enabled: bool,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut connections = tokio::task::JoinSet::new();
    let connection_shutdown = shutdown.clone();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            // Reap finished tasks so the set does not grow with connection count.
            Some(_) = connections.join_next() => {}
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!("[uds] accept error: {e}");
                        // Backoff so fd exhaustion (EMFILE) cannot busy-loop.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let peer_cred = stream.peer_cred().ok();
                let trusted = auth_enabled
                    && peer_cred.is_some_and(|c| trusted_uids.contains(&c.uid()));
                let connect_info = UdsConnectInfo {
                    peer_cred,
                    peer_addr: Arc::new(peer_addr),
                };
                connections.spawn(serve_connection(
                    TokioIo::new(stream),
                    router.clone(),
                    move |ext: &mut Extensions| {
                        ext.insert(ConnectInfo(connect_info.clone()));
                        if trusted {
                            ext.insert(TrustedPeer);
                        }
                    },
                    ServerTiming::rest(auth_enabled),
                    connection_shutdown.clone(),
                    "uds",
                ));
            }
        }
    }
    let drain = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(5), drain).await.is_err() {
        tracing::warn!("[uds] connection drain timed out, aborting remaining tasks");
        connections.shutdown().await;
    }
    tracing::info!("[uds] listener stopped");
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "the listener runs on a tokio runtime, like the frontend")]
mod tests {
    use super::*;
    use crate::storage::test_log::LogLines;
    use axum::routing::get;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const REST: &str = "server.unix_socket_path";
    const SHM: &str = "shm.registration_socket_path";
    const HOLDER_ENV: &str = "LURADB_UDS_HOLDER_SOCK";

    /// A path in `dir`, as a config gives it.
    fn path_in(dir: &tempfile::TempDir, name: &str) -> String {
        dir.path().join(name).to_string_lossy().into_owned()
    }

    /// The inode of the socket `path`.
    fn socket_ino(path: &str) -> u64 {
        let meta = std::fs::symlink_metadata(path).unwrap();
        assert!(meta.file_type().is_socket(), "{path} is not a socket");
        meta.ino()
    }

    async fn refusal(path: &str, setting: &str) -> String {
        prepare_uds_socket(path, setting).await.expect_err("the socket must be refused").to_string()
    }

    /// Kills the child on drop, so a failing assertion cannot leak the process.
    struct HolderProcess(Child, #[allow(dead_code, reason = "its end would end the child")] ChildStdin);

    impl HolderProcess {
        /// This test binary again, listening on `path` once this returns.
        fn listening_on(path: &str) -> Self {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["uds::tests::socket_holder_child", "--exact", "--ignored", "--nocapture"])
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
        let _listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "listening").unwrap();
        stdout.flush().unwrap();
        std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
    }

    #[tokio::test]
    async fn uds_owner_a_socket_served_by_another_process_is_not_taken_over() {
        let dir = tempfile::TempDir::new().unwrap();
        let p = path_in(&dir, "s.sock");
        let child = HolderProcess::listening_on(&p);
        let ino = socket_ino(&p);
        assert_eq!(
            refusal(&p, REST).await,
            format!(
                "{p} is in use by another process (server.unix_socket_path): the socket was opened by process {} as \
                 seen from this process; stop that process, or set server.unix_socket_path to a path no other process \
                 uses; under systemd, run systemctl reset-failed luradb after three failed starts",
                child.0.id()
            )
        );
        assert_eq!(socket_ino(&p), ino);
    }

    #[tokio::test]
    async fn uds_owner_a_full_queue_counts_as_in_use() {
        let dir = tempfile::TempDir::new().unwrap();
        let p = path_in(&dir, "s.sock");
        let socket = tokio::net::UnixSocket::new_stream().unwrap();
        socket.bind(&p).unwrap();
        let _listener = socket.listen(0).unwrap();
        let _waiting = UnixStream::connect(&p).await.unwrap();
        let ino = socket_ino(&p);
        assert_eq!(
            refusal(&p, SHM).await,
            format!(
                "{p} is in use by another process (shm.registration_socket_path): its connection queue is full; stop \
                 that process, or set shm.registration_socket_path to a path no other process uses; under systemd, run \
                 systemctl reset-failed luradb after three failed starts"
            )
        );
        assert_eq!(socket_ino(&p), ino);
    }

    // Served or left over: without the right to connect, nobody can tell.
    #[tokio::test]
    async fn uds_owner_an_unclear_answer_stops_the_start() {
        if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
            return; // root passes every mode
        }
        let dir = tempfile::TempDir::new().unwrap();
        let p = path_in(&dir, "s.sock");
        let (listener, _file) = prepare_uds_socket(&p, REST).await.unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let ino = socket_ino(&p);
        let begin = format!("cannot tell whether another process serves {p} (server.unix_socket_path): ");
        let end = format!(
            "; check the owner and mode of {p} and remove it only if no process uses it; under systemd, run systemctl \
             reset-failed luradb after three failed starts"
        );
        let served = refusal(&p, REST).await;
        assert!(served.starts_with(&begin) && served.contains("os error 13") && served.ends_with(&end), "{served}");
        assert_eq!(socket_ino(&p), ino);

        drop(listener);
        let left_over = refusal(&p, REST).await;
        assert!(left_over.starts_with(&begin), "{left_over}");
        assert_eq!(socket_ino(&p), ino);
    }

    #[tokio::test]
    async fn uds_owner_stop_removes_only_the_socket_it_created() {
        let dir = tempfile::TempDir::new().unwrap();
        let (p, old) = (path_in(&dir, "s.sock"), path_in(&dir, "s.sock.old"));
        let (_listener, file) = prepare_uds_socket(&p, REST).await.unwrap();
        std::fs::rename(&p, &old).unwrap();
        std::fs::write(&p, "keep").unwrap();
        file.remove();
        assert_eq!(std::fs::read(&p).unwrap(), b"keep");
        assert!(Path::new(&old).exists());

        std::fs::remove_file(&p).unwrap();
        let _other = std::os::unix::net::UnixListener::bind(&p).unwrap();
        let ino = socket_ino(&p);
        file.remove();
        assert_eq!(socket_ino(&p), ino);

        std::fs::remove_file(&p).unwrap();
        std::fs::remove_file(&old).unwrap();
        file.remove();
        assert!(!Path::new(&p).exists());

        let (_listener, file) = prepare_uds_socket(&p, REST).await.unwrap();
        file.remove();
        assert!(!Path::new(&p).exists());
    }

    // The log names a path left behind; a missing file is no fault.
    #[tokio::test]
    async fn uds_owner_stop_logs_what_it_leaves() {
        let dir = tempfile::TempDir::new().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let p = sub.join("s.sock").to_string_lossy().into_owned();
        let (_listener, file) = prepare_uds_socket(&p, REST).await.unwrap();
        let log = LogLines::capture();
        std::fs::remove_file(&p).unwrap();
        file.remove();
        assert_eq!(log.with("[uds]"), Vec::<String>::new());

        std::fs::write(&p, "keep").unwrap();
        file.remove();
        let lines = log.with("[uds]");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("WARN") && lines[0].contains(&format!("[uds] {p} is no longer")), "{lines:?}");

        // A file in place of the directory: the path cannot be looked up.
        std::fs::remove_dir_all(&sub).unwrap();
        std::fs::write(&sub, "").unwrap();
        file.remove();
        let lines = log.with("could not remove");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("WARN") && lines[0].contains(&format!("socket file {p}: ")), "{lines:?}");
    }

    #[tokio::test]
    async fn uds_owner_messages_name_the_setting() {
        assert_eq!(
            refusal("relative.sock", SHM).await,
            "shm.registration_socket_path must be absolute: relative.sock"
        );
        let dir = tempfile::TempDir::new().unwrap();
        let regular = path_in(&dir, "regular");
        std::fs::write(&regular, "keep").unwrap();
        assert_eq!(
            refusal(&regular, SHM).await,
            format!("shm.registration_socket_path exists and is not a socket: {regular}")
        );
        assert_eq!(std::fs::read(&regular).unwrap(), b"keep");
    }

    #[test]
    fn uds_owner_holder_names_the_process_as_seen_from_here() {
        assert_eq!(holder(4711), "the socket was opened by process 4711 as seen from this process");
        assert_eq!(holder(1), "the socket was opened by process 1 as seen from this process");
        assert_eq!(
            holder(0),
            "the socket was opened by a process not visible from this process (another PID namespace)"
        );
    }

    // Stale socket file is replaced, mode is applied, requests round-trip,
    // shutdown stops the loop and the file gets removed.
    #[tokio::test]
    async fn test_uds_end_to_end() {
        let dir = tempfile::TempDir::new().unwrap();
        let sock = dir.path().join("test.sock");
        let path = sock.to_string_lossy().into_owned();
        // Bind+drop leaves a stale socket file behind, like a crashed previous run.
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        assert!(sock.exists());

        let (listener, file) = prepare_uds_socket(&path, REST).await.unwrap();
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);

        let router = Router::new().route("/ping", get(|| async { "pong" }));
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(serve_uds(listener, router, Arc::new(vec![]), false, rx));

        let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        stream
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf);
        assert!(response.contains("200 OK"), "{response}");
        assert!(response.contains("pong"), "{response}");

        tx.send(true).unwrap();
        handle.await.unwrap();
        file.remove();
        assert!(!sock.exists());
    }

    #[tokio::test]
    async fn test_prepare_rejects_relative_and_missing_parent() {
        assert!(prepare_uds_socket("relative.sock", REST).await.is_err());
        assert!(prepare_uds_socket("/nonexistent-dir-xyz/luradb.sock", REST).await.is_err());
        // A regular file at the path must be rejected, not deleted.
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("regular.txt");
        std::fs::write(&file, b"keep me").unwrap();
        assert!(prepare_uds_socket(&file.to_string_lossy(), REST).await.is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"keep me");
    }

    // serve_uds must not return before in-flight requests finished (drain on shutdown).
    #[tokio::test]
    async fn test_uds_shutdown_drains_inflight_connection() {
        let dir = tempfile::TempDir::new().unwrap();
        let sock = dir.path().join("drain.sock");
        let (listener, _file) = prepare_uds_socket(&sock.to_string_lossy(), REST).await.unwrap();

        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_in_handler = done.clone();
        let router = Router::new().route(
            "/slow",
            get(move || {
                let started_tx = started_tx.clone();
                let done = done_in_handler.clone();
                async move {
                    let _ = started_tx.send(());
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    done.store(true, std::sync::atomic::Ordering::SeqCst);
                    "done"
                }
            }),
        );
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(serve_uds(listener, router, Arc::new(vec![]), false, rx));

        let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
        stream
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        started_rx.recv().await.unwrap(); // request is now in-flight
        tx.send(true).unwrap();
        handle.await.unwrap();
        assert!(
            done.load(std::sync::atomic::Ordering::SeqCst),
            "serve_uds returned before the in-flight request completed"
        );
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf);
        assert!(response.contains("done"), "{response}");
    }
}
