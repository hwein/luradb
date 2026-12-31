use crate::config::{LogConfig, LogFormat, LogLevel, LogRotation};
use anyhow::Result;
use std::fmt::Write;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::sync::watch;
use tracing_appender::{
    non_blocking::WorkerGuard,
    rolling::{RollingFileAppender, Rotation},
};
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// The file logger's writer guard, held here so a stop from any thread can
/// write out what the logger still buffers ([`flush`]).
static FILE_LOG_GUARD: Mutex<Option<WorkerGuard>> = Mutex::new(None);

/// Writes out the lines the file logger still buffers; the last call before
/// the process ends, from any thread. Later lines go nowhere.
pub fn flush() {
    drop(FILE_LOG_GUARD.lock().unwrap_or_else(PoisonError::into_inner).take());
}

pub fn init_logging(cfg: &LogConfig) -> Result<()> {
    let filter = build_env_filter(cfg);

    if cfg.path.is_empty() {
        match cfg.format {
            LogFormat::Json => {
                tracing_subscriber::registry()
                    .with(filter)
                    .with(fmt::layer().json())
                    .init();
            }
            LogFormat::Text => {
                tracing_subscriber::registry()
                    .with(filter)
                    .with(fmt::layer())
                    .init();
            }
        }
        return Ok(());
    }

    let (non_blocking, guard) = tracing_appender::non_blocking(build_appender(cfg)?);

    match cfg.format {
        LogFormat::Json => {
            tracing_subscriber::registry()
                .with(filter)
                .with(fmt::layer().json().with_writer(non_blocking))
                .init();
        }
        LogFormat::Text => {
            tracing_subscriber::registry()
                .with(filter)
                .with(fmt::layer().with_writer(non_blocking))
                .init();
        }
    }

    *FILE_LOG_GUARD.lock().unwrap_or_else(PoisonError::into_inner) = Some(guard);
    Ok(())
}

fn build_appender(cfg: &LogConfig) -> Result<RollingFileAppender> {
    let rotation = match cfg.rotation {
        LogRotation::None => Rotation::NEVER,
        LogRotation::Daily => Rotation::DAILY,
        LogRotation::Hourly => Rotation::HOURLY,
    };
    RollingFileAppender::builder()
        .rotation(rotation)
        .filename_prefix("luradb.log")
        .build(&cfg.path)
        .map_err(|e| anyhow::anyhow!("invalid config: log.path ({}) cannot be used: {e}", cfg.path))
}

fn build_env_filter(cfg: &LogConfig) -> EnvFilter {
    EnvFilter::new(directive_string(cfg))
}

/// Returns the effective filter directive string.
/// RUST_LOG takes precedence over the config-based string.
pub(crate) fn directive_string(cfg: &LogConfig) -> String {
    std::env::var("RUST_LOG").unwrap_or_else(|_| build_filter_string(cfg))
}

/// Builds the filter directive string from config (ignores RUST_LOG).
pub(crate) fn build_filter_string(cfg: &LogConfig) -> String {
    let global = level_to_str(&cfg.level);
    let mut directives = format!("luradb={global}");
    let modules: [(&str, &Option<LogLevel>); 4] = [
        ("luradb::auth", &cfg.modules.auth),
        ("luradb::api", &cfg.modules.api),
        ("luradb::engines", &cfg.modules.engine),
        ("luradb::storage", &cfg.modules.storage),
    ];
    for (target, level_opt) in &modules {
        if let Some(lvl) = level_opt {
            write!(directives, ",{target}={}", level_to_str(lvl)).ok();
        }
    }
    directives
}

pub(crate) fn level_to_str(level: &LogLevel) -> &'static str {
    match level {
        LogLevel::Verbose => "debug",
        LogLevel::Info => "info",
        LogLevel::Prod => "warn",
    }
}

pub struct LogJanitor {
    log_path: PathBuf,
    retention_days: u64,
}

impl LogJanitor {
    pub fn new(log_path: impl Into<PathBuf>, retention_days: u64) -> Self {
        Self {
            log_path: log_path.into(),
            retention_days,
        }
    }

    /// Runs until the sender of `stop` drops; a cleanup in progress ends first.
    pub async fn run(self, mut stop: watch::Receiver<()>) {
        let check_interval = Duration::from_secs(60);
        let run_interval = Duration::from_secs(86_400);
        let mut elapsed = Duration::ZERO;

        loop {
            tokio::select! {
                _ = compio::time::sleep(check_interval) => {}
                _ = stop.changed() => return,
            }
            elapsed += check_interval;
            if elapsed >= run_interval {
                elapsed = Duration::ZERO;
                self.cleanup().await;
            }
        }
    }

    async fn cleanup(&self) {
        let cutoff = SystemTime::now()
            .checked_sub(Duration::from_secs(self.retention_days * 86_400))
            .unwrap_or(SystemTime::UNIX_EPOCH);

        let entries = match std::fs::read_dir(&self.log_path) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.map_while(Result::ok) {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if !name.starts_with("luradb.log") {
                continue;
            }
            let metadata = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let mtime = match metadata.modified() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if mtime < cutoff {
                let path = entry.path();
                let _ = crate::core::engine_runtime::spawn_io(async move { compio::fs::remove_file(path).await }).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LogConfig, LogLevel, LogModulesConfig};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_level_mapping() {
        assert_eq!(level_to_str(&LogLevel::Verbose), "debug");
        assert_eq!(level_to_str(&LogLevel::Info), "info");
        assert_eq!(level_to_str(&LogLevel::Prod), "warn");
    }

    #[test]
    fn test_envfilter_build() {
        std::env::remove_var("RUST_LOG");
        let cfg = LogConfig {
            level: LogLevel::Info,
            modules: LogModulesConfig {
                auth: Some(LogLevel::Verbose),
                ..Default::default()
            },
            ..Default::default()
        };
        let s = build_filter_string(&cfg);
        assert!(s.contains("luradb=info"), "Expected luradb=info in: {s}");
        assert!(s.contains("luradb::auth=debug"), "Expected luradb::auth=debug in: {s}");
    }

    #[test]
    fn test_rust_log_precedence() {
        std::env::remove_var("RUST_LOG");
        let cfg = LogConfig { level: LogLevel::Info, ..Default::default() };

        // Without RUST_LOG: directive_string returns config-based value
        assert!(directive_string(&cfg).starts_with("luradb=info"));

        // With RUST_LOG: directive_string returns the env var value
        std::env::set_var("RUST_LOG", "luradb=trace,tower_http=debug");
        assert_eq!(directive_string(&cfg), "luradb=trace,tower_http=debug");

        std::env::remove_var("RUST_LOG");
    }

    #[test]
    fn test_build_appender_rejects_a_path_below_a_regular_file() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("not_a_dir");
        fs::write(&file, b"x").unwrap();
        let path = file.join("logs");
        let cfg = LogConfig { path: path.to_string_lossy().into_owned(), ..Default::default() };

        let err = build_appender(&cfg).expect_err("an unusable log path must fail").to_string();
        assert!(err.starts_with(&format!("invalid config: log.path ({})", path.display())), "{err}");
    }

    #[test]
    fn test_build_appender_creates_the_log_directory() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("logs");
        let cfg = LogConfig { path: path.to_string_lossy().into_owned(), ..Default::default() };

        build_appender(&cfg).unwrap();
        assert!(path.is_dir());
    }

    fn set_mtime_days_ago(path: &std::path::Path, days: u64) {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let past = SystemTime::now()
            .checked_sub(Duration::from_secs(days * 86_400))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let secs = past
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let times = [
            libc::timeval { tv_sec: secs as libc::time_t, tv_usec: 0 },
            libc::timeval { tv_sec: secs as libc::time_t, tv_usec: 0 },
        ];
        unsafe { libc::utimes(c_path.as_ptr(), times.as_ptr()) };
    }

    #[test]
    fn test_janitor_cleanup_old_files() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempdir().unwrap();

            let old = dir.path().join("luradb.log.2025-01-01");
            fs::write(&old, b"old log").unwrap();
            set_mtime_days_ago(&old, 35);

            let recent = dir.path().join("luradb.log.2026-02-19");
            fs::write(&recent, b"recent log").unwrap();
            // mtime stays at "now" — within retention window

            let janitor = LogJanitor::new(dir.path(), 30);
            janitor.cleanup().await;

            assert!(!old.exists(), "Old file should have been deleted");
            assert!(recent.exists(), "Recent file should survive");
        })
    }

    #[test]
    fn shutdown_order_log_janitor_ends_when_stopped() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempdir().unwrap();
            let (stop, stopped) = watch::channel(());
            let running = compio::runtime::spawn(LogJanitor::new(dir.path(), 30).run(stopped));
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            assert!(!running.is_finished());

            drop(stop);
            // Upper bound against hanging only.
            compio::time::timeout(Duration::from_secs(5), running).await.expect("the janitor never ends").unwrap();
        })
    }

    #[test]
    fn test_janitor_guard_luradb_only() {
        crate::core::engine_runtime::block_on(async {
            let dir = tempdir().unwrap();

            let lura_log = dir.path().join("luradb.log.old");
            fs::write(&lura_log, b"log").unwrap();
            set_mtime_days_ago(&lura_log, 40);

            let other = dir.path().join("important.txt");
            fs::write(&other, b"keep me").unwrap();
            set_mtime_days_ago(&other, 40);

            let janitor = LogJanitor::new(dir.path(), 30);
            janitor.cleanup().await;

            assert!(!lura_log.exists(), "luradb.log.old should be deleted");
            assert!(other.exists(), "important.txt must not be touched");
        })
    }
}
