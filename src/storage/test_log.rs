//! The server log lines of one thread, for the tests that expect one.

use std::io;
use std::sync::{Arc, Mutex, Once};

/// Collects the lines its thread logs until it drops.
pub(crate) struct LogLines {
    written: Writer,
    _guard: tracing::subscriber::DefaultGuard,
}

#[derive(Clone, Default)]
struct Writer(Arc<Mutex<Vec<u8>>>);

impl io::Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LogLines {
    pub(crate) fn capture() -> Self {
        // Without a subscriber for the whole process, a line another thread
        // logs for the first time right now could be taken as off for all.
        static EVERY_THREAD: Once = Once::new();
        EVERY_THREAD.call_once(|| {
            let _ = tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish());
        });
        let written = Writer::default();
        let writer = written.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        Self { written, _guard: tracing::subscriber::set_default(subscriber) }
    }

    /// The lines so far that contain `text`, each from its level on.
    pub(crate) fn with(&self, text: &str) -> Vec<String> {
        let written = String::from_utf8(self.written.0.lock().unwrap().clone()).unwrap();
        let lines = written.lines().filter(|line| line.contains(text));
        lines.map(|line| line.split_once("Z ").map_or(line, |(_, line)| line).trim_start().to_string()).collect()
    }
}
