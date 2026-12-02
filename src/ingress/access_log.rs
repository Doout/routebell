use std::{
    io::{self, Write},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;

/// Write JSON access records to stderr outside the I/O workers.
pub struct AccessLog {
    tx: Option<mpsc::SyncSender<serde_json::Value>>,
    thread: Option<thread::JoinHandle<()>>,
    pub dropped: AtomicU64,
}

impl AccessLog {
    pub fn new() -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(4096);
        let thread = thread::Builder::new()
            .name("access-log".into())
            .spawn(move || {
                for record in rx {
                    let mut output = io::stderr().lock();
                    if serde_json::to_writer(&mut output, &record).is_err()
                        || writeln!(output).is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            thread: Some(thread),
            dropped: AtomicU64::new(0),
        })
    }
    pub fn record(&self, method: &str, path: &str, host: &str, status: u16, started: Instant) {
        let record = serde_json::json!({
            "time_unix_ms": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis(),
            "method":method, "host":host, "path":path, "status":status, "time_to_headers_us":started.elapsed().as_micros()
        });
        self.emit(record);
    }
    pub fn emit(&self, record: serde_json::Value) {
        if self
            .tx
            .as_ref()
            .expect("access log active")
            .try_send(record)
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for AccessLog {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
