use axum::http::Method;
use serde::{Serialize, Serializer};
use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;

fn method_name<S: Serializer>(method: &Method, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(method.as_str())
}

fn service_name<S: Serializer>(name: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(name)
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Record {
    Insight(serde_json::Value),
    Access {
        time_unix_ms: u128,
        #[serde(serialize_with = "method_name")]
        method: Method,
        path: String,
        host: String,
        status: u16,
        time_to_headers_us: u128,
    },
    Request {
        event: &'static str,
        #[serde(serialize_with = "method_name")]
        method: Method,
        endpoint: String,
        #[serde(serialize_with = "service_name")]
        service: Arc<str>,
        state: &'static str,
        wake_role: &'static str,
        status: Option<u16>,
        headers_us: Option<u128>,
        elapsed_us: u128,
        admission_us: Option<u128>,
        upstream_headers_us: Option<u128>,
        input_bytes: u64,
        output_bytes: u64,
        complete: bool,
    },
    Traffic {
        event: &'static str,
        #[serde(serialize_with = "service_name")]
        service: Arc<str>,
        interval_us: u128,
        input_bytes: u64,
        output_bytes: u64,
    },
}

/// The sink can block on stderr without delaying proxy I/O.
pub struct AccessLog {
    tx: Option<mpsc::SyncSender<Record>>,
    thread: Option<thread::JoinHandle<()>>,
    pub dropped: AtomicU64,
}

impl AccessLog {
    pub fn new() -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(4096);
        let thread = thread::Builder::new()
            .name("access-log".into())
            .spawn(move || {
                let mut line = Vec::with_capacity(512);
                for record in rx {
                    line.clear();
                    if serde_json::to_writer(&mut line, &record).is_err() {
                        break;
                    }
                    line.push(b'\n');
                    if io::stderr().lock().write_all(&line).is_err() {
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
    pub fn record(&self, method: Method, path: String, host: &str, status: u16, started: Instant) {
        self.emit(Record::Access {
            time_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            method,
            host: host.to_owned(),
            path,
            status,
            time_to_headers_us: started.elapsed().as_micros(),
        });
    }
    pub fn lifecycle(&self, group: &str, action: &str, reason: &str, wait_us: Option<u64>) {
        self.emit(Record::Insight(serde_json::json!({"event":"lifecycle","group":group,"action":action,"reason":reason,"wait_us":wait_us})));
    }
    pub fn emit(&self, record: Record) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_queue_counts_drops_and_preserves_the_access_record() {
        let (tx, rx) = mpsc::sync_channel(1);
        let log = AccessLog {
            tx: Some(tx),
            thread: None,
            dropped: AtomicU64::new(0),
        };
        for _ in 0..2 {
            log.record(Method::GET, "/health".into(), "test", 200, Instant::now());
        }
        assert_eq!(log.dropped.load(Ordering::Relaxed), 1);
        let record = serde_json::to_value(rx.try_recv().unwrap()).unwrap();
        assert_eq!(record["method"], "GET");
        assert_eq!(record["path"], "/health");
        assert_eq!(record["status"], 200);
        assert!(record["time_to_headers_us"].is_number());
        assert!(record.get("event").is_none());
    }
}
