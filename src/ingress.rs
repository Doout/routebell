use std::{
    future::Future,
    io::{self, Write},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    task::{Context, Poll},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::body::{Body, Bytes};
use http_body::{Body as HttpBody, Frame, SizeHint};
use tokio::time::{Instant, Sleep, sleep_until};

/// A request body deadline covers the whole upload, including gaps between frames.
pub struct UploadDeadline {
    body: Body,
    timer: Pin<Box<Sleep>>,
    done: bool,
}

impl UploadDeadline {
    pub fn wrap(body: Body, deadline: Instant) -> Body {
        if body.is_end_stream() {
            return body;
        }
        Body::new(Self {
            body,
            timer: Box::pin(sleep_until(deadline)),
            done: false,
        })
    }
}

impl HttpBody for UploadDeadline {
    type Data = Bytes;
    type Error = axum::Error;

    fn is_end_stream(&self) -> bool {
        self.done || self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            self.done = true;
            return Poll::Ready(Some(Err(axum::Error::new(io::Error::new(
                io::ErrorKind::TimedOut,
                "upload read deadline expired",
            )))));
        }
        Pin::new(&mut self.body).poll_frame(cx)
    }
}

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
    use futures_util::future::poll_fn;

    #[tokio::test(start_paused = true)]
    async fn the_upload_deadline_includes_time_between_chunks() {
        use std::{convert::Infallible, time::Duration};
        let stream = futures_util::stream::unfold(0, |n| async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Some((Ok::<_, Infallible>(Bytes::from_static(b"chunk")), n + 1))
        });
        let limit = Instant::now() + Duration::from_millis(1500);
        let mut body = UploadDeadline::wrap(Body::from_stream(stream), limit);
        let first = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        assert_eq!(
            first.unwrap().unwrap().data_ref().unwrap(),
            &Bytes::from_static(b"chunk")
        );
        let second = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        assert!(second.unwrap().is_err());
        assert!(
            poll_fn(|cx| Pin::new(&mut body).poll_frame(cx))
                .await
                .is_none()
        );
    }
}
