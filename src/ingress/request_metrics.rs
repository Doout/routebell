use super::AccessLog;
use axum::body::{Body, Bytes};
use http_body::{Body as HttpBody, Frame, SizeHint};
use serde_json::json;
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
};
use tokio::time::{Duration, Instant};

#[derive(Default)]
pub struct Traffic {
    input: AtomicU64,
    output: AtomicU64,
}

impl Traffic {
    pub fn take(&self) -> (u64, u64) {
        (self.input.swap(0, Relaxed), self.output.swap(0, Relaxed))
    }
}

// Preserve endpoint families without recording tokens, filenames or user-supplied IDs.
fn endpoint(path: &str) -> String {
    let mut parts = path.split('/').filter(|s| !s.is_empty());
    let mut out = String::new();
    for part in parts.by_ref().take(8) {
        out.push('/');
        match part.to_ascii_lowercase().as_str() {
            "api" | "v1" | "v2" | "v3" | "health" | "healthz" | "ping" | "status" | "system"
            | "info" | "public" | "sessions" | "items" | "images" | "users" | "library"
            | "libraries" | "videos" | "audio" | "stream" | "download" | "search" | "request"
            | "requests" | "movie" | "series" | "episode" | "indexer" | "queue" | "history"
            | "calendar" | "command" | "settings" | "jobs" | "socket" | "socket.io" | "web"
            | "index.html" | "assets" | "_next" | "static" | "auth" | "login" | "sync"
            | "activity" | "tasks" | "scheduledtasks" | "playbackinfo" | "episodes" | "seasons"
            | "views" | "capabilities" | "playing" | "progress" | "stopped" => out.push_str(part),
            _ => out.push('*'),
        }
    }
    if parts.next().is_some() {
        out.push_str("/...");
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

pub struct RequestMetrics {
    log: Arc<AccessLog>,
    method: axum::http::Method,
    path: String,
    pub service: String,
    pub state: &'static str,
    pub wake_role: &'static str,
    pub admission: Option<Duration>,
    pub upstream_headers: Option<Duration>,
    started: Instant,
    headers: Option<Duration>,
    status: Option<u16>,
    input: Arc<AtomicU64>,
    output: Arc<AtomicU64>,
    traffic: Arc<Traffic>,
    complete: bool,
}

impl RequestMetrics {
    pub fn new(log: Arc<AccessLog>, method: axum::http::Method, path: &str) -> Self {
        Self {
            log,
            started: Instant::now(),
            method,
            path: endpoint(path),
            service: String::new(),
            state: "unrouted",
            wake_role: "none",
            admission: None,
            upstream_headers: None,
            headers: None,
            status: None,
            complete: false,
            input: Arc::default(),
            output: Arc::default(),
            traffic: Arc::default(),
        }
    }

    pub fn input(&mut self, body: Body, traffic: Arc<Traffic>) -> Body {
        self.traffic = traffic;
        if body.is_end_stream() {
            return body;
        }
        Body::new(MeteredBody {
            body,
            bytes: self.input.clone(),
            traffic: self.traffic.clone(),
            response: None,
        })
    }

    pub fn response(mut self, response: axum::response::Response) -> axum::response::Response {
        self.headers = Some(self.started.elapsed());
        self.status = Some(response.status().as_u16());
        if response.body().is_end_stream() {
            self.complete = true;
            return response;
        }
        response.map(|body| {
            Body::new(MeteredBody {
                body,
                bytes: self.output.clone(),
                traffic: self.traffic.clone(),
                response: Some(self),
            })
        })
    }
}

impl Drop for RequestMetrics {
    fn drop(&mut self) {
        self.log.emit(json!({
            "event":"http_request", "method":self.method.as_str(), "endpoint":self.path,
            "service":self.service, "state":self.state, "wake_role":self.wake_role, "status":self.status,
            "headers_us":self.headers.map(|t|t.as_micros()), "elapsed_us":self.started.elapsed().as_micros(),
            "admission_us":self.admission.map(|t|t.as_micros()),
            "upstream_headers_us":self.upstream_headers.map(|t|t.as_micros()),
            "input_bytes":self.input.load(Relaxed), "output_bytes":self.output.load(Relaxed),
            "complete":self.complete
        }));
    }
}

struct MeteredBody {
    body: Body,
    bytes: Arc<AtomicU64>,
    traffic: Arc<Traffic>,
    response: Option<RequestMetrics>,
}

impl HttpBody for MeteredBody {
    type Data = Bytes;
    type Error = axum::Error;
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(f))) = &frame
            && let Some(data) = f.data_ref()
        {
            let bytes = data.len() as u64;
            self.bytes.fetch_add(bytes, Relaxed);
            let total = if self.response.is_some() {
                &self.traffic.output
            } else {
                &self.traffic.input
            };
            total.fetch_add(bytes, Relaxed);
        }
        if (matches!(frame, Poll::Ready(None))
            || (matches!(frame, Poll::Ready(Some(Ok(_)))) && self.body.is_end_stream()))
            && let Some(record) = &mut self.response
        {
            record.complete = true;
        }
        frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[test]
    fn endpoint_hides_private_identifiers_and_bounds_cardinality() {
        assert_eq!(endpoint("/Videos/a-secret/stream"), "/Videos/*/stream");
        assert_eq!(endpoint("/private/person/file.mp4"), "/*/*/*");
        assert_eq!(endpoint("/"), "/");
    }

    #[tokio::test]
    async fn counters_measure_body_bytes_in_both_directions() {
        let log = Arc::new(AccessLog::new().unwrap());
        let mut request = RequestMetrics::new(log, axum::http::Method::POST, "/api");
        let traffic = Arc::<Traffic>::default();
        let input = request.input(Body::from("hello"), traffic.clone());
        assert_eq!(to_bytes(input, 10).await.unwrap().len(), 5);
        let res = request.response(axum::response::Response::new(Body::from("response")));
        assert_eq!(to_bytes(res.into_body(), 10).await.unwrap().len(), 8);
        assert_eq!(traffic.take(), (5, 8));
        assert_eq!(traffic.take(), (0, 0));
    }
}
