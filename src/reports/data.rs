use super::Query;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Report {
    rows: Vec<Value>,
    summaries: BTreeMap<(String, String), Summary>,
    savings: BTreeMap<String, Savings>,
    observed: BTreeMap<String, (u64, u64, u64)>,
    pub truncated: bool,
}

#[derive(Default)]
struct Summary {
    calls: u64,
    errors: u64,
    incomplete: u64,
    input: u64,
    output: u64,
    headers: Vec<u64>,
    elapsed: Vec<u64>,
}

#[derive(Default)]
struct Savings {
    running_ms: u64,
    stopped_ms: u64,
    paused_ms: u64,
    hybrid_ms: u64,
    unknown_ms: u64,
    memory_unknown_ms: u64,
    gib_hours: f64,
    waits: Vec<u64>,
}

fn percentile(sorted: &[u64], p: usize) -> Option<u64> {
    sorted
        .get((sorted.len() * p).div_ceil(100).checked_sub(1)?)
        .copied()
}

impl Report {
    /// Journal entries arrive newest first. Stop once we know there is another matching result.
    pub fn add(&mut self, view: &str, q: &Query, at: u64, mut r: Value) -> bool {
        let event = r["event"].as_str().unwrap_or("");
        let name = r["group"]
            .as_str()
            .or_else(|| r["service"].as_str())
            .unwrap_or("host-ports");
        if q.service.as_deref().is_some_and(|s| s != name) {
            return true;
        }
        let num = |k: &str| r[k].as_u64().unwrap_or(0);
        match (view, event) {
            ("summary", "http_request") => {
                let s = self
                    .summaries
                    .entry((name.into(), r["state"].as_str().unwrap_or("unknown").into()))
                    .or_default();
                s.calls += 1;
                s.errors += u64::from(num("status") >= 500);
                if let Some(h) = r["headers_us"].as_u64() {
                    s.headers.push(h);
                }
                if r["complete"] == true {
                    s.elapsed.push(num("elapsed_us"));
                } else {
                    s.incomplete += 1;
                }
                s.input += num("input_bytes");
                s.output += num("output_bytes");
            }
            ("savings", "savings_sample") => {
                let s = self.savings.entry(name.into()).or_default();
                let ms = num("interval_ms").min(at.saturating_sub(q.start_us) / 1000);
                match r["state"].as_str() {
                    Some("stopped") => s.stopped_ms += ms,
                    Some("paused") => s.paused_ms += ms,
                    Some("hybrid") => s.hybrid_ms += ms,
                    Some("running") => s.running_ms += ms,
                    _ => s.unknown_ms += ms,
                }
                if let Some(bytes) = r["freed_bytes_estimate"].as_u64() {
                    s.gib_hours += bytes as f64 / 1073741824.0 * ms as f64 / 3600000.0;
                } else {
                    s.memory_unknown_ms += ms;
                }
            }
            ("savings", "lifecycle") if r["action"] == "ready" => {
                if let Some(us) = r["wait_us"].as_u64() {
                    self.savings.entry(name.into()).or_default().waits.push(us);
                }
            }
            ("observe", "lifecycle")
                if matches!(
                    r["action"].as_str(),
                    Some("observation_started" | "would_sleep" | "would_wake")
                ) =>
            {
                let counts = self.observed.entry(name.into()).or_default();
                match r["action"].as_str() {
                    Some("would_sleep") => counts.0 += 1,
                    Some("would_wake") => counts.1 += 1,
                    _ => counts.2 += 1,
                }
            }
            ("traffic", "http_traffic" | "wire_traffic") if num("interval_us") > 0 => {
                let factor = 1e6 / num("interval_us") as f64;
                let input = num("input_bytes") as f64 * factor;
                let output = num("output_bytes") as f64 * factor;
                r["service"] = json!(name);
                r["input_Bps"] = json!(input);
                r["output_Bps"] = json!(output);
                return self.row(at, r, q.limit);
            }
            ("calls", "http_request") | ("explain", "lifecycle") => {
                return self.row(at, r, q.limit);
            }
            _ => {}
        }
        true
    }

    fn row(&mut self, at: u64, mut row: Value, limit: usize) -> bool {
        if self.rows.len() == limit {
            self.truncated = true;
            return false;
        }
        row["at_unix_us"] = at.into();
        self.rows.push(row);
        true
    }

    pub fn finish(mut self, view: &str, q: &Query) -> Value {
        for ((service, state), mut s) in self.summaries {
            s.headers.sort_unstable();
            s.elapsed.sort_unstable();
            self.rows.push(json!({"service":service,"state":state,"calls":s.calls,"errors_5xx":s.errors,
            "incomplete":s.incomplete,"headers_p50_us":percentile(&s.headers,50),"headers_p95_us":percentile(&s.headers,95),
            "elapsed_p95_us":percentile(&s.elapsed,95),"input_bytes":s.input,"output_bytes":s.output}));
        }
        for (group, mut s) in self.savings {
            s.waits.sort_unstable();
            self.rows.push(json!({"group":group,"running_ms":s.running_ms,"stopped_ms":s.stopped_ms,"paused_ms":s.paused_ms,
            "hybrid_ms":s.hybrid_ms,"unknown_ms":s.unknown_ms,"memory_unknown_ms":s.memory_unknown_ms,
            "estimated_gib_hours_freed":s.gib_hours,"wake_samples":s.waits.len(),"first_caller_p50_us":percentile(&s.waits,50),
            "first_caller_p95_us":percentile(&s.waits,95)}));
        }
        for (group, (sleep, wake, starts)) in self.observed {
            self.rows.push(json!({"group":group,"would_sleep":sleep,"would_wake":wake,"observation_starts":starts,
            "coverage":"proxied HTTP, WebSocket and managed TCP connections"}));
        }
        json!({"seconds":q.seconds,"truncated":self.truncated,view:self.rows})
    }
}
