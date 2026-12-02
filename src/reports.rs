mod data;
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

struct Query {
    seconds: u64,
    start_us: u64,
    service: Option<String>,
    limit: usize,
}
impl Query {
    fn parse(view: &str, query: Option<&str>) -> Result<Self> {
        let mut seconds = None;
        let mut limit = None;
        let mut service = None;
        for field in query
            .filter(|s| !s.is_empty())
            .into_iter()
            .flat_map(|s| s.split('&'))
        {
            let (k, v) = field.split_once('=').context("invalid query field")?;
            match k {
                "service" if service.is_none() => {
                    let mut url = reqwest::Url::parse("http://localhost/")?;
                    url.set_query(Some(field));
                    let val = url
                        .query_pairs()
                        .next()
                        .context("invalid service")?
                        .1
                        .into_owned();
                    ensure!(
                        !val.is_empty()
                            && val.len() <= 128
                            && val
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
                        "invalid service"
                    );
                    service = Some(val);
                }
                "seconds" if seconds.is_none() => {
                    seconds = Some(number(
                        v,
                        if matches!(view, "savings" | "observe" | "explain") {
                            604800
                        } else {
                            86400
                        },
                    )?)
                }
                "limit" if limit.is_none() && matches!(view, "calls" | "traffic" | "explain") => {
                    limit = Some(number(v, 1000)? as usize)
                }
                _ => bail!("unknown or repeated query parameter"),
            }
        }
        let seconds = seconds.unwrap_or(if matches!(view, "savings" | "observe" | "explain") {
            86400
        } else {
            900
        });
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros() as u64;
        Ok(Self {
            seconds,
            start_us: now.saturating_sub(seconds * 1000000),
            service,
            limit: limit.unwrap_or(100),
        })
    }
}
fn number(value: &str, max: u64) -> Result<u64> {
    ensure!(
        value.len() <= 8 && value.bytes().all(|b| b.is_ascii_digit()),
        "invalid number"
    );
    let n = value.parse()?;
    ensure!((1..=max).contains(&n), "value must be between 1 and {max}");
    Ok(n)
}

fn read(view: &str, q: Query) -> Result<Value> {
    const MAX: usize = 10000;
    let mut cmd = Command::new("journalctl");
    cmd.args([
        "--no-pager",
        "--reverse",
        "-n",
        &(MAX + 1).to_string(),
        "--since",
        &format!("{} seconds ago", q.seconds),
        "-t",
        "routebell",
        "-t",
        "routebell-wire",
        "--output-fields=MESSAGE",
        "-o",
        "json",
    ]);
    // Filter before applying the scan limit so unrelated request bursts don't
    // displace the much rarer lifecycle entries.
    match view {
        "explain" | "observe" => {
            cmd.arg("--grep=\"event\":\"lifecycle\"");
        }
        "savings" => {
            cmd.arg("--grep=\"event\":\"(savings_sample|lifecycle)\"");
        }
        _ => {}
    }
    let mut child = cmd.stdout(Stdio::piped()).spawn()?;
    let mut report = data::Report::default();
    let lines = BufReader::new(child.stdout.take().unwrap());
    let scanned = (|| -> Result<bool> {
        for (i, line) in lines.lines().enumerate() {
            let line = line?;
            if i == MAX {
                report.truncated = true;
                return Ok(false);
            }
            let Ok(entry) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let Some(at) = entry["__REALTIME_TIMESTAMP"]
                .as_str()
                .and_then(|s| s.parse().ok())
            else {
                continue;
            };
            let Some(record) = entry["MESSAGE"]
                .as_str()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
            else {
                continue;
            };
            if !report.add(view, &q, at, record) {
                return Ok(false);
            }
        }
        Ok(true)
    })();
    if !matches!(scanned, Ok(true)) {
        let _ = child.kill();
    }
    let status = child.wait()?;
    ensure!(
        !scanned?
            || status.success()
            || (status.code() == Some(1) && matches!(view, "observe" | "explain" | "savings")),
        "journal unavailable"
    );
    Ok(report.finish(view, &q))
}

fn reply(status: StatusCode, body: Value) -> Response {
    (
        status,
        [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
        ],
        Body::from(format!("{body}\n")),
    )
        .into_response()
}

async fn query(
    State((port, readers)): State<(u16, Arc<Semaphore>)>,
    Path(view): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let host = headers
        .get("host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    if headers.get_all("host").iter().count() != 1
        || ![
            "localhost",
            "127.0.0.1",
            &format!("localhost:{port}"),
            &format!("127.0.0.1:{port}"),
        ]
        .contains(&host)
    {
        return reply(
            StatusCode::FORBIDDEN,
            json!({"error":"local Host required"}),
        );
    }
    if !matches!(
        view.as_str(),
        "summary" | "calls" | "traffic" | "explain" | "observe" | "savings"
    ) {
        return reply(StatusCode::NOT_FOUND, json!({"error":"unknown endpoint"}));
    }
    let q = match Query::parse(&view, uri.query()) {
        Ok(q) => q,
        Err(e) => return reply(StatusCode::BAD_REQUEST, json!({"error":e.to_string()})),
    };
    let Ok(permit) = readers.try_acquire_owned() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"metrics queries busy"}),
        );
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read(&view, q)
    })
    .await
    {
        Ok(Ok(data)) => reply(StatusCode::OK, data),
        _ => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"journal unavailable"}),
        ),
    }
}

pub async fn serve(args: &[String]) -> Result<()> {
    let port = match args {
        [] => 9187,
        [flag, value] if flag == "--port" => value.parse()?,
        [flag] if flag == "--help" => {
            println!("routebell metrics-api [--port PORT]");
            return Ok(());
        }
        _ => bail!("usage: routebell metrics-api [--port PORT]"),
    };
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let app = Router::new()
        .route("/v1/metrics/{view}", get(query))
        .with_state((listener.local_addr()?.port(), Arc::new(Semaphore::new(2))));
    wayframe_listeners::serve_tcp(
        listener,
        app,
        Default::default(),
        None,
        crate::server::shutdown(),
    )
    .await
}

pub async fn show(view: &str, args: &[String]) -> Result<()> {
    let (service, seconds) = match args {
        [] => (None, None),
        [s] if s != "--seconds" => (Some(s), None),
        [flag, secs] if flag == "--seconds" => (None, Some(secs)),
        [s, flag, secs] if flag == "--seconds" => (Some(s), Some(secs)),
        _ => bail!("usage: routebell {view} [GROUP] [--seconds N]"),
    };
    let mut url = reqwest::Url::parse(&format!("http://127.0.0.1:9187/v1/metrics/{view}"))?;
    if let Some(s) = service {
        url.query_pairs_mut().append_pair("service", s);
    }
    if let Some(s) = seconds {
        url.query_pairs_mut().append_pair("seconds", s);
    }
    let data = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()?
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    println!("{}", serde_json::to_string_pretty(&data)?);
    Ok(())
}
