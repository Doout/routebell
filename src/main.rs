mod certificates;
mod config;
mod docker;
mod ingress;
mod lifecycle;
mod middleware;
mod migrate;
mod migrate_file;
mod path;

use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Path as AxumPath, State},
    http::{HeaderValue, Request, StatusCode, Uri, header, uri::Authority},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::future::join_all;
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions, Permissions},
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, UnixListener, UnixStream},
    time::{Instant, timeout_at},
};
use wayframe_http::{
    forward::{Forwarder, HeaderPolicy, UpstreamHeaders, websocket_accept},
    hold_response,
};
use wayframe_listeners::{Limits, serve_tcp, serve_unix};

use config::Config;
use docker::{Destination, Docker};
use lifecycle::{Group, Member, Policy};

struct Route {
    prefix: String,
    hosts: Vec<String>,
    path_match: config::PathMatch,
    priority: i64,
    entrypoint: Option<String>,
    middlewares: middleware::MiddlewareChain,
    pass_host_header: bool,
    forwarded_headers: bool,
    strip: bool,
    dest: Arc<Destination>,
    group: Option<Arc<Group>>,
    deadline: Option<Duration>,
}

impl Route {
    fn matches(&self, path: &str, host: &str, entrypoint: &str) -> bool {
        self.entrypoint.as_deref().is_none_or(|e| e == entrypoint)
            && self.path_match.matches(&self.prefix, path)
            && (self.hosts.is_empty() || self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)))
    }
}

fn rewrite(uri: &Uri, prefix: &str) -> Result<Uri> {
    let tail = if prefix == "/" {
        uri.path()
    } else {
        uri.path().strip_prefix(prefix).context("prefix mismatch")?
    };
    let path = if tail.is_empty() { "/" } else { tail };
    let rewritten = match uri.query() {
        Some(query) => format!("{path}?{query}").parse()?,
        None => path.parse()?,
    };
    Ok(rewritten)
}

struct App {
    normalize_paths: bool,
    http_redirect: Option<middleware::MiddlewareChain>,
    read_timeout: Option<Duration>,
    access_log: Option<ingress::AccessLog>,
    docker: Arc<Docker>,
    routes: Vec<Route>,
    groups: BTreeMap<String, Arc<Group>>,
    forwarder: Forwarder,
    forwarded: AtomicU64,
    management_rpcs: AtomicU64,
    status_reads: AtomicU64,
}

#[derive(Clone)]
struct Ingress {
    app: Arc<App>,
    secure: bool,
}

fn authority(request: &Request<Body>) -> Result<Option<Authority>> {
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let Some(host) = hosts.next() else {
        return Ok(None);
    };
    let value = host.to_str()?;
    ensure!(
        hosts.next().is_none() && !value.contains('@'),
        "invalid Host"
    );
    let authority: Authority = value.parse()?;
    let host = authority.host();
    ensure!(
        config::valid_host(host.strip_suffix('.').unwrap_or(host))
            || host
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .is_some_and(|v| v.parse::<std::net::Ipv6Addr>().is_ok()),
        "invalid hostname"
    );
    let suffix = &value[host.len()..];
    ensure!(
        suffix.is_empty() || (suffix.starts_with(':') && authority.port_u16().is_some()),
        "invalid port"
    );
    Ok(Some(authority))
}

async fn proxy(State(ingress): State<Ingress>, req: Request<Body>) -> Response {
    if let Some(log) = &ingress.app.access_log {
        let start = Instant::now();
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let host = req.headers().get(header::HOST).cloned();
        let response = route_request(&ingress, req).await;
        log.record(
            method.as_str(),
            &path,
            host.as_ref().and_then(|h| h.to_str().ok()).unwrap_or(""),
            response.status().as_u16(),
            start,
        );
        return response;
    }
    route_request(&ingress, req).await
}

async fn within<T>(
    deadline: Option<Instant>,
    work: impl Future<Output = T>,
) -> Result<T, tokio::time::error::Elapsed> {
    match deadline {
        Some(at) => timeout_at(at, work).await,
        None => Ok(work.await),
    }
}

async fn route_request(ingress: &Ingress, mut req: Request<Body>) -> Response {
    if req.uri().scheme().is_some()
        || req.uri().authority().is_some()
        || !req.uri().path().starts_with('/')
    {
        return (StatusCode::BAD_REQUEST, "origin-form target required").into_response();
    }
    if ingress.app.normalize_paths && path::normalize(req.uri_mut()).is_err() {
        return (StatusCode::BAD_REQUEST, "invalid request path").into_response();
    }
    let host = match authority(&req) {
        Ok(host) => host,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid Host").into_response(),
    };
    let (entrypoint, scheme) = if ingress.secure {
        ("websecure", "https")
    } else {
        ("web", "http")
    };
    if !ingress.secure
        && let Some(redirect) = &ingress.app.http_redirect
        && let middleware::RequestOutcome::Respond(response) =
            redirect.apply_request(&mut req, scheme).await
    {
        return response;
    }
    let hostname = host
        .as_ref()
        .map_or("", |h| h.host().strip_suffix('.').unwrap_or(h.host()));
    let Some(route) = ingress
        .app
        .routes
        .iter()
        .find(|r| r.matches(req.uri().path(), hostname, entrypoint))
    else {
        return (StatusCode::NOT_FOUND, "no matching route").into_response();
    };
    let start = Instant::now();
    let deadline = route.deadline.map(|limit| start + limit);
    if let Some(timeout) = ingress.app.read_timeout {
        req = req.map(|body| ingress::UploadDeadline::wrap(body, start + timeout));
    }
    let websocket = req.headers().contains_key(header::UPGRADE);
    if req.method() == axum::http::Method::CONNECT || (websocket && websocket_accept(&req).is_err())
    {
        return (StatusCode::BAD_REQUEST, "invalid protocol upgrade").into_response();
    }
    if route.pass_host_header || route.forwarded_headers {
        let mut trusted = UpstreamHeaders::default();
        if let Some(original) = req.headers().get(header::HOST) {
            if route.pass_host_header {
                trusted.0.insert(header::HOST, original.clone());
            }
            if route.forwarded_headers {
                trusted.0.insert("x-forwarded-host", original.clone());
            }
        }
        if route.forwarded_headers {
            if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
                let ip = HeaderValue::from_str(&peer.ip().to_string()).expect("IP address");
                trusted.0.insert("x-forwarded-for", ip.clone());
                trusted.0.insert("x-real-ip", ip);
            }
            let proto = match (websocket, ingress.secure) {
                (true, true) => "wss",
                (true, false) => "ws",
                (false, _) => scheme,
            };
            trusted
                .0
                .insert("x-forwarded-proto", HeaderValue::from_static(proto));
            let port = host
                .as_ref()
                .and_then(Authority::port_u16)
                .unwrap_or(if ingress.secure { 443 } else { 80 });
            trusted
                .0
                .insert("x-forwarded-port", HeaderValue::from(port));
        }
        req.extensions_mut().insert(trusted);
    }
    let prepared = match within(deadline, route.middlewares.apply_request(&mut req, scheme)).await {
        Err(_) => {
            return (StatusCode::GATEWAY_TIMEOUT, "middleware deadline expired").into_response();
        }
        Ok(middleware::RequestOutcome::Respond(response)) => return response,
        Ok(middleware::RequestOutcome::Continue(prepared)) => prepared,
    };
    let mut response = within(deadline, dispatch(&ingress.app, route, req, websocket))
        .await
        .unwrap_or_else(|_| {
            (StatusCode::GATEWAY_TIMEOUT, "route deadline expired").into_response()
        });
    prepared.apply_response(&mut response);
    response
}

async fn dispatch(app: &App, route: &Route, mut req: Request<Body>, websocket: bool) -> Response {
    if route.strip {
        match rewrite(req.uri(), &route.prefix) {
            Ok(uri) => *req.uri_mut() = uri,
            Err(_) => return (StatusCode::BAD_REQUEST, "invalid rewritten path").into_response(),
        }
    }
    let pin = || route.dest.instance.load_full();
    let (guard, instance) = match &route.group {
        Some(group) => match group.admit_with(&route.dest.spec.service, pin).await {
            Ok((guard, instance)) => (Some(guard), instance),
            Err(e) => {
                return (
                    StatusCode::from_u16(e.status_code()).unwrap(),
                    e.to_string(),
                )
                    .into_response();
            }
        },
        None => (None, pin()),
    };
    let Some(origin) = instance.as_ref().and_then(|i| i.origin.as_ref()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "no running enrolled destination",
        )
            .into_response();
    };
    app.forwarded.fetch_add(1, Relaxed);
    let exchange = async {
        if websocket {
            return app.forwarder.forward_websocket(origin, req, guard).await;
        }
        let response = app.forwarder.forward(origin, req).await?;
        Ok(match guard {
            Some(guard) => hold_response(response, guard),
            None => response,
        })
    };
    match exchange.await {
        Err(_) => (StatusCode::BAD_GATEWAY, "upstream exchange failed").into_response(),
        Ok(response) => response,
    }
}

async fn status(State(app): State<Arc<App>>) -> Json<serde_json::Value> {
    let reads = app.status_reads.fetch_add(1, Relaxed) + 1;
    let groups: BTreeMap<_, _> = app
        .groups
        .iter()
        .map(|(name, g)| (name, g.snapshot()))
        .collect();
    let writes: u64 = groups.values().map(|g| g.persistent_writes).sum();
    Json(json!({ "counters": {
        "docker_calls":app.docker.calls.load(Relaxed),
        "access_log_dropped":app.access_log.as_ref().map_or(0, |log| log.dropped.load(Relaxed)),
        "management_rpcs":app.management_rpcs.load(Relaxed), "status_reads":reads,
        "persistent_writes":writes, "forwarded":app.forwarded.load(Relaxed),
    }, "groups":groups }))
}

async fn manage(
    State(app): State<Arc<App>>,
    AxumPath((op, name)): AxumPath<(String, String)>,
) -> Response {
    app.management_rpcs.fetch_add(1, Relaxed);
    let enabled = match op.as_str() {
        "maintenance" => true,
        "resume" => false,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let Some(group) = app.groups.get(&name) else {
        return (StatusCode::NOT_FOUND, "unknown or untracked group").into_response();
    };
    match group.set_maintenance(enabled).await {
        Ok(()) => Json(group.snapshot()).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e).into_response(),
    }
}

struct AdminSocket {
    path: PathBuf,
    _lock: File,
}
impl Drop for AdminSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn bind_admin(path: &Path) -> Result<(UnixListener, AdminSocket)> {
    let parent = path.parent().context("admin socket requires a directory")?;
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_name)?;
    lock.try_lock().context("admin socket already in use")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.file_type().is_socket(),
            "admin path exists and is not a socket"
        );
        match UnixStream::connect(path).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path)?
            }
            _ => bail!("admin socket already in use"),
        }
    }
    let listener = UnixListener::bind(path)?;
    let socket = AdminSocket {
        path: path.to_owned(),
        _lock: lock,
    };
    std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
    Ok((listener, socket))
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! { _ = term.recv()=>{}, _ = tokio::signal::ctrl_c()=>{} }
}

async fn serve(config: Config) -> Result<()> {
    let ingress = TcpListener::bind(config.listen).await?;
    // Linux copies this listener option to each accepted connection, including TLS sockets.
    socket2::SockRef::from(&ingress).set_tcp_nodelay(config.tcp_nodelay)?;
    let http = match config.http_listen {
        Some(addr) => {
            let listener = TcpListener::bind(addr).await?;
            socket2::SockRef::from(&listener).set_tcp_nodelay(config.tcp_nodelay)?;
            Some(listener)
        }
        None => None,
    };
    let (admin, _socket) = bind_admin(&config.admin_socket).await?;
    let docker = Arc::new(Docker::new(&config)?);
    let events = docker
        .subscribe()
        .await
        .context("subscribe to Docker events")?;
    docker
        .refresh()
        .await
        .context("discover enrolled containers")?;
    let mut groups = BTreeMap::new();
    for g in &config.groups {
        if !config.tracking || !g.tracking {
            ensure!(
                !config
                    .state_dir
                    .join(format!("{}.maintenance", g.name))
                    .try_exists()?,
                "resume {} with tracking enabled before switching it to always-on",
                g.name
            );
            continue;
        }
        let healthy = join_all(
            g.members
                .iter()
                .map(|m| async { docker.healthy(&m.service).await.then(|| m.service.clone()) }),
        )
        .await
        .into_iter()
        .flatten()
        .collect();
        let members = g
            .members
            .iter()
            .map(|m| Member {
                name: m.service.clone(),
                dependencies: m.depends_on.clone(),
            })
            .collect();
        let group = Group::new(
            g.name.clone(),
            members,
            docker.clone(),
            Policy {
                idle: Duration::from_millis(g.idle_ms),
                wait: Duration::from_millis(g.wait_ms),
                max_waiters: g.max_waiters,
            },
            &config.state_dir,
            healthy,
        )
        .map_err(|e| anyhow!(e))?;
        for member in &g.members {
            let dest = &docker.destinations[&member.service];
            dest.group
                .set(Arc::downgrade(&group))
                .expect("unique service");
            if dest
                .instance
                .load()
                .as_ref()
                .is_some_and(|i| i.origin.is_some())
            {
                group.external_start();
            }
        }
        groups.insert(g.name.clone(), group);
    }
    docker
        .refresh()
        .await
        .context("reconcile startup discovery")?;
    let (tls, renewal) = certificates::prepare(config.tls, &config.state_dir).await?;
    let mut routes: Vec<_> = config
        .routes
        .into_iter()
        .map(|r| {
            let g = config
                .groups
                .iter()
                .find(|g| g.name == r.group)
                .expect("validated group");
            Ok::<_, anyhow::Error>(Route {
                priority: r.priority.unwrap_or(r.prefix.len() as i64),
                hosts: r.hosts,
                path_match: r.path_match,
                entrypoint: r.entrypoint,
                middlewares: middleware::MiddlewareChain::compile(&r.middlewares)?,
                forwarded_headers: r.forwarded_headers,
                pass_host_header: r.pass_host_header,
                prefix: r.prefix,
                strip: r.strip_prefix,
                dest: docker.destinations[&r.service].clone(),
                group: groups.get(&r.group).cloned(),
                deadline: match config.route_timeout_ms {
                    Some(0) => None,
                    n => Some(Duration::from_millis(n.unwrap_or(g.wait_ms))),
                },
            })
        })
        .collect::<Result<_>>()?;
    routes.sort_by_key(|r| std::cmp::Reverse(r.priority));
    let app = Arc::new(App {
        normalize_paths: config.normalize_paths,
        read_timeout: config.request_read_timeout_ms.map(Duration::from_millis),
        access_log: config
            .access_log
            .then(ingress::AccessLog::new)
            .transpose()?,
        http_redirect: config
            .http_redirect
            .map(|r| {
                middleware::MiddlewareChain::compile(&[
                    middleware::MiddlewareConfig::RedirectScheme {
                        scheme: "https".into(),
                        port: r.port.map(|v| v.to_string()),
                        permanent: r.permanent,
                    },
                ])
            })
            .transpose()?,
        forwarder: Forwarder::new(HeaderPolicy::Proxy)?,
        docker: docker.clone(),
        groups,
        routes,
        forwarded: 0.into(),
        management_rpcs: 0.into(),
        status_reads: 0.into(),
    });
    for (project, stream) in events {
        tokio::spawn(docker.clone().watch(project, stream));
    }
    let control = Router::new()
        .route("/status", get(status))
        .route("/{op}/{group}", post(manage))
        .with_state(app.clone());
    let data = |secure| {
        Router::new().fallback(proxy).with_state(Ingress {
            app: app.clone(),
            secure,
        })
    };
    let primary = data(tls.is_some());
    let limits = Limits {
        io_idle_timeout: app.read_timeout.unwrap_or(Duration::from_secs(300)),
        header_timeout: app.read_timeout.unwrap_or(Limits::default().header_timeout),
        ..Default::default()
    };
    let result = tokio::try_join!(
        serve_tcp(ingress, primary, limits.clone(), tls, shutdown()),
        async {
            if let Some(listener) = http {
                let data = data(false);
                serve_tcp(listener, data, limits.clone(), None, shutdown()).await?;
            }
            Ok(())
        },
        serve_unix(admin, control, Limits::default(), shutdown())
    );
    if let Some(renewal) = renewal {
        renewal.stop().await?;
    }
    result?;
    Ok(())
}

async fn cli() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|v| v == "migrate") {
        if matches!(
            args.get(1).map(String::as_str),
            Some("file-check" | "file-export")
        ) {
            return migrate_file::run(&args[1..]);
        }
        return migrate::run(&args[1..]);
    }
    if let [command, operation, config, source, options @ ..] = args.as_slice()
        && command == "cert"
        && operation == "import-traefik"
    {
        let config = Config::read(Path::new(config))?;
        let mut options = options.iter();
        let (mut resolver, mut static_only, mut dry_run) = (None, false, false);
        while let Some(arg) = options.next() {
            match arg.as_str() {
                "--static" if !static_only => static_only = true,
                "--dry-run" if !dry_run => dry_run = true,
                "--resolver" if resolver.is_none() => {
                    resolver = Some(options.next().context("missing resolver name")?.as_str())
                }
                _ => bail!("invalid certificate import option"),
            }
        }
        let report = certificates::import_traefik(
            Path::new(source),
            config
                .tls
                .as_ref()
                .context("configure tls before importing")?,
            &config.state_dir,
            resolver,
            static_only,
            dry_run,
        )?;
        println!(
            "{} {} ({})",
            if dry_run {
                "validated for"
            } else {
                "imported into"
            },
            report.destination.display(),
            report.names.join(", ")
        );
        return Ok(());
    }
    ensure!(
        matches!(args.as_slice(), [op,_] if op=="serve" || op=="status" || op=="check")
            || matches!(args.as_slice(),[op,_,_] if op=="resume" || op=="maintenance"),
        "usage: routebell check|serve|status CONFIG, maintenance|resume CONFIG GROUP, migrate check|export ..., or cert import-traefik CONFIG SOURCE [--dry-run]"
    );
    let config = Config::read(Path::new(&args[1]))?;
    if args[0] == "check" {
        for route in &config.routes {
            middleware::MiddlewareChain::compile(&route.middlewares)
                .with_context(|| format!("validating middleware for {}", route.service))?;
        }
        println!(
            "validated {} routes across {} groups",
            config.routes.len(),
            config.groups.len()
        );
        return Ok(());
    }
    if args[0] == "serve" {
        return serve(config).await;
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(config.admin_socket)
        .timeout(Duration::from_secs(310))
        .build()?;
    let request = if args[0] == "status" {
        client.get("http://localhost/status")
    } else {
        ensure!(
            config.groups.iter().any(|g| g.name == args[2]),
            "unknown group"
        );
        client.post(format!("http://localhost/{}/{}", args[0], args[2]))
    };
    let response = request.send().await?;
    let status = response.status();
    let body = response.text().await?;
    ensure!(status.is_success(), "{status}: {body}");
    println!("{body}");
    Ok(())
}

fn main() -> Result<()> {
    let one_worker = std::env::var("TOKIO_WORKER_THREADS").as_deref() == Ok("1");
    let mut runtime = if one_worker {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    runtime.enable_all().build()?.block_on(cli())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strips_only_the_matched_prefix_and_preserves_the_encoded_query() {
        for (path, want) in [
            ("/catalog?x=1", "/?x=1"),
            ("/catalog/a%2Fb?x=%26&x=2", "/a%2Fb?x=%26&x=2"),
        ] {
            assert_eq!(
                rewrite(&path.parse().unwrap(), "/catalog")
                    .unwrap()
                    .to_string(),
                want
            );
        }
    }
}
