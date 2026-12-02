mod admin;
mod discovery;
mod proxy;
mod tcp;
use crate::{
    certificates,
    config::{self, Config},
    docker::{Destination, Docker},
    ingress,
    lifecycle::{Group, Member, Policy},
    middleware,
};
use admin::{bind_admin, manage, status, wake};
use anyhow::{Context, Result, anyhow, ensure};
use axum::{
    Router,
    routing::{get, post},
};
use futures_util::future::join_all;
use proxy::proxy;
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};
use tokio::net::TcpListener;
use wayframe_http::forward::{Forwarder, HeaderPolicy};
use wayframe_listeners::{Limits, serve_tcp, serve_unix};

struct Route {
    traffic: Arc<ingress::Traffic>,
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

#[derive(Default, Clone)]
struct Table {
    peers: BTreeMap<String, Vec<Arc<Destination>>>,
    routes: Vec<Arc<Route>>,
    groups: BTreeMap<String, Arc<Group>>,
}

struct App {
    normalize_paths: bool,
    http_redirect: Option<middleware::MiddlewareChain>,
    read_timeout: Option<Duration>,
    access_log: Option<Arc<ingress::AccessLog>>,
    raw_access_log: bool,
    request_metrics: bool,
    docker: Arc<Docker>,
    table: arc_swap::ArcSwap<Table>,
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

pub(crate) async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! { _ = term.recv()=>{}, _ = tokio::signal::ctrl_c()=>{} }
}

pub(crate) async fn serve(config: Config) -> Result<()> {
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
    let (admin, _socket) = bind_admin(&config.admin_socket, 0o600).await?;
    let workload_socket = match &config.workload_socket {
        Some(path) => Some(bind_admin(path, 0o660).await?),
        None => None,
    };
    let docker = Arc::new(Docker::new(&config)?);
    let events = docker
        .subscribe()
        .await
        .context("subscribe to Docker events")?;
    docker
        .refresh()
        .await
        .context("discover enrolled containers")?;
    let has_observers = config.groups.iter().any(|g| g.observe_only);
    let access_log =
        (config.request_metrics || config.access_log || has_observers || config.docker_discovery)
            .then(ingress::AccessLog::new)
            .transpose()?
            .map(Arc::new);
    let (base, observers) = enroll(&config, &docker, access_log.as_ref()).await?;
    let live_config = config.docker_discovery.then(|| config.clone());
    docker
        .refresh()
        .await
        .context("reconcile startup discovery")?;
    let (tls, renewal) = certificates::prepare(config.tls, &config.state_dir).await?;
    let app = Arc::new(App {
        normalize_paths: config.normalize_paths,
        read_timeout: config.request_read_timeout_ms.map(Duration::from_millis),
        raw_access_log: config.access_log,
        request_metrics: config.request_metrics,
        access_log,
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
        table: arc_swap::ArcSwap::from_pointee(base.clone()),
        forwarded: 0.into(),
        management_rpcs: 0.into(),
        status_reads: 0.into(),
    });
    let discovery = live_config.map(|cfg| tokio::spawn(discovery::watch(cfg, base, app.clone())));
    let observation_timer = has_observers.then(|| {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                for obs in &observers {
                    obs.tick();
                }
            }
        })
    });
    let savings = app.request_metrics.then(|| {
        tokio::spawn(
            docker
                .clone()
                .sample_savings(app.access_log.clone().unwrap()),
        )
    });
    let traffic_reporter = app.request_metrics.then(|| {
        let app = app.clone();
        tokio::spawn(async move {
            let mut last = tokio::time::Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let now = tokio::time::Instant::now();
                for route in &app.table.load().routes {
                    let (input, output) = route.traffic.take();
                    if input != 0 || output != 0 {
                        app.access_log
                            .as_ref()
                            .unwrap()
                            .emit(ingress::Record::Traffic {
                                event: "http_traffic",
                                service: route.traffic.service.clone(),
                                interval_us: (now - last).as_micros(),
                                input_bytes: input,
                                output_bytes: output,
                            });
                    }
                }
                last = now;
            }
        })
    });
    for (project, stream) in events {
        tokio::spawn(docker.clone().watch(project, stream));
    }
    let workloads = Router::new()
        .route("/status", get(status))
        .route("/wake/{group}", post(wake));
    let control = workloads
        .clone()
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
    let (stop_direct, stop_signal) = tokio::sync::watch::channel(false);
    let watcher = docker.direct_proc.clone().map(|root| {
        tokio::spawn(docker.clone().watch_direct(
            root,
            app.access_log.clone().filter(|_| app.request_metrics),
            stop_signal,
        ))
    });
    let tcp_listeners = tcp::bind(config.tcp_routes, &docker).await?;
    let result = tokio::try_join!(
        tcp::serve(tcp_listeners, app.clone()),
        serve_tcp(ingress, primary, limits.clone(), tls, shutdown()),
        async {
            if let Some(listener) = http {
                let data = data(false);
                serve_tcp(listener, data, limits.clone(), None, shutdown()).await?;
            }
            Ok(())
        },
        async {
            if let Some((listener, _socket)) = workload_socket {
                serve_unix(
                    listener,
                    workloads.with_state(app.clone()),
                    Limits::default(),
                    shutdown(),
                )
                .await?;
            }
            Ok(())
        },
        serve_unix(admin, control, Limits::default(), shutdown())
    );
    if let Some(task) = discovery {
        task.abort();
    }
    if let Some(task) = savings {
        task.abort();
    }
    if let Some(task) = observation_timer {
        task.abort();
    }
    if let Some(task) = traffic_reporter {
        task.abort();
    }
    stop_direct.send_replace(true);
    if let Some(watcher) = watcher {
        watcher.await?;
    }
    if let Some(renewal) = renewal {
        renewal.stop().await?;
    }
    result?;
    Ok(())
}
fn routes(
    config: &Config,
    docker: &Docker,
    groups: &BTreeMap<String, Arc<Group>>,
) -> Result<Vec<Arc<Route>>> {
    let mut routes: Vec<_> = config
        .routes
        .iter()
        .cloned()
        .map(|r| {
            let g = config
                .groups
                .iter()
                .find(|g| g.name == r.group)
                .expect("validated group");
            Ok::<_, anyhow::Error>(Arc::new(Route {
                traffic: Arc::new(ingress::Traffic::new(&r.service)),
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
            }))
        })
        .collect::<Result<_>>()?;
    routes.sort_by_key(|r| std::cmp::Reverse(r.priority));
    Ok(routes)
}

async fn enroll(
    config: &Config,
    docker: &Arc<Docker>,
    access_log: Option<&Arc<ingress::AccessLog>>,
) -> Result<(Table, Vec<Arc<crate::lifecycle::observe::Observer>>)> {
    let mut observers = Vec::new();
    let mut groups = BTreeMap::new();
    for g in &config.groups {
        if g.observe_only {
            let obs = crate::lifecycle::observe::Observer::new(
                g.name.clone(),
                Duration::from_millis(g.idle_ms),
                g.members.iter().all(|m| {
                    docker.destinations[&m.service]
                        .instance
                        .load()
                        .as_ref()
                        .is_some_and(|i| i.origin.is_some() && !i.paused)
                }),
                access_log.cloned().unwrap(),
            );
            for m in &g.members {
                assert!(
                    docker.destinations[&m.service]
                        .observer
                        .set(obs.clone())
                        .is_ok()
                );
            }
            observers.push(obs);
        }
        if g.observe_only || !config.tracking || !g.tracking {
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
                project: m
                    .project
                    .as_ref()
                    .or(config.project.as_ref())
                    .expect("validated Docker project")
                    .clone(),
                compose_service: m.compose_service.as_ref().unwrap_or(&m.service).clone(),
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
        if config.request_metrics {
            let _ = group.log.set(access_log.cloned().unwrap());
        }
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
    let mut peers = BTreeMap::<String, Vec<Arc<Destination>>>::new();
    for dest in docker.destinations.values() {
        if let Some(network) = dest.network()
            && (dest.group.get().is_some() || dest.observer.get().is_some())
        {
            peers
                .entry(network.to_owned())
                .or_default()
                .push(dest.clone());
        }
    }
    Ok((
        Table {
            peers,
            routes: routes(config, docker, &groups)?,
            groups,
        },
        observers,
    ))
}
