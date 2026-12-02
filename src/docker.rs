use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use tokio::sync::Mutex;
use wayframe_http::forward::Origin;

use crate::{
    config::{Config, Service},
    lifecycle::{Backend, Group},
};

const API: &str = "http://localhost/v1.44";
const GROUP_LABEL: &str = "io.routebell.group";
const LEGACY_GROUP_LABEL: &str = "io.wayproxy.group";
const PROJECT_LABEL: &str = "com.docker.compose.project";
const SERVICE_LABEL: &str = "com.docker.compose.service";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Container {
    id: String,
    labels: HashMap<String, String>,
    state: String,
    network_settings: NetworkSettings,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NetworkSettings {
    networks: HashMap<String, Network>,
}

#[derive(Deserialize)]
struct Network {
    #[serde(rename = "IPAddress", default)]
    ip: String,
    #[serde(rename = "GlobalIPv6Address", default)]
    ipv6: String,
}

pub struct Instance {
    docker_id: Option<String>,
    address: Option<SocketAddr>,
    pub origin: Option<Origin>,
    running: bool,
}

/// The warm path reads only this published snapshot.
pub struct Destination {
    pub spec: Service,
    group_name: String,
    discovery: Option<Discovery>,
    pub group: OnceLock<Weak<Group>>,
    pub instance: ArcSwapOption<Instance>,
}

struct Discovery {
    project: String,
    network: String,
    service: String,
    port: u16,
    ready_path: String,
    compose_only: bool,
}

pub struct Docker {
    engine: Option<Client>,
    probes: Client,
    projects: BTreeSet<String>,
    pub destinations: BTreeMap<String, Arc<Destination>>,
    pub calls: AtomicU64,
    refresh_lock: Mutex<()>,
}

impl Docker {
    pub fn new(config: &Config) -> Result<Self> {
        let mut destinations = BTreeMap::new();
        let mut projects = BTreeSet::new();
        for group in &config.groups {
            for member in &group.members {
                let (discovery, instance) = if let Some(upstream) = &member.upstream {
                    let origin = upstream.parse().with_context(|| {
                        format!("invalid fixed upstream for {}", member.service)
                    })?;
                    (
                        None,
                        Some(Arc::new(Instance {
                            docker_id: None,
                            address: None,
                            origin: Some(origin),
                            running: true,
                        })),
                    )
                } else {
                    let project = member
                        .project
                        .as_ref()
                        .or(config.project.as_ref())
                        .context("Docker backend requires a project")?;
                    let network = member
                        .network
                        .as_ref()
                        .or(config.network.as_ref())
                        .context("Docker backend requires a network")?;
                    projects.insert(project.clone());
                    (
                        Some(Discovery {
                            project: project.clone(),
                            network: network.clone(),
                            service: member
                                .compose_service
                                .as_ref()
                                .unwrap_or(&member.service)
                                .clone(),
                            port: member.port.context("Docker backend requires a port")?,
                            ready_path: member
                                .ready_path
                                .clone()
                                .context("Docker backend requires a readiness path")?,
                            compose_only: group.compose_only,
                        }),
                        None,
                    )
                };
                destinations.insert(
                    member.service.clone(),
                    Arc::new(Destination {
                        spec: member.clone(),
                        group_name: group.name.clone(),
                        discovery,
                        group: OnceLock::new(),
                        instance: ArcSwapOption::from(instance),
                    }),
                );
            }
        }
        let engine = (!projects.is_empty())
            .then(|| {
                Client::builder()
                    .no_proxy()
                    .unix_socket(config.docker_socket.clone())
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .build()
            })
            .transpose()?;
        Ok(Self {
            engine,
            probes: Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(350))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            destinations,
            calls: AtomicU64::new(0),
            refresh_lock: Mutex::new(()),
            projects,
        })
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.calls.fetch_add(1, Relaxed);
        self.engine
            .as_ref()
            .expect("Docker request requires enrolled projects")
            .request(method, format!("{API}{path}"))
    }

    pub async fn refresh(&self) -> Result<()> {
        for project in &self.projects {
            self.refresh_project(project).await?;
        }
        Ok(())
    }

    async fn refresh_project(&self, project: &str) -> Result<()> {
        let _lock = self.refresh_lock.lock().await;
        // Docker combines label filters with AND. Match either group label after listing.
        let filters =
            serde_json::json!({"label":[format!("{PROJECT_LABEL}={project}")]}).to_string();
        let rows: Vec<Container> = self
            .request(Method::GET, "/containers/json")
            .query(&[("all", "1"), ("filters", &filters)])
            .timeout(Duration::from_secs(3))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        self.publish_project(project, &rows)
    }

    fn publish_project(&self, project: &str, rows: &[Container]) -> Result<()> {
        for (name, dest) in &self.destinations {
            let Some(discovery) = &dest.discovery else {
                continue;
            };
            if discovery.project != project {
                continue;
            }
            // Docker IDs are immutable. Lifecycle actions require an exact enrollment.
            let mut matches = rows.iter().filter(|row| {
                let group = row.labels.get(GROUP_LABEL);
                let legacy_group = row.labels.get(LEGACY_GROUP_LABEL);
                row.labels.get(PROJECT_LABEL) == Some(&discovery.project)
                    && (discovery.compose_only
                        || (group.or(legacy_group) == Some(&dest.group_name)
                            && legacy_group.is_none_or(|value| value == &dest.group_name)))
                    && row.labels.get(SERVICE_LABEL) == Some(&discovery.service)
                    && !row
                        .labels
                        .get("com.docker.compose.oneoff")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            });
            let candidate = matches.next();
            let unique = matches.next().is_none();
            let next = candidate
                .filter(|_| unique)
                .map(|row| -> Result<Instance> {
                    ensure!(
                        row.id.len() == 64 && row.id.bytes().all(|b| b.is_ascii_hexdigit()),
                        "invalid Docker ID"
                    );
                    let running = row.state == "running";
                    let address = row
                        .network_settings
                        .networks
                        .get(&discovery.network)
                        .and_then(|net| net.ip.parse::<IpAddr>().or_else(|_| net.ipv6.parse()).ok())
                        .filter(|_| running)
                        .map(|ip| SocketAddr::new(ip, discovery.port));
                    Ok(Instance {
                        docker_id: Some(row.id.clone()),
                        origin: address.map(|a| format!("http://{a}").parse()).transpose()?,
                        address,
                        running,
                    })
                })
                .transpose()?;
            let old = dest.instance.load();
            let unchanged = match (old.as_ref(), next.as_ref()) {
                (Some(a), Some(b)) => {
                    a.docker_id == b.docker_id && a.address == b.address && a.running == b.running
                }
                (None, None) => true,
                _ => false,
            };
            if unchanged {
                continue;
            }
            let group = dest.group.get().and_then(Weak::upgrade);
            if let Some(group) = &group
                && let Some(old) = old.as_ref()
                && (next.as_ref().is_none_or(|n| n.docker_id != old.docker_id)
                    || (old.address.is_some()
                        && next.as_ref().and_then(|n| n.address) != old.address))
            {
                group.invalidate(name);
            }
            let started = next.as_ref().is_some_and(|n| n.running);
            dest.instance.store(next.map(Arc::new));
            if started && let Some(group) = group {
                group.external_start();
            }
        }
        Ok(())
    }

    /// Open the event stream before taking a snapshot. Repeat both after reconnect.
    pub async fn subscribe(&self) -> Result<Vec<(String, reqwest::Response)>> {
        let mut streams = Vec::new();
        for project in &self.projects {
            streams.push((project.clone(), self.subscribe_project(project).await?));
        }
        Ok(streams)
    }

    async fn subscribe_project(&self, project: &str) -> Result<reqwest::Response> {
        let filters = serde_json::json!({
            "type":["container"], "event":["create","start","die","destroy","rename","disconnect","pause","unpause"],
            "label":[format!("{PROJECT_LABEL}={project}")]
        }).to_string();
        Ok(tokio::time::timeout(
            Duration::from_secs(5),
            self.request(Method::GET, "/events")
                .query(&[("filters", filters)])
                .send(),
        )
        .await??
        .error_for_status()?)
    }

    pub async fn watch(self: Arc<Self>, project: String, mut events: reqwest::Response) {
        loop {
            // Any nonempty chunk indicates a selected lifecycle event. Refreshing the whole
            // tiny enrolled set also covers multiple JSON events coalesced into one chunk.
            match events.chunk().await {
                Ok(Some(_)) => match self.refresh_project(&project).await {
                    Ok(()) => continue,
                    Err(e) => eprintln!("Docker discovery: {e:#}"),
                },
                Ok(None) => eprintln!("Docker event stream closed"),
                Err(e) => eprintln!("Docker events: {e}"),
            }
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if let Ok(new_stream) = self.subscribe_project(&project).await
                    && self.refresh_project(&project).await.is_ok()
                {
                    events = new_stream;
                    break;
                }
            }
        }
    }

    pub async fn healthy(&self, member: &str) -> bool {
        let dest = &self.destinations[member];
        let Some(discovery) = &dest.discovery else {
            return false;
        };
        let Some(instance) = dest.instance.load_full() else {
            return false;
        };
        let Some(addr) = instance.address else {
            return false;
        };
        self.probes
            .get(format!("http://{addr}{}", discovery.ready_path))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
            && dest
                .instance
                .load()
                .as_ref()
                .is_some_and(|now| Arc::ptr_eq(now, &instance))
    }

    async fn change_running(&self, member: &str, run: bool) -> Result<()> {
        let dest = self.destinations.get(member).context("unknown member")?;
        let discovery = dest
            .discovery
            .as_ref()
            .filter(|discovery| dest.group.get().is_some() && !discovery.compose_only)
            .context("service is not enrolled for lifecycle operations")?;
        self.refresh_project(&discovery.project).await?;
        let instance = dest.instance.load_full();
        let Some(instance) = instance else {
            ensure!(!run, "missing or ambiguous enrolled service {member}");
            return Ok(());
        };
        if instance.running == run {
            return Ok(());
        }
        let id = instance
            .docker_id
            .as_deref()
            .context("instance has no Docker ID")?;
        let action = if run { "start" } else { "stop?t=2" };
        let response = self
            .request(Method::POST, &format!("/containers/{id}/{action}"))
            .timeout(Duration::from_secs(10))
            .send()
            .await?;
        if response.status() != StatusCode::NOT_MODIFIED {
            response.error_for_status()?;
        }
        self.refresh_project(&discovery.project).await?;
        Ok(())
    }
}

#[async_trait]
impl Backend for Docker {
    async fn start(&self, member: &str) -> Result<(), String> {
        self.change_running(member, true)
            .await
            .map_err(|e| format!("{e:#}"))
    }
    async fn stop(&self, member: &str) -> Result<(), String> {
        self.change_running(member, false)
            .await
            .map_err(|e| format!("{e:#}"))
    }
    async fn ready(&self, member: &str) -> Result<(), String> {
        while !self.healthy(member).await {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn config(members: Value) -> Config {
        let routes = members
            .as_array()
            .unwrap()
            .iter()
            .map(|member| {
                json!({"prefix": format!("/{}", member["service"].as_str().unwrap()), "group":"g",
                   "service":member["service"]})
            })
            .collect::<Vec<_>>();
        serde_json::from_value(json!({
            "listen":"127.0.0.1:0", "admin_socket":"admin.sock", "state_dir":"state",
            "docker_socket":"/does/not/exist/docker.sock", "tracking":false,
            "groups":[{"name":"g","compose_only":true,"idle_ms":10,"wait_ms":1000,
                       "max_waiters":1,"members":members}], "routes":routes
        }))
        .unwrap()
    }

    fn container(project: &str, oneoff: bool) -> Container {
        serde_json::from_value(json!({
            "Id":"a".repeat(64), "State":"running",
            "Labels":{(PROJECT_LABEL):project,(SERVICE_LABEL):"web",
                      "com.docker.compose.oneoff":oneoff.to_string()},
            "NetworkSettings":{"Networks":{"blue":{"IPAddress":"127.0.0.2"},
                                           "green":{"IPAddress":"127.0.0.3"}}}
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn fixed_destinations_never_access_docker() {
        let config = config(json!([
            {"service":"http","upstream":"http://127.0.0.1:8080"},
            {"service":"https","upstream":"https://example.com"}
        ]));
        config.validate().unwrap();
        let docker = Docker::new(&config).unwrap();
        let before = docker.destinations["http"].instance.load_full().unwrap();
        assert!(
            docker.destinations["https"]
                .instance
                .load()
                .as_ref()
                .unwrap()
                .origin
                .is_some()
        );
        assert!(docker.subscribe().await.unwrap().is_empty());
        docker.refresh().await.unwrap();
        assert!(docker.change_running("http", false).await.is_err());
        assert!(Arc::ptr_eq(
            &before,
            &docker.destinations["http"].instance.load_full().unwrap()
        ));
        assert_eq!(docker.calls.load(Relaxed), 0);
        assert!(docker.engine.is_none());
    }

    #[test]
    fn discovers_aliases_on_exact_project_and_network() {
        let config = config(json!([
            {"service":"a-web","compose_service":"web","project":"a","network":"blue","port":8000,"ready_path":"/"},
            {"service":"b-web","compose_service":"web","project":"b","network":"green","port":8001,"ready_path":"/"}
        ]));
        config.validate().unwrap();
        let docker = Docker::new(&config).unwrap();
        let rows = [
            container("a", false),
            container("b", false),
            container("a", true),
        ];
        docker.publish_project("a", &rows).unwrap();
        assert_eq!(
            docker.destinations["a-web"]
                .instance
                .load()
                .as_ref()
                .unwrap()
                .address,
            Some("127.0.0.2:8000".parse().unwrap())
        );
        assert!(docker.destinations["b-web"].instance.load().is_none());
        docker.publish_project("b", &rows).unwrap();
        assert_eq!(
            docker.destinations["b-web"]
                .instance
                .load()
                .as_ref()
                .unwrap()
                .address,
            Some("127.0.0.3:8001".parse().unwrap())
        );
        docker
            .publish_project("b", &[container("b", false), container("b", false)])
            .unwrap();
        assert!(docker.destinations["b-web"].instance.load().is_none());
        assert!(docker.destinations["a-web"].instance.load().is_some());
    }

    #[test]
    fn lifecycle_enrollment_accepts_legacy_labels_and_rejects_conflicts() {
        let mut config = config(json!([
            {"service":"web","project":"a","network":"blue","port":8000,"ready_path":"/"}
        ]));
        config.groups[0].compose_only = false;
        config.validate().unwrap();
        let docker = Docker::new(&config).unwrap();
        for (current, legacy, enrolled) in [
            (None, None, false),
            (Some("g"), None, true),
            (None, Some("g"), true),
            (Some("g"), Some("g"), true),
            (Some("other"), Some("g"), false),
            (Some("g"), Some("other"), false),
            (Some("other"), Some("other"), false),
        ] {
            let mut row = container("a", false);
            for (key, value) in [(GROUP_LABEL, current), (LEGACY_GROUP_LABEL, legacy)] {
                if let Some(value) = value {
                    row.labels.insert(key.into(), value.into());
                }
            }
            docker.publish_project("a", &[row]).unwrap();
            assert_eq!(
                docker.destinations["web"].instance.load().is_some(),
                enrolled,
                "current={current:?} legacy={legacy:?}"
            );
        }
    }
}
