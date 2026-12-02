mod backend;
mod direct;
mod events;
mod savings;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwapOption;
use reqwest::{Client, Method};
use serde::Deserialize;
use tokio::sync::Mutex;
use wayframe_http::forward::Origin;

use crate::{
    config::{Config, IdleAction, Service},
    lifecycle::Group,
};

const API: &str = "http://localhost/v1.44";
const GROUP_LABEL: &str = "io.routebell.group";
const LEGACY_GROUP_LABEL: &str = "io.wayproxy.group";
const PROJECT_LABEL: &str = "com.docker.compose.project";
const SERVICE_LABEL: &str = "com.docker.compose.service";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Container {
    pub(crate) id: String,
    pub(crate) labels: HashMap<String, String>,
    state: String,
    network_settings: NetworkSettings,
    #[serde(default)]
    host_config: HostConfig,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct HostConfig {
    network_mode: String,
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

impl Container {
    pub(crate) fn networks(&self) -> Vec<String> {
        let mut names: Vec<_> = self.network_settings.networks.keys().cloned().collect();
        names.sort();
        names
    }
}
pub struct Instance {
    docker_id: Option<String>,
    pub(crate) address: Option<SocketAddr>,
    pub origin: Option<Origin>,
    running: bool,
    stopped: bool,
    direct: bool,
    pub(crate) paused: bool,
    resumed: bool,
}

/// The warm path reads only this published snapshot.
pub struct Destination {
    pub spec: Service,
    group_name: String,
    discovery: Option<Discovery>,
    pub group: OnceLock<Weak<Group>>,
    pub observer: OnceLock<Arc<crate::lifecycle::observe::Observer>>,
    pub instance: ArcSwapOption<Instance>,
}

struct Discovery {
    project: String,
    network: String,
    service: String,
    port: u16,
    compose_only: bool,
    tracked: bool,
    observe_only: bool,
    idle_action: IdleAction,
}

pub struct Docker {
    engine: Option<Client>,
    pub(crate) direct_proc: Option<PathBuf>,
    direct_project: Option<String>,
    probes: Client,
    projects: BTreeSet<String>,
    pub destinations: BTreeMap<String, Arc<Destination>>,
    pub calls: Arc<AtomicU64>,
    refresh_lock: Mutex<tokio::time::Instant>,
    pub(super) generation: Option<BTreeMap<String, String>>,
    lifecycle_enabled: tokio::sync::RwLock<bool>,
}

impl Destination {
    pub(crate) fn network(&self) -> Option<&str> {
        self.discovery.as_ref().map(|d| d.network.as_str())
    }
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
                            stopped: false,
                            direct: false,
                            paused: false,
                            resumed: false,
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
                            compose_only: group.compose_only,
                            observe_only: group.observe_only,
                            tracked: config.tracking && group.tracking,
                            idle_action: member.idle_action.unwrap_or(group.idle_action),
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
                        observer: OnceLock::new(),
                        instance: ArcSwapOption::from(instance),
                    }),
                );
            }
        }
        let direct_proc = std::env::var_os("ROUTEBELL_HOST_PROC")
            .filter(|_| config.tracking)
            .map(PathBuf::from);
        if let Some(root) = &direct_proc {
            ensure!(
                root.is_absolute() && root.join("self/net/tcp").is_file(),
                "ROUTEBELL_HOST_PROC must point to the Docker host's procfs"
            );
        }
        let engine = (!projects.is_empty() || direct_proc.is_some() || config.docker_discovery)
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
            direct_proc,
            direct_project: std::env::var("ROUTEBELL_DIRECT_PROJECT").ok(),
            probes: Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(350))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            destinations,
            calls: Arc::default(),
            refresh_lock: Mutex::new(tokio::time::Instant::now()),
            generation: None,
            lifecycle_enabled: tokio::sync::RwLock::new(true),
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

    pub(crate) async fn retire(&self) {
        *self.lifecycle_enabled.write().await = false;
    }
    pub async fn refresh(&self) -> Result<()> {
        for project in &self.projects {
            self.refresh_project(project).await?;
        }
        Ok(())
    }

    async fn refresh_project(&self, project: &str) -> Result<()> {
        let mut last = self.refresh_lock.lock().await;
        let started = tokio::time::Instant::now();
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
        self.publish_project(project, &rows)?;
        *last = started;
        Ok(())
    }

    pub(crate) async fn publish_listing(
        &self,
        project: &str,
        at: tokio::time::Instant,
        rows: &[Container],
    ) -> Result<()> {
        let mut last = self.refresh_lock.lock().await;
        if at >= *last {
            self.publish_project(project, rows)?;
            *last = at;
        }
        Ok(())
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
                let enrolled = if discovery.compose_only {
                    !discovery.tracked
                        || (group.is_none_or(|value| value == &dest.group_name)
                            && legacy_group.is_none_or(|value| value == &dest.group_name)
                            && row
                                .network_settings
                                .networks
                                .contains_key(&discovery.network))
                } else {
                    group.or(legacy_group) == Some(&dest.group_name)
                        && legacy_group.is_none_or(|value| value == &dest.group_name)
                };
                row.labels.get(PROJECT_LABEL) == Some(&discovery.project)
                    && enrolled
                    && row.labels.get(SERVICE_LABEL) == Some(&discovery.service)
                    && !row
                        .labels
                        .get("com.docker.compose.oneoff")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            });
            let candidate = matches.next();
            let unique = matches.next().is_none();
            let old = dest.instance.load();
            let next = candidate
                .filter(|row| {
                    unique
                        && self
                            .generation
                            .as_ref()
                            .is_none_or(|ids| ids.get(name) == Some(&row.id))
                })
                .map(|row| -> Result<Instance> {
                    ensure!(
                        row.id.len() == 64 && row.id.bytes().all(|b| b.is_ascii_hexdigit()),
                        "invalid Docker ID"
                    );
                    let running = row.state == "running";
                    let paused = row.state == "paused";
                    let direct = self
                        .direct_policy(row)
                        .is_some_and(|p| p.port == discovery.port);
                    let address = row
                        .network_settings
                        .networks
                        .get(&discovery.network)
                        .and_then(|net| net.ip.parse::<IpAddr>().or_else(|_| net.ipv6.parse()).ok())
                        .filter(|_| running || (paused && direct))
                        .map(|ip| SocketAddr::new(ip, discovery.port));
                    let resumed = running
                        && old.as_ref().is_some_and(|previous| {
                            previous.docker_id.as_ref() == Some(&row.id)
                                && (previous.paused || previous.resumed)
                        });
                    Ok(Instance {
                        docker_id: Some(row.id.clone()),
                        origin: address.map(|a| format!("http://{a}").parse()).transpose()?,
                        address,
                        running,
                        stopped: row.state == "exited",
                        direct,
                        paused,
                        resumed,
                    })
                })
                .transpose()?;
            let unchanged = match (old.as_ref(), next.as_ref()) {
                (Some(a), Some(b)) => {
                    a.docker_id == b.docker_id
                        && a.address == b.address
                        && a.running == b.running
                        && a.paused == b.paused
                        && a.stopped == b.stopped
                        && a.direct == b.direct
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
    fn direct_pause_keeps_only_the_enrolled_proxy_port_reachable() {
        let cfg = config(
            json!([{"service":"web","project":"a","network":"blue","port":8000,"ready_path":"/"}]),
        );
        let mut docker = Docker::new(&cfg).unwrap();
        docker.direct_proc = Some("/proc".into());
        docker.direct_project = Some("a".into());
        let mut row = container("a", false);
        row.host_config.network_mode = "blue".into();
        row.state = "paused".into();
        for (port, reachable) in [("0", false), ("8001", false), ("8000", true)] {
            row.labels
                .insert("io.routebell.direct.port".into(), port.into());
            docker
                .publish_project("a", std::slice::from_ref(&row))
                .unwrap();
            assert_eq!(
                docker.destinations["web"]
                    .instance
                    .load()
                    .as_ref()
                    .unwrap()
                    .origin
                    .is_some(),
                reachable
            );
        }
        row.labels
            .insert("io.routebell.lifecycle.group".into(), "g".into());
        assert!(docker.direct_policy(&row).is_none());
        row.labels.remove("io.routebell.lifecycle.group");
        row.host_config.network_mode = "host".into();
        assert!(docker.direct_policy(&row).is_none());
        row.host_config.network_mode = "blue".into();
        docker.direct_project = Some("elsewhere".into());
        assert!(docker.direct_policy(&row).is_none());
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
    #[test]
    fn tracked_compose_members_require_the_exact_project_service_and_network() {
        let mut config = config(json!([
            {"service":"web","project":"a","network":"blue","port":8000,"docker_health":true,"stop_timeout_secs":60}
        ]));
        config.tracking = true;
        config.groups[0].wait_ms = 90_000;
        config.validate().unwrap();
        let docker = Docker::new(&config).unwrap();
        let row = container("a", false);
        docker.publish_project("a", &[row]).unwrap();
        assert!(docker.destinations["web"].instance.load().is_some());
        let mut row = container("a", false);
        row.network_settings.networks.remove("blue");
        docker.publish_project("a", &[row]).unwrap();
        assert!(docker.destinations["web"].instance.load().is_none());
        let mut row = container("a", false);
        row.labels.insert(GROUP_LABEL.into(), "other".into());
        docker.publish_project("a", &[row]).unwrap();
        assert!(docker.destinations["web"].instance.load().is_none());
    }
    #[test]
    fn unpause_resumes_the_existing_instance_and_a_restart_requires_cold_readiness() {
        let config = config(json!([
            {"service":"web","project":"a","network":"blue","port":8000,"docker_health":true}
        ]));
        let docker = Docker::new(&config).unwrap();
        for (state, address, resumed) in [
            ("running", true, false),
            ("paused", false, false),
            ("running", true, true),
            ("exited", false, false),
            ("running", true, false),
        ] {
            let mut row = container("a", false);
            row.state = state.into();
            docker.publish_project("a", &[row]).unwrap();
            let instance = docker.destinations["web"].instance.load_full().unwrap();
            assert_eq!(instance.origin.is_some(), address, "{state}");
            assert_eq!(instance.resumed, resumed, "{state}");
        }
    }
    #[test]
    fn member_idle_action_can_override_the_group_default() {
        let mut config = config(json!([
            {"service":"web","project":"a","network":"blue","port":8000,"ready_path":"/","idle_action":"stop"},
            {"service":"db","project":"a","network":"blue","port":5432,"docker_health":true}
        ]));
        config.groups[0].idle_action = IdleAction::Pause;
        config.validate().unwrap();
        let docker = Docker::new(&config).unwrap();
        let action = |service| {
            docker.destinations[service]
                .discovery
                .as_ref()
                .unwrap()
                .idle_action
        };
        assert!(matches!(action("web"), IdleAction::Stop));
        assert!(matches!(action("db"), IdleAction::Pause));
    }
}
