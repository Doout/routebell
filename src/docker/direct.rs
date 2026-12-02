mod procfs;

use super::{Container, Docker, GROUP_LABEL, LEGACY_GROUP_LABEL, PROJECT_LABEL, SERVICE_LABEL};
use anyhow::Result;
use reqwest::Method;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{Instant, MissedTickBehavior},
};

const PORT: &str = "io.routebell.direct.port";
const IDLE: &str = "io.routebell.direct.idle-ms";
const DISCOVERY: Duration = Duration::from_secs(3);

pub(super) struct Policy {
    pub port: u16,
    idle: Duration,
}

struct Target {
    policy: Policy,
    project: String,
    group: String,
    pid: u32,
    paused: bool,
    quiet_since: Instant,
    traffic: Option<(u64, u64)>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspection {
    state: State,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct State {
    pid: u32,
    paused: bool,
    running: bool,
}

impl Docker {
    pub(super) fn direct_policy(&self, row: &Container) -> Option<Policy> {
        self.direct_proc.as_ref()?;
        let labels = &row.labels;
        let port = labels.get(PORT)?.parse().ok().filter(|p| *p != 0)?;
        let project = labels.get(PROJECT_LABEL)?;
        let service = labels.get(SERVICE_LABEL)?;
        if self.direct_project.as_ref().is_some_and(|p| p != project)
            || row.id.len() != 64
            || !row.id.bytes().all(|b| b.is_ascii_hexdigit())
            || row.host_config.network_mode.starts_with("container:")
            || matches!(row.host_config.network_mode.as_str(), "" | "host" | "none")
            || labels
                .get("com.docker.compose.oneoff")
                .is_some_and(|s| s.eq_ignore_ascii_case("true"))
            || labels.keys().any(|k| {
                k == GROUP_LABEL
                    || k == LEGACY_GROUP_LABEL
                    || k.starts_with("io.routebell.lifecycle.")
            })
            || self
                .destinations
                .values()
                .filter_map(|d| d.discovery.as_ref())
                .any(|d| {
                    (d.tracked || d.observe_only) && d.project == *project && d.service == *service
                })
        {
            return None;
        }
        let ms = match labels.get(IDLE) {
            Some(v) => v.parse().ok()?,
            None => 300_000,
        };
        (ms > 0).then_some(Policy {
            port,
            idle: Duration::from_millis(ms),
        })
    }

    async fn direct_state(&self, id: &str) -> Result<State> {
        Ok(self
            .request(Method::GET, &format!("/containers/{id}/json"))
            .timeout(Duration::from_secs(2))
            .send()
            .await?
            .error_for_status()?
            .json::<Inspection>()
            .await?
            .state)
    }

    async fn discover_direct(&self, targets: &mut HashMap<String, Target>) -> Result<()> {
        let filters = serde_json::json!({"label":[PORT]}).to_string();
        let rows: Vec<Container> = self
            .request(Method::GET, "/containers/json")
            .query(&[("filters", filters)])
            .timeout(Duration::from_secs(2))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let mut seen = HashSet::new();
        for row in rows {
            let Some(policy) = self.direct_policy(&row) else {
                continue;
            };
            seen.insert(row.id.clone());
            // Inspect each generation: restarting an existing container also changes its PID.
            let state = match self.direct_state(&row.id).await {
                Ok(s) if s.running && s.pid > 0 => s,
                Ok(_) => {
                    targets.remove(&row.id);
                    continue;
                }
                Err(e) => {
                    eprintln!("direct wake inspect {}: {e:#}", &row.id[..12]);
                    continue;
                }
            };
            if targets
                .get(&row.id)
                .is_none_or(|t| t.pid != state.pid || t.paused != state.paused)
            {
                eprintln!(
                    "direct wake watching {} on TCP {}",
                    &row.id[..12],
                    policy.port
                );
                let project = &row.labels[PROJECT_LABEL];
                let service = &row.labels[SERVICE_LABEL];
                let group = self
                    .destinations
                    .values()
                    .find(|d| {
                        d.discovery.as_ref().is_some_and(|spec| {
                            &spec.project == project && &spec.service == service
                        })
                    })
                    .map_or_else(
                        || format!("{project}.{service}"),
                        |dest| dest.group_name.clone(),
                    );
                targets.insert(
                    row.id,
                    Target {
                        project: row.labels[PROJECT_LABEL].clone(),
                        group,
                        policy,
                        pid: state.pid,
                        paused: state.paused,
                        traffic: None,
                        quiet_since: Instant::now(),
                    },
                );
            }
        }
        targets.retain(|id, _| seen.contains(id));
        Ok(())
    }

    async fn tick_direct(
        &self,
        root: &Path,
        id: &str,
        target: &mut Target,
        log: Option<&crate::ingress::AccessLog>,
    ) -> Result<()> {
        let net = root.join(target.pid.to_string()).join("net");
        let paused = target.paused;
        let port = target.policy.port;
        let due = target.quiet_since.elapsed() >= target.policy.idle;
        let sample = tokio::task::spawn_blocking(move || -> Result<_> {
            let traffic = if paused {
                None
            } else {
                Some(procfs::traffic(&net)?)
            };
            let sockets = (paused || due)
                .then(|| procfs::sockets(&net, port))
                .transpose()?;
            Ok((traffic, sockets))
        })
        .await?;
        let (traffic, sockets) = match sample {
            Ok(sample) => sample,
            Err(err) => {
                target.quiet_since = Instant::now();
                if paused {
                    self.transition(id, "unpause", 2).await?;
                    target.paused = false;
                    if let Some(log) = log {
                        log.lifecycle(&target.group, "resumed", "activity_probe_failed", None);
                    }
                }
                return Err(err.context("reading container network activity"));
            }
        };
        if !paused && traffic != target.traffic {
            target.traffic = traffic;
            target.quiet_since = Instant::now();
            return Ok(());
        }
        let Some(sockets) = sockets else {
            return Ok(());
        };
        if paused && !sockets.pending && sockets.listening {
            return Ok(());
        }
        if !paused && (!sockets.listening || sockets.pending) {
            target.quiet_since = Instant::now();
            return Ok(());
        }
        // Never act on a sample from an earlier PID or an external state transition.
        let state = self.direct_state(id).await?;
        if !state.running || state.pid != target.pid || state.paused != paused {
            return Ok(());
        }
        let action = if paused { "unpause" } else { "pause" };
        self.transition(id, action, 2).await?;
        if let Some(log) = log {
            let (event, reason) = if paused {
                (
                    "resumed",
                    if sockets.pending {
                        "pending_tcp"
                    } else {
                        "listener_missing"
                    },
                )
            } else {
                ("slept", "idle_timeout")
            };
            log.lifecycle(&target.group, event, reason, None);
        }
        target.paused = !paused;
        target.quiet_since = Instant::now();
        target.traffic = None;
        // Publish watcher-initiated transitions immediately. A Docker event can arrive
        // before the container list reflects the new state.
        if self.projects.contains(&target.project) {
            self.refresh_project(&target.project).await?;
        }
        eprintln!("direct wake {action} {} TCP {port}", &id[..12]);
        Ok(())
    }

    pub(crate) async fn watch_direct(
        self: Arc<Self>,
        root: PathBuf,
        log: Option<Arc<crate::ingress::AccessLog>>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut targets = HashMap::new();
        let mut refresh = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut failures = HashSet::new();
        loop {
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                _ = tick.tick() => {}
            }
            if Instant::now() >= refresh {
                if let Err(err) = self.discover_direct(&mut targets).await {
                    eprintln!("direct wake discovery: {err:#}");
                }
                failures.retain(|id| targets.contains_key(id));
                refresh = Instant::now() + DISCOVERY;
            }
            for (id, target) in &mut targets {
                match self.tick_direct(&root, id, target, log.as_deref()).await {
                    Err(e) if failures.insert(id.clone()) => {
                        eprintln!("direct wake {}: {e:#}", &id[..12])
                    }
                    Ok(()) => {
                        failures.remove(id);
                    }
                    _ => {}
                }
            }
        }
        for (id, target) in targets {
            if target.paused
                && let Err(err) = self.transition(&id, "unpause", 2).await
            {
                eprintln!("direct wake shutdown {}: {err:#}", &id[..12]);
            }
        }
    }
}
