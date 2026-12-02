use super::{App, Table, enroll};
use crate::{
    config::{Config, RouteDef},
    docker::{Container, Docker},
    migrate::live::{Plan, plan},
};
use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tokio::{task::JoinHandle, time::Instant};

type Key = (String, String);
// Docker labels are immutable for a container ID. Network membership can change in place.
type Version = Vec<(String, Vec<String>)>;

struct Entry {
    version: Version,
    table: Table,
    replaced: BTreeSet<String>,
    docker: Arc<Docker>,
    tasks: Vec<JoinHandle<()>>,
}
impl Drop for Entry {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Entry {
    async fn start(plan: Plan, version: Version, app: &App) -> Result<Self> {
        let mut docker = Docker::new(&plan.config)?;
        docker.generation = Some(plan.ids);
        docker.calls = app.docker.calls.clone();
        let docker = Arc::new(docker);
        docker.refresh().await?;
        let (table, observers) = enroll(&plan.config, &docker, app.access_log.as_ref()).await?;
        docker.refresh().await?;
        let mut tasks = Vec::new();
        if !observers.is_empty() {
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    for observer in &observers {
                        observer.tick();
                    }
                }
            }));
        }
        if app.request_metrics {
            tasks.push(tokio::spawn(
                docker
                    .clone()
                    .sample_savings(app.access_log.clone().unwrap()),
            ));
        }
        Ok(Self {
            version,
            table,
            replaced: plan.replaced,
            docker,
            tasks,
        })
    }
}

fn overlaps(a: &RouteDef, b: &RouteDef) -> bool {
    (a.entrypoint.is_none() || b.entrypoint.is_none() || a.entrypoint == b.entrypoint)
        && (a.hosts.is_empty()
            || b.hosts.is_empty()
            || a.hosts
                .iter()
                .any(|x| b.hosts.iter().any(|y| x.eq_ignore_ascii_case(y))))
        && (a.path_match.matches(&a.prefix, &b.prefix)
            || b.path_match.matches(&b.prefix, &a.prefix))
}

#[derive(Default)]
struct Inventory {
    entries: BTreeMap<Key, Entry>,
    seen: Option<BTreeMap<Key, Version>>,
    draining: Vec<Entry>,
}

impl Inventory {
    async fn refresh(&mut self, config: &Config, base: &Table, app: &App) -> Result<()> {
        let at = Instant::now();
        let rows = app.docker.labeled_containers().await?;
        let mut grouped = BTreeMap::<Key, Vec<&Container>>::new();
        for r in &rows {
            let l = &r.labels;
            if l.get("com.docker.compose.oneoff")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                continue;
            }
            if let (Some(project), Some(group), Some(_)) = (
                l.get("com.docker.compose.project"),
                l.get("io.routebell.lifecycle.group"),
                l.get("com.docker.compose.service"),
            ) {
                grouped
                    .entry((project.clone(), group.clone()))
                    .or_default()
                    .push(r);
            }
        }
        let versions: BTreeMap<_, _> = grouped
            .iter_mut()
            .map(|(key, rs)| {
                rs.sort_by(|a, b| a.id.cmp(&b.id));
                (
                    key.clone(),
                    rs.iter()
                        .map(|r| (r.id.clone(), r.networks()))
                        .collect::<Version>(),
                )
            })
            .collect();
        if self.seen.as_ref() != Some(&versions) || !self.draining.is_empty() {
            let plans = plans(config, grouped);
            let mut changed = false;
            for key in self.entries.keys().cloned().collect::<Vec<_>>() {
                if !plans.contains_key(&key) || versions[&key] != self.entries[&key].version {
                    let old = self.entries.remove(&key).unwrap();
                    old.docker.retire().await;
                    for group in old.table.groups.values() {
                        group.retire().await;
                    }
                    self.draining.push(old);
                    changed = true;
                }
            }
            self.draining
                .retain(|e| e.table.groups.values().any(|g| g.has_activity()));
            let mut retry = false;
            for (key, p) in plans {
                if self.entries.contains_key(&key) {
                    continue;
                }
                let version = &versions[&key];
                if self.draining.iter().any(|e| {
                    e.version
                        .iter()
                        .any(|(id, _)| version.iter().any(|(next, _)| id == next))
                }) {
                    retry = true;
                    continue;
                }
                match Entry::start(p, version.clone(), app).await {
                    Ok(entry) => {
                        self.entries.insert(key, entry);
                        changed = true;
                    }
                    Err(e) => {
                        eprintln!("discovery enrollment failed for {}/{}: {e:#}", key.0, key.1);
                        retry = true;
                    }
                }
            }
            if changed {
                let mut table = base.clone();
                table.routes.retain(|r| {
                    !self
                        .entries
                        .values()
                        .any(|e| e.replaced.contains(&r.dest.spec.service))
                });
                for entry in self.entries.values() {
                    table.routes.extend(entry.table.routes.iter().cloned());
                    table.groups.extend(entry.table.groups.clone());
                    for (network, dests) in &entry.table.peers {
                        table
                            .peers
                            .entry(network.clone())
                            .or_default()
                            .extend(dests.iter().cloned());
                    }
                }
                table.routes.sort_by_key(|r| std::cmp::Reverse(r.priority));
                app.table.store(Arc::new(table));
            }
            self.seen = (!retry).then_some(versions);
        }
        for ((project, _), entry) in &self.entries {
            entry.docker.publish_listing(project, at, &rows).await?;
        }
        Ok(())
    }
}

// Subscribe first, then list stopped and running containers. Repeat on disconnect
// and periodically reconcile network changes and any missed notifications.
pub(super) async fn watch(config: Config, base: Table, app: Arc<App>) {
    let mut inventory = Inventory::default();
    loop {
        if let Err(e) = stream(&mut inventory, &config, &base, &app).await {
            eprintln!("Docker label discovery: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn stream(inventory: &mut Inventory, config: &Config, base: &Table, app: &App) -> Result<()> {
    let mut events = app.docker.discovery_events().await?;
    loop {
        inventory.refresh(config, base, app).await?;
        tokio::select! {
            chunk=events.chunk()=>{chunk?.context("Docker event stream closed")?;
                tokio::time::sleep(Duration::from_millis(100)).await;}
            _=tokio::time::sleep(Duration::from_secs(15))=>{}
        }
    }
}

fn plans(config: &Config, grouped: BTreeMap<Key, Vec<&Container>>) -> BTreeMap<Key, Plan> {
    let mut plans = BTreeMap::new();
    for ((project, group), members) in grouped {
        match plan(config, &project, &group, &members) {
            Ok(p) => {
                plans.insert((project, group), p);
            }
            Err(e) => eprintln!("discovery skipped {project}/{group}: {e}"),
        }
    }
    let mut conflicts = BTreeSet::new();
    for (key, p) in &plans {
        if p.config.routes.iter().any(|r| {
            config
                .routes
                .iter()
                .any(|s| !p.replaced.contains(&s.service) && overlaps(s, r))
        }) {
            conflicts.insert(key.clone());
        }
        for (other, q) in plans.range(..key.clone()) {
            if p.config.groups[0].name == q.config.groups[0].name
                || p.config.routes.iter().any(|a| {
                    q.config.routes.iter().any(|b| {
                        a.priority.unwrap_or(a.prefix.len() as i64)
                            == b.priority.unwrap_or(b.prefix.len() as i64)
                            && overlaps(a, b)
                    })
                })
            {
                conflicts.extend([key.clone(), other.clone()]);
            }
        }
    }
    for key in conflicts {
        plans.remove(&key);
        eprintln!(
            "discovery rejected conflicting routes or group name: {}/{}",
            key.0, key.1
        );
    }
    plans
}
