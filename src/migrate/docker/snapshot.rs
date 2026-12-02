use super::{input, lifecycle::Specs};
use crate::migrate::compose::Compose;
use crate::{
    config::identifier,
    migrate::{Labels, fields::boolean},
};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

const FORMAT: &str = "[{{json .Id}},{{json .Config.Labels}},[{{range $name, $net := .NetworkSettings.Networks}}{{json $name}},{{end}}null]]";
pub(super) struct Record {
    pub project: String,
    pub service: String,
    pub networks: Vec<String>,
    labels: Labels,
}
async fn ids(bin: &str, running: bool, project: Option<&str>) -> Result<BTreeSet<String>> {
    let mut args = vec!["ps", "--no-trunc", "--format", "{{.ID}}"];
    if !running {
        args.push("--all");
    }
    let filter;
    if let Some(name) = project {
        filter = format!("label=com.docker.compose.project={name}");
        args.extend(["--filter", &filter]);
    }
    let raw = input::docker(bin, &args, "Docker could not list containers").await?;
    let mut set = BTreeSet::new();
    for id in std::str::from_utf8(&raw)?.lines() {
        ensure!(
            id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && set.insert(id.to_owned()),
            "Docker returned an invalid container ID list"
        );
    }
    Ok(set)
}
async fn selection(bin: &str, running: bool, specs: &Specs) -> Result<BTreeSet<String>> {
    let mut set = ids(bin, running, None).await?;
    if running {
        for project in specs.keys() {
            set.extend(ids(bin, false, Some(project)).await?);
        }
    }
    Ok(set)
}

fn record(labels: Labels, networks: Vec<String>) -> Result<Option<Record>> {
    let mut routing = Labels::new();
    for (original, value) in &labels {
        let key = original.to_ascii_lowercase();
        ensure!(
            !key.starts_with("sablier.")
                && !key.starts_with("sablierapp.dev/")
                && !matches!(
                    original.as_str(),
                    "io.routebell.group" | "io.wayproxy.group"
                ),
            "container has lifecycle labels requiring explicit migration"
        );
        if key.starts_with("traefik.") {
            ensure!(
                routing.insert(key, value.clone()).is_none(),
                "duplicate case-insensitive Traefik labels"
            );
        }
    }
    let enabled = boolean(routing.get("traefik.enable"), false, "traefik.enable")?;
    let project = labels
        .get("com.docker.compose.project")
        .filter(|s| identifier(s));
    let service = labels
        .get("com.docker.compose.service")
        .filter(|s| identifier(s));
    let oneoff = labels
        .get("com.docker.compose.oneoff")
        .is_some_and(|s| s.eq_ignore_ascii_case("true"));
    let (Some(project), Some(service), false) = (project, service, oneoff) else {
        ensure!(
            !enabled,
            "exposed container requires ordinary Compose project and service labels"
        );
        return Ok(None);
    };
    if enabled {
        for key in routing
            .keys()
            .filter_map(|s| s.strip_prefix("traefik.http.middlewares."))
        {
            if let Some((_, fields)) = key.split_once('.')
                && let Some((kind, _)) = fields.split_once('.')
            {
                ensure!(
                    matches!(
                        kind,
                        "stripprefix" | "addprefix" | "replacepath" | "redirectscheme"
                    ),
                    "{project}/{service} has middleware labels requiring separate reviewed migration"
                );
            }
        }
    } else {
        routing.clear();
    }
    Ok(Some(Record {
        project: project.clone(),
        service: service.clone(),
        networks,
        labels: routing,
    }))
}

pub(super) async fn read(bin: &str, running: bool, specs: &Specs) -> Result<Vec<Record>> {
    let selected = selection(bin, running, specs).await?;
    let order: Vec<_> = selected.iter().map(String::as_str).collect();
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    for batch in order.chunks(128) {
        let mut args = vec!["inspect", "--type", "container", "--format", FORMAT];
        args.extend_from_slice(batch);
        let raw = input::docker(
            bin,
            &args,
            "Docker could not inspect the selected containers",
        )
        .await?;
        for line in std::str::from_utf8(&raw)?.lines() {
            let (id, labels, mut nets): (String, Option<Labels>, Vec<Option<String>>) =
                serde_json::from_value(input::json(
                    line.as_bytes(),
                    "invalid projected inspect JSON",
                )?)
                .map_err(|_| anyhow::anyhow!("unexpected Docker inspect fields"))?;
            ensure!(
                batch.contains(&id.as_str()) && seen.insert(id),
                "Docker returned an unexpected or duplicate container inspection"
            );
            ensure!(
                nets.pop() == Some(None),
                "Docker returned invalid network membership"
            );
            let networks = nets
                .into_iter()
                .map(|n| n.filter(|n| identifier(n)).context("invalid network name"))
                .collect::<Result<_>>()?;
            if let Some(rec) = record(labels.unwrap_or_default(), networks)? {
                records.push(rec);
            }
        }
    }
    ensure!(
        seen == selected && selection(bin, running, specs).await? == selected,
        "Docker containers changed while reading the snapshot; retry the export"
    );
    Ok(records)
}

pub(super) fn projects(records: &[Record]) -> Result<BTreeMap<String, Compose>> {
    let mut counts = BTreeMap::new();
    for r in records {
        *counts.entry((&r.project, &r.service)).or_insert(0usize) += 1;
    }
    let mut owners = BTreeMap::new();
    let mut projects = BTreeMap::<String, Compose>::new();
    for r in records.iter().filter(|r| !r.labels.is_empty()) {
        let (project, service) = (&r.project, &r.service);
        let count = counts[&(project, service)];
        ensure!(
            count == 1,
            "{project}/{service} has {count} containers in the snapshot"
        );
        for fields in r
            .labels
            .keys()
            .filter_map(|s| s.strip_prefix("traefik.http."))
        {
            let mut parts = fields.splitn(3, '.');
            if let (Some(kind @ ("routers" | "services" | "middlewares")), Some(name), Some(_)) =
                (parts.next(), parts.next(), parts.next())
            {
                let owner = owners.entry((kind, name)).or_insert((project, service));
                ensure!(
                    *owner == (project, service),
                    "{project}/{service} has a Docker-provider {kind} name also defined by {}/{}",
                    owner.0,
                    owner.1
                );
            }
        }
        projects
            .entry(project.clone())
            .or_insert_with(|| Compose::snapshot(project))
            .add_container(service, &r.labels, &r.networks);
    }
    ensure!(
        !projects.is_empty(),
        "no explicitly exposed Compose services found"
    );
    Ok(projects)
}
