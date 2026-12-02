use super::{input, snapshot::Record};
use crate::{config::identifier, migrate::Labels};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
pub(super) struct Service {
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    depends_on: BTreeMap<String, Value>,
}
pub(super) type Specs = BTreeMap<String, BTreeMap<String, Service>>;

pub(super) async fn load(bin: &str, files: &[&str]) -> Result<Specs> {
    #[derive(Deserialize)]
    struct Model {
        name: String,
        services: BTreeMap<String, Service>,
    }
    let mut specs = Specs::new();
    for file in files {
        let raw = input::docker(
            bin,
            &["compose", "-f", file, "config", "--format", "json"],
            "could not resolve lifecycle Compose labels",
        )
        .await?;
        let mut model: Model =
            serde_json::from_value(input::json(&raw, "invalid lifecycle Compose model")?)
                .map_err(|_| anyhow::anyhow!("invalid lifecycle Compose services"))?;
        model.services.retain(|_, s| {
            s.labels = std::mem::take(&mut s.labels)
                .into_iter()
                .filter_map(|(k, v)| {
                    Some((k.strip_prefix("io.routebell.lifecycle.")?.to_owned(), v))
                })
                .collect();
            !s.labels.is_empty()
        });
        ensure!(
            identifier(&model.name) && specs.insert(model.name, model.services).is_none(),
            "invalid or duplicate lifecycle Compose project"
        );
    }
    Ok(specs)
}

pub(in crate::migrate) fn policy(
    group: &mut Value,
    member: &mut Value,
    labels: &Labels,
) -> Result<()> {
    for (label, value) in labels {
        let (field, setting) = match label.as_str() {
            "group" | "port" => continue,
            "idle-ms" => ("idle_ms", json!(value.parse::<u64>()?)),
            "wait-ms" => ("wait_ms", json!(value.parse::<u64>()?)),
            "observe-only" => (
                "observe_only",
                json!(value.to_ascii_lowercase().parse::<bool>()?),
            ),
            "idle-action" | "member-idle-action" => {
                ensure!(
                    matches!(value.as_str(), "pause" | "stop"),
                    "invalid {label}"
                );
                if label == "member-idle-action" {
                    member["idle_action"] = json!(value);
                    continue;
                }
                ("idle_action", json!(value))
            }
            "ready-path" => {
                member["ready_path"] = json!(value);
                continue;
            }
            "resume-ready-path" => {
                member["resume_ready_path"] = json!(value);
                continue;
            }
            "stop-timeout-secs" => {
                member["stop_timeout_secs"] = json!(value.parse::<u64>()?);
                continue;
            }
            _ => bail!("unrecognized lifecycle label {label}"),
        };
        ensure!(
            group.get(field).is_none_or(|old| old == &setting),
            "conflicting {label} labels for {}",
            group["name"]
        );
        group[field] = setting;
    }
    if member.get("ready_path").is_none() {
        member["docker_health"] = json!(true);
    }
    Ok(())
}

pub(super) fn apply(config: &mut Value, specs: Specs, records: &[Record]) -> Result<()> {
    if specs.values().all(BTreeMap::is_empty) {
        return Ok(());
    }
    let mut existing = BTreeMap::new();
    let mut aliases = BTreeSet::new();
    for group in config["groups"].as_array().context("expected groups")? {
        let members = group["members"].as_array().context("expected members")?;
        for m in members {
            let alias = m["service"].as_str().context("missing service")?;
            aliases.insert(alias.to_owned());
            let project = m["project"]
                .as_str()
                .or(config["project"].as_str())
                .context("missing project")?;
            let name = m["compose_service"].as_str().unwrap_or(alias);
            existing.insert((project, name), (group, m));
        }
    }
    let mut live = BTreeMap::<_, Vec<_>>::new();
    for rec in records {
        live.entry((rec.project.as_str(), rec.service.as_str()))
            .or_default()
            .push(rec);
    }
    let mut replacements = BTreeMap::new();
    let mut additions = BTreeMap::<String, Value>::new();
    for (project, services) in &specs {
        let mut names = BTreeMap::new();
        for name in services.keys() {
            let key = (project.as_str(), name.as_str());
            ensure!(
                live.get(&key).is_some_and(|rows| rows.len() == 1),
                "{project}/{name} must have exactly one Compose container"
            );
            let alias = if let Some((_, m)) = existing.get(&key) {
                m["service"].as_str().unwrap().to_owned()
            } else {
                let alias = format!("{project}.{name}");
                ensure!(
                    aliases.insert(alias.clone()),
                    "duplicate Routebell service name {alias}"
                );
                alias
            };
            names.insert(name, alias);
        }
        for (name, svc) in services {
            let group = svc
                .labels
                .get("group")
                .filter(|s| identifier(s))
                .with_context(|| format!("{project}/{name} needs a valid lifecycle group"))?;
            let key = (project.as_str(), name.as_str());
            let (network, port) = if let Some((previous, m)) = existing.get(&key) {
                ensure!(
                    previous["members"].as_array().unwrap().len() == 1,
                    "{project}/{name} requires an individual migrated group"
                );
                replacements.insert(previous["name"].as_str().unwrap().to_owned(), group.clone());
                (m["network"].clone(), m["port"].clone())
            } else {
                let [network] = live[&key][0].networks.as_slice() else {
                    bail!("{project}/{name} requires one Docker network and a lifecycle port");
                };
                let port = svc
                    .labels
                    .get("port")
                    .context("missing lifecycle port")?
                    .parse::<u16>()?;
                (json!(network), json!(port))
            };
            let mut deps = Vec::new();
            for dep in svc.depends_on.keys() {
                ensure!(
                    services.get(dep).and_then(|s| s.labels.get("group")) == Some(group),
                    "{project}/{name} depends on {dep} outside its lifecycle group"
                );
                deps.push(&names[dep]);
            }
            let mut member = json!({
                "service": names[name], "compose_service": name, "project": project,
                "network": network, "port": port, "depends_on": deps
            });
            let entry = additions.entry(group.clone()).or_insert_with(|| {
                json!({
                    "name": group, "compose_only": true, "tracking": true,
                    "max_waiters": 64, "members": []
                })
            });
            policy(entry, &mut member, &svc.labels)?;
            entry["members"].as_array_mut().unwrap().push(member);
        }
    }
    let groups = config["groups"].as_array_mut().unwrap();
    groups.retain(|g| !replacements.contains_key(g["name"].as_str().unwrap()));
    ensure!(
        !groups
            .iter()
            .any(|g| additions.contains_key(g["name"].as_str().unwrap())),
        "a lifecycle group name conflicts with an existing route group"
    );
    for mut g in additions.into_values() {
        if g.get("idle_ms").is_none() {
            g["idle_ms"] = json!(600_000);
        }
        if g.get("wait_ms").is_none() {
            g["wait_ms"] = json!(120_000);
        }
        groups.push(g);
    }
    for r in config["routes"].as_array_mut().unwrap() {
        if let Some(g) = replacements.get(r["group"].as_str().unwrap()) {
            r["group"] = json!(g);
        }
    }
    config["tracking"] = json!(true);
    Ok(())
}
