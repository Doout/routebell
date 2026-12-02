//! Translate the labels that Compose actually placed on a group of containers.
//! The migration CLI and live discovery share the same router and policy parsers.
use super::{
    Labels, MigrationOptions,
    compose::{self, Compose},
    docker::lifecycle::policy,
};
use crate::{
    config::{Config, RouteDef, identifier},
    docker::Container,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct Plan {
    pub config: Config,
    pub ids: BTreeMap<String, String>,
    pub replaced: BTreeSet<String>,
}

pub(crate) fn plan(base: &Config, project: &str, group: &str, rows: &[&Container]) -> Result<Plan> {
    ensure!(
        identifier(project) && identifier(group),
        "invalid project or group name"
    );
    let qualified = format!("{project}.{group}");
    ensure!(
        !base
            .groups
            .iter()
            .any(|g| g.name == qualified && (g.tracking || g.observe_only)),
        "group name is reserved by static configuration"
    );
    let mut aliases = BTreeMap::new();
    let mut routed = Compose::snapshot(project);
    let mut routes = Vec::<RouteDef>::new();
    let mut replaced = BTreeSet::new();
    let mut pinned = BTreeMap::new();
    let mut settings =
        json!({"name":qualified,"tracking":true,"compose_only":true,"max_waiters":64,"members":[]});
    let mut new_routes = false;
    let mut resolver = None;
    for row in rows {
        let service = &row.labels["com.docker.compose.service"];
        ensure!(
            identifier(service) && !aliases.contains_key(service),
            "missing or replicated Compose service"
        );
        let alias = format!("{project}.{service}");
        let bound = static_backend(
            base,
            project,
            service,
            &alias,
            &qualified,
            &mut routes,
            &mut replaced,
        )?;
        if bound.is_none()
            && super::fields::boolean(row.labels.get("traefik.enable"), false, "traefik.enable")?
        {
            let labels: Labels = row
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (key, value) in &row.labels {
                if key.to_ascii_lowercase().ends_with(".tls.certresolver") {
                    ensure!(
                        resolver.is_none_or(|r| r == value),
                        "inconsistent TLS resolver"
                    );
                    resolver = Some(value.as_str());
                }
            }
            routed.add_container(service, &labels, &row.networks());
            new_routes = true;
        }
        pinned.insert(alias.clone(), row.id.clone());
        aliases.insert(service.clone(), (alias, bound));
    }
    if new_routes {
        let options = MigrationOptions {
            exposed_by_default: false,
            provider_network: base.network.as_deref(),
            resolver,
            accept_tls_domains: true,
        };
        let candidate =
            compose::docker_candidate(&routed, options, &Value::Null, &mut BTreeSet::new())?;
        for g in candidate["groups"].as_array().unwrap() {
            let m = &g["members"][0];
            let (_, bound) = aliases
                .get_mut(m["service"].as_str().context("missing route service")?)
                .context("unknown service")?;
            *bound = Some((
                m["network"].as_str().context("missing network")?.into(),
                serde_json::from_value(m["port"].clone())?,
            ));
        }
        for mut route in serde_json::from_value::<Vec<RouteDef>>(candidate["routes"].clone())? {
            route.service = aliases[&route.service].0.clone();
            route.group = qualified.clone();
            routes.push(route);
        }
    }
    ensure!(!routes.is_empty(), "group has no HTTP route");
    for row in rows {
        let service = &row.labels["com.docker.compose.service"];
        let labels: Labels = row
            .labels
            .iter()
            .filter_map(|(k, v)| {
                Some((k.strip_prefix("io.routebell.lifecycle.")?.into(), v.clone()))
            })
            .collect();
        let (alias, bound) = &aliases[service];
        let networks = row.networks();
        let (network, port) = match bound {
            Some((network, port)) => {
                ensure!(networks.contains(network), "selected network is missing");
                (network, *port)
            }
            None => {
                let network = row
                    .labels
                    .get("traefik.docker.network")
                    .or(base.network.as_ref())
                    .filter(|n| networks.contains(n))
                    .or_else(|| (networks.len() == 1).then(|| &networks[0]))
                    .context("select a Docker network for the group member")?;
                (
                    network,
                    labels
                        .get("port")
                        .context("unrouted member needs a lifecycle port")?
                        .parse::<u16>()?,
                )
            }
        };
        let mut deps = Vec::new();
        if let Some(list) = row.labels.get("com.docker.compose.depends_on") {
            for entry in list.split(',').filter(|d| !d.is_empty()) {
                let dependency = entry.split(':').next().unwrap();
                let Some((name, _)) = aliases.get(dependency) else {
                    bail!("dependency {dependency} is outside this lifecycle group");
                };
                deps.push(name);
            }
        }
        let mut m = json!({"service":alias,"project":project,"compose_service":service,"network":network,"port":port,"depends_on":deps});
        policy(&mut settings, &mut m, &labels)?;
        settings["members"].as_array_mut().unwrap().push(m);
    }
    if settings.get("wait_ms").is_none() {
        settings["wait_ms"] = json!(120_000);
    }
    if settings.get("idle_ms").is_none() {
        settings["idle_ms"] = json!(600_000);
    }
    let mut config = base.clone();
    config.groups = vec![serde_json::from_value(settings)?];
    config.routes = routes;
    config.tcp_routes.clear();
    config.docker_discovery = false;
    config.validate()?;
    Ok(Plan {
        config,
        ids: pinned,
        replaced,
    })
}

fn static_backend(
    base: &Config,
    project: &str,
    service: &str,
    alias: &str,
    qualified: &str,
    routes: &mut Vec<RouteDef>,
    replaced: &mut BTreeSet<String>,
) -> Result<Option<(String, u16)>> {
    ensure!(
        !base
            .groups
            .iter()
            .flat_map(|g| &g.members)
            .any(|m| m.service == alias
                && (m
                    .project
                    .as_ref()
                    .or(base.project.as_ref())
                    .map(String::as_str)
                    != Some(project)
                    || m.compose_service.as_ref().unwrap_or(&m.service) != service)),
        "service alias already configured"
    );
    let mut bound = None;
    for g in &base.groups {
        for m in &g.members {
            if m.upstream.is_none()
                && m.project
                    .as_ref()
                    .or(base.project.as_ref())
                    .map(String::as_str)
                    == Some(project)
                && m.compose_service.as_ref().unwrap_or(&m.service) == service
            {
                ensure!(
                    g.compose_only
                        && !g.tracking
                        && !g.observe_only
                        && !base.tcp_routes.iter().any(|r| r.service == m.service),
                    "service already has an explicit lifecycle or TCP configuration"
                );
                let target = (
                    m.network
                        .as_ref()
                        .or(base.network.as_ref())
                        .context("missing network")?
                        .clone(),
                    m.port.context("missing port")?,
                );
                ensure!(
                    bound.as_ref().is_none_or(|prev| prev == &target),
                    "static routes use multiple backends"
                );
                bound = Some(target);
                replaced.insert(m.service.clone());
                for r in base.routes.iter().filter(|r| r.service == m.service) {
                    routes.push(RouteDef {
                        service: alias.to_owned(),
                        group: qualified.to_owned(),
                        ..r.clone()
                    });
                }
            }
        }
    }
    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adopting_a_configured_route_keeps_its_middleware_and_backend() {
        let mut base:Config=serde_json::from_value(json!({
            "listen":"127.0.0.1:8080","admin_socket":"/tmp/a","state_dir":"/tmp/s","docker_discovery":true,
            "project":"demo","network":"web",
            "groups":[{"name":"demo.catalog","tracking":false,"compose_only":true,"idle_ms":100,
            "wait_ms":1000,"max_waiters":1,"members":[{"service":"catalog","port":8123,"ready_path":"/"}]}],
            "routes":[{"prefix":"/internal","group":"demo.catalog","service":"catalog","hosts":["catalog.test"],
                "middlewares":[{"type":"add_prefix","prefix":"/private"}]}]
        })).unwrap();
        let row=serde_json::from_value(json!({"Id":"a".repeat(64),"State":"running","Labels":{
            "com.docker.compose.project":"demo","com.docker.compose.service":"catalog","io.routebell.lifecycle.group":"catalog",
            "io.routebell.lifecycle.ready-path":"/check","traefik.enable":"true","traefik.http.routers.web.rule":"Host(`alternate.test`)"
        },"NetworkSettings":{"Networks":{"web":{"IPAddress":"172.19.0.8"}}}})).unwrap();
        let p = plan(&base, "demo", "catalog", &[&row]).unwrap();
        assert!(p.replaced.contains("catalog"));
        let [r] = p.config.routes.as_slice() else {
            panic!("expected original route")
        };
        assert_eq!(r.hosts, ["catalog.test"]);
        assert_eq!(r.prefix, "/internal");
        assert_eq!(r.middlewares.len(), 1);
        assert_eq!(p.config.groups[0].members[0].port, Some(8123));
        base.groups[0].tracking = true;
        assert!(plan(&base, "demo", "catalog", &[&row]).is_err());
    }
}
