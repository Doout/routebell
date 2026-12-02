use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Labels, MigrationOptions,
    fields::{boolean, known, object_name},
    middleware::middleware,
    read_input,
    routing::{Route, overlap, router},
};

mod labels;
use labels::{ServiceLabels, read_labels};

#[derive(Default, Deserialize)]
pub(super) struct Compose {
    name: String,
    services: BTreeMap<String, ComposeService>,
    #[serde(default)]
    networks: BTreeMap<String, ComposeNetwork>,
}

#[derive(Default, Deserialize)]
struct ComposeService {
    #[serde(default)]
    labels: Labels,
    #[serde(default)]
    networks: BTreeMap<String, Value>,
    network_mode: Option<String>,
    scale: Option<u64>,
    #[serde(default)]
    deploy: Deploy,
    #[serde(default)]
    label_file: Vec<String>,
}

#[derive(Default, Deserialize)]
struct Deploy {
    #[serde(default)]
    labels: Labels,
    replicas: Option<u64>,
}

#[derive(Deserialize)]
struct ComposeNetwork {
    name: String,
}

#[derive(Default)]
struct Report {
    services: BTreeMap<String, Vec<String>>,
    errors: Vec<String>,
}

impl Report {
    fn note(&mut self, service: &str, note: String) {
        self.services.entry(service.into()).or_default().push(note);
    }

    fn reject(&mut self, service: &str, error: impl std::fmt::Display) {
        self.errors.push(format!("{service}: {error}"));
    }
}

fn backend(fields: &Labels) -> Result<(u16, bool)> {
    known(
        fields,
        &[
            "loadbalancer.server.port",
            "loadbalancer.server.scheme",
            "loadbalancer.passhostheader",
        ],
    )?;
    ensure!(
        fields
            .get("loadbalancer.server.scheme")
            .is_none_or(|value| value == "http"),
        "only an HTTP backend is supported"
    );
    let port = fields
        .get("loadbalancer.server.port")
        .context("an explicit loadbalancer.server.port is required")?
        .parse::<u16>()
        .context("invalid backend port")?;
    ensure!(port > 0, "invalid backend port");
    let pass_host = boolean(
        fields.get("loadbalancer.passhostheader"),
        true,
        "loadbalancer.passhostheader",
    )?;
    Ok((port, pass_host))
}

fn network(
    compose: &Compose,
    spec: &ComposeService,
    labels: &ServiceLabels,
    provider_network: Option<&str>,
) -> Result<String> {
    ensure!(
        spec.network_mode.is_none(),
        "Compose network_mode is unsupported"
    );
    let networks = if spec.networks.is_empty() {
        vec!["default"]
    } else {
        spec.networks.keys().map(String::as_str).collect()
    };
    let names = networks
        .iter()
        .map(|key| {
            compose
                .networks
                .get(*key)
                .map(|network| network.name.as_str())
                .with_context(|| {
                    format!("Compose JSON is missing the resolved name of network {key}")
                })
        })
        .collect::<Result<BTreeSet<_>>>()?;
    match labels.network.as_deref().or(provider_network) {
        Some(name) if names.contains(name) => Ok(name.into()),
        Some(name) => {
            bail!(
                "selected Docker network {name} does not match a resolved network for the service"
            )
        }
        None if names.len() == 1 => Ok(names.into_iter().next().unwrap().into()),
        None => bail!("multiple networks require an explicit traefik.docker.network"),
    }
}

#[derive(Default)]
struct Migration {
    report: Report,
    groups: Vec<Value>,
    routes: Vec<Route>,
}

impl Migration {
    fn inspect(compose: &Compose, options: MigrationOptions<'_>) -> Self {
        let mut result = Self::default();
        let mut labels = BTreeMap::new();
        let mut middleware = BTreeMap::new();
        let mut middleware_owners = BTreeMap::new();
        let mut router_owners = BTreeMap::new();
        let mut backend_owners = BTreeMap::new();
        for (service, spec) in &compose.services {
            let Some(service_labels) = read_labels(
                service,
                spec,
                options.exposed_by_default,
                &mut result.report,
            ) else {
                continue;
            };
            for (name, fields) in &service_labels.middleware {
                if let Some(owner) = middleware_owners.insert(name.clone(), service) {
                    result.report.reject(
                        service,
                        format!("middleware {name} is also defined by {owner}"),
                    );
                }
                match self::middleware(fields) {
                    Ok(value) => {
                        result.report.note(
                            service,
                            format!(
                                "middleware {name} supports {}",
                                value["type"].as_str().unwrap()
                            ),
                        );
                        middleware.insert(name.clone(), value);
                    }
                    Err(error) => result
                        .report
                        .reject(service, format!("middleware {name}: {error:#}")),
                }
            }
            for name in service_labels.routers.keys() {
                if let Some(owner) = router_owners.insert(name.clone(), service) {
                    result
                        .report
                        .reject(service, format!("router {name} is also defined by {owner}"));
                }
            }
            for name in service_labels.backends.keys() {
                if let Some(owner) = backend_owners.insert(name.clone(), service) {
                    result.report.reject(
                        service,
                        format!("backend {name} is also defined by {owner}"),
                    );
                }
            }
            labels.insert(service, service_labels);
        }

        let mut seen_routes: Vec<(&str, &str)> = Vec::new();
        for (service, labels) in &labels {
            let spec = &compose.services[*service];
            let mut backends = BTreeMap::new();
            for (name, fields) in &labels.backends {
                match backend(fields) {
                    Ok((port, pass_host)) => {
                        result
                            .report
                            .note(service, format!("backend {name} uses HTTP port {port}"));
                        backends.insert(name.clone(), (port, pass_host));
                    }
                    Err(error) => result
                        .report
                        .reject(service, format!("backend {name}: {error:#}")),
                }
            }
            if labels.routers.is_empty() {
                result
                    .report
                    .reject(service, "implicit Docker router requires an explicit rule");
                continue;
            }
            if [spec.scale, spec.deploy.replicas]
                .into_iter()
                .flatten()
                .any(|count| count != 1)
            {
                result.report.reject(
                    service,
                    "exactly one backend container per Compose service is required",
                );
            }
            let service_network = match network(compose, spec, labels, options.provider_network) {
                Ok(network) => Some(network),
                Err(error) => {
                    result.report.reject(service, error);
                    None
                }
            };

            let mut ports = BTreeSet::new();
            for (name, fields) in &labels.routers {
                match router(service, fields, &backends, &middleware, options) {
                    Ok(route) => {
                        for (other, (owner, router)) in result.routes.iter().zip(&seen_routes) {
                            if overlap(other, &route) && other.priority == route.priority {
                                result.report.reject(service, format!("router {name} ties on priority with {owner}/{router} for overlapping requests"));
                            }
                        }
                        result.report.note(
                            service,
                            format!(
                                "router {name} uses {} on {}",
                                route.path_match, route.entrypoint
                            ),
                        );
                        if !route.domains.is_empty() {
                            result.report.note(
                                service,
                                format!(
                                    "router {name} requires TLS coverage for {}",
                                    route.domains.join(", ")
                                ),
                            );
                        }
                        ports.insert(route.port);
                        result.routes.push(route);
                        seen_routes.push((service, name));
                    }
                    Err(error) => result
                        .report
                        .reject(service, format!("router {name}: {error:#}")),
                }
            }
            if ports.len() > 1 {
                result.report.reject(
                    service,
                    "multiple upstream ports for one Compose service are unsupported",
                );
            } else if let Some(port) = ports.first() {
                result.groups.push(json!({
                    "name": service, "tracking": false, "compose_only": true,
                    "idle_ms": 60000, "wait_ms": 300000, "max_waiters": 64,
                    "members": [{"service":service,"port":port,"ready_path":"/","network":service_network}]
                }));
            }
        }
        if result.routes.is_empty() {
            result
                .report
                .reject("project", "no migratable Traefik routers found");
        }
        result
    }

    fn has_tls(&self) -> bool {
        self.routes
            .iter()
            .any(|route| route.entrypoint == "websecure")
    }

    fn config(&self, project: &str, tls: Option<Value>) -> Value {
        let has_tls = self.has_tls();
        let mut config = json!({
            "listen": if has_tls { "127.0.0.1:18443" } else { "127.0.0.1:18080" },
            "admin_socket": "routebell-migration.sock",
            "state_dir": "routebell-migration-state",
            "project": project,
            "tracking": false, "normalize_paths": true, "groups": self.groups,
            "routes": self.routes.iter().map(|route| &route.data).collect::<Vec<_>>()
        });
        if let Some(tls) = tls {
            config["tls"] = tls;
        }
        if has_tls && self.routes.iter().any(|route| route.entrypoint == "web") {
            config["http_listen"] = json!("127.0.0.1:18080");
        }
        config
    }
}

impl Compose {
    pub(super) fn snapshot(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            ..Self::default()
        }
    }

    pub(super) fn add_container(&mut self, service: &str, labels: &Labels, networks: &[String]) {
        let mut spec = ComposeService {
            labels: labels.clone(),
            scale: Some(1),
            ..Default::default()
        };
        for name in networks {
            self.networks
                .entry(name.clone())
                .or_insert_with(|| ComposeNetwork { name: name.clone() });
            spec.networks.insert(name.clone(), Value::Null);
        }
        self.services.insert(service.to_owned(), spec);
    }
}

pub(super) fn docker_candidate(
    compose: &Compose,
    options: MigrationOptions<'_>,
    tls: &Value,
    domains: &mut BTreeSet<String>,
) -> Result<Value> {
    let project = &compose.name;
    let migration = Migration::inspect(compose, options);
    ensure!(
        migration.report.errors.is_empty(),
        "Routebell rejected routing labels in Compose project {project}"
    );
    domains.extend(
        migration
            .routes
            .iter()
            .flat_map(|route| route.domains.iter().cloned()),
    );
    Ok(migration.config(project, migration.has_tls().then(|| tls.clone())))
}

pub(super) fn run(args: &[String]) -> Result<()> {
    const USAGE: &str = "usage: routebell migrate check|export COMPOSE.json [--exposed-by-default=false] [--provider-network NAME] [--resolver NAME] [--accept-tls-domains] [--tls TLS.json for export]";
    let [operation, filename, options @ ..] = args else {
        bail!("{USAGE}");
    };
    ensure!(matches!(operation.as_str(), "check" | "export"), "{USAGE}");
    let mut migration_options = MigrationOptions {
        exposed_by_default: true,
        ..MigrationOptions::default()
    };
    let mut tls_file = None;
    let mut options = options.iter().map(String::as_str);
    while let Some(option) = options.next() {
        match option {
            "--exposed-by-default=false" if migration_options.exposed_by_default => {
                migration_options.exposed_by_default = false;
            }
            "--provider-network" if migration_options.provider_network.is_none() => {
                let name = options.next().context(USAGE)?;
                ensure!(
                    !name.is_empty() && !name.starts_with('-'),
                    "invalid source provider network name"
                );
                migration_options.provider_network = Some(name);
            }
            "--accept-tls-domains" if !migration_options.accept_tls_domains => {
                migration_options.accept_tls_domains = true;
            }
            "--resolver" if migration_options.resolver.is_none() => {
                let name = options.next().context(USAGE)?;
                ensure!(
                    object_name(name),
                    "invalid source certificate resolver name"
                );
                migration_options.resolver = Some(name);
            }
            "--tls" if operation == "export" && tls_file.is_none() => {
                let name = options.next().context(USAGE)?;
                ensure!(name != "-" && !name.starts_with("--"), "{USAGE}");
                tls_file = Some(name);
            }
            _ => bail!("{USAGE}"),
        }
    }
    let compose: Compose = serde_json::from_slice(&read_input(filename)?)
        .context("expected Docker Compose output from docker compose config --format json")?;
    let migration = Migration::inspect(&compose, migration_options);

    if operation == "check" {
        for (service, notes) in &migration.report.services {
            for note in notes {
                println!("{service}: {note}");
            }
        }
    }
    for error in &migration.report.errors {
        eprintln!("unsupported {error}");
    }
    ensure!(
        migration.report.errors.is_empty(),
        "{} migration issue(s)",
        migration.report.errors.len()
    );
    eprintln!(
        "Checking container labels only. Verify Docker exposure, static entrypoint settings, and other providers separately."
    );
    eprintln!(
        "Routebell binds to loopback on ports 18080 (HTTP) and 18443 (HTTPS) and keeps discovered backends running."
    );

    let tls = if migration.has_tls() {
        if operation == "check" {
            println!("HTTPS routes require --tls TLS.json when exporting.");
            // Supply only placeholders for validating route shape in an offline check.
            Some(json!({"cert":"unused-cert.pem","key":"unused-key.pem"}))
        } else {
            let filename = tls_file
                .context("HTTPS routes require --tls TLS.json containing a Routebell TLS object")?;
            let tls: Value =
                serde_json::from_slice(&read_input(filename)?).context("invalid TLS JSON")?;
            ensure!(tls.is_object(), "expected a Routebell TLS object");
            Some(tls)
        }
    } else {
        ensure!(tls_file.is_none(), "--tls requires at least one TLS route");
        None
    };
    let config = migration.config(&compose.name, tls);
    let parsed: crate::config::Config = serde_json::from_value(config.clone())
        .context("migration generated invalid Routebell configuration")?;
    parsed
        .validate()
        .context("migration generated invalid Routebell configuration")?;
    if operation == "export" {
        let domains = migration
            .routes
            .iter()
            .flat_map(|route| &route.domains)
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        if !domains.is_empty() {
            eprintln!(
                "Verify certificate coverage at the canary for {}",
                domains.into_iter().collect::<Vec<_>>().join(", ")
            );
        }
        let mut stdout = io::stdout().lock();
        serde_json::to_writer_pretty(&mut stdout, &config)?;
        writeln!(stdout)?;
    } else {
        println!("{} router(s) can be translated.", migration.routes.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
