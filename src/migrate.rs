mod merge;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

pub(super) type Labels = BTreeMap<String, String>;
type Objects = BTreeMap<String, Labels>;

#[derive(Deserialize)]
struct Compose {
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

#[derive(Default)]
struct ServiceLabels {
    routers: Objects,
    backends: Objects,
    middleware: Objects,
    network: Option<String>,
}

#[derive(Default, Clone, Copy)]
pub(super) struct MigrationOptions<'a> {
    exposed_by_default: bool,
    pub(super) resolver: Option<&'a str>,
    provider_network: Option<&'a str>,
    pub(super) accept_tls_domains: bool,
}

fn traefik_label(key: &str) -> bool {
    key.to_ascii_lowercase().starts_with("traefik.")
}

fn sablier_label(key: &str) -> bool {
    key.starts_with("sablier.") || key.starts_with("sablierapp.dev/")
}

pub(super) fn object_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn read_labels(
    service: &str,
    spec: &ComposeService,
    exposed_by_default: bool,
    report: &mut Report,
) -> Option<ServiceLabels> {
    if spec.deploy.labels.keys().any(|key| traefik_label(key)) {
        report.reject(
            service,
            "deploy.labels contains Traefik configuration for a different provider",
        );
    }
    if !spec.label_file.is_empty() {
        report.reject(
            service,
            "label_file values must be resolved in Compose JSON",
        );
    }

    let sablier_labels: Vec<_> = spec
        .labels
        .keys()
        .chain(spec.deploy.labels.keys())
        .filter(|key| sablier_label(key))
        .map(String::as_str)
        .collect();
    if !sablier_labels.is_empty() {
        report.reject(
            service,
            format!(
                "Sablier workload labels {} require explicit native lifecycle enrollment",
                sablier_labels.join(", ")
            ),
        );
    }

    let mut labels = Labels::new();
    for (key, value) in spec.labels.iter().filter(|(key, _)| traefik_label(key)) {
        if labels
            .insert(key.to_ascii_lowercase(), value.clone())
            .is_some()
        {
            report.reject(service, format!("duplicate case-insensitive label {key}"));
        }
    }
    let enable = labels.remove("traefik.enable");
    match boolean(enable.as_ref(), exposed_by_default, "traefik.enable") {
        Ok(false) => {
            let reason = if enable.is_some() {
                "traefik.enable=false"
            } else {
                "exposedByDefault=false"
            };
            report.note(
                service,
                format!(
                    "excluded by {reason}; skipped {} Traefik label(s)",
                    labels.len()
                ),
            );
            return None;
        }
        Ok(true) => {}
        Err(error) => report.reject(service, error),
    }
    let mut result = ServiceLabels {
        network: labels.remove("traefik.docker.network"),
        ..ServiceLabels::default()
    };
    for (label, value) in labels {
        let mut fields = label.splitn(5, '.');
        let Some(("http", object, name, field)) = fields.next().and_then(|_| {
            Some((
                fields.next()?,
                fields.next()?,
                fields.next()?,
                fields.next()?,
            ))
        }) else {
            report.reject(service, format!("unsupported label {label}"));
            continue;
        };
        if !object_name(name) || field.is_empty() {
            report.reject(service, format!("unsupported label {label}"));
            continue;
        }
        let objects = match object {
            "routers" => &mut result.routers,
            "services" => &mut result.backends,
            "middlewares" => &mut result.middleware,
            _ => {
                report.reject(service, format!("unsupported label {label}"));
                continue;
            }
        };
        objects
            .entry(name.into())
            .or_default()
            .insert(field.into(), value);
    }
    Some(result)
}

#[derive(Default)]
struct Rule {
    host: Option<String>,
    path: Option<String>,
    path_prefix: Option<String>,
}

fn parse_rule(rule: &str) -> Result<Rule> {
    let mut result = Rule::default();
    let mut rest = rule.trim();
    loop {
        let (matcher, argument) = rest
            .split_once('(')
            .context("expected Host, Path, or PathPrefix rule")?;
        let argument = argument.trim_start();
        let (value, tail) = if let Some(argument) = argument.strip_prefix('`') {
            let (value, tail) = argument
                .split_once('`')
                .context("unclosed backtick argument")?;
            (value.to_string(), tail)
        } else if let Some(argument) = argument.strip_prefix('"') {
            // Limit double-quoted strings to literals. Go and JSON escape rules differ.
            let (value, tail) = argument
                .split_once('"')
                .context("unclosed quoted argument")?;
            ensure!(
                !value.contains('\\'),
                "escaped rule arguments are unsupported"
            );
            (value.to_string(), tail)
        } else {
            bail!("rule argument must be a quoted literal");
        };
        rest = tail
            .trim_start()
            .strip_prefix(')')
            .context("expected a single literal rule argument")?
            .trim_start();
        let slot = match matcher.trim_end() {
            "Host" => &mut result.host,
            "Path" if result.path_prefix.is_none() => &mut result.path,
            "PathPrefix" if result.path.is_none() => &mut result.path_prefix,
            _ => bail!("unsupported or repeated matcher {}", matcher.trim()),
        };
        ensure!(
            slot.replace(value).is_none(),
            "repeated matcher {}",
            matcher.trim()
        );
        if rest.is_empty() {
            return Ok(result);
        }
        rest = rest
            .strip_prefix("&&")
            .context("only conjunctions of Host and Path or PathPrefix are supported")?
            .trim_start();
    }
}

fn boolean(value: Option<&String>, default: bool, field: &str) -> Result<bool> {
    match value.map(String::as_str) {
        None => Ok(default),
        Some("true" | "True" | "TRUE" | "1" | "t" | "T") => Ok(true),
        Some("false" | "False" | "FALSE" | "0" | "f" | "F") => Ok(false),
        Some(_) => bail!("invalid Boolean value for {field}"),
    }
}

fn list(value: &str) -> Result<Vec<&str>> {
    let values: Vec<_> = value.split(',').map(str::trim).collect();
    ensure!(
        values.iter().all(|item| !item.is_empty()),
        "empty item in comma-separated list"
    );
    Ok(values)
}

fn optional_list<'a>(fields: &'a Labels, key: &str) -> Result<Vec<&'a str>> {
    fields
        .get(key)
        .map(|value| list(value))
        .transpose()
        .map(Option::unwrap_or_default)
}

fn known(fields: &Labels, supported: &[&str]) -> Result<()> {
    let unknown = fields
        .keys()
        .filter(|key| !supported.contains(&key.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    ensure!(
        unknown.is_empty(),
        "unsupported fields {}",
        unknown.join(", ")
    );
    Ok(())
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

pub(super) fn middleware(fields: &Labels) -> Result<Value> {
    let kind = fields
        .keys()
        .next()
        .and_then(|key| key.split_once('.'))
        .map(|(kind, _)| kind)
        .context("missing middleware type")?;
    let value = match kind {
        "stripprefix" => {
            known(fields, &["stripprefix.prefixes"])?;
            let prefixes = list(
                fields
                    .get("stripprefix.prefixes")
                    .context("missing StripPrefix prefixes")?,
            )?;
            json!({"type":"strip_prefix","prefixes":prefixes})
        }
        "addprefix" => {
            known(fields, &["addprefix.prefix"])?;
            json!({"type":"add_prefix","prefix":fields.get("addprefix.prefix")
                .context("missing AddPrefix prefix")?})
        }
        "replacepath" => {
            known(fields, &["replacepath.path"])?;
            json!({"type":"replace_path","path":fields.get("replacepath.path")
                .context("missing ReplacePath path")?})
        }
        "basicauth" => {
            known(
                fields,
                &[
                    "basicauth.users",
                    "basicauth.realm",
                    "basicauth.removeheader",
                    "basicauth.headerfield",
                ],
            )?;
            let users = list(
                fields
                    .get("basicauth.users")
                    .context("missing inline BasicAuth users")?,
            )?;
            json!({
                "type":"basic_auth", "users":users, "realm":fields.get("basicauth.realm"),
                "remove_header":boolean(fields.get("basicauth.removeheader"), false, "basicauth.removeheader")?,
                "header_field":fields.get("basicauth.headerfield")
            })
        }
        "forwardauth" => {
            known(
                fields,
                &[
                    "forwardauth.address",
                    "forwardauth.trustforwardheader",
                    "forwardauth.authrequestheaders",
                    "forwardauth.authresponseheaders",
                    "forwardauth.addauthcookiestoresponse",
                    "forwardauth.preservelocationheader",
                    "forwardauth.preserverequestmethod",
                    "forwardauth.maxresponsebodysize",
                ],
            )?;
            let mut config = json!({
                "type":"forward_auth",
                "address":fields.get("forwardauth.address").context("missing ForwardAuth address")?,
                "trust_forward_header":boolean(fields.get("forwardauth.trustforwardheader"), false, "forwardauth.trustforwardheader")?,
                "auth_request_headers":optional_list(fields, "forwardauth.authrequestheaders")?,
                "auth_response_headers":optional_list(fields, "forwardauth.authresponseheaders")?,
                "add_auth_cookies_to_response":optional_list(fields, "forwardauth.addauthcookiestoresponse")?,
                "preserve_location_header":boolean(fields.get("forwardauth.preservelocationheader"), false, "forwardauth.preservelocationheader")?,
                "preserve_request_method":boolean(fields.get("forwardauth.preserverequestmethod"), false, "forwardauth.preserverequestmethod")?
            });
            if let Some(size) = fields.get("forwardauth.maxresponsebodysize") {
                config["max_response_body_size"] = json!(
                    size.parse::<usize>()
                        .context("invalid ForwardAuth maxResponseBodySize")?
                );
            }
            config
        }
        "redirectscheme" => {
            known(
                fields,
                &[
                    "redirectscheme.scheme",
                    "redirectscheme.port",
                    "redirectscheme.permanent",
                ],
            )?;
            json!({
                "type":"redirect_scheme", "scheme":fields.get("redirectscheme.scheme").context("missing RedirectScheme scheme")?,
                "port":fields.get("redirectscheme.port"),
                "permanent":boolean(fields.get("redirectscheme.permanent"), false, "redirectscheme.permanent")?
            })
        }
        "headers" => {
            let mut request = Labels::new();
            let mut response = Labels::new();
            for (key, value) in fields {
                if let Some(header) = key.strip_prefix("headers.customrequestheaders.") {
                    request.insert(header.into(), value.clone());
                } else if let Some(header) = key.strip_prefix("headers.customresponseheaders.") {
                    response.insert(header.into(), value.clone());
                } else {
                    bail!("unsupported field {key}");
                }
            }
            json!({"type":"headers","custom_request_headers":request,"custom_response_headers":response})
        }
        _ => bail!("unsupported middleware type {kind}"),
    };
    let config: crate::middleware::MiddlewareConfig = serde_json::from_value(value.clone())?;
    crate::middleware::MiddlewareChain::compile(&[config])?;
    Ok(value)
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

pub(super) struct Route {
    pub(super) data: Value,
    host: Option<String>,
    prefix: String,
    path_match: &'static str,
    pub(super) entrypoint: &'static str,
    pub(super) priority: i64,
    port: u16,
    pub(super) domains: Vec<String>,
}

fn tls_domain_field(key: &str) -> bool {
    key.starts_with("tls.domains.") || key.starts_with("tls.domains[")
}

fn tls_domains(fields: &Labels) -> Result<Vec<String>> {
    let mut entries = BTreeMap::<usize, Labels>::new();
    for (key, value) in fields {
        let entry = if let Some(tail) = key.strip_prefix("tls.domains[") {
            tail.split_once("].")
        } else if let Some(tail) = key.strip_prefix("tls.domains.") {
            tail.split_once('.')
        } else {
            continue;
        };
        let (index, field) = entry.context("expected indexed tls.domains[N].main or sans")?;
        let index: usize = index.parse().context("invalid tls.domains index")?;
        ensure!(
            matches!(field, "main" | "sans"),
            "unsupported TLS domain field {field}"
        );
        ensure!(
            entries
                .entry(index)
                .or_default()
                .insert(field.into(), value.clone())
                .is_none(),
            "duplicate field tls.domains.{index}.{field}"
        );
    }
    let mut domains = BTreeSet::new();
    for (expected, (index, fields)) in entries.into_iter().enumerate() {
        ensure!(
            index == expected,
            "tls.domains indices must start at zero and be contiguous"
        );
        let main = fields
            .get("main")
            .context("tls.domains entry requires main")?;
        let sans = optional_list(&fields, "sans")?;
        for domain in std::iter::once(main.as_str()).chain(sans) {
            let bare = domain.strip_prefix("*.").unwrap_or(domain);
            ensure!(
                crate::config::valid_host(bare),
                "invalid TLS domain {domain}"
            );
            domains.insert(domain.to_ascii_lowercase());
        }
    }
    Ok(domains.into_iter().collect())
}

pub(super) fn router(
    compose_service: &str,
    fields: &Labels,
    backends: &BTreeMap<String, (u16, bool)>,
    middlewares: &BTreeMap<String, Value>,
    options: MigrationOptions<'_>,
) -> Result<Route> {
    let domains = tls_domains(fields)?;
    let simple_fields = fields
        .iter()
        .filter(|(key, _)| !tls_domain_field(key))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    known(
        &simple_fields,
        &[
            "rule",
            "rulesyntax",
            "service",
            "entrypoints",
            "middlewares",
            "tls",
            "tls.certresolver",
            "priority",
        ],
    )?;
    if let Some(syntax) = fields.get("rulesyntax") {
        ensure!(syntax == "v3", "only Traefik v3 rule syntax is supported");
    }
    let rule_text = fields
        .get("rule")
        .context("an explicit router rule is required")?;
    let rule = parse_rule(rule_text)?;
    let (prefix, path_match) = match (rule.path, rule.path_prefix) {
        (Some(path), _) => (path, "exact"),
        (_, Some(prefix)) => (prefix, "prefix"),
        _ => ("/".into(), "prefix"),
    };
    ensure!(
        prefix.starts_with('/')
            && prefix.bytes().all(|byte| byte.is_ascii_graphic())
            && !prefix.contains(['?', '#', '%', '\\'])
            && prefix.parse::<axum::http::uri::PathAndQuery>().is_ok(),
        "route path must be an ASCII URI path without spaces or escapes"
    );
    let host = rule.host.map(|name| name.to_ascii_lowercase());
    ensure!(
        host.as_deref().is_none_or(crate::config::valid_host),
        "Host must be an ASCII domain name"
    );
    let resolver = fields.get("tls.certresolver").map(String::as_str);
    let tls = boolean(
        fields.get("tls"),
        resolver.is_some() || !domains.is_empty(),
        "tls",
    )?;
    if let Some(resolver) = resolver {
        ensure!(tls, "tls.certresolver conflicts with tls=false");
        ensure!(
            Some(resolver) == options.resolver,
            "certificate resolver {resolver} requires explicit --resolver {resolver} mapping"
        );
    }
    if !domains.is_empty() {
        ensure!(tls, "tls.domains conflicts with tls=false");
        ensure!(
            options.accept_tls_domains,
            "TLS domains {} require --accept-tls-domains and certificate coverage verified at the canary",
            domains.join(", ")
        );
    }
    let entrypoint = if tls { "websecure" } else { "web" };
    if let Some(entrypoints) = fields.get("entrypoints") {
        ensure!(
            entrypoints == entrypoint,
            "unsupported entrypoints {entrypoints}; expected {entrypoint} with tls={tls}"
        );
    }
    let explicit_priority = fields
        .get("priority")
        .map(|value| value.parse::<i64>())
        .transpose()
        .context("invalid router priority")?;
    let priority = explicit_priority
        .filter(|value| *value != 0)
        .unwrap_or(rule_text.len() as i64);
    ensure!(
        priority <= i64::MAX - 1000,
        "router priority is outside the supported range"
    );
    let (port, pass_host_header) = match fields.get("service") {
        Some(name) => {
            ensure!(object_name(name), "unsupported service reference {name}");
            backends
                .get(name)
                .with_context(|| format!("unknown or unsupported local backend {name}"))?
        }
        None if backends.len() == 1 => backends.values().next().unwrap(),
        None => bail!("router needs one explicit local backend with loadbalancer.server.port"),
    };
    let mut chain = Vec::new();
    if let Some(names) = fields.get("middlewares") {
        for name in list(names)? {
            ensure!(object_name(name), "unsupported middleware reference {name}");
            chain.push(
                middlewares
                    .get(name)
                    .with_context(|| format!("unknown or unsupported middleware {name}"))?,
            );
        }
    }
    Ok(Route {
        data: json!({
            "prefix": prefix, "group": compose_service, "service": compose_service,
            "path_match": path_match, "hosts": host.iter().collect::<Vec<_>>(),
            "entrypoint": entrypoint, "priority": priority, "pass_host_header": pass_host_header,
            "forwarded_headers": true, "middlewares": chain
        }),
        host,
        prefix,
        path_match,
        entrypoint,
        priority,
        port: *port,
        domains,
    })
}

pub(super) fn overlap(left: &Route, right: &Route) -> bool {
    if left.entrypoint != right.entrypoint
        || matches!((&left.host, &right.host), (Some(a), Some(b)) if a != b)
    {
        return false;
    }
    match (left.path_match, right.path_match) {
        ("exact", "exact") => left.prefix == right.prefix,
        ("exact", _) => left.prefix.starts_with(&right.prefix),
        (_, "exact") => right.prefix.starts_with(&left.prefix),
        _ => left.prefix.starts_with(&right.prefix) || right.prefix.starts_with(&left.prefix),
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

pub(super) fn read_input(filename: &str) -> Result<Vec<u8>> {
    if filename == "-" {
        let mut data = Vec::new();
        io::stdin().lock().read_to_end(&mut data)?;
        Ok(data)
    } else {
        std::fs::read(filename).with_context(|| format!("reading {filename}"))
    }
}

pub fn run(args: &[String]) -> Result<()> {
    if let [operation, paths @ ..] = args
        && operation == "merge"
    {
        return merge::run(paths);
    }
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
mod tests {
    use super::*;

    fn inspect(services: Value) -> Migration {
        let compose = serde_json::from_value(json!({
            "name": "demo",
            "networks": {"default":{"name":"demo_default"}, "other":{"name":"demo_other"}},
            "services": services
        }))
        .unwrap();
        Migration::inspect(&compose, MigrationOptions::default())
    }

    #[test]
    fn translates_ordered_middleware_and_separate_entrypoints() {
        let migration = inspect(json!({
            "app": {"labels": {
                "Traefik.Enable": "true",
                "traefik.http.routers.secure.rule": "Host(`app.demo`) && PathPrefix(`/app`)",
                "traefik.http.routers.secure.tls": "true",
                "traefik.http.routers.secure.entrypoints": "websecure",
                "traefik.http.routers.secure.middlewares": "strip,add,replace,headers",
                "traefik.http.routers.insecure.rule": "Path(\"/app\")",
                "traefik.http.routers.insecure.middlewares": "redirect",
                "traefik.http.services.myapp.loadbalancer.server.port": "8080",
                "traefik.http.middlewares.strip.stripprefix.prefixes": "/app",
                "traefik.http.middlewares.add.addprefix.prefix": "/api",
                "traefik.http.middlewares.replace.replacepath.path": "/v2",
                "traefik.http.middlewares.headers.headers.customresponseheaders.X-Example": "value",
                "traefik.http.middlewares.redirect.redirectscheme.scheme": "https",
                "traefik.http.middlewares.redirect.redirectscheme.port": "18443"
            }}
        }));
        assert!(
            migration.report.errors.is_empty(),
            "{:?}",
            migration.report.errors
        );
        assert!(migration.has_tls());
        let config = migration.config("demo", Some(json!({"cert":"cert.pem","key":"key.pem"})));
        let routes = config["routes"].as_array().unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0]["entrypoint"], "web");
        assert_eq!(routes[0]["path_match"], "exact");
        assert_eq!(routes[1]["entrypoint"], "websecure");
        assert_eq!(routes[1]["path_match"], "prefix");
        assert_eq!(routes[1]["hosts"], json!(["app.demo"]));
        assert_eq!(routes[1]["priority"], 38);
        assert_eq!(routes[1]["middlewares"][0]["type"], "strip_prefix");
        assert_eq!(
            routes[1]["middlewares"][1],
            json!({"type":"add_prefix","prefix":"/api"})
        );
        assert_eq!(
            routes[1]["middlewares"][2],
            json!({"type":"replace_path","path":"/v2"})
        );
        assert_eq!(
            routes[1]["middlewares"][3]["custom_response_headers"]["x-example"],
            "value"
        );
        assert_eq!(config["http_listen"], "127.0.0.1:18080");
        assert_eq!(config["groups"][0]["members"][0]["network"], "demo_default");
        assert_eq!(config["groups"][0]["compose_only"], true);
        let parsed: crate::config::Config = serde_json::from_value(config).unwrap();
        parsed.validate().unwrap();
    }

    #[test]
    fn rejects_unsupported_labels_references_and_ambiguous_network() {
        let migration = inspect(json!({
            "app": {"networks":{"default":null,"other":null},"labels": {
                "traefik.enable": "true",
                "traefik.tcp.routers.myapp.rule": "HostSNI(`*`)",
                "traefik.http.routers.myapp.rule": "Host(`app.demo`)",
                "traefik.http.routers.myapp.middlewares": "auth@file",
                "traefik.http.services.myapp.loadbalancer.server.port": "8080"
            }},
            "worker": {"deploy":{"labels":{"traefik.enable":"true"}}},
            "redirector": {"labels":{
                "traefik.enable":"true",
                "traefik.http.routers.redirector.rule":"PathPrefix(`/`)",
                "traefik.http.routers.redirector.service":"noop@internal"
            }}
        }));
        for expected in [
            "unsupported label traefik.tcp",
            "unsupported middleware reference auth@file",
            "multiple networks",
            "deploy.labels",
            "unsupported service reference noop@internal",
        ] {
            assert!(
                migration
                    .report
                    .errors
                    .iter()
                    .any(|error| error.contains(expected)),
                "{expected}"
            );
        }
    }

    #[test]
    fn rejects_equal_priority_overlap_but_accepts_disjoint_hosts() {
        let migration = inspect(json!({
            "app": {"labels":{
                "traefik.enable":"true",
                "traefik.http.routers.a.rule":"Host(`a.demo`) && PathPrefix(`/x`)",
                "traefik.http.routers.b.rule":"Host(`b.demo`) && PathPrefix(`/x`)",
                "traefik.http.routers.c.rule":"Path(`/xy`)",
                "traefik.http.routers.c.priority":"1",
                "traefik.http.routers.d.rule":"PathPrefix(`/x`)",
                "traefik.http.routers.d.priority":"1",
                "traefik.http.services.app.loadbalancer.server.port":"8000"
            }}
        }));
        assert_eq!(
            migration.report.errors.len(),
            1,
            "{:?}",
            migration.report.errors
        );
        assert!(migration.report.errors[0].contains("router d ties on priority with app/c"));
    }

    #[test]
    fn translates_forward_auth_and_rejects_unsupported_trust() {
        let mut labels = Labels::from([
            (
                "forwardauth.address".into(),
                "http://auth:8080/verify".into(),
            ),
            (
                "forwardauth.authrequestheaders".into(),
                "Cookie, Authorization".into(),
            ),
            (
                "forwardauth.authresponseheaders".into(),
                "Remote-User".into(),
            ),
            ("forwardauth.preserverequestmethod".into(), "true".into()),
            ("forwardauth.maxresponsebodysize".into(), "4096".into()),
        ]);
        let translated = middleware(&labels).unwrap();
        assert_eq!(translated["type"], "forward_auth");
        assert_eq!(
            translated["auth_request_headers"],
            json!(["Cookie", "Authorization"])
        );
        assert_eq!(translated["auth_response_headers"], json!(["Remote-User"]));
        assert_eq!(translated["preserve_request_method"], true);
        assert_eq!(translated["max_response_body_size"], 4096);

        labels.insert("forwardauth.trustforwardheader".into(), "true".into());
        assert!(middleware(&labels).is_err());
    }

    #[test]
    fn requires_an_exposure_decision_for_unlabelled_services() {
        let compose = serde_json::from_value(json!({
            "name":"demo",
            "networks":{"default":{"name":"demo_default"}},
            "services":{
                "db":{},
                "app":{"labels":{
                    "traefik.enable":"true",
                    "traefik.http.routers.app.rule":"Host(`app.demo`)",
                    "traefik.http.services.app.loadbalancer.server.port":"8080"
                }}
            }
        }))
        .unwrap();
        let default = Migration::inspect(
            &compose,
            MigrationOptions {
                exposed_by_default: true,
                ..MigrationOptions::default()
            },
        );
        assert!(
            default
                .report
                .errors
                .iter()
                .any(|error| error.contains("db: implicit Docker router"))
        );
        let opt_in = Migration::inspect(&compose, MigrationOptions::default());
        assert!(opt_in.report.errors.is_empty());
        assert!(opt_in.report.services["db"][0].contains("exposedByDefault=false"));
    }

    #[test]
    fn requires_explicit_tls_resolver_mapping_and_preserves_pass_host_header() {
        let compose = serde_json::from_value(json!({
            "name":"demo",
            "networks":{"default":{"name":"demo_default"}},
            "services":{"app":{"labels":{
                "traefik.enable":"true",
                "traefik.http.routers.app.rule":"Host(`app.demo`)",
                "traefik.http.routers.app.tls.certresolver":"oldresolver",
                "traefik.http.services.app.loadbalancer.passhostheader":"false",
                "traefik.http.services.app.loadbalancer.server.port":"8080"
            }}}
        }))
        .unwrap();
        let unmapped = Migration::inspect(
            &compose,
            MigrationOptions {
                exposed_by_default: true,
                resolver: Some("different"),
                ..MigrationOptions::default()
            },
        );
        assert!(
            unmapped
                .report
                .errors
                .iter()
                .any(|error| error.contains("--resolver oldresolver"))
        );
        let mapped = Migration::inspect(
            &compose,
            MigrationOptions {
                exposed_by_default: true,
                resolver: Some("oldresolver"),
                ..MigrationOptions::default()
            },
        );
        assert!(mapped.report.errors.is_empty());
        assert!(mapped.has_tls());
        assert_eq!(mapped.routes[0].data["pass_host_header"], false);
    }

    #[test]
    fn checks_source_tls_domains_and_provider_network_defaults() {
        let compose = serde_json::from_value(json!({
            "name":"demo",
            "networks":{"default":{"name":"demo_default"},"web":{"name":"web"}},
            "services":{"app":{"networks":{"default":null,"web":null},"labels":{
                "traefik.enable":"true",
                "traefik.http.routers.app.rule":"Host(`app.demo`)",
                "traefik.http.routers.app.tls.certresolver":"source",
                "traefik.http.routers.app.tls.domains[0].main":"app.demo",
                "traefik.http.routers.app.tls.domains[0].sans":"*.app.demo, www.app.demo",
                "traefik.http.services.app.loadbalancer.server.port":"8080"
            }}}
        }))
        .unwrap();
        let options = MigrationOptions {
            resolver: Some("source"),
            provider_network: Some("web"),
            ..MigrationOptions::default()
        };
        let blocked = Migration::inspect(&compose, options);
        assert!(
            blocked
                .report
                .errors
                .iter()
                .any(|error| error.contains("--accept-tls-domains"))
        );
        let accepted = Migration::inspect(
            &compose,
            MigrationOptions {
                accept_tls_domains: true,
                ..options
            },
        );
        assert!(
            accepted.report.errors.is_empty(),
            "{:?}",
            accepted.report.errors
        );
        assert_eq!(
            accepted.routes[0].domains,
            ["*.app.demo", "app.demo", "www.app.demo"]
        );
        assert_eq!(accepted.groups[0]["members"][0]["network"], "web");
    }

    #[test]
    fn detects_sablier_workloads_without_traefik_routes() {
        let migration = inspect(json!({
            "database":{"labels":{"sablier.enable":"true","sablier.group":"app"}},
            "app":{"labels":{
                "traefik.enable":"true",
                "traefik.http.routers.app.rule":"Host(`app.demo`)",
                "traefik.http.services.app.loadbalancer.server.port":"8080"
            }}
        }));
        assert_eq!(migration.routes.len(), 1);
        assert!(migration.report.errors.iter().any(|error| {
            error.contains("database: Sablier workload labels")
                && error.contains("explicit native lifecycle enrollment")
        }));
    }

    #[test]
    fn rejects_rule_forms_that_would_broaden_matching() {
        for rule in [
            "HostRegexp(`.*`)",
            "Host(`a.demo`) || Host(`b.demo`)",
            "Path(`/a`) && PathPrefix(`/b`)",
            "Host(`a.demo`, `b.demo`)",
            "!Path(`/a`)",
        ] {
            assert!(parse_rule(rule).is_err(), "{rule}");
        }
    }
}
