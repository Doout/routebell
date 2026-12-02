use super::fields::optional_list;
use super::{
    Labels, MigrationOptions,
    fields::{boolean, known, list, object_name},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::collections::BTreeSet;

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

pub(super) struct Route {
    pub(super) data: Value,
    host: Option<String>,
    prefix: String,
    pub(super) path_match: &'static str,
    pub(super) entrypoint: &'static str,
    pub(super) priority: i64,
    pub(super) port: u16,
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

#[cfg(test)]
mod tests {
    use super::parse_rule;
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
