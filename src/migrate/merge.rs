use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::config::{Config, PathMatch};

pub(super) fn run(paths: &[String]) -> Result<()> {
    ensure!(
        paths.len() >= 2,
        "usage: routebell migrate merge CONFIG.json CONFIG.json [...]"
    );
    let mut merged = Merge::default();
    for path in paths {
        let path = Path::new(path);
        let mut data: Value = serde_json::from_slice(
            &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
        )?;
        merged
            .append(path, &mut data)
            .with_context(|| format!("merging {}", path.display()))?;
    }
    let output = merged.finish()?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &output)?;
    writeln!(stdout)?;
    eprintln!(
        "Merged candidate uses loopback canary listeners and one admin socket and state directory, both relative to the output configuration."
    );
    Ok(())
}

#[derive(Default)]
pub(super) struct Merge {
    tls: Option<Value>,
    http: bool,
    https: bool,
    tcp_nodelay: Option<bool>,
    normalize_paths: Option<bool>,
    docker_socket: Option<PathBuf>,
    group_names: HashSet<String>,
    service_names: HashSet<String>,
    groups: Vec<Value>,
    routes: Vec<Value>,
    matches: Vec<Match>,
}

struct Match {
    source: PathBuf,
    scope: &'static str,
    hosts: Vec<String>,
    prefix: String,
    path: PathMatch,
    priority: i64,
}

impl Match {
    fn overlaps(&self, other: &Self) -> bool {
        self.scope == other.scope
            && (self.hosts.is_empty()
                || other.hosts.is_empty()
                || self.hosts.iter().any(|host| other.hosts.contains(host)))
            && (self.path.matches(&self.prefix, &other.prefix)
                || other.path.matches(&other.prefix, &self.prefix))
    }
}

impl Merge {
    pub(super) fn append(&mut self, file: &Path, data: &mut Value) -> Result<()> {
        let config: Config = serde_json::from_value(data.clone())?;
        config.validate()?;
        ensure!(
            !config.tracking || config.groups.iter().all(|group| !group.tracking),
            "lifecycle tracking must be disabled in merge candidates"
        );
        let base = std::path::absolute(
            file.parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        if config.tls.is_some() {
            normalize_tls(&base, &mut data["tls"])?;
            require_agreement(&mut self.tls, data["tls"].clone(), "TLS configuration")?;
        }
        require_agreement(&mut self.tcp_nodelay, config.tcp_nodelay, "tcp_nodelay")?;
        require_agreement(
            &mut self.normalize_paths,
            config.normalize_paths,
            "normalize_paths",
        )?;

        let scope = config
            .project
            .as_deref()
            .or_else(|| file.file_stem().and_then(|stem| stem.to_str()));
        let mut group_names = HashMap::new();
        let mut service_names = HashMap::new();
        for (group, raw) in config
            .groups
            .iter()
            .zip(data["groups"].as_array_mut().unwrap())
        {
            let renamed_group = enroll_name(
                &mut self.group_names,
                &group.name,
                scope.filter(|_| {
                    group.compose_only || group.members.iter().all(|m| m.upstream.is_some())
                }),
                "group",
            )?;
            group_names.insert(&group.name, renamed_group.clone());
            let mut raw = raw.take();
            raw["name"] = json!(renamed_group);
            raw["tracking"] = json!(false);
            for member in &group.members {
                let renamed =
                    enroll_name(&mut self.service_names, &member.service, scope, "service")?;
                service_names.insert(&member.service, renamed);
            }
            for (member, raw) in group
                .members
                .iter()
                .zip(raw["members"].as_array_mut().unwrap())
            {
                raw["service"] = json!(service_names[&member.service]);
                if !member.depends_on.is_empty() {
                    raw["depends_on"] = json!(
                        member
                            .depends_on
                            .iter()
                            .map(|name| &service_names[name])
                            .collect::<Vec<_>>()
                    );
                }
                if member.upstream.is_none() {
                    require_agreement(
                        &mut self.docker_socket,
                        base.join(&config.docker_socket),
                        "Docker socket",
                    )?;
                    raw["compose_service"] =
                        json!(member.compose_service.as_ref().unwrap_or(&member.service));
                    raw["project"] = json!(member.project.as_ref().or(config.project.as_ref()));
                    raw["network"] = json!(member.network.as_ref().or(config.network.as_ref()));
                }
            }
            self.groups.push(raw);
        }

        for (route, raw) in config
            .routes
            .iter()
            .zip(data["routes"].as_array_mut().unwrap())
        {
            let scopes: &[&str] = match route.entrypoint.as_deref() {
                Some("web") => &["web"],
                Some("websecure") => &["websecure"],
                None if config.tls.is_none() => &["web"],
                None if config.http_listen.is_none() => &["websecure"],
                None => &["web", "websecure"],
                _ => unreachable!("input configuration was validated"),
            };
            let mut hosts = route
                .hosts
                .iter()
                .map(|host| host.to_ascii_lowercase())
                .collect::<Vec<_>>();
            hosts.sort_unstable();
            let mut raw = raw.take();
            raw["group"] = json!(group_names[&route.group]);
            raw["service"] = json!(service_names[&route.service]);
            for &scope in scopes {
                let matched = Match {
                    source: file.into(),
                    scope,
                    hosts: hosts.clone(),
                    prefix: route.prefix.clone(),
                    path: route.path_match,
                    priority: route.priority.unwrap_or(route.prefix.len() as i64),
                };
                for other in self.matches.iter().filter(|other| matched.overlaps(other)) {
                    ensure!(
                        matched.priority != other.priority
                            && !(matched.path == other.path
                                && matched.prefix == other.prefix
                                && matched.hosts == other.hosts),
                        "route {} on {scope} conflicts with {} from {}",
                        matched.prefix,
                        other.prefix,
                        other.source.display()
                    );
                }
                self.matches.push(matched);
                self.http |= scope == "web";
                self.https |= scope == "websecure";
                let mut raw = raw.clone();
                raw["entrypoint"] = json!(scope);
                self.routes.push(raw);
            }
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<Value> {
        // A supplied TLS configuration can be shared even when a specific candidate
        // contributes only plaintext routes.
        let https = self.https || self.tls.is_some();
        let mut output = json!({
            "listen": if https { "127.0.0.1:18443" } else { "127.0.0.1:18080" },
            "admin_socket":"routebell-migration.sock", "state_dir":"routebell-migration-state",
            "tls":self.tls, "tracking":false, "normalize_paths":self.normalize_paths,
            "tcp_nodelay":self.tcp_nodelay, "groups":self.groups, "routes":self.routes
        });
        if self.http && https {
            output["http_listen"] = json!("127.0.0.1:18080");
        }
        if let Some(socket) = self.docker_socket {
            output["docker_socket"] = json!(socket);
        }
        let config: Config = serde_json::from_value(output.clone())?;
        config.validate().context("invalid merged configuration")?;
        Ok(output)
    }
}

fn enroll_name(
    names: &mut HashSet<String>,
    name: &str,
    scope: Option<&str>,
    kind: &str,
) -> Result<String> {
    if names.insert(name.into()) {
        return Ok(name.into());
    }
    if let Some(scope) = scope {
        let qualified = format!("{scope}.{name}");
        if qualified.len() <= 128
            && qualified.as_bytes()[0].is_ascii_alphanumeric()
            && qualified
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            && names.insert(qualified.clone())
        {
            return Ok(qualified);
        }
    }
    anyhow::bail!(
        "duplicate {kind} {name} could not be qualified safely; choose a distinct candidate name"
    )
}

fn require_agreement<T: PartialEq>(seen: &mut Option<T>, actual: T, field: &str) -> Result<()> {
    if let Some(seen) = seen {
        ensure!(*seen == actual, "merge candidates have different {field}");
    } else {
        *seen = Some(actual);
    }
    Ok(())
}

pub(super) fn normalize_tls(base: &Path, tls: &mut Value) -> Result<()> {
    for field in ["cert", "key", "imported"] {
        if let Some(path) = tls.get_mut(field).filter(|path| !path.is_null()) {
            relative_to(base, path)?;
        }
    }
    if let Some(certs) = tls.get_mut("certificates").and_then(Value::as_array_mut) {
        for pair in certs {
            relative_to(base, &mut pair["cert"])?;
            relative_to(base, &mut pair["key"])?;
        }
    }
    Ok(())
}

fn relative_to(base: &Path, value: &mut Value) -> Result<()> {
    let path = value
        .as_str()
        .filter(|s| !s.is_empty() && !s.contains(char::from(0)))
        .context("expected a nonempty certificate path")?;
    let absolute = base.join(path);
    *value = json!(absolute);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(project: &str, host: &str) -> Value {
        json!({
            "listen":"127.0.0.1:18080","admin_socket":"a.sock","state_dir":"state",
            "project":project,"network":format!("{project}_edge"),"tracking":false,
            "groups":[{"name":"web","compose_only":true,"idle_ms":1000,"wait_ms":2000,
                      "max_waiters":1,"members":[{"service":"web","port":8080,"ready_path":"/"}]}],
            "routes":[{"prefix":"/","group":"web","service":"web","hosts":[host]}]
        })
    }

    #[test]
    fn scopes_colliding_names_and_preserves_compose_identity() {
        let mut merge = Merge::default();
        merge
            .append(Path::new("a.json"), &mut candidate("a", "a.example"))
            .unwrap();
        merge
            .append(Path::new("b.json"), &mut candidate("b", "b.example"))
            .unwrap();
        let output = merge.finish().unwrap();
        assert_eq!(output["groups"][1]["name"], "b.web");
        let member = &output["groups"][1]["members"][0];
        assert_eq!(member["service"], "b.web");
        assert_eq!(member["project"], "b");
        assert_eq!(member["network"], "b_edge");
        assert_eq!(member["compose_service"], "web");
        assert_eq!(output["routes"][1]["group"], "b.web");
        assert_eq!(output["routes"][1]["service"], "b.web");
        assert_eq!(output["routes"][1]["entrypoint"], "web");
    }

    #[test]
    fn rejects_cross_candidate_route_collisions() {
        let mut merge = Merge::default();
        merge
            .append(Path::new("a.json"), &mut candidate("a", "same.example"))
            .unwrap();
        let error = merge
            .append(Path::new("b.json"), &mut candidate("b", "same.example"))
            .unwrap_err();
        assert!(error.to_string().contains("conflicts with"));
    }

    #[test]
    fn normalizes_relative_tls_paths_and_rejects_distinct_certificates() {
        let mut left = candidate("a", "a.example");
        left["tls"] = json!({"cert":"cert.pem", "key":"key.pem"});
        let mut right = candidate("b", "b.example");
        right["tls"] = left["tls"].clone();
        let mut merge = Merge::default();
        merge
            .append(Path::new("one/a.json"), &mut left.clone())
            .unwrap();
        let error = merge
            .append(Path::new("two/b.json"), &mut right.clone())
            .unwrap_err();
        assert!(error.to_string().contains("different TLS configuration"));
        merge.append(Path::new("one/b.json"), &mut right).unwrap();
        let output = merge.finish().unwrap();
        assert!(Path::new(output["tls"]["cert"].as_str().unwrap()).is_absolute());
        assert_eq!(output["routes"][0]["entrypoint"], "websecure");
    }
}
