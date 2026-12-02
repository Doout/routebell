use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Labels, MigrationOptions,
    fields::object_name,
    middleware::middleware,
    read_input,
    routing::{Route, overlap, router},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dynamic {
    http: Http,
    #[serde(default)]
    tls: Tls,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Http {
    routers: BTreeMap<String, Router>,
    services: BTreeMap<String, Service>,
    #[serde(default)]
    middlewares: BTreeMap<String, BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Router {
    rule: String,
    rule_syntax: Option<String>,
    service: String,
    #[serde(default)]
    entry_points: Vec<String>,
    #[serde(default)]
    middlewares: Vec<String>,
    tls: Option<RouterTls>,
    priority: Option<i64>,
}

// Recognize only plain TLS enablement. Resolver, options, and domains need
// separate operator review before a router can be exported.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouterTls {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Service {
    load_balancer: LoadBalancer,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LoadBalancer {
    servers: Vec<Server>,
    pass_host_header: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    url: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tls {
    #[serde(default)]
    certificates: Vec<Certificate>,
    #[serde(default)]
    stores: BTreeMap<String, Store>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Store {
    default_certificate: Certificate,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Certificate {
    cert_file: PathBuf,
    key_file: PathBuf,
    #[serde(default)]
    stores: Vec<String>,
}

fn file_reference(name: &str) -> Result<&str> {
    let local = name.strip_suffix("@file").unwrap_or(name);
    ensure!(
        object_name(local),
        "unsupported local object reference {name}"
    );
    Ok(local)
}

fn middleware_fields(definition: &BTreeMap<String, Value>) -> Result<Labels> {
    ensure!(definition.len() == 1, "expected one middleware type");
    let (kind, fields) = definition.iter().next().unwrap();
    let fields = fields
        .as_object()
        .context("expected middleware settings object")?;
    let kind = kind.to_ascii_lowercase();
    let mut flat = Labels::new();
    for (key, value) in fields {
        let key = format!("{kind}.{}", key.to_ascii_lowercase());
        if matches!(
            key.as_str(),
            "headers.customrequestheaders" | "headers.customresponseheaders"
        ) {
            let values = value
                .as_object()
                .context("expected map of header names and values")?;
            for (name, value) in values {
                ensure!(
                    flat.insert(
                        format!("{key}.{name}"),
                        value
                            .as_str()
                            .context("header value must be a string")?
                            .into(),
                    )
                    .is_none(),
                    "duplicate header"
                );
            }
            continue;
        }
        let value = match value {
            Value::String(value) => value.clone(),
            Value::Bool(value) => value.to_string(),
            Value::Number(value) => value.to_string(),
            Value::Array(values) => values.iter().map(|value| {
                let value = value.as_str().context("middleware array entries must be strings")?;
                ensure!(
                    !value.is_empty() && value.trim() == value && !value.contains(','),
                    "middleware array entry cannot be empty or contain a comma or surrounding whitespace"
                );
                Ok(value)
            }).collect::<Result<Vec<_>>>()?.join(","),
            _ => bail!("unsupported middleware field {key}"),
        };
        ensure!(
            flat.insert(key, value).is_none(),
            "duplicate middleware option"
        );
    }
    Ok(flat)
}

impl Router {
    fn fields(&self, service: &str) -> Result<Labels> {
        let mut fields = Labels::from([
            ("rule".to_owned(), self.rule.clone()),
            ("service".to_owned(), service.to_owned()),
            ("tls".to_owned(), self.tls.is_some().to_string()),
        ]);
        if let Some(syntax) = &self.rule_syntax {
            fields.insert("rulesyntax".to_owned(), syntax.clone());
        }
        if let Some(priority) = self.priority {
            fields.insert("priority".to_owned(), priority.to_string());
        }
        if !self.entry_points.is_empty() {
            fields.insert("entrypoints".to_owned(), self.entry_points.join(","));
        }
        if !self.middlewares.is_empty() {
            let names = self
                .middlewares
                .iter()
                .map(|name| file_reference(name))
                .collect::<Result<Vec<_>>>()?;
            fields.insert("middlewares".to_owned(), names.join(","));
        }
        Ok(fields)
    }
}

impl Tls {
    fn configure(&self, override_tls: Option<Value>) -> Result<Option<Value>> {
        ensure!(
            self.stores.keys().all(|name| name == "default"),
            "custom TLS stores are unsupported"
        );
        for certificate in self
            .certificates
            .iter()
            .chain(self.stores.values().map(|store| &store.default_certificate))
        {
            ensure!(
                certificate.stores.iter().all(|name| name == "default"),
                "custom certificate TLS stores are unsupported",
            );
            ensure!(
                !certificate.cert_file.as_os_str().is_empty()
                    && !certificate.key_file.as_os_str().is_empty()
                    && certificate.cert_file != certificate.key_file,
                "TLS certificates require distinct certFile and keyFile paths"
            );
        }
        if let Some(tls) = override_tls {
            let configured: crate::config::Tls =
                serde_json::from_value(tls.clone()).context("expected a Routebell TLS object")?;
            ensure!(
                self.stores.is_empty()
                    || !matches!(
                        configured,
                        crate::config::Tls::Files {
                            default_sni: None,
                            ..
                        } | crate::config::Tls::Imported {
                            default_sni: None,
                            ..
                        }
                    ),
                "the source TLS store has a default certificate; set default_sni for this TLS mapping",
            );
            return Ok(Some(tls));
        }
        if !self.stores.is_empty()
            || self.certificates.iter().any(|certificate| {
                !certificate.cert_file.is_absolute() || !certificate.key_file.is_absolute()
            })
        {
            return Ok(None);
        }
        if self.certificates.is_empty() {
            return Ok(None);
        }
        let certificates = self
            .certificates
            .iter()
            .map(|certificate| json!({"cert": certificate.cert_file, "key": certificate.key_file}))
            .collect::<Vec<_>>();
        Ok(Some(json!({"certificates": certificates})))
    }

    fn is_declared(&self) -> bool {
        !self.certificates.is_empty() || !self.stores.is_empty()
    }
}

fn translate(dynamic: Dynamic, override_tls: Option<Value>, check: bool) -> Result<(Value, bool)> {
    let http = dynamic.http;
    ensure!(
        !http.routers.is_empty(),
        "no HTTP routers in file-provider config"
    );
    let mut groups = Vec::new();
    let mut backends = BTreeMap::new();
    for (name, service) in http.services {
        ensure!(object_name(&name), "unsupported service name {name}");
        let [server] = service.load_balancer.servers.as_slice() else {
            bail!("service {name} needs exactly one loadBalancer server URL");
        };
        server
            .url
            .parse::<wayframe_http::forward::Origin>()
            .with_context(|| format!("invalid fixed upstream URL for service {name}"))?;
        // The shared router translator only uses the synthetic port for Docker groups.
        backends.insert(
            name.clone(),
            (1, service.load_balancer.pass_host_header.unwrap_or(true)),
        );
        groups.push(json!({
            "name": name, "tracking": false,
            "idle_ms": 60000, "wait_ms": 300000, "max_waiters": 64,
            "members": [{"service":name,"upstream": server.url}]
        }));
    }
    let mut middlewares = BTreeMap::new();
    for (name, definition) in http.middlewares {
        ensure!(object_name(&name), "unsupported middleware name {name}");
        let value = middleware_fields(&definition)
            .and_then(|fields| middleware(&fields))
            .with_context(|| format!("middleware {name}"))?;
        middlewares.insert(name, value);
    }
    let mut routes: Vec<(String, Route)> = Vec::new();
    for (name, definition) in http.routers {
        let service = file_reference(&definition.service)?;
        let fields = definition
            .fields(service)
            .with_context(|| format!("router {name}"))?;
        let translated = router(
            service,
            &fields,
            &backends,
            &middlewares,
            MigrationOptions::default(),
        )
        .with_context(|| format!("router {name}"))?;
        for (earlier_name, earlier) in &routes {
            ensure!(
                earlier.priority != translated.priority || !overlap(earlier, &translated),
                "equal-priority overlapping routers {earlier_name} and {name}",
            );
        }
        routes.push((name, translated));
    }
    let has_tls = routes
        .iter()
        .any(|(_, route)| route.entrypoint == "websecure");
    let has_plaintext = routes.iter().any(|(_, route)| route.entrypoint == "web");
    if !has_tls {
        ensure!(
            override_tls.is_none() && !dynamic.tls.is_declared(),
            "TLS settings are present but no router explicitly enables TLS"
        );
    }
    let mut config = json!({
        "listen": if has_tls { "127.0.0.1:18443" } else { "127.0.0.1:18080" },
        "admin_socket": "routebell-migration.sock",
        "state_dir": "routebell-migration-state",
        "tracking": false, "normalize_paths": true, "groups": groups,
        "routes": routes.into_iter().map(|(_, route)| route.data).collect::<Vec<_>>()
    });
    let mut tls_required = false;
    if has_tls {
        config["tls"] = match dynamic.tls.configure(override_tls)? {
            Some(tls) => tls,
            None if check => {
                tls_required = true;
                json!({"cert":"unused-cert.pem","key":"unused-key.pem"})
            }
            None => {
                bail!("TLS routes need --tls TLS.json to specify certificates and any default SNI")
            }
        };
        if has_plaintext {
            config["http_listen"] = json!("127.0.0.1:18080");
        }
    }
    let parsed: crate::config::Config = serde_json::from_value(config.clone())
        .context("migration generated invalid Routebell configuration")?;
    parsed
        .validate()
        .context("migration generated invalid Routebell configuration")?;
    Ok((config, tls_required))
}

pub(super) fn run(args: &[String]) -> Result<()> {
    const USAGE: &str = "usage: routebell migrate file-check DYNAMIC.json | file-export DYNAMIC.json [--tls TLS.json]";
    let [operation, filename, options @ ..] = args else {
        bail!("{USAGE}");
    };
    let check = match operation.as_str() {
        "file-check" => true,
        "file-export" => false,
        _ => bail!("{USAGE}"),
    };
    let override_tls = match options {
        [] => None,
        [flag, path] if !check && flag == "--tls" && path != "-" => {
            let bytes = std::fs::read(Path::new(path)).context("reading Routebell TLS mapping")?;
            Some(serde_json::from_slice::<Value>(&bytes).context("invalid Routebell TLS JSON")?)
        }
        _ => bail!("{USAGE}"),
    };
    let dynamic: Dynamic = serde_json::from_slice(&read_input(filename)?)
        .context("expected supported Traefik dynamic HTTP config in JSON")?;
    let (config, tls_required) = translate(dynamic, override_tls, check)?;
    if check {
        println!(
            "{} router(s) can be translated.",
            config["routes"].as_array().unwrap().len()
        );
        if tls_required {
            println!("HTTPS routes require --tls TLS.json when exporting.");
        }
    } else {
        let mut stdout = io::stdout().lock();
        serde_json::to_writer_pretty(&mut stdout, &config)?;
        writeln!(stdout)?;
    }
    eprintln!(
        "Verify static entrypoint defaults, trusted forwarded-header settings, PEM paths, and overlapping certificate names before deployment."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> Value {
        json!({
            "http": {
                "routers": {
                    "app": {
                        "rule": "Host(`app.example.test`) && PathPrefix(`/app`)",
                        "entryPoints": ["websecure"],
                        "service": "docs@file",
                        "middlewares": ["strip@file", "response"],
                        "tls": {}
                    },
                    "plain": {
                        "rule": "Path(`/health`)",
                        "entryPoints": ["web"],
                        "service": "docs",
                        "priority": 73
                    }
                },
                "services": {
                    "docs": {
                        "loadBalancer": {
                            "servers": [{"url": "https://docs.internal:8443"}],
                            "passHostHeader": false
                        }
                    }
                },
                "middlewares": {
                    "strip": {"stripPrefix": {"prefixes": ["/app"]}},
                    "response": {"headers": {"customResponseHeaders": {"X-Example": "yes"}}}
                }
            },
            "tls": {
                "certificates": [{"certFile": "/private/docs.crt", "keyFile": "/private/docs.key"}]
            }
        })
    }

    fn convert(value: Value, tls: Option<Value>, check: bool) -> Result<(Value, bool)> {
        translate(serde_json::from_value(value)?, tls, check)
    }

    #[test]
    fn exports_shared_file_objects_as_fixed_upstreams_and_pem_paths() {
        let (config, tls_required) = convert(source(), None, false).unwrap();
        assert!(!tls_required);
        assert_eq!(config["listen"], "127.0.0.1:18443");
        assert_eq!(config["http_listen"], "127.0.0.1:18080");
        assert_eq!(config["normalize_paths"], true);
        assert_eq!(config["groups"][0]["tracking"], false);
        assert_eq!(
            config["groups"][0]["members"][0]["upstream"],
            "https://docs.internal:8443"
        );
        assert_eq!(config["routes"][0]["pass_host_header"], false);
        assert_eq!(
            config["routes"][0]["middlewares"][0]["type"],
            "strip_prefix"
        );
        assert_eq!(
            config["routes"][0]["middlewares"][1]["custom_response_headers"]["X-Example"],
            "yes"
        );
        assert_eq!(config["routes"][1]["priority"], 73);
        assert_eq!(
            config["tls"]["certificates"][0]["cert"],
            "/private/docs.crt"
        );
    }

    #[test]
    fn rejects_weighted_backends_transports_and_extra_tls_configuration() {
        for (target, key, option) in [
            ("/http/services/docs", "weighted", json!({"services":[]})),
            (
                "/http/services/docs/loadBalancer",
                "serversTransport",
                json!("custom"),
            ),
            ("/http/routers/app/tls", "certResolver", json!("cloudflare")),
            (
                "/http/routers/app/tls",
                "domains",
                json!([{"main":"app.example.test"}]),
            ),
            ("/tls", "options", json!({})),
            ("", "tcp", json!({})),
        ] {
            let mut input = source();
            input.pointer_mut(target).unwrap()[key] = option;
            assert!(convert(input, None, false).is_err(), "accepted {key}");
        }
        let mut input = source();
        input["http"]["services"]["docs"]["loadBalancer"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"url":"http://127.0.0.1:9000"}));
        assert!(convert(input, None, false).is_err());
    }

    #[test]
    fn default_certificate_requires_an_explicit_tls_mapping() {
        let mut input = source();
        input["tls"]["stores"] = json!({"default":{"defaultCertificate":{
            "certFile":"/private/default.crt", "keyFile":"/private/default.key"
        }}});
        assert!(convert(input.clone(), None, true).unwrap().1);
        assert!(convert(input.clone(), None, false).is_err());
        let files =
            json!({"certificates":[{"cert":"/private/docs.crt","key":"/private/docs.key"}]});
        assert!(convert(input.clone(), Some(files.clone()), false).is_err());
        let mut files = files;
        files["default_sni"] = json!("app.example.test");
        let (config, needs_tls) = convert(input, Some(files), false).unwrap();
        assert!(!needs_tls);
        assert_eq!(config["tls"]["default_sni"], "app.example.test");
    }
}
