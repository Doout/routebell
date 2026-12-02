mod input;
pub(super) mod lifecycle;
mod snapshot;
mod tls;

use super::{MigrationOptions, compose, fields::object_name, merge::Merge};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::Path,
};

const USAGE: &str = "routebell migrate docker --exposed-by-default=false --provider-network NAME --resolver NAME --tls /path/to/tls.json --accept-tls-domains [--docker PATH] [--running-only] [--lifecycle-compose FILE ...] [--https-redirect-port PORT] [--request-read-timeout-ms MS] [--access-log]";

#[derive(Default)]
struct Options<'a> {
    migration: MigrationOptions<'a>,
    docker: &'a str,
    tls: Option<&'a Path>,
    files: Vec<&'a str>,
    running_only: bool,
    redirect: Option<u16>,
    read_timeout: Option<u32>,
    access_log: bool,
}

impl<'a> Options<'a> {
    fn parse(args: &'a [String]) -> Result<Self> {
        let mut out = Self {
            docker: "docker",
            ..Self::default()
        };
        let mut explicit = false;
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            let (key, inline) = arg
                .split_once('=')
                .map_or((arg, None), |(k, v)| (k, Some(v)));
            let mut value = || inline.or_else(|| args.next()).context(USAGE);
            match key {
                "--exposed-by-default" => {
                    ensure!(value()? == "false", "{USAGE}");
                    explicit = true;
                }
                "--docker" => out.docker = value()?,
                "--provider-network" => {
                    let name = value()?;
                    ensure!(
                        crate::config::identifier(name),
                        "invalid source provider network name"
                    );
                    out.migration.provider_network = Some(name);
                }
                "--resolver" => {
                    let name = value()?;
                    ensure!(object_name(name), "invalid source resolver name");
                    out.migration.resolver = Some(name);
                }
                "--tls" => {
                    let path = Path::new(value()?);
                    ensure!(path.is_absolute(), "--tls requires an absolute path");
                    out.tls = Some(path);
                }
                "--accept-tls-domains" if inline.is_none() => {
                    out.migration.accept_tls_domains = true
                }
                "--running-only" if inline.is_none() => out.running_only = true,
                "--access-log" if inline.is_none() => out.access_log = true,
                "--lifecycle-compose" => out.files.push(value()?),
                "--https-redirect-port" => {
                    let port: u16 = value()?.parse().context("invalid redirect port")?;
                    ensure!(port != 0, "invalid redirect port");
                    out.redirect = Some(port);
                }
                "--request-read-timeout-ms" => {
                    let ms = value()?.parse()?;
                    ensure!(
                        (1..=86_400_000).contains(&ms),
                        "invalid request read timeout"
                    );
                    out.read_timeout = Some(ms);
                }
                _ => bail!("{USAGE}"),
            }
        }
        ensure!(
            explicit
                && out.tls.is_some()
                && out.migration.provider_network.is_some()
                && out.migration.resolver.is_some()
                && out.migration.accept_tls_domains,
            "{USAGE}"
        );
        Ok(out)
    }
}

pub(super) async fn run(args: &[String]) -> Result<()> {
    if matches!(args, [help] if help == "--help" || help == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    let opt = Options::parse(args)?;
    let specs = lifecycle::load(opt.docker, &opt.files).await?;
    let records = snapshot::read(opt.docker, opt.running_only, &specs).await?;
    let projects = snapshot::projects(&records)?;
    let tls_file = opt.tls.context(USAGE)?;
    let tls = tls::read(tls_file)?;
    let mut domains = BTreeSet::new();
    let mut configs = Vec::new();
    for (project, model) in projects {
        let config = compose::docker_candidate(&model, opt.migration, &tls, &mut domains)?;
        configs.push((project, config));
    }
    let mut config = if configs.len() == 1 {
        configs.pop().unwrap().1
    } else {
        let mut merge = Merge::default();
        for (project, mut config) in configs {
            merge.append(Path::new(&project), &mut config)?;
        }
        merge.finish()?
    };
    ensure!(
        !config["tls"].is_null(),
        "source snapshot has no HTTPS routes for the required target TLS configuration"
    );
    let routes = config["routes"].as_array().context("expected routes")?;
    for route in routes {
        let hosts = route["hosts"].as_array().context("expected hosts")?;
        ensure!(
            route["entrypoint"] != "websecure" || !hosts.is_empty(),
            "cannot verify TLS coverage for an HTTPS router without a Host rule"
        );
        for host in hosts {
            domains.insert(host.as_str().context("invalid host")?.to_ascii_lowercase());
        }
    }
    tls::verify(&tls, domains)?;
    if let Some(port) = opt.redirect {
        ensure!(
            !routes.iter().any(|r| r["entrypoint"] == "web"),
            "global HTTPS redirect would shadow an explicitly migrated plaintext router"
        );
        config["http_listen"] = json!("127.0.0.1:18080");
        config["http_redirect"] = json!({"port":port, "permanent":true});
    }
    if let Some(ms) = opt.read_timeout {
        config["request_read_timeout_ms"] = json!(ms);
        config["route_timeout_ms"] = json!(0);
    }
    if opt.access_log {
        config["access_log"] = Value::Bool(true);
    }
    lifecycle::apply(&mut config, specs, &records)?;
    serde_json::from_value::<crate::config::Config>(config.clone())?.validate()?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &config)?;
    writeln!(stdout)?;
    Ok(())
}
