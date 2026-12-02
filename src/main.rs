mod certificates;
mod config;
mod docker;
mod ingress;
mod lifecycle;
mod middleware;
mod migrate;
mod path;
mod reports;
mod server;
mod storage;
mod trial;

use anyhow::{Context, Result, bail, ensure};
use config::Config;
use std::{path::Path, time::Duration};

async fn cli() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [op, rest @ ..] = args.as_slice() {
        match op.as_str() {
            "try" => return trial::run(rest).await,
            "metrics-api" => return reports::serve(rest).await,
            "savings" | "explain" | "observe" => return reports::show(op, rest).await,
            _ => {}
        }
    }
    if args.first().is_some_and(|v| v == "migrate") {
        return migrate::run(&args[1..]).await;
    }
    if let [command, operation, config, source, options @ ..] = args.as_slice()
        && command == "cert"
        && operation == "import-traefik"
    {
        let config = Config::read(Path::new(config))?;
        let mut options = options.iter();
        let (mut resolver, mut static_only, mut dry_run) = (None, false, false);
        while let Some(arg) = options.next() {
            match arg.as_str() {
                "--static" if !static_only => static_only = true,
                "--dry-run" if !dry_run => dry_run = true,
                "--resolver" if resolver.is_none() => {
                    resolver = Some(options.next().context("missing resolver name")?.as_str())
                }
                _ => bail!("invalid certificate import option"),
            }
        }
        let report = certificates::import_traefik(
            Path::new(source),
            config
                .tls
                .as_ref()
                .context("configure tls before importing")?,
            &config.state_dir,
            resolver,
            static_only,
            dry_run,
        )?;
        println!(
            "{} {} ({})",
            if dry_run {
                "validated for"
            } else {
                "imported into"
            },
            report.destination.display(),
            report.names.join(", ")
        );
        return Ok(());
    }
    ensure!(
        matches!(args.as_slice(), [op,_] if op=="serve" || op=="status" || op=="check")
            || matches!(args.as_slice(),[op,_,_] if op=="resume" || op=="maintenance"),
        "usage: routebell try ORIGIN, check|serve|status CONFIG, maintenance|resume CONFIG GROUP, migrate check|export|docker ..., cert import-traefik CONFIG SOURCE [--dry-run], metrics-api [--port PORT], or savings|explain|observe [GROUP] [--seconds N]"
    );
    let config = Config::read(Path::new(&args[1]))?;
    if args[0] == "check" {
        for route in &config.routes {
            middleware::MiddlewareChain::compile(&route.middlewares)
                .with_context(|| format!("validating middleware for {}", route.service))?;
        }
        println!(
            "validated {} routes across {} groups",
            config.routes.len(),
            config.groups.len()
        );
        return Ok(());
    }
    if args[0] == "serve" {
        return server::serve(config).await;
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(config.admin_socket)
        .timeout(Duration::from_secs(310))
        .build()?;
    let request = if args[0] == "status" {
        client.get("http://localhost/status")
    } else {
        ensure!(
            config.groups.iter().any(|g| g.name == args[2]),
            "unknown group"
        );
        client.post(format!("http://localhost/{}/{}", args[0], args[2]))
    };
    let response = request.send().await?;
    let status = response.status();
    let body = response.text().await?;
    ensure!(status.is_success(), "{status}: {body}");
    println!("{body}");
    Ok(())
}

fn main() -> Result<()> {
    let one_worker = std::env::var("TOKIO_WORKER_THREADS").as_deref() == Ok("1");
    let mut runtime = if one_worker {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    runtime.enable_all().build()?.block_on(cli())
}
