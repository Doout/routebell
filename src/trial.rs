use crate::{config::Config, server};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{net::SocketAddr, path::Path};

const USAGE: &str = "routebell try ORIGIN [--listen IP:PORT] [--idle-ms MS] [--action pause|stop --project PROJECT --network NETWORK [--ready-path PATH]]";

fn config(args: &[String], directory: &Path) -> Result<Config> {
    let (origin, flags) = args.split_first().context(USAGE)?;
    // Validate before printing anything derived from the origin.
    origin.parse::<wayframe_http::forward::Origin>()?;
    let mut listen: SocketAddr = "127.0.0.1:8080".parse()?;
    let mut idle_ms = 30_000u64;
    let mut action = "observe";
    let mut project = None;
    let mut network = None;
    let mut ready_path = None;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        let value = flags.next().context(USAGE)?;
        match flag.as_str() {
            "--action" => action = value,
            "--project" => project = Some(value),
            "--network" => network = Some(value),
            "--ready-path" => ready_path = Some(value),
            "--listen" => listen = value.parse().context("expected IP:PORT for --listen")?,
            "--idle-ms" => {
                idle_ms = value
                    .parse()
                    .context("expected milliseconds for --idle-ms")?
            }
            _ => bail!("{USAGE}"),
        }
    }
    let observe = action == "observe";
    let (name, member) = if observe {
        ensure!(
            project.is_none() && network.is_none() && ready_path.is_none(),
            "Docker selection options require --action pause or stop"
        );
        (
            "trial".to_owned(),
            json!({"service":"trial","upstream":origin}),
        )
    } else {
        ensure!(
            matches!(action, "pause" | "stop"),
            "expected observe, pause or stop for --action"
        );
        let project = project
            .filter(|s| crate::config::identifier(s))
            .context("provide a Compose project with --project")?;
        let network = network
            .filter(|s| crate::config::identifier(s))
            .context("provide the backend network with --network")?;
        let url = reqwest::Url::parse(origin)?;
        ensure!(
            url.scheme() == "http",
            "active trials require an HTTP origin"
        );
        let service = url
            .host_str()
            .filter(|s| crate::config::identifier(s))
            .context("use the Compose service name as the origin hostname")?;
        let member = json!({"project":project, "service":service, "network":network,
            "port":url.port_or_known_default(), "ready_path":ready_path.map_or("/",String::as_str)});
        (service.to_owned(), member)
    };
    let config: Config = serde_json::from_value(json!({
        "listen":listen, "admin_socket":directory.join("admin.sock"), "state_dir":directory,
        "tracking":!observe, "request_metrics":!observe,
        "groups":[{"name":name,"compose_only":true,"observe_only":observe,"tracking":!observe,
            "idle_ms":idle_ms, "idle_action": if observe {"stop"} else {action},
            "wait_ms":30000,"max_waiters":16,"members":[member]}],
        "routes":[{"prefix":"/","group":name,"service":name,"pass_host_header":false}]
    }))?;
    config.validate()?;
    Ok(config)
}

pub(crate) async fn run(args: &[String]) -> Result<()> {
    if matches!(args, [help] if matches!(help.as_str(),"--help"|"-h")) {
        println!(
            "{USAGE}\nForward requests to an HTTP(S) origin and log simulated sleep and wake events."
        );
        return Ok(());
    }
    let dir = tempfile::Builder::new()
        .prefix("routebell-try-")
        .tempdir()?;
    let cfg = config(args, dir.path())?;
    if cfg.tracking {
        ensure!(
            std::env::var_os("ROUTEBELL_HOST_PROC").is_none(),
            "unset ROUTEBELL_HOST_PROC to keep the trial scoped to one service"
        );
        eprintln!(
            "Trial proxy on {}. Applying the idle policy to {}.",
            cfg.listen, cfg.groups[0].name
        );
    } else {
        eprintln!(
            "Trial proxy on {}. Watch stderr for would_sleep and would_wake.",
            cfg.listen
        );
    }
    server::serve(cfg).await
}
