mod compose;
mod docker;
mod fields;
mod file;
pub(crate) mod live;
mod merge;
mod middleware;
mod routing;

use anyhow::{Context, Result};
use std::{
    collections::BTreeMap,
    io::{self, Read},
};

type Labels = BTreeMap<String, String>;

#[derive(Default, Clone, Copy)]
struct MigrationOptions<'a> {
    exposed_by_default: bool,
    resolver: Option<&'a str>,
    provider_network: Option<&'a str>,
    accept_tls_domains: bool,
}

fn read_input(filename: &str) -> Result<Vec<u8>> {
    if filename == "-" {
        let mut data = Vec::new();
        io::stdin().lock().read_to_end(&mut data)?;
        Ok(data)
    } else {
        std::fs::read(filename).with_context(|| format!("reading {filename}"))
    }
}

pub async fn run(args: &[String]) -> Result<()> {
    match args {
        [operation, rest @ ..] if operation == "docker" => docker::run(rest).await,
        [operation, paths @ ..] if operation == "merge" => merge::run(paths),
        [operation, ..] if matches!(operation.as_str(), "file-check" | "file-export") => {
            file::run(args)
        }
        _ => compose::run(args),
    }
}
