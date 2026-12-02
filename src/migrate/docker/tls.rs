use super::input;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{collections::BTreeSet, fs, io::ErrorKind, path::Path};

pub(super) fn read(path: &Path) -> Result<Value> {
    let mut tls = input::json(
        &fs::read(path).context("cannot read target TLS file")?,
        "invalid target TLS JSON",
    )?;
    serde_json::from_value::<crate::config::Tls>(tls.clone())
        .context("invalid target TLS configuration")?;
    super::super::merge::normalize_tls(path.parent().context("invalid TLS path")?, &mut tls)?;
    Ok(tls)
}

fn collect(pem: &[u8], names: &mut BTreeSet<String>) -> Result<()> {
    let cert = crate::certificates::inspect_chain(pem)?;
    ensure!(
        cert.end > time::OffsetDateTime::now_utc().unix_timestamp(),
        "configured TLS certificate has expired"
    );
    names.extend(cert.names);
    Ok(())
}

fn static_names(tls: &Value) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    if let Some(bundle) = tls.get("imported").and_then(Value::as_str) {
        let identities = input::json(&fs::read(bundle)?, "invalid Routebell certificate bundle")?;
        let rows = identities
            .as_array()
            .filter(|a| !a.is_empty())
            .context("empty certificate bundle")?;
        for row in rows {
            collect(
                row["chain"]
                    .as_str()
                    .context("missing certificate chain")?
                    .as_bytes(),
                &mut names,
            )?;
        }
    } else {
        let pairs = tls
            .get("certificates")
            .map(|v| {
                v.as_array()
                    .map(Vec::as_slice)
                    .context("invalid certificate pairs")
            })
            .transpose()?
            .unwrap_or_else(|| std::slice::from_ref(tls));
        for pair in pairs {
            collect(
                &fs::read(pair["cert"].as_str().context("missing certificate path")?)?,
                &mut names,
            )?;
        }
    }
    Ok(names)
}

pub(super) fn verify(tls: &Value, expected: BTreeSet<String>) -> Result<()> {
    let names = if let Some(acme) = tls.get("acme") {
        let domain = acme["domain"]
            .as_str()
            .filter(|s| crate::config::valid_host(s))
            .context("invalid target ACME domain")?
            .to_ascii_lowercase();
        let mut names = BTreeSet::from([format!("*.{domain}")]);
        if acme["include_apex"] == true {
            names.insert(domain);
        }
        names
    } else {
        eprintln!("Verify the served certificate, chain and SNI at the canary.");
        match static_names(tls) {
            Ok(names) => names,
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
            {
                eprintln!(
                    "A certificate file is missing. Verify static TLS coverage at the canary."
                );
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    };
    let missing: Vec<_> = expected
        .into_iter()
        .filter(|n| {
            !names.contains(n)
                && !n.split_once('.').is_some_and(|(left, suffix)| {
                    left != "*" && names.contains(&format!("*.{suffix}"))
                })
        })
        .collect();
    ensure!(
        missing.is_empty(),
        "target TLS does not cover {}",
        missing.join(", ")
    );
    Ok(())
}
