//! Automatic certificate management runs on its own thread, outside the forwarding runtime.
mod acme;
mod dns;
mod files;
mod identity;
mod import;
pub(crate) use identity::inspect_chain;
mod order;
mod storage;

use crate::config::Tls as TlsConfig;
use anyhow::{Result, bail};
use identity::{automatic_names, bundle_names, load_bundle, prepare_bundle, validate_default_sni};
pub(crate) use import::import_traefik;
use std::{fs, path::Path};
use tokio::{sync::oneshot, task::JoinHandle};
use wayframe_listeners::Tls;
pub(crate) struct Renewal {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<()>>,
}

impl Renewal {
    pub(crate) async fn stop(self) -> Result<()> {
        let _ = self.stop.send(());
        self.task.await?
    }
}

pub(crate) async fn prepare(
    tls: Option<TlsConfig>,
    state_dir: &Path,
) -> Result<(Option<Tls>, Option<Renewal>)> {
    let (spec, identities, default_sni) = match tls {
        None => return Ok((None, None)),
        Some(TlsConfig::Manual { cert, key }) => {
            return Ok((
                Some(Tls::from_pem(&fs::read(cert)?, &fs::read(key)?, None)?),
                None,
            ));
        }
        Some(TlsConfig::Imported {
            imported,
            default_sni,
        }) => {
            return Ok((
                Some(prepare_bundle(
                    &load_bundle(&imported)?,
                    None,
                    default_sni.as_deref(),
                )?),
                None,
            ));
        }
        Some(TlsConfig::Files {
            certificates,
            default_sni,
        }) => {
            let (tls, renewal) = files::prepare(certificates, default_sni)?;
            return Ok((Some(tls), Some(renewal)));
        }
        Some(TlsConfig::Automatic {
            acme,
            imported,
            default_sni,
        }) => {
            let identities = imported.as_deref().map(load_bundle).transpose()?;
            let names = if let Some(identities) = &identities {
                prepare_bundle(identities, None, None)?;
                bundle_names(identities)?
            } else {
                Vec::new()
            };
            validate_default_sni(&names, &automatic_names(&acme), default_sni.as_deref())?;
            (acme, identities, default_sni)
        }
    };
    let state_dir = state_dir.to_owned();
    let (ready, listener) = oneshot::channel();
    let (stop, stopping) = oneshot::channel();
    let task = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(acme::run(
            spec,
            &state_dir,
            identities,
            default_sni,
            ready,
            stopping,
        ))
    });
    match listener.await {
        Ok(tls) => Ok((Some(tls), Some(Renewal { stop, task }))),
        Err(_) => {
            task.await??;
            bail!("certificate worker stopped during startup")
        }
    }
}

fn fixture_var(suffix: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(format!("ROUTEBELL_FIXTURE_{suffix}"))
        .or_else(|| std::env::var_os(format!("WAYPROXY_FIXTURE_{suffix}")))
}
