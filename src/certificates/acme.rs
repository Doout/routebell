use super::{
    dns, fixture_var,
    identity::{Identity, now},
    order,
    storage::{read_identities, read_json, save_json},
};
use crate::config::AutoTls;
use anyhow::{Context, Result, ensure};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::oneshot;
use wayframe_listeners::Tls;
struct Manager {
    spec: AutoTls,
    directory: String,
    cache: PathBuf,
    _lock: File,
}

#[cfg(not(feature = "tls-fixture"))]
fn authority(spec: &AutoTls) -> Result<(&'static str, String)> {
    ensure!(
        ![
            "ACME_DIRECTORY",
            "ACME_ROOT",
            "CLOUDFLARE_ADDR",
            "RENEW_AFTER_SECS"
        ]
        .into_iter()
        .any(|key| fixture_var(key).is_some()),
        "fixture overrides require a tls-fixture build"
    );
    let (name, ca) = if spec.staging {
        ("staging", instant_acme::LetsEncrypt::Staging)
    } else {
        ("production", instant_acme::LetsEncrypt::Production)
    };
    Ok((name, ca.url().into()))
}

#[cfg(feature = "tls-fixture")]
fn authority(spec: &AutoTls) -> Result<(&'static str, String)> {
    ensure!(!spec.staging, "fixture builds require the loopback issuer");
    let addr: std::net::SocketAddr = fixture_var("CLOUDFLARE_ADDR")
        .and_then(|value| value.into_string().ok())
        .context("set ROUTEBELL_FIXTURE_CLOUDFLARE_ADDR to a loopback address")?
        .parse()?;
    let directory = fixture_var("ACME_DIRECTORY")
        .and_then(|value| value.into_string().ok())
        .context("set ROUTEBELL_FIXTURE_ACME_DIRECTORY to a loopback URL")?;
    let url = reqwest::Url::parse(&directory)?;
    ensure!(
        addr.ip().is_loopback()
            && url.scheme() == "https"
            && url.host_str().is_some_and(|h| h
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()))
            && url.username().is_empty()
            && url.password().is_none()
            && fixture_var("ACME_ROOT").is_some(),
        "fixture requires loopback DNS and ACME endpoints and a trust root"
    );
    Ok(("fixture", directory))
}

impl Manager {
    fn open(spec: AutoTls, state_dir: &Path) -> Result<Self> {
        let (cache, directory) = cache_path(&spec, state_dir)?;
        let lock = lock_cache(&cache)?;
        Ok(Self {
            spec,
            directory,
            cache,
            _lock: lock,
        })
    }

    fn identity_path(&self) -> PathBuf {
        identity_path(&self.cache, &self.spec)
    }

    async fn issue(
        &self,
        identities: Option<&[Identity]>,
        default_sni: Option<&str>,
    ) -> Result<(Tls, i64)> {
        let (dns, pending_records) = dns::provider(&self.spec, &self.cache)?;
        let account_path = self.cache.join("account.json");
        let account = match read_json::<serde_json::Value>(&account_path)? {
            Some(saved) => {
                ensure!(
                    saved.get("directory").and_then(|d| d.as_str())
                        == Some(self.directory.as_str()),
                    "ACME account belongs to a different directory"
                );
                order::restore_account(&self.directory, serde_json::from_value(saved)?).await?
            }
            None => {
                let (account, credentials) =
                    order::create_account(&self.directory, &self.spec.email).await?;
                save_json(&account_path, &credentials).context("saving ACME account")?;
                account
            }
        };
        let (chain, key) = order::issue(
            &account,
            &dns,
            &self.spec.domain,
            self.spec.include_apex,
            &pending_records,
        )
        .await?;
        let identity = Identity { chain, key };
        let prepared = identity.prepare(&self.spec, identities, default_sni)?;
        ensure!(
            prepared.1 > now(),
            "CA returned a certificate already due for renewal"
        );
        save_json(&self.identity_path(), &identity).context("saving certificate and key")?;
        Ok(prepared)
    }
}

pub(super) fn cache_path(spec: &AutoTls, state_dir: &Path) -> Result<(PathBuf, String)> {
    let (environment, directory) = authority(spec)?;
    Ok((
        state_dir.join("acme").join(environment).join(&spec.domain),
        directory,
    ))
}

pub(super) fn identity_path(cache: &Path, spec: &AutoTls) -> PathBuf {
    cache.join(if spec.include_apex {
        "wildcard-and-apex.json"
    } else {
        "wildcard.json"
    })
}

pub(super) fn lock_cache(cache: &Path) -> Result<File> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(cache)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(cache.join("issuer.lock"))?;
    lock.try_lock()
        .context("ACME cache already in use or cannot be locked")?;
    Ok(lock)
}

fn renewal_deadline(normal: i64) -> Result<i64> {
    #[cfg(feature = "tls-fixture")]
    if let Some(seconds) =
        fixture_var("RENEW_AFTER_SECS").and_then(|value| value.into_string().ok())
    {
        let delay = seconds.parse::<u32>()?;
        ensure!(delay > 0, "fixture renewal delay must be positive");
        return Ok(now() + i64::from(delay));
    }
    Ok(normal)
}

pub(super) async fn run(
    spec: AutoTls,
    state_dir: &Path,
    identities: Option<Vec<Identity>>,
    default_sni: Option<String>,
    ready: oneshot::Sender<Tls>,
    mut stop: oneshot::Receiver<()>,
) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let manager = Manager::open(spec, state_dir)?;
    let identities = identities.as_deref();
    let default_sni = default_sni.as_deref();
    let cached = read_identities::<Identity>(&manager.identity_path())?;
    let usable = cached.and_then(|identity| {
        match identity.prepare(&manager.spec, identities, default_sni) {
            Ok(tls) => Some(tls),
            Err(error) => {
                eprintln!(
                    "replacing unusable certificate for {}: {error:#}",
                    manager.spec.domain
                );
                None
            }
        }
    });
    let (tls, when) = match usable {
        Some(active) => active,
        None => manager
            .issue(identities, default_sni)
            .await
            .context("initial wildcard certificate issuance")?,
    };
    let mut when = renewal_deadline(when)?;
    if ready.send(tls.clone()).is_err() {
        return Ok(());
    }
    let mut retry = 60;
    loop {
        let remaining = (when - now()).clamp(0, 12 * 3600) as u64;
        tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            _ = tokio::time::sleep(Duration::from_secs(remaining)) => {}
        }
        if now() < when {
            continue;
        }
        // Finish an in-flight order and DNS cleanup even if shutdown arrives.
        match manager.issue(identities, default_sni).await {
            Ok((next, next_renewal)) => {
                tls.replace(&next);
                eprintln!("renewed wildcard certificate for {}", manager.spec.domain);
                when = renewal_deadline(next_renewal)?.max(now() + 1);
                retry = 60;
            }
            Err(error) => {
                eprintln!(
                    "wildcard renewal for {} failed, retrying in {retry}s: {error:#}",
                    manager.spec.domain
                );
                when = now() + retry;
                retry = (retry * 2).min(3600);
            }
        }
    }
}
