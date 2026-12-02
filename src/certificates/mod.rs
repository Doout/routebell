//! Automatic certificate management runs on its own thread, outside the forwarding runtime.
mod dns;
mod files;
mod import;
mod order;

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{sync::oneshot, task::JoinHandle};
use wayframe_listeners::{SniIdentity, Tls};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

use crate::config::{AutoTls, Tls as TlsConfig};
use dns::CloudflareDns;
pub(crate) use import::import_traefik;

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
        runtime.block_on(run(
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

struct Manager {
    spec: AutoTls,
    directory: String,
    cache: PathBuf,
    _lock: File,
}

#[derive(Deserialize, PartialEq, Eq, Serialize)]
struct Identity {
    chain: String,
    key: String,
}

struct CertificateNames {
    start: i64,
    end: i64,
    names: Vec<String>,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl Identity {
    fn certificate(&self) -> Result<CertificateNames> {
        let chain = rustls_pemfile::certs(&mut self.chain.as_bytes())
            .collect::<std::io::Result<Vec<_>>>()?;
        let der = chain.first().context("empty certificate chain")?;
        let (_, leaf) =
            parse_x509_certificate(der).map_err(|_| anyhow::anyhow!("invalid leaf certificate"))?;
        for certificate in &chain[1..] {
            parse_x509_certificate(certificate)
                .map_err(|_| anyhow::anyhow!("invalid intermediate certificate"))?;
        }
        let sans = leaf.subject_alternative_name()?;
        let names = sans
            .into_iter()
            .flat_map(|sans| &sans.value.general_names)
            .filter_map(|san| match san {
                GeneralName::DNSName(value)
                    if rustls::pki_types::DnsName::try_from(
                        value.strip_prefix("*.").unwrap_or(value),
                    )
                    .is_ok() =>
                {
                    Some(value.to_ascii_lowercase())
                }
                _ => None,
            })
            .collect();
        Ok(CertificateNames {
            start: leaf.validity().not_before.timestamp(),
            end: leaf.validity().not_after.timestamp(),
            names,
        })
    }

    fn prepare(
        &self,
        spec: &AutoTls,
        identities: Option<&[Identity]>,
        default_sni: Option<&str>,
    ) -> Result<(Tls, i64)> {
        let CertificateNames { start, end, names } = self.certificate()?;
        let expected = automatic_names(spec);
        ensure!(
            expected.iter().all(|name| names.contains(name)),
            "certificate does not cover the configured names"
        );
        let current = now();
        ensure!(
            start <= current && current < end,
            "certificate is outside its validity period"
        );
        let tls = if let Some(identities) = identities {
            let managed = SniIdentity {
                names: &expected,
                certificate: self.chain.as_bytes(),
                key: self.key.as_bytes(),
                valid_from: start,
                valid_until: end,
            };
            prepare_bundle(
                identities,
                Some(managed),
                default_sni.or(Some(&expected[0])),
            )?
        } else {
            Tls::from_pem(self.chain.as_bytes(), self.key.as_bytes(), None)?
        };
        Ok((tls, end - (end - start) / 3))
    }
}

fn automatic_names(spec: &AutoTls) -> Vec<String> {
    let mut names = vec![format!("*.{}", spec.domain)];
    if spec.include_apex {
        names.push(spec.domain.clone());
    }
    names
}

fn load_bundle(path: &Path) -> Result<Vec<Identity>> {
    read_identities(path)?.context("imported certificate bundle is missing")
}

fn bundle_names(identities: &[Identity]) -> Result<Vec<String>> {
    let mut names = std::collections::BTreeSet::new();
    for identity in identities {
        names.extend(identity.certificate()?.names);
    }
    Ok(names.into_iter().collect())
}

fn validate_default_sni(
    static_names: &[String],
    automatic_names: &[String],
    default_sni: Option<&str>,
) -> Result<()> {
    if let Some(name) = default_sni {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let wildcard = name
            .split_once('.')
            .map(|(_, suffix)| format!("*.{suffix}"));
        ensure!(
            static_names
                .iter()
                .chain(automatic_names)
                .any(|candidate| { candidate == &name || wildcard.as_ref() == Some(candidate) }),
            "default SNI has no certificate"
        );
    }
    Ok(())
}

fn prepare_bundle(
    identities: &[Identity],
    automatic: Option<SniIdentity<'_>>,
    default_sni: Option<&str>,
) -> Result<Tls> {
    let identities = identities
        .iter()
        .map(|identity| Ok((identity.certificate()?, identity)))
        .collect::<Result<Vec<_>>>()?;
    let sources = automatic
        .into_iter()
        .chain(identities.iter().map(|(names, identity)| SniIdentity {
            names: &names.names,
            certificate: identity.chain.as_bytes(),
            key: identity.key.as_bytes(),
            valid_from: names.start,
            valid_until: names.end,
        }));
    Tls::from_sni_pem(sources, None, default_sni)
}

fn fixture_var(suffix: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(format!("ROUTEBELL_FIXTURE_{suffix}"))
        .or_else(|| std::env::var_os(format!("WAYPROXY_FIXTURE_{suffix}")))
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

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match File::open(path) {
        Ok(file) => serde_json::from_reader(file)
            .with_context(|| format!("reading {}", path.display()))
            .map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening {}", path.display())),
    }
}

// A single rename commits both certificate and key. A reader sees one entire generation.
fn read_identities<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match File::open(path) {
        Ok(file) => serde_json::from_reader(std::io::BufReader::new(file))
            .map_err(|e| {
                anyhow::anyhow!(
                    "invalid certificate data at line {}, column {}",
                    e.line(),
                    e.column()
                )
            })
            .map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening {}", path.display())),
    }
}

fn save_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_json(path, value, true)
}

fn write_json(path: &Path, value: &impl Serialize, replace: bool) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut temp, value)?;
    temp.flush()?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
    }
    File::open(dir)?.sync_all()?;
    Ok(())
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
        let dns = CloudflareDns::new(
            &self.spec.cloudflare_zone_id,
            &self.spec.cloudflare_token_env,
        )?;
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
            &self
                .cache
                .join(format!("pending-dns-{}.json", self.spec.cloudflare_zone_id)),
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

fn cache_path(spec: &AutoTls, state_dir: &Path) -> Result<(PathBuf, String)> {
    let (environment, directory) = authority(spec)?;
    Ok((
        state_dir.join("acme").join(environment).join(&spec.domain),
        directory,
    ))
}

fn identity_path(cache: &Path, spec: &AutoTls) -> PathBuf {
    cache.join(if spec.include_apex {
        "wildcard-and-apex.json"
    } else {
        "wildcard.json"
    })
}

fn lock_cache(cache: &Path) -> Result<File> {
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

async fn run(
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
