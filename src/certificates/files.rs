use std::{fs::File, io::Read, path::Path, time::Duration};

use anyhow::{Context, Result, ensure};
use tokio::sync::oneshot;
use wayframe_listeners::Tls;

use crate::config::PemPair;

use super::{
    Renewal,
    identity::{Identity, now, prepare_bundle},
};

const POLL_INTERVAL: Duration = Duration::from_secs(10);
const MAX_PEM_BYTES: u64 = 65_536;

pub(super) fn prepare(paths: Vec<PemPair>, default_sni: Option<String>) -> Result<(Tls, Renewal)> {
    let (mut watcher, tls) = Watcher::begin(paths, default_sni)?;
    let (stop, mut stopping) = oneshot::channel();
    let active_tls = tls.clone();
    let task = tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?
            .block_on(async move {
                let mut failed = false;
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut stopping => return Ok(()),
                        _ = tokio::time::sleep(POLL_INTERVAL) => {}
                    }
                    match watcher.poll() {
                        Ok(Some(next)) => {
                            active_tls.replace(&next);
                            failed = false;
                            eprintln!("reloaded external TLS certificates");
                        }
                        Ok(None) => {
                            failed = false;
                        }
                        Err(error) => {
                            if !failed {
                                eprintln!(
                                    "keeping active TLS certificates after reload failure: {error}"
                                );
                            }
                            failed = true;
                        }
                    }
                }
            })
    });
    Ok((tls, Renewal { stop, task }))
}

struct Watcher {
    paths: Vec<PemPair>,
    default_sni: Option<String>,
    active: Vec<Identity>,
    pending: Option<Vec<Identity>>,
}

impl Watcher {
    fn begin(paths: Vec<PemPair>, default_sni: Option<String>) -> Result<(Self, Tls)> {
        let active = read_pairs(&paths).context("loading TLS certificate files")?;
        validate_changes(&active, &[])?;
        let tls = prepare_bundle(&active, None, default_sni.as_deref())
            .map_err(|_| anyhow::anyhow!("invalid TLS certificate/key pairs or default SNI"))?;
        Ok((
            Self {
                paths,
                default_sni,
                active,
                pending: None,
            },
            tls,
        ))
    }

    fn poll(&mut self) -> Result<Option<Tls>> {
        let candidate = match read_pairs(&self.paths) {
            Ok(candidate) => candidate,
            Err(error) => {
                self.pending = None;
                return Err(error);
            }
        };
        if candidate == self.active {
            self.pending = None;
            return Ok(None);
        }
        // Confirm both files stayed stable across two reads. Issuers may
        // replace the certificate and key in separate filesystem operations.
        if self.pending.as_ref() != Some(&candidate) {
            self.pending = Some(candidate);
            return Ok(None);
        }
        validate_changes(&candidate, &self.active)?;
        let tls = prepare_bundle(&candidate, None, self.default_sni.as_deref())
            .map_err(|_| anyhow::anyhow!("invalid TLS certificate/key pairs or default SNI"))?;
        self.active = candidate;
        self.pending = None;
        Ok(Some(tls))
    }
}

fn read_pairs(paths: &[PemPair]) -> Result<Vec<Identity>> {
    paths
        .iter()
        .enumerate()
        .map(|(idx, pair)| {
            let number = idx + 1;
            Ok(Identity {
                chain: read_pem(&pair.cert)
                    .with_context(|| format!("reading TLS certificate #{number}"))?,
                key: read_pem(&pair.key)
                    .with_context(|| format!("reading TLS private key #{number}"))?,
            })
        })
        .collect()
}

fn read_pem(path: &Path) -> Result<String> {
    ensure!(
        std::fs::metadata(path)?.is_file(),
        "PEM input must be a regular file"
    );
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "PEM input must be a regular file"
    );
    let mut bytes = Vec::new();
    file.take(MAX_PEM_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_PEM_BYTES, "PEM input too large");
    String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("PEM input is not UTF-8"))
}

fn validate_changes(candidate: &[Identity], active: &[Identity]) -> Result<()> {
    let current = now();
    for (idx, next) in candidate.iter().enumerate() {
        if active.get(idx) == Some(next) {
            continue;
        }
        let number = idx + 1;
        let parsed = next
            .certificate()
            .map_err(|_| anyhow::anyhow!("invalid TLS certificate #{number}"))?;
        ensure!(
            !parsed.names.is_empty(),
            "TLS certificate #{number} has no DNS names"
        );
        ensure!(
            parsed.start <= current && current < parsed.end,
            "TLS certificate #{number} is outside its validity period"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn identity() -> Identity {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["app.example.test".into()]).unwrap();
        Identity {
            chain: cert.pem(),
            key: signing_key.serialize_pem(),
        }
    }

    #[test]
    fn split_renewal_keeps_active_pair_until_both_new_files_are_valid() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("bundle.crt");
        let key = dir.path().join("bundle.key");
        let old = identity();
        let renewed = identity();
        fs::write(&cert, &old.chain).unwrap();
        fs::write(&key, &old.key).unwrap();
        let (mut watcher, _) = Watcher::begin(
            vec![PemPair {
                cert: cert.clone(),
                key: key.clone(),
            }],
            Some("app.example.test".into()),
        )
        .unwrap();

        fs::write(&cert, &renewed.chain).unwrap();
        assert!(watcher.poll().unwrap().is_none());
        assert!(watcher.poll().is_err());
        assert!(watcher.active[0] == old);

        fs::write(&key, &renewed.key).unwrap();
        assert!(watcher.poll().unwrap().is_none());
        assert!(watcher.poll().unwrap().is_some());
        assert!(watcher.active[0] == renewed);
        assert!(watcher.poll().unwrap().is_none());
    }

    #[test]
    fn rejects_unreadable_bundle_without_leaking_key_contents() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("bundle.crt");
        let key = dir.path().join("bundle.key");
        fs::write(&cert, identity().chain).unwrap();
        let private = "MUST_NOT_APPEAR_IN_ERRORS";
        fs::write(&key, private).unwrap();
        let error = Watcher::begin(vec![PemPair { cert, key }], None)
            .err()
            .unwrap();
        assert!(!format!("{error:#}").contains(private));
    }
}
