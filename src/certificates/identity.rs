use super::storage::read_identities;
use crate::config::AutoTls;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use wayframe_listeners::{SniIdentity, Tls};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

#[derive(Deserialize, PartialEq, Eq, Serialize)]
pub(super) struct Identity {
    pub(super) chain: String,
    pub(super) key: String,
}

pub(super) struct CertificateNames {
    pub(super) start: i64,
    pub(super) end: i64,
    pub(super) names: Vec<String>,
}

pub(super) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl Identity {
    pub(super) fn certificate(&self) -> Result<CertificateNames> {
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

    pub(super) fn prepare(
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

pub(super) fn automatic_names(spec: &AutoTls) -> Vec<String> {
    let mut names = vec![format!("*.{}", spec.domain)];
    if spec.include_apex {
        names.push(spec.domain.clone());
    }
    names
}

pub(super) fn load_bundle(path: &Path) -> Result<Vec<Identity>> {
    read_identities(path)?.context("imported certificate bundle is missing")
}

pub(super) fn bundle_names(identities: &[Identity]) -> Result<Vec<String>> {
    let mut names = std::collections::BTreeSet::new();
    for identity in identities {
        names.extend(identity.certificate()?.names);
    }
    Ok(names.into_iter().collect())
}

pub(super) fn validate_default_sni(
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

pub(super) fn prepare_bundle(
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
