use anyhow::{Result, ensure};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Tls {
    Manual {
        cert: PathBuf,
        key: PathBuf,
    },
    Automatic {
        acme: AutoTls,
        imported: Option<PathBuf>,
        default_sni: Option<String>,
    },
    Imported {
        imported: PathBuf,
        default_sni: Option<String>,
    },
    Files {
        certificates: Vec<PemPair>,
        default_sni: Option<String>,
    },
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PemPair {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoTls {
    pub domain: String,
    #[serde(default)]
    pub include_apex: bool,
    pub email: String,
    pub cloudflare_zone_id: String,
    pub cloudflare_token_env: String,
    #[serde(default)]
    pub staging: bool,
}

impl AutoTls {
    pub(super) fn validate(&self) -> Result<()> {
        // Leave room for the wildcard label and require a canonical ASCII DNS suffix.
        let valid_label = |s: &str| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        ensure!(
            self.domain.len() + "_acme-challenge.".len() <= 253
                && self.domain.contains('.')
                && self.domain.split('.').all(valid_label)
                && self.domain.parse::<std::net::IpAddr>().is_err(),
            "tls.acme.domain must be a lowercase DNS suffix such as example.com"
        );
        ensure!(
            self.email.bytes().all(|b| b.is_ascii_graphic())
                && self
                    .email
                    .split_once('@')
                    .is_some_and(|(name, host)| !name.is_empty()
                        && !host.is_empty()
                        && !host.contains('@')),
            "tls.acme.email must be an email address"
        );
        ensure!(
            self.cloudflare_zone_id.len() == 32
                && self
                    .cloudflare_zone_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit()),
            "tls.acme.cloudflare_zone_id must be a 32-digit hex zone ID"
        );
        ensure!(
            !self.cloudflare_token_env.is_empty()
                && self
                    .cloudflare_token_env
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !self.cloudflare_token_env.as_bytes()[0].is_ascii_digit(),
            "invalid Cloudflare token environment variable name"
        );
        Ok(())
    }
}
