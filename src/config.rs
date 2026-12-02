use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    #[serde(default)]
    pub normalize_paths: bool,
    pub http_listen: Option<SocketAddr>,
    pub http_redirect: Option<HttpsRedirect>,
    pub request_read_timeout_ms: Option<u64>,
    pub route_timeout_ms: Option<u64>,
    #[serde(default)]
    pub access_log: bool,
    #[serde(default = "yes")]
    pub tcp_nodelay: bool,
    pub tls: Option<Tls>,
    pub admin_socket: PathBuf,
    pub state_dir: PathBuf,
    #[serde(default = "docker_socket")]
    pub docker_socket: PathBuf,
    pub project: Option<String>,
    pub network: Option<String>,
    #[serde(default = "yes")]
    pub tracking: bool,
    pub groups: Vec<GroupDef>,
    pub routes: Vec<RouteDef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsRedirect {
    pub port: Option<u16>,
    #[serde(default = "yes")]
    pub permanent: bool,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PemPair {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Deserialize)]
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
    fn validate(&self) -> Result<()> {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDef {
    pub name: String,
    #[serde(default = "yes")]
    pub tracking: bool,
    #[serde(default)]
    pub compose_only: bool,
    pub idle_ms: u64,
    pub wait_ms: u64,
    pub max_waiters: usize,
    pub members: Vec<Service>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub service: String,
    pub port: Option<u16>,
    pub ready_path: Option<String>,
    pub upstream: Option<String>,
    pub project: Option<String>,
    pub network: Option<String>,
    pub compose_service: Option<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PathMatch {
    #[default]
    Segment,
    Prefix,
    Exact,
}

impl PathMatch {
    pub fn matches(self, prefix: &str, path: &str) -> bool {
        match self {
            Self::Exact => path == prefix,
            Self::Prefix => path.starts_with(prefix),
            Self::Segment => {
                prefix == "/"
                    || path == prefix
                    || path
                        .strip_prefix(prefix)
                        .is_some_and(|tail| tail.starts_with('/'))
            }
        }
    }
}

pub(crate) fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteDef {
    pub prefix: String,
    pub group: String,
    pub service: String,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub path_match: PathMatch,
    #[serde(default)]
    pub hosts: Vec<String>,
    pub priority: Option<i64>,
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub middlewares: Vec<crate::middleware::MiddlewareConfig>,
    #[serde(default)]
    pub forwarded_headers: bool,
    #[serde(default)]
    pub pass_host_header: bool,
}

fn docker_socket() -> PathBuf {
    "/var/run/docker.sock".into()
}
fn yes() -> bool {
    true
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        let mut config: Self = serde_json::from_slice(
            &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
        )?;
        let base = path.parent().unwrap_or(Path::new("."));
        config.admin_socket = base.join(config.admin_socket);
        config.state_dir = base.join(config.state_dir);
        config.docker_socket = base.join(config.docker_socket);
        if let Some(Tls::Manual { cert, key }) = &mut config.tls {
            *cert = base.join(&*cert);
            *key = base.join(&*key);
        }
        match &mut config.tls {
            Some(
                Tls::Imported { imported, .. }
                | Tls::Automatic {
                    imported: Some(imported),
                    ..
                },
            ) => *imported = base.join(&*imported),
            Some(Tls::Files { certificates, .. }) => {
                for pair in certificates {
                    pair.cert = base.join(&pair.cert);
                    pair.key = base.join(&pair.key);
                }
            }
            _ => {}
        }
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.http_redirect
                .as_ref()
                .is_none_or(|r| self.http_listen.is_some() && r.port != Some(0)),
            "http_redirect requires http_listen and a valid destination port"
        );
        ensure!(
            self.request_read_timeout_ms
                .is_none_or(|n| (1..=86_400_000).contains(&n))
                && self.route_timeout_ms.is_none_or(|n| n <= 86_400_000),
            "unsupported ingress timeout"
        );
        ensure!(
            self.project.as_deref().is_none_or(identifier)
                && self.network.as_deref().is_none_or(identifier),
            "invalid project or network"
        );
        ensure!(
            self.http_listen.is_none()
                || (self.tls.is_some() && self.http_listen != Some(self.listen)),
            "http_listen requires TLS on a separate primary listener"
        );
        if let Some(
            Tls::Imported {
                default_sni: Some(host),
                ..
            }
            | Tls::Automatic {
                default_sni: Some(host),
                ..
            }
            | Tls::Files {
                default_sni: Some(host),
                ..
            },
        ) = &self.tls
        {
            ensure!(valid_host(host), "invalid default_sni hostname");
        }
        if let Some(Tls::Automatic { acme, .. }) = &self.tls {
            acme.validate()?;
        }
        if let Some(Tls::Files { certificates, .. }) = &self.tls {
            ensure!(
                !certificates.is_empty() && certificates.iter().all(|pair| pair.cert != pair.key),
                "tls.certificates requires at least one pair of distinct cert and key paths"
            );
        }
        let mut groups = HashSet::new();
        let mut services = HashSet::new();
        let mut enrolled = std::collections::HashMap::new();
        for g in &self.groups {
            ensure!(
                identifier(&g.name) && groups.insert(&g.name),
                "invalid or duplicate group {}",
                g.name
            );
            ensure!(
                (1..=86_400_000).contains(&g.idle_ms)
                    && (1..=300_000).contains(&g.wait_ms)
                    && (1..=100_000).contains(&g.max_waiters),
                "invalid policy for {}",
                g.name
            );
            ensure!(
                !g.compose_only || !self.tracking || !g.tracking,
                "compose_only requires tracking disabled for {}",
                g.name
            );
            ensure!(!g.members.is_empty(), "empty group {}", g.name);
            for m in &g.members {
                ensure!(
                    identifier(&m.service) && services.insert(&m.service),
                    "invalid or duplicate service {}",
                    m.service
                );
                let tracked = self.tracking && g.tracking;
                if let Some(upstream) = &m.upstream {
                    ensure!(
                        !tracked,
                        "fixed upstream {} requires tracking disabled",
                        m.service
                    );
                    ensure!(
                        m.port.is_none()
                            && m.ready_path.is_none()
                            && m.project.is_none()
                            && m.network.is_none()
                            && m.compose_service.is_none()
                            && m.depends_on.is_empty(),
                        "fixed upstream {} cannot have Docker discovery or lifecycle fields",
                        m.service
                    );
                    upstream
                        .parse::<wayframe_http::forward::Origin>()
                        .with_context(|| format!("invalid fixed upstream for {}", m.service))?;
                    continue;
                }
                let project = m
                    .project
                    .as_deref()
                    .or(self.project.as_deref())
                    .context("Docker backend requires a project")?;
                let network = m
                    .network
                    .as_deref()
                    .or(self.network.as_deref())
                    .context("Docker backend requires a network")?;
                let service = m.compose_service.as_deref().unwrap_or(&m.service);
                ensure!(
                    identifier(project) && identifier(network) && identifier(service),
                    "invalid Docker discovery names for {}",
                    m.service
                );
                match enrolled.entry((project, service)) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(tracked);
                    }
                    std::collections::hash_map::Entry::Occupied(entry) => {
                        ensure!(
                            !tracked && !entry.get(),
                            "Docker service {project}/{service} has incompatible lifecycle enrollments"
                        );
                    }
                }
                ensure!(
                    m.port.is_some_and(|port| port > 0)
                        && m.ready_path.as_deref().is_some_and(|path| {
                            path.starts_with('/')
                                && !path.starts_with("//")
                                && path.parse::<axum::http::uri::PathAndQuery>().is_ok()
                        }),
                    "invalid readiness endpoint for {}",
                    m.service
                );
            }
            let mut ordered = HashSet::new();
            while ordered.len() < g.members.len() {
                let before = ordered.len();
                for member in &g.members {
                    if member.depends_on.iter().all(|s| ordered.contains(s)) {
                        ordered.insert(&member.service);
                    }
                }
                ensure!(
                    ordered.len() > before,
                    "missing or cyclic dependency in {}",
                    g.name
                );
            }
        }
        let mut prefixes = HashSet::new();
        for r in &self.routes {
            ensure!(
                matches!(r.entrypoint.as_deref(), None | Some("web" | "websecure")),
                "invalid route entrypoint"
            );
            ensure!(
                r.entrypoint.as_deref() != Some("websecure") || self.tls.is_some(),
                "websecure requires TLS"
            );
            ensure!(
                r.entrypoint.as_deref() != Some("web")
                    || self.tls.is_none()
                    || self.http_listen.is_some(),
                "web requires a plaintext listener"
            );
            ensure!(
                r.hosts.iter().all(|h| valid_host(h)),
                "invalid route hostname"
            );
            for host in r
                .hosts
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .chain(r.hosts.is_empty().then(String::new))
            {
                ensure!(
                    prefixes.insert((
                        host,
                        &r.prefix,
                        r.path_match,
                        &r.entrypoint,
                        r.priority.unwrap_or(r.prefix.len() as i64)
                    )),
                    "duplicate route {}",
                    r.prefix
                );
            }
            ensure!(
                r.prefix.starts_with('/')
                    && (r.path_match != PathMatch::Segment
                        || r.prefix == "/"
                        || !r.prefix.ends_with('/'))
                    && !r.prefix.contains(['?', '#'])
                    && r.prefix.parse::<axum::http::uri::PathAndQuery>().is_ok(),
                "invalid or duplicate prefix {}",
                r.prefix
            );
            ensure!(
                self.groups
                    .iter()
                    .any(|g| g.name == r.group && g.members.iter().any(|s| s.service == r.service)),
                "unknown group/service on {}",
                r.prefix
            );
        }
        ensure!(!self.routes.is_empty(), "at least one route is required");
        Ok(())
    }
}
