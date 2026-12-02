use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File},
    io::{BufReader, ErrorKind},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use wayframe_listeners::Tls;

use super::{
    TlsConfig,
    acme::{cache_path, identity_path, lock_cache},
    identity::{self, Identity, now},
    storage::write_json,
};

#[derive(Deserialize)]
struct Resolver {
    #[serde(rename = "Certificates")]
    certificates: Option<Vec<TraefikCertificate>>,
}

#[derive(Deserialize)]
struct TraefikCertificate {
    certificate: String,
    key: String,
}

pub(crate) struct ImportReport {
    pub names: Vec<String>,
    pub destination: PathBuf,
}

impl TraefikCertificate {
    fn decode(self) -> Result<Identity> {
        fn pem(value: &str) -> Result<String> {
            let bytes = STANDARD
                .decode(value)
                .map_err(|_| anyhow::anyhow!("invalid base64 in Traefik certificate or key"))?;
            String::from_utf8(bytes)
                .map_err(|_| anyhow::anyhow!("Traefik certificate or key is not PEM text"))
        }
        let identity = Identity {
            chain: pem(&self.certificate)?,
            key: pem(&self.key)?,
        };
        Tls::from_pem(identity.chain.as_bytes(), identity.key.as_bytes(), None)
            .map_err(|_| anyhow::anyhow!("invalid Traefik certificate chain or private key"))?;
        Ok(identity)
    }
}

pub(crate) fn import_traefik(
    source: &Path,
    tls: &TlsConfig,
    state_dir: &Path,
    resolver: Option<&str>,
    static_only: bool,
    dry_run: bool,
) -> Result<ImportReport> {
    let (automatic, destination, default_sni) = match tls {
        TlsConfig::Automatic { acme, .. } if !static_only => {
            let (cache, _) = cache_path(acme, state_dir)?;
            (Some(acme), identity_path(&cache, acme), None)
        }
        TlsConfig::Imported {
            imported,
            default_sni,
        } => (None, imported.clone(), default_sni.as_deref()),
        TlsConfig::Automatic {
            imported: Some(imported),
            ..
        } => (None, imported.clone(), None),
        _ => bail!("Traefik import requires imported TLS or an automatic TLS cache"),
    };
    match fs::symlink_metadata(&destination) {
        Ok(_) => bail!("certificate import destination already exists"),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("checking certificate import destination"),
    }
    let file = File::open(source).context("opening Traefik certificate storage")?;
    let mut resolvers: BTreeMap<String, Resolver> = serde_json::from_reader(BufReader::new(file))
        .map_err(|error| {
        anyhow::anyhow!(
            "invalid Traefik certificate storage at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    if let Some(resolver) = resolver {
        let selected = resolvers
            .remove(resolver)
            .context("Traefik certificate resolver not found")?;
        resolvers.clear();
        resolvers.insert(resolver.to_owned(), selected);
    }
    let mut candidates = Vec::new();
    let current = now();
    for stored in resolvers.into_values() {
        for cert in stored.certificates.into_iter().flatten() {
            let identity = cert.decode()?;
            let parsed = identity.certificate()?;
            if parsed.start <= current && current < parsed.end && !parsed.names.is_empty() {
                candidates.push((parsed, identity));
            }
        }
    }

    // Choose the certificate that remains valid longest for an overlapping name.
    // The leaf's original PEM provides a stable tie-break independent of input order.
    candidates.sort_by(|(a, a_id), (b, b_id)| {
        (b.end, b.start, &b_id.chain).cmp(&(a.end, a.start, &a_id.chain))
    });
    let names = if let Some(spec) = automatic {
        let expected = identity::automatic_names(spec);
        let (_, identity) = candidates
            .into_iter()
            .find(|(candidate, _)| expected.iter().all(|name| candidate.names.contains(name)))
            .context("no currently valid Traefik certificate covers the configured wildcard and required apex")?;
        if !dry_run {
            let (cache, _) = cache_path(spec, state_dir)?;
            let _lock = lock_cache(&cache)?;
            write_json(&destination, &identity, false)
                .context("saving imported wildcard identity")?;
        }
        expected
    } else {
        ensure!(
            !candidates.is_empty(),
            "no currently valid Traefik certificates with DNS names"
        );
        let identities: Vec<_> = candidates
            .into_iter()
            .map(|(_, identity)| identity)
            .collect();
        let names = identity::bundle_names(&identities)?;
        identity::prepare_bundle(&identities, None, default_sni)?;
        if let TlsConfig::Automatic {
            acme, default_sni, ..
        } = tls
        {
            identity::validate_default_sni(
                &names,
                &identity::automatic_names(acme),
                default_sni.as_deref(),
            )?;
        }
        if !dry_run {
            if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            write_json(&destination, &identities, false)
                .context("saving imported certificate bundle")?;
        }
        names
    };
    Ok(ImportReport { names, destination })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use serde_json::json;

    use super::*;
    #[cfg(not(feature = "tls-fixture"))]
    use crate::config::AutoTls;

    fn certificate(names: &[&str]) -> serde_json::Value {
        let names = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(names).unwrap();
        json!({
            "domain": {"main": "untrusted-metadata.invalid"},
            "certificate": STANDARD.encode(cert.pem()),
            "key": STANDARD.encode(signing_key.serialize_pem()),
            "Store": "default"
        })
    }

    #[test]
    fn imports_static_identities_without_account_data_or_clobbering() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("acme.json");
        let destination = dir.path().join("private/imported.json");
        let tls = TlsConfig::Imported {
            imported: destination.clone(),
            default_sni: Some("www.example.test".into()),
        };
        let data = json!({
            "http": { "Certificates": [certificate(&["www.example.test"])] },
            "dns": {
                "Account": {"PrivateKey": "IGNORE_THIS_ACCOUNT_KEY"},
                "Certificates": [certificate(&["*.example.test", "example.test"])]
            },
            "inactive": { "Certificates": null }
        });
        fs::write(&source, serde_json::to_vec(&data).unwrap()).unwrap();

        let report = import_traefik(&source, &tls, dir.path(), None, false, true).unwrap();
        assert_eq!(
            report.names,
            ["*.example.test", "example.test", "www.example.test"]
        );
        assert!(!destination.parent().unwrap().exists());

        import_traefik(&source, &tls, dir.path(), None, false, false).unwrap();
        let saved = fs::read_to_string(&destination).unwrap();
        assert!(!saved.contains("IGNORE_THIS_ACCOUNT_KEY"));
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(import_traefik(&source, &tls, dir.path(), None, false, false).is_err());
        assert_eq!(fs::read_to_string(&destination).unwrap(), saved);
    }

    #[cfg(not(feature = "tls-fixture"))]
    #[tokio::test]
    async fn imports_automatic_identity_that_covers_both_configured_names() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("traefik.json");
        let state_dir = dir.path().join("state");
        let tls = TlsConfig::Automatic {
            acme: AutoTls {
                email: "test@example.test".into(),
                cloudflare_zone_id: "0".repeat(32),
                cloudflare_token_env: "UNSET_TEST_TOKEN".into(),
                domain: "example.test".into(),
                include_apex: true,
                staging: false,
            },
            imported: Some(dir.path().join("imported.json")),
            default_sni: Some("app.example.org".into()),
        };
        let data = json!({
            "wrong": { "Certificates": [certificate(&["*.example.test"]), certificate(&["app.example.org"])] },
            "match": { "Certificates": [certificate(&["*.example.test", "example.test"])] }
        });
        fs::write(&source, serde_json::to_vec(&data).unwrap()).unwrap();

        assert!(import_traefik(&source, &tls, &state_dir, Some("wrong"), false, false).is_err());
        assert!(!state_dir.exists());
        let report = import_traefik(&source, &tls, &state_dir, None, false, false).unwrap();
        assert_eq!(report.names, ["*.example.test", "example.test"]);
        assert_eq!(
            report.destination,
            state_dir.join("acme/production/example.test/wildcard-and-apex.json")
        );
        import_traefik(&source, &tls, &state_dir, Some("wrong"), true, false).unwrap();
        let (tls, renewal) = super::super::prepare(Some(tls), &state_dir).await.unwrap();
        assert!(tls.is_some());
        renewal.unwrap().stop().await.unwrap();
        assert!(!report.destination.with_file_name("account.json").exists());
    }

    #[test]
    fn malformed_traefik_input_does_not_include_private_values_in_errors() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("acme.json");
        let tls = TlsConfig::Imported {
            imported: dir.path().join("imported.json"),
            default_sni: None,
        };
        fs::write(
            &source,
            r#"{"dns":{"Certificates":[{"certificate":"test","key":["MUST_NOT_APPEAR"]}]}}"#,
        )
        .unwrap();
        let error = import_traefik(&source, &tls, dir.path(), None, false, false)
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .starts_with("invalid Traefik certificate storage")
        );
        assert!(!format!("{error:#}").contains("MUST_NOT_APPEAR"));
    }

    #[tokio::test]
    async fn imported_tls_serves_the_exact_leaf_and_selected_default() {
        use std::{net::TcpStream, sync::Arc, time::Duration};

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("acme.json");
        let tls = TlsConfig::Imported {
            imported: dir.path().join("imported.json"),
            default_sni: Some("app.example.test".into()),
        };
        let stored = [
            certificate(&["*.example.test"]),
            certificate(&["app.example.test"]),
        ];
        let data = json!({ "dns": { "Certificates": stored } });
        fs::write(&source, serde_json::to_vec(&data).unwrap()).unwrap();
        import_traefik(&source, &tls, dir.path(), None, false, false).unwrap();
        let (tls, _) = super::super::prepare(Some(tls), dir.path()).await.unwrap();

        let mut roots = rustls::RootCertStore::empty();
        let certs = stored.each_ref().map(|value| {
            let pem = STANDARD
                .decode(value["certificate"].as_str().unwrap())
                .unwrap();
            let cert = rustls_pemfile::certs(&mut pem.as_slice())
                .next()
                .unwrap()
                .unwrap();
            roots.add(cert.clone()).unwrap();
            cert
        });
        let config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(wayframe_listeners::serve_tcp(
            listener,
            axum::Router::new(),
            Default::default(),
            tls,
            async {
                let _ = shutdown.await;
            },
        ));
        tokio::task::spawn_blocking(move || {
            for (hostname, send_sni, expected) in [
                ("app.example.test", true, &certs[1]),
                ("other.example.test", true, &certs[0]),
                ("app.example.test", false, &certs[1]),
            ] {
                let mut config = config.clone();
                Arc::make_mut(&mut config).enable_sni = send_sni;
                let mut tls =
                    rustls::ClientConnection::new(config, hostname.try_into().unwrap()).unwrap();
                let mut io = TcpStream::connect(addr).unwrap();
                io.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                while tls.is_handshaking() {
                    tls.complete_io(&mut io).unwrap();
                }
                assert_eq!(&tls.peer_certificates().unwrap()[0], expected);
            }
        })
        .await
        .unwrap();
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    }
}
