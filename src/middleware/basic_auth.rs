use super::headers::{editable_header, remove_identity};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    body::Body,
    http::{HeaderName, HeaderValue, Request, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha1::{Digest, Sha1};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use wayframe_http::forward::DiscardRequestTrailers;

static AUTH_SLOTS: OnceLock<Semaphore> = OnceLock::new();
pub(super) struct BasicAuth {
    users: HashMap<String, Arc<PasswordHash>>,
    fallback: Arc<PasswordHash>,
    challenge: HeaderValue,
    remove_header: bool,
    header_field: Option<HeaderName>,
}

enum PasswordHash {
    Bcrypt(String),
    Apr1(String),
    Sha1([u8; 20]),
}

impl PasswordHash {
    fn compile(value: &str) -> Result<Self> {
        let valid_crypt_bytes = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/'))
        };
        if let Some(encoded) = value.strip_prefix("{SHA}") {
            let digest = STANDARD
                .decode(encoded)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid SHA-1 hash"))?;
            return Ok(Self::Sha1(digest));
        }
        if let Some(apr1) = value.strip_prefix("$apr1$") {
            let (salt, digest) = apr1.split_once('$').context("missing APR1 digest")?;
            ensure!(
                (1..=8).contains(&salt.len())
                    && digest.len() == 22
                    && valid_crypt_bytes(salt)
                    && valid_crypt_bytes(digest),
                "invalid APR1 hash"
            );
            return Ok(Self::Apr1(value.to_owned()));
        }
        let parts = value.split('$').collect::<Vec<_>>();
        if let ["", "2a" | "2b" | "2y", cost, digest] = parts.as_slice() {
            ensure!(
                cost.len() == 2
                    && cost.bytes().all(|b| b.is_ascii_digit())
                    && (4..=16).contains(&cost.parse::<u32>()?)
                    && digest.len() == 53
                    && valid_crypt_bytes(digest),
                "invalid bcrypt hash or unsupported cost (expected 4 through 16)"
            );
            return Ok(Self::Bcrypt(value.to_owned()));
        }
        bail!("unsupported password hash (expected bcrypt, APR1-MD5 or SHA-1)")
    }

    fn verify(&self, password: &[u8]) -> bool {
        match self {
            Self::Bcrypt(hash) => bcrypt::verify(password, hash).unwrap_or(false),
            Self::Apr1(hash) => std::str::from_utf8(password)
                .is_ok_and(|password| htauth::verify_password(password, hash).unwrap_or(false)),
            Self::Sha1(digest) => Sha1::digest(password).as_slice().ct_eq(digest).into(),
        }
    }
}

impl BasicAuth {
    pub(super) fn compile(
        entries: &[String],
        realm: Option<&str>,
        remove_header: bool,
        header_field: Option<&str>,
    ) -> Result<Self> {
        ensure!(!entries.is_empty(), "basic_auth requires users");
        let mut users = HashMap::new();
        for (index, entry) in entries.iter().enumerate() {
            let (username, hash) = entry
                .split_once(':')
                .context("missing user or password hash")?;
            ensure!(
                !username.is_empty() && !username.bytes().any(|b| b.is_ascii_control()),
                "invalid basic_auth user at index {index}"
            );
            let hash = PasswordHash::compile(hash)
                .with_context(|| format!("basic_auth user at index {index}"))?;
            ensure!(
                users.insert(username.to_owned(), Arc::new(hash)).is_none(),
                "duplicate basic_auth user at index {index}"
            );
        }
        let realm = realm.filter(|realm| !realm.is_empty()).unwrap_or("traefik");
        let realm = realm.replace('\\', "\\\\").replace('"', "\\\"");
        let challenge = HeaderValue::from_str(&format!("Basic realm=\"{realm}\""))
            .context("invalid basic_auth realm")?;
        let header_field = header_field
            .filter(|name| !name.is_empty())
            .map(|name| editable_header(name, true))
            .transpose()?;
        ensure!(
            header_field
                .as_ref()
                .is_none_or(|name| *name != header::AUTHORIZATION),
            "basic_auth header_field cannot be Authorization"
        );
        Ok(Self {
            fallback: Arc::clone(users.values().next().context("basic_auth requires users")?),
            users,
            challenge,
            remove_header,
            header_field,
        })
    }

    pub(super) async fn authenticate(
        &self,
        request: &mut Request<Body>,
    ) -> Result<(), Box<Response>> {
        let unauthorized = || {
            let mut response = StatusCode::UNAUTHORIZED.into_response();
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, self.challenge.clone());
            Box::new(response)
        };
        let mut headers = request.headers().get_all(header::AUTHORIZATION).iter();
        let credentials = headers
            .next()
            .filter(|_| headers.next().is_none())
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
            .and_then(|(_, encoded)| STANDARD.decode(encoded.trim()).ok())
            .ok_or_else(unauthorized)?;
        let separator = credentials
            .iter()
            .position(|b| *b == b':')
            .ok_or_else(unauthorized)?;
        let username =
            std::str::from_utf8(&credentials[..separator]).map_err(|_| unauthorized())?;
        if credentials.len() - separator - 1 > 1024 {
            return Err(unauthorized());
        }
        let known = self.users.get(username);
        let hash = Arc::clone(known.unwrap_or(&self.fallback));
        let identity = self
            .header_field
            .as_ref()
            .map(|_| HeaderValue::from_str(username).map_err(|_| unauthorized()))
            .transpose()?;

        let slots = AUTH_SLOTS.get_or_init(|| {
            let parallelism = std::thread::available_parallelism().map_or(1, usize::from);
            Semaphore::new(parallelism.clamp(1, 8))
        });
        let permit = slots
            .try_acquire()
            .map_err(|_| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
        let valid = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash.verify(&credentials[separator + 1..])
        })
        .await
        .map_err(|_| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
        if !valid || known.is_none() {
            return Err(unauthorized());
        }
        request.extensions_mut().insert(DiscardRequestTrailers);
        if self.remove_header {
            request.headers_mut().remove(header::AUTHORIZATION);
        }
        if let (Some(name), Some(identity)) = (&self.header_field, identity) {
            remove_identity(request.headers_mut(), name);
            request.headers_mut().insert(name, identity);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_traefik_password_hashes() {
        for hash in [
            htauth::hash_password("password", htauth::HashAlgorithm::Apr1Md5).unwrap(),
            "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=".to_owned(),
            bcrypt::hash_with_salt("password", 4, [0; 16])
                .unwrap()
                .format_for_version(bcrypt::Version::TwoY),
        ] {
            let hash = PasswordHash::compile(&hash).unwrap();
            assert!(hash.verify(b"password"));
            assert!(!hash.verify(b"wrong"));
        }
        assert!(PasswordHash::compile("plaintext").is_err());
        assert!(
            PasswordHash::compile("$2a$31$.....................................................")
                .is_err()
        );
    }
}
