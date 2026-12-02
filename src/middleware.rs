use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, header,
        uri::{Authority, PathAndQuery},
    },
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use wayframe_http::{
    forward::{DiscardRequestTrailers, UpstreamHeaders},
    stream::strip_hop_headers,
};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MiddlewareConfig {
    BasicAuth {
        users: Vec<String>,
        realm: Option<String>,
        #[serde(default)]
        remove_header: bool,
        header_field: Option<String>,
    },
    ForwardAuth {
        address: String,
        #[serde(default)]
        trust_forward_header: bool,
        #[serde(default)]
        auth_request_headers: Vec<String>,
        #[serde(default)]
        auth_response_headers: Vec<String>,
        #[serde(default)]
        add_auth_cookies_to_response: Vec<String>,
        #[serde(default)]
        preserve_location_header: bool,
        #[serde(default)]
        preserve_request_method: bool,
        max_response_body_size: Option<usize>,
    },
    StripPrefix {
        prefixes: Vec<String>,
    },
    AddPrefix {
        prefix: String,
    },
    ReplacePath {
        path: String,
    },
    RedirectScheme {
        scheme: String,
        port: Option<String>,
        #[serde(default)]
        permanent: bool,
    },
    Headers {
        #[serde(default)]
        custom_request_headers: BTreeMap<String, String>,
        #[serde(default)]
        custom_response_headers: BTreeMap<String, String>,
    },
}

const FORWARDED_PREFIX: &str = "x-forwarded-prefix";
const REPLACED_PATH: &str = "x-replaced-path";
static AUTH_SLOTS: OnceLock<Semaphore> = OnceLock::new();

#[derive(Clone)]
struct EmptyStrippedPath;

pub struct MiddlewareChain(Vec<Middleware>);

enum Middleware {
    BasicAuth(BasicAuth),
    ForwardAuth(ForwardAuth),
    StripPrefix(Vec<(String, HeaderValue)>),
    AddPrefix(String),
    ReplacePath(String),
    RedirectScheme(RedirectScheme),
    Headers {
        request: HeaderEdits,
        response: HeaderEdits,
    },
}

type HeaderEdits = Vec<(HeaderName, Option<HeaderValue>)>;

pub enum RequestOutcome<'a> {
    Continue(PreparedMiddleware<'a>),
    Respond(Response),
}

pub struct PreparedMiddleware<'a>(Vec<ResponseEdit<'a>>);

enum ResponseEdit<'a> {
    Headers(&'a HeaderEdits),
    AuthCookies {
        names: &'a HashSet<String>,
        values: Vec<HeaderValue>,
    },
}

impl PreparedMiddleware<'_> {
    pub fn apply_response(self, response: &mut Response) {
        for edit in self.0.into_iter().rev() {
            let headers = response.headers_mut();
            match edit {
                ResponseEdit::Headers(edits) => apply_headers(headers, edits),
                ResponseEdit::AuthCookies { names, values } => {
                    let backend = headers
                        .get_all(header::SET_COOKIE)
                        .iter()
                        .filter(|cookie| {
                            !cookie_name(cookie).is_some_and(|name| names.contains(name))
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    headers.remove(header::SET_COOKIE);
                    for value in backend.into_iter().chain(values) {
                        headers.append(header::SET_COOKIE, value);
                    }
                }
            }
        }
    }
}

impl MiddlewareChain {
    pub fn compile(configs: &[MiddlewareConfig]) -> Result<Self> {
        configs
            .iter()
            .enumerate()
            .map(|(index, config)| {
                Middleware::compile(config).with_context(|| format!("middleware {}", index + 1))
            })
            .collect::<Result<Vec<_>>>()
            .map(Self)
    }

    pub async fn apply_request(
        &self,
        request: &mut Request<Body>,
        scheme: &str,
    ) -> RequestOutcome<'_> {
        let mut prepared = PreparedMiddleware(Vec::new());
        for middleware in &self.0 {
            let response = match middleware {
                Middleware::Headers {
                    request: edits,
                    response,
                } => {
                    apply_headers(request.headers_mut(), edits);
                    if !response.is_empty() {
                        prepared.0.push(ResponseEdit::Headers(response));
                    }
                    None
                }
                Middleware::BasicAuth(auth) => auth.authenticate(request).await.err().map(|r| *r),
                Middleware::ForwardAuth(auth) => match auth.authenticate(request, scheme).await {
                    Ok(Some(edit)) => {
                        prepared.0.push(edit);
                        None
                    }
                    Ok(None) => None,
                    Err(response) => Some(*response),
                },
                Middleware::StripPrefix(prefixes) => strip_prefix(request, prefixes)
                    .err()
                    .map(|_| (StatusCode::BAD_REQUEST, "invalid stripped path").into_response()),
                Middleware::AddPrefix(prefix) => add_prefix(request, prefix)
                    .err()
                    .map(|_| (StatusCode::BAD_REQUEST, "invalid prefixed path").into_response()),
                Middleware::ReplacePath(path) => replace_path(request, path)
                    .err()
                    .map(|_| (StatusCode::BAD_REQUEST, "invalid replacement path").into_response()),
                Middleware::RedirectScheme(redirect) => match redirect.redirect(request, scheme) {
                    Ok(response) => response,
                    Err(_) => {
                        Some((StatusCode::BAD_REQUEST, "invalid redirect target").into_response())
                    }
                },
            };
            if let Some(mut response) = response {
                prepared.apply_response(&mut response);
                return RequestOutcome::Respond(response);
            }
        }

        RequestOutcome::Continue(prepared)
    }
}

impl Middleware {
    fn compile(config: &MiddlewareConfig) -> Result<Self> {
        Ok(match config {
            MiddlewareConfig::BasicAuth {
                users,
                realm,
                remove_header,
                header_field,
            } => Self::BasicAuth(BasicAuth::compile(
                users,
                realm.as_deref(),
                *remove_header,
                header_field.as_deref(),
            )?),
            MiddlewareConfig::ForwardAuth {
                address,
                trust_forward_header,
                auth_request_headers,
                auth_response_headers,
                add_auth_cookies_to_response,
                preserve_location_header,
                preserve_request_method,
                max_response_body_size,
            } => {
                ensure!(
                    !trust_forward_header,
                    "forward_auth requires trust_forward_header=false"
                );
                Self::ForwardAuth(ForwardAuth::compile(
                    address,
                    auth_request_headers,
                    auth_response_headers,
                    add_auth_cookies_to_response,
                    *preserve_location_header,
                    *preserve_request_method,
                    *max_response_body_size,
                )?)
            }
            MiddlewareConfig::StripPrefix { prefixes } => {
                ensure!(!prefixes.is_empty(), "strip_prefix requires prefixes");
                let prefixes = prefixes
                    .iter()
                    .map(|prefix| {
                        let path: PathAndQuery = prefix.parse().context("invalid strip prefix")?;
                        ensure!(
                            prefix.starts_with('/')
                                && path.path() == prefix
                                && path.query().is_none(),
                            "strip prefix must be a path"
                        );
                        Ok((prefix.clone(), HeaderValue::from_str(prefix)?))
                    })
                    .collect::<Result<_>>()?;
                Self::StripPrefix(prefixes)
            }
            MiddlewareConfig::AddPrefix { prefix } => {
                ensure!(!prefix.is_empty(), "add_prefix requires a prefix");
                let prefix = if prefix.starts_with('/') {
                    prefix.clone()
                } else {
                    format!("/{prefix}")
                };
                validate_rewrite_path(&prefix)?;
                Self::AddPrefix(prefix)
            }
            MiddlewareConfig::ReplacePath { path } => {
                validate_rewrite_path(path)?;
                Self::ReplacePath(path.clone())
            }
            MiddlewareConfig::RedirectScheme {
                scheme,
                port,
                permanent,
            } => Self::RedirectScheme(RedirectScheme::compile(
                scheme,
                port.as_deref(),
                *permanent,
            )?),
            MiddlewareConfig::Headers {
                custom_request_headers,
                custom_response_headers,
            } => Self::Headers {
                request: compile_headers(custom_request_headers, true)?,
                response: compile_headers(custom_response_headers, false)?,
            },
        })
    }
}

fn compile_headers(headers: &BTreeMap<String, String>, request: bool) -> Result<HeaderEdits> {
    let mut names = HashSet::new();
    headers
        .iter()
        .map(|(name, value)| {
            let name = editable_header(name, request)?;
            ensure!(names.insert(name.clone()), "duplicate header {name}");
            let value = (!value.is_empty())
                .then(|| HeaderValue::from_str(value))
                .transpose()
                .with_context(|| format!("invalid value for header {name}"))?;
            Ok((name, value))
        })
        .collect()
}

fn editable_header(name: &str, request: bool) -> Result<HeaderName> {
    let name = HeaderName::from_bytes(name.as_bytes()).context("invalid header name")?;
    ensure!(
        !reserved_header(&name, request),
        "header {name} is reserved by the proxy"
    );
    Ok(name)
}

fn reserved_header(name: &HeaderName, request: bool) -> bool {
    let canonical = name.as_str().replace(['_', '.'], "-");
    let framing = matches!(
        canonical.as_str(),
        "connection"
            | "content-length"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    );
    let protected_request = canonical == "host"
        || canonical == "forwarded"
        || canonical == "x-real-ip"
        || canonical == REPLACED_PATH
        || canonical.starts_with("x-forwarded-")
        || canonical.starts_with("x-wayframe-");
    framing || (request && protected_request)
}

fn apply_headers(headers: &mut HeaderMap, edits: &HeaderEdits) {
    for (name, value) in edits {
        match value {
            Some(value) => {
                headers.insert(name, value.clone());
            }
            None => {
                headers.remove(name);
            }
        }
    }
}

fn remove_aliases(headers: &mut HeaderMap, name: &str) {
    let normalized: Vec<_> = headers
        .keys()
        .filter(|key| {
            key.as_str().contains(['_', '.']) && key.as_str().replace(['_', '.'], "-") == name
        })
        .cloned()
        .collect();
    for key in normalized {
        headers.remove(key);
    }
}

fn strip_prefix(request: &mut Request<Body>, prefixes: &[(String, HeaderValue)]) -> Result<()> {
    remove_aliases(request.headers_mut(), FORWARDED_PREFIX);
    request.headers_mut().remove(FORWARDED_PREFIX);
    if request.extensions().get::<EmptyStrippedPath>().is_some() {
        return Ok(());
    }
    let path = request.uri().path();
    let Some((tail, prefix)) = prefixes
        .iter()
        .find_map(|(prefix, value)| path.strip_prefix(prefix).map(|tail| (tail, value)))
    else {
        return Ok(());
    };

    let empty = tail.is_empty();
    let uri = rewritten_uri(request.uri(), tail)?;
    *request.uri_mut() = uri;
    if empty {
        // Subsequent path middleware still sees the empty path, even though
        // the origin-form request target needs a slash.
        request.extensions_mut().insert(EmptyStrippedPath);
    }
    request
        .extensions_mut()
        .get_or_insert_with(|| UpstreamHeaders(HeaderMap::new()))
        .0
        .append(FORWARDED_PREFIX, prefix.clone());
    Ok(())
}

fn validate_rewrite_path(path: &str) -> Result<()> {
    let mut uri: Uri = path.parse().context("invalid middleware path")?;
    ensure!(
        path.starts_with('/') && uri.path() == path && uri.query().is_none(),
        "middleware path must be an origin-form path"
    );
    crate::path::normalize(&mut uri)?;
    ensure!(uri.path() == path, "middleware path must be canonical");
    Ok(())
}

fn rewritten_uri(uri: &Uri, path: &str) -> Result<Uri> {
    let mut target = String::new();
    if !path.starts_with('/') {
        target.push('/');
    }
    target.push_str(path);
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(target.parse()?);
    Ok(Uri::from_parts(parts)?)
}

fn add_prefix(request: &mut Request<Body>, prefix: &str) -> Result<()> {
    let empty = request
        .extensions_mut()
        .remove::<EmptyStrippedPath>()
        .is_some();
    let path = if empty {
        prefix.to_owned()
    } else {
        format!("{prefix}{}", request.uri().path())
    };
    *request.uri_mut() = rewritten_uri(request.uri(), &path)?;
    Ok(())
}

fn replace_path(request: &mut Request<Body>, path: &str) -> Result<()> {
    let empty = request
        .extensions_mut()
        .remove::<EmptyStrippedPath>()
        .is_some();
    let previous = HeaderValue::from_str(if empty { "" } else { request.uri().path() })?;
    *request.uri_mut() = rewritten_uri(request.uri(), path)?;
    remove_aliases(request.headers_mut(), REPLACED_PATH);
    request.headers_mut().remove(REPLACED_PATH);
    request
        .extensions_mut()
        .get_or_insert_with(|| UpstreamHeaders(HeaderMap::new()))
        .0
        .append(REPLACED_PATH, previous);
    Ok(())
}

struct RedirectScheme {
    scheme: String,
    port: Option<u16>,
    permanent: bool,
}

impl RedirectScheme {
    fn compile(scheme: &str, port: Option<&str>, permanent: bool) -> Result<Self> {
        ensure!(
            matches!(scheme, "http" | "https"),
            "redirect scheme must be http or https"
        );
        let port = port
            .filter(|port| !port.is_empty())
            .map(str::parse::<u16>)
            .transpose()?;
        ensure!(port != Some(0), "redirect port must be nonzero");
        Ok(Self {
            scheme: scheme.to_owned(),
            port: port.filter(|port| Some(*port) != default_port(scheme)),
            permanent,
        })
    }

    fn redirect(&self, request: &Request<Body>, scheme: &str) -> Result<Option<Response>> {
        let mut hosts = request.headers().get_all(header::HOST).iter();
        let host: Authority = hosts
            .next()
            .context("missing Host header")?
            .to_str()?
            .parse()?;
        let hostname = host.host();
        ensure!(
            hosts.next().is_none()
                && !hostname.is_empty()
                && hostname.bytes().all(|b| b.is_ascii_alphanumeric()
                    || matches!(b, b'.' | b'-' | b'_' | b'[' | b']' | b':'))
                && !host.as_str().contains('@')
                && host.port().is_none_or(|port| port.as_u16() != 0),
            "invalid Host header"
        );
        let incoming_port = host
            .port_u16()
            .filter(|port| Some(*port) != default_port(scheme));
        if self.scheme == scheme && self.port == incoming_port {
            return Ok(None);
        }
        let port = self
            .port
            .map_or_else(String::new, |port| format!(":{port}"));
        let target = request
            .uri()
            .path_and_query()
            .context("missing path")?
            .as_str();
        ensure!(target.starts_with('/'), "invalid redirect path");
        let location =
            HeaderValue::from_str(&format!("{}://{hostname}{port}{target}", self.scheme))?;
        let status = match (self.permanent, *request.method() == Method::GET) {
            (false, true) => StatusCode::FOUND,
            (true, true) => StatusCode::MOVED_PERMANENTLY,
            (false, false) => StatusCode::TEMPORARY_REDIRECT,
            (true, false) => StatusCode::PERMANENT_REDIRECT,
        };
        let mut response = (
            status,
            Body::from(status.canonical_reason().unwrap_or_default()),
        )
            .into_response();
        response.headers_mut().insert(header::LOCATION, location);
        Ok(Some(response))
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

const DEFAULT_AUTH_RESPONSE_LIMIT: usize = 1024 * 1024;
const MAX_AUTH_RESPONSE_LIMIT: usize = 8 * DEFAULT_AUTH_RESPONSE_LIMIT;
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);

struct ForwardAuth {
    address: reqwest::Url,
    client: reqwest::Client,
    request_headers: HashSet<HeaderName>,
    response_headers: Vec<HeaderName>,
    cookies: HashSet<String>,
    preserve_location: bool,
    preserve_method: bool,
    max_response_size: usize,
}

fn cookie_name(value: &HeaderValue) -> Option<&str> {
    let (name, _) = value
        .to_str()
        .ok()?
        .split(';')
        .next()?
        .trim()
        .split_once('=')?;
    let name = name.trim();
    HeaderName::from_bytes(name.as_bytes()).ok()?;
    Some(name)
}

impl ForwardAuth {
    fn compile(
        address: &str,
        request_headers: &[String],
        response_headers: &[String],
        cookies: &[String],
        preserve_location: bool,
        preserve_method: bool,
        max_response_size: Option<usize>,
    ) -> Result<Self> {
        let address: reqwest::Url = address.parse().context("invalid forward_auth address")?;
        ensure!(
            matches!(address.scheme(), "http" | "https")
                && address.host_str().is_some()
                && address.username().is_empty()
                && address.password().is_none()
                && address.fragment().is_none(),
            "forward_auth address must be HTTP(S) without credentials or a fragment"
        );
        let request_headers = request_headers
            .iter()
            .map(|name| {
                HeaderName::from_bytes(name.as_bytes())
                    .context("invalid forward_auth request header")
            })
            .collect::<Result<HashSet<_>>>()?;
        let response_headers = response_headers
            .iter()
            .map(|name| editable_header(name, true))
            .collect::<Result<Vec<_>>>()?;
        let unique: HashSet<_> = response_headers
            .iter()
            .map(|name| name.as_str().replace(['_', '.'], "-"))
            .collect();
        ensure!(
            unique.len() == response_headers.len(),
            "duplicate forward_auth response header"
        );
        ensure!(
            cookies
                .iter()
                .all(|name| HeaderName::from_bytes(name.as_bytes()).is_ok()),
            "invalid forward_auth cookie name"
        );
        let max_response_size = max_response_size.unwrap_or(DEFAULT_AUTH_RESPONSE_LIMIT);
        ensure!(
            max_response_size <= MAX_AUTH_RESPONSE_LIMIT,
            "forward_auth max_response_body_size exceeds {MAX_AUTH_RESPONSE_LIMIT} bytes"
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(AUTH_TIMEOUT)
            .connect_timeout(AUTH_TIMEOUT)
            .build()
            .context("initializing forward_auth client")?;
        Ok(Self {
            address,
            client,
            request_headers,
            response_headers,
            cookies: cookies.iter().cloned().collect(),
            preserve_location,
            preserve_method,
            max_response_size,
        })
    }

    fn probe_headers(&self, request: &Request<Body>, scheme: &str) -> Result<HeaderMap> {
        let mut source = request.headers().clone();
        strip_hop_headers(&mut source);
        for name in &self.response_headers {
            // Authorization and Cookie can supply credentials to the auth service.
            if name != header::AUTHORIZATION && name != header::COOKIE {
                remove_identity(&mut source, name);
            }
        }
        let mut outgoing = HeaderMap::new();
        for (name, value) in &source {
            if (self.request_headers.is_empty() || self.request_headers.contains(name))
                && !reserved_header(name, true)
                && name != header::EXPECT
            {
                outgoing.append(name.clone(), value.clone());
            }
        }
        outgoing.insert("x-forwarded-proto", HeaderValue::from_str(scheme)?);
        outgoing.insert(
            "x-forwarded-method",
            HeaderValue::from_str(request.method().as_str())?,
        );
        if let Some(target) = request.uri().path_and_query() {
            outgoing.insert("x-forwarded-uri", HeaderValue::from_str(target.as_str())?);
        }
        if let Some(host) = request.headers().get(header::HOST) {
            outgoing.insert("x-forwarded-host", host.clone());
        }
        if let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() {
            outgoing.insert(
                "x-forwarded-for",
                HeaderValue::from_str(&peer.ip().to_string())?,
            );
        }
        let trusted = request.extensions().get::<UpstreamHeaders>();
        if let Some(trusted) = trusted {
            for value in trusted.0.get_all(FORWARDED_PREFIX) {
                outgoing.append(FORWARDED_PREFIX, value.clone());
            }
            if self.request_headers.is_empty() || self.request_headers.contains(REPLACED_PATH) {
                for value in trusted.0.get_all(REPLACED_PATH) {
                    outgoing.append(REPLACED_PATH, value.clone());
                }
            }
        }
        let port = trusted
            .and_then(|trusted| trusted.0.get("x-forwarded-port").cloned())
            .or_else(|| {
                let authority: Authority = request
                    .headers()
                    .get(header::HOST)?
                    .to_str()
                    .ok()?
                    .parse()
                    .ok()?;
                authority.port_u16().map(HeaderValue::from)
            })
            .or_else(|| default_port(scheme).map(HeaderValue::from));
        if let Some(port) = port {
            outgoing.insert("x-forwarded-port", port);
        }
        Ok(outgoing)
    }

    async fn authenticate<'a>(
        &'a self,
        request: &mut Request<Body>,
        scheme: &str,
    ) -> Result<Option<ResponseEdit<'a>>, Box<Response>> {
        let headers = self
            .probe_headers(request, scheme)
            .map_err(|_| auth_unavailable())?;
        let method = if self.preserve_method {
            request.method().clone()
        } else {
            Method::GET
        };
        let mut response = self
            .client
            .request(method, self.address.clone())
            .headers(headers)
            .send()
            .await
            .map_err(auth_exchange_error)?;
        let status = response.status();
        if status.is_informational()
            || response
                .content_length()
                .is_some_and(|len| len > self.max_response_size as u64)
        {
            return Err(auth_unavailable());
        }
        let mut body = Vec::new();
        let mut size = 0;
        while let Some(chunk) = response.chunk().await.map_err(auth_exchange_error)? {
            if chunk.len() > self.max_response_size - size {
                return Err(auth_unavailable());
            }
            size += chunk.len();
            if !status.is_success() {
                body.extend_from_slice(&chunk);
            }
        }
        let mut headers = std::mem::take(response.headers_mut());
        strip_hop_headers(&mut headers);
        if !status.is_success() {
            headers.remove(header::CONTENT_LENGTH);
            self.rewrite_auth_location(&mut headers)
                .map_err(|_| auth_unavailable())?;
            let mut rejected = Response::new(Body::from(body));
            *rejected.status_mut() = status;
            *rejected.headers_mut() = headers;
            return Err(Box::new(rejected));
        }
        request.extensions_mut().insert(DiscardRequestTrailers);
        for name in &self.response_headers {
            remove_identity(request.headers_mut(), name);
            for value in headers.get_all(name) {
                request.headers_mut().append(name.clone(), value.clone());
            }
        }
        if self.cookies.is_empty() {
            return Ok(None);
        }
        let auth_cookies = headers.get_all(header::SET_COOKIE);
        let auth_cookies = auth_cookies
            .iter()
            .filter_map(|value| cookie_name(value).map(|name| (name, value)));
        let mut auth_cookies = auth_cookies.peekable();
        if auth_cookies.peek().is_none() {
            return Ok(None);
        }
        let values = auth_cookies
            .filter(|(name, _)| self.cookies.contains(*name))
            .map(|(_, value)| value.clone())
            .collect();
        Ok(Some(ResponseEdit::AuthCookies {
            names: &self.cookies,
            values,
        }))
    }

    fn rewrite_auth_location(&self, headers: &mut HeaderMap) -> Result<()> {
        let mut locations = headers.get_all(header::LOCATION).iter();
        let Some(location) = locations.next() else {
            return Ok(());
        };
        ensure!(
            locations.next().is_none(),
            "duplicate auth response locations"
        );
        let resolved = self.address.join(location.to_str()?)?;
        ensure!(
            matches!(resolved.scheme(), "http" | "https"),
            "invalid auth response location"
        );
        if !self.preserve_location {
            headers.insert(header::LOCATION, HeaderValue::from_str(resolved.as_str())?);
        }
        Ok(())
    }
}

fn auth_unavailable() -> Box<Response> {
    Box::new((StatusCode::BAD_GATEWAY, "forward auth exchange failed").into_response())
}

fn auth_exchange_error(error: reqwest::Error) -> Box<Response> {
    if error.is_timeout() {
        Box::new((StatusCode::GATEWAY_TIMEOUT, "forward auth deadline expired").into_response())
    } else {
        auth_unavailable()
    }
}

fn remove_identity(headers: &mut HeaderMap, name: &HeaderName) {
    let canonical = name.as_str().replace(['_', '.'], "-");
    remove_aliases(headers, &canonical);
    headers.remove(canonical.as_str());
}

struct BasicAuth {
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
    fn compile(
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

    async fn authenticate(&self, request: &mut Request<Body>) -> Result<(), Box<Response>> {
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

    fn compile(json: &str) -> MiddlewareChain {
        MiddlewareChain::compile(&serde_json::from_str::<Vec<_>>(json).unwrap()).unwrap()
    }

    #[test]
    fn rejects_unsafe_forward_auth_configurations() {
        for config in [
            r#"{"address":"https://auth.test","trust_forward_header":true}"#,
            r#"{"address":"https://user:pass@auth.test"}"#,
            r#"{"address":"file:///tmp/auth"}"#,
            r#"{"address":"https://auth.test","auth_response_headers":["X.Real.IP"]}"#,
            r#"{"address":"https://auth.test","auth_response_headers":["X-User","X_User"]}"#,
            r#"{"address":"https://auth.test","max_response_body_size":8388609}"#,
        ] {
            let mut config: serde_json::Value = serde_json::from_str(config).unwrap();
            config["type"] = "forward_auth".into();
            let config = serde_json::from_value(config).unwrap();
            assert!(MiddlewareChain::compile(&[config]).is_err());
        }
    }

    #[test]
    fn forward_auth_reconstructs_probe_headers_even_without_allowlist() {
        let chain = compile(
            r#"[{"type":"forward_auth","address":"https://auth.test/auth",
            "auth_response_headers":["X-User"],"preserve_location_header":true}]"#,
        );
        let Middleware::ForwardAuth(auth) = &chain.0[0] else {
            panic!("forward auth compilation must produce a forward auth middleware");
        };
        let mut request = Request::builder()
            .uri("/one?two=3")
            .method(Method::POST)
            .header(header::HOST, "gateway.test:9443")
            .header(header::COOKIE, "session=original")
            .header(header::CONNECTION, "x-hop")
            .header("X-Hop", "remove")
            .header("X-User", "forged")
            .header("X_User", "forged")
            .header("X.User", "forged")
            .header("Forwarded", "for=192.0.2.4")
            .header("X_Forwarded_For", "192.0.2.4")
            .header("X-Real-IP", "192.0.2.4")
            .header("X-Forwarded-Uri", "/forged")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo("127.0.0.1:80".parse::<SocketAddr>().unwrap()));
        let headers = auth.probe_headers(&request, "https").unwrap();
        for header in [
            "host",
            "x-hop",
            "x-user",
            "x_user",
            "x.user",
            "forwarded",
            "x_forwarded_for",
            "x-real-ip",
        ] {
            assert!(!headers.contains_key(header));
        }
        assert_eq!(headers["x-forwarded-for"], "127.0.0.1");
        assert_eq!(headers["x-forwarded-uri"], "/one?two=3");
        assert_eq!(headers["x-forwarded-host"], "gateway.test:9443");
        assert_eq!(headers["x-forwarded-port"], "9443");
        assert_eq!(headers["x-forwarded-method"], "POST");
        assert_eq!(headers["x-forwarded-proto"], "https");
        assert_eq!(headers[header::COOKIE], "session=original");

        let mut headers = HeaderMap::new();
        headers.insert(header::LOCATION, HeaderValue::from_static("/sign-in"));
        auth.rewrite_auth_location(&mut headers).unwrap();
        assert_eq!(headers[header::LOCATION], "/sign-in");
    }

    #[test]
    fn accepts_traefik_password_hashes() {
        for hash in [
            "$apr1$lZL6V/ci$eIMz/iKDkbtys/uU7LEK00".to_owned(),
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

    #[tokio::test]
    async fn authenticates_before_rewriting_and_forwarding() {
        let chain = compile(
            r#"[
            {"type":"headers","custom_response_headers":{"x-app":"outer","server":""}},
            {"type":"basic_auth","users":["alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="],
             "remove_header":true,"header_field":"x-user"},
            {"type":"strip_prefix","prefixes":["/app"]},
            {"type":"headers","custom_response_headers":{"x-app":"inner"}}
        ]"#,
        );
        let mut denied = Request::builder().uri("/app").body(Body::empty()).unwrap();
        let RequestOutcome::Respond(denied) = chain.apply_request(&mut denied, "https").await
        else {
            panic!("missing credentials must terminate the middleware chain");
        };
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            denied.headers()[header::WWW_AUTHENTICATE],
            "Basic realm=\"traefik\""
        );
        assert_eq!(denied.headers()["x-app"], "outer");

        let mut request = Request::builder()
            .uri("/app/media%20file?filter=a%2Fb")
            .header(
                header::AUTHORIZATION,
                format!("Basic {}", STANDARD.encode("alice:password")),
            )
            .header("x_user", "forged")
            .header(FORWARDED_PREFIX, "/forged")
            .header("x_forwarded_prefix", "/forged")
            .body(Body::empty())
            .unwrap();
        let RequestOutcome::Continue(prepared) = chain.apply_request(&mut request, "https").await
        else {
            panic!("valid credentials must reach the backend");
        };
        assert_eq!(request.uri(), "/media%20file?filter=a%2Fb");
        assert_eq!(request.headers()["x-user"], "alice");
        for header in [
            "authorization",
            "x_user",
            FORWARDED_PREFIX,
            "x_forwarded_prefix",
        ] {
            assert!(!request.headers().contains_key(header));
        }
        assert_eq!(
            request.extensions().get::<UpstreamHeaders>().unwrap().0[FORWARDED_PREFIX],
            "/app"
        );
        let mut response = StatusCode::OK.into_response();
        response
            .headers_mut()
            .insert("server", HeaderValue::from_static("backend"));
        prepared.apply_response(&mut response);
        assert_eq!(response.headers()["x-app"], "outer");
        assert!(!response.headers().contains_key("server"));
    }

    #[tokio::test]
    async fn strip_prefix_uses_literal_prefixes_in_order() {
        let chain = compile(
            r#"[
            {"type":"strip_prefix","prefixes":["/app"]},
            {"type":"strip_prefix","prefixes":["/sub"]}
        ]"#,
        );
        for (source, target) in [
            ("/apple", "/le"),
            ("/app?x=1", "/?x=1"),
            ("/app/sub/ok", "/ok"),
        ] {
            let mut request = Request::builder().uri(source).body(Body::empty()).unwrap();
            assert!(matches!(
                chain.apply_request(&mut request, "http").await,
                RequestOutcome::Continue(_)
            ));
            assert_eq!(request.uri(), target);
            if source == "/app/sub/ok" {
                let prefixes = request
                    .extensions()
                    .get::<UpstreamHeaders>()
                    .unwrap()
                    .0
                    .get_all(FORWARDED_PREFIX)
                    .iter()
                    .collect::<Vec<_>>();
                assert_eq!(prefixes, ["/app", "/sub"]);
            }
        }
    }

    #[tokio::test]
    async fn strip_then_add_preserves_encoded_paths_and_exact_matches() {
        let chain = compile(
            r#"[
            {"type":"strip_prefix","prefixes":["/api"]},
            {"type":"add_prefix","prefix":"/v2"}
        ]"#,
        );
        for (source, expected) in [
            ("/api", "/v2"),
            ("/apiary", "/v2/ary"),
            ("/api/", "/v2/"),
            ("/api/report%20one?q=%2f", "/v2/report%20one?q=%2f"),
        ] {
            let mut request = Request::builder().uri(source).body(Body::empty()).unwrap();
            assert!(matches!(
                chain.apply_request(&mut request, "https").await,
                RequestOutcome::Continue(_)
            ));
            assert_eq!(request.uri(), expected);
            assert_eq!(
                request.extensions().get::<UpstreamHeaders>().unwrap().0[FORWARDED_PREFIX],
                "/api"
            );
        }
    }

    #[tokio::test]
    async fn replace_path_records_each_previous_path_and_preserves_the_query() {
        let chain = compile(
            r#"[
            {"type":"replace_path","path":"/version%20one"},
            {"type":"replace_path","path":"/v2"}
        ]"#,
        );
        let mut request = Request::builder()
            .uri("/api%20one?q=%2f")
            .header(REPLACED_PATH, "/forged")
            .header("x.replaced.path", "/forged")
            .body(Body::empty())
            .unwrap();
        assert!(matches!(
            chain.apply_request(&mut request, "https").await,
            RequestOutcome::Continue(_)
        ));
        assert_eq!(request.uri(), "/v2?q=%2f");
        assert!(!request.headers().contains_key(REPLACED_PATH));
        assert!(!request.headers().contains_key("x.replaced.path"));
        let trusted = &request.extensions().get::<UpstreamHeaders>().unwrap().0;
        let values = trusted.get_all(REPLACED_PATH).iter().collect::<Vec<_>>();
        assert_eq!(values, ["/api%20one", "/version%20one"]);
    }

    #[tokio::test]
    async fn redirects_using_listener_scheme_and_preserves_post() {
        let chain = compile(
            r#"[
            {"type":"redirect_scheme","scheme":"https","port":"8443","permanent":true}
        ]"#,
        );
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/app?q=1")
            .header(header::HOST, "[::1]:8080")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        let RequestOutcome::Respond(response) = chain.apply_request(&mut request, "http").await
        else {
            panic!("HTTP listener should redirect");
        };
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            response.headers()[header::LOCATION],
            "https://[::1]:8443/app?q=1"
        );
        request
            .headers_mut()
            .insert(header::HOST, HeaderValue::from_static("[::1]:8443"));
        assert!(matches!(
            chain.apply_request(&mut request, "https").await,
            RequestOutcome::Continue(_)
        ));
    }
}
