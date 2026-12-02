use super::rewrite::{FORWARDED_PREFIX, REPLACED_PATH};
use super::{
    ResponseEdit,
    headers::{editable_header, remove_identity, reserved_header},
    redirect::default_port,
};
use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header, uri::Authority,
    },
    response::{IntoResponse, Response},
};
use std::{collections::HashSet, net::SocketAddr, time::Duration};
use wayframe_http::forward::UpstreamHeaders;
use wayframe_http::{forward::DiscardRequestTrailers, stream::strip_hop_headers};

const DEFAULT_AUTH_RESPONSE_LIMIT: usize = 1024 * 1024;
const MAX_AUTH_RESPONSE_LIMIT: usize = 8 * DEFAULT_AUTH_RESPONSE_LIMIT;
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct ForwardAuth {
    address: reqwest::Url,
    client: reqwest::Client,
    request_headers: HashSet<HeaderName>,
    response_headers: Vec<HeaderName>,
    cookies: HashSet<String>,
    preserve_location: bool,
    preserve_method: bool,
    max_response_size: usize,
}

pub(super) fn cookie_name(value: &HeaderValue) -> Option<&str> {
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
    pub(super) fn compile(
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

    pub(super) async fn authenticate<'a>(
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
#[cfg(test)]
mod tests {
    use super::super::{Middleware, MiddlewareChain};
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
}
