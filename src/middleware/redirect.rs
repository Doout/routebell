use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    http::{HeaderValue, Method, Request, StatusCode, header, uri::Authority},
    response::{IntoResponse, Response},
};

pub(super) struct RedirectScheme {
    scheme: String,
    port: Option<u16>,
    permanent: bool,
}

impl RedirectScheme {
    pub(super) fn compile(scheme: &str, port: Option<&str>, permanent: bool) -> Result<Self> {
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

    pub(super) fn redirect(
        &self,
        request: &Request<Body>,
        scheme: &str,
    ) -> Result<Option<Response>> {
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

pub(super) fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}
