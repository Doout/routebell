mod basic_auth;
mod config;
mod forward_auth;
mod headers;
mod redirect;
mod rewrite;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    http::{HeaderValue, Request, StatusCode, header, uri::PathAndQuery},
    response::{IntoResponse, Response},
};
use basic_auth::BasicAuth;
pub use config::MiddlewareConfig;
use forward_auth::{ForwardAuth, cookie_name};
use headers::{HeaderEdits, apply_headers, compile_headers};
use redirect::RedirectScheme;
use rewrite::{add_prefix, replace_path, strip_prefix, validate_rewrite_path};
use std::collections::HashSet;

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
