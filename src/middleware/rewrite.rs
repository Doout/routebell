use super::headers::remove_aliases;
use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Request, Uri},
};
use wayframe_http::forward::UpstreamHeaders;

pub(super) const FORWARDED_PREFIX: &str = "x-forwarded-prefix";
pub(super) const REPLACED_PATH: &str = "x-replaced-path";
#[derive(Clone)]
struct EmptyStrippedPath;

pub(super) fn strip_prefix(
    request: &mut Request<Body>,
    prefixes: &[(String, HeaderValue)],
) -> Result<()> {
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

pub(super) fn validate_rewrite_path(path: &str) -> Result<()> {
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

pub(super) fn add_prefix(request: &mut Request<Body>, prefix: &str) -> Result<()> {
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

pub(super) fn replace_path(request: &mut Request<Body>, path: &str) -> Result<()> {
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
