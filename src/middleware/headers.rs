use super::rewrite::REPLACED_PATH;
use anyhow::{Context, Result, ensure};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use std::collections::{BTreeMap, HashSet};

pub(super) type HeaderEdits = Vec<(HeaderName, Option<HeaderValue>)>;
pub(super) fn compile_headers(
    headers: &BTreeMap<String, String>,
    request: bool,
) -> Result<HeaderEdits> {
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

pub(super) fn editable_header(name: &str, request: bool) -> Result<HeaderName> {
    let name = HeaderName::from_bytes(name.as_bytes()).context("invalid header name")?;
    ensure!(
        !reserved_header(&name, request),
        "header {name} is reserved by the proxy"
    );
    Ok(name)
}

pub(super) fn reserved_header(name: &HeaderName, request: bool) -> bool {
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

pub(super) fn apply_headers(headers: &mut HeaderMap, edits: &HeaderEdits) {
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

pub(super) fn remove_aliases(headers: &mut HeaderMap, name: &str) {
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
pub(super) fn remove_identity(headers: &mut HeaderMap, name: &HeaderName) {
    let canonical = name.as_str().replace(['_', '.'], "-");
    remove_aliases(headers, &canonical);
    headers.remove(canonical.as_str());
}
