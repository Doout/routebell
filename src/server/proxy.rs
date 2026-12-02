use super::{App, Ingress, Route};
use crate::{config, ingress, middleware, path};
use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    extract::{ConnectInfo, State},
    http::{HeaderValue, Request, StatusCode, Uri, header, uri::Authority},
    response::{IntoResponse, Response},
};
use std::{net::SocketAddr, sync::atomic::Ordering::Relaxed};
use tokio::time::{Instant, timeout_at};
use wayframe_http::{
    forward::{UpstreamHeaders, websocket_accept},
    hold_response,
};

fn rewrite(uri: &Uri, prefix: &str) -> Result<Uri> {
    let tail = if prefix == "/" {
        uri.path()
    } else {
        uri.path().strip_prefix(prefix).context("prefix mismatch")?
    };
    let path = if tail.is_empty() { "/" } else { tail };
    let rewritten = match uri.query() {
        Some(query) => format!("{path}?{query}").parse()?,
        None => path.parse()?,
    };
    Ok(rewritten)
}

fn authority(request: &Request<Body>) -> Result<Option<Authority>> {
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let Some(host) = hosts.next() else {
        return Ok(None);
    };
    let value = host.to_str()?;
    ensure!(
        hosts.next().is_none() && !value.contains('@'),
        "invalid Host"
    );
    let authority: Authority = value.parse()?;
    let host = authority.host();
    ensure!(
        config::valid_host(host.strip_suffix('.').unwrap_or(host))
            || host
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .is_some_and(|v| v.parse::<std::net::Ipv6Addr>().is_ok()),
        "invalid hostname"
    );
    let suffix = &value[host.len()..];
    ensure!(
        suffix.is_empty() || (suffix.starts_with(':') && authority.port_u16().is_some()),
        "invalid port"
    );
    Ok(Some(authority))
}

pub(super) async fn proxy(State(ingress): State<Ingress>, req: Request<Body>) -> Response {
    let mut metrics = ingress
        .app
        .access_log
        .as_ref()
        .filter(|_| ingress.app.request_metrics)
        .map(|log| {
            ingress::RequestMetrics::new(log.clone(), req.method().clone(), req.uri().path())
        });
    let response = if let Some(log) = ingress
        .app
        .access_log
        .as_ref()
        .filter(|_| ingress.app.raw_access_log)
    {
        let start = Instant::now();
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let host = req.headers().get(header::HOST).cloned();
        let response = route_request(&ingress, req, &mut metrics).await;
        log.record(
            method,
            path,
            host.as_ref().and_then(|h| h.to_str().ok()).unwrap_or(""),
            response.status().as_u16(),
            start,
        );
        response
    } else {
        route_request(&ingress, req, &mut metrics).await
    };
    match metrics {
        Some(m) => m.response(response),
        None => response,
    }
}

async fn within<T>(
    deadline: Option<Instant>,
    work: impl Future<Output = T>,
) -> Result<T, tokio::time::error::Elapsed> {
    match deadline {
        Some(at) => timeout_at(at, work).await,
        None => Ok(work.await),
    }
}

async fn route_request(
    ingress: &Ingress,
    mut req: Request<Body>,
    metrics: &mut Option<ingress::RequestMetrics>,
) -> Response {
    if req.uri().scheme().is_some()
        || req.uri().authority().is_some()
        || !req.uri().path().starts_with('/')
    {
        return (StatusCode::BAD_REQUEST, "origin-form target required").into_response();
    }
    if ingress.app.normalize_paths && path::normalize(req.uri_mut()).is_err() {
        return (StatusCode::BAD_REQUEST, "invalid request path").into_response();
    }
    let host = match authority(&req) {
        Ok(host) => host,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid Host").into_response(),
    };
    let (entrypoint, scheme) = if ingress.secure {
        ("websecure", "https")
    } else {
        ("web", "http")
    };
    if !ingress.secure
        && let Some(redirect) = &ingress.app.http_redirect
        && let middleware::RequestOutcome::Respond(response) =
            redirect.apply_request(&mut req, scheme).await
    {
        return response;
    }
    let hostname = host
        .as_ref()
        .map_or("", |h| h.host().strip_suffix('.').unwrap_or(h.host()));
    let Some(route) = ingress
        .app
        .table
        .load()
        .routes
        .iter()
        .find(|r| r.matches(req.uri().path(), hostname, entrypoint))
        .cloned()
    else {
        return (StatusCode::NOT_FOUND, "no matching route").into_response();
    };
    if let Some(m) = metrics {
        m.state = "pre_admission";
        req = req.map(|body| m.input(body, route.traffic.clone()));
    }
    let start = Instant::now();
    let deadline = route.deadline.map(|limit| start + limit);
    if let Some(timeout) = ingress.app.read_timeout {
        req = req.map(|body| ingress::UploadDeadline::wrap(body, start + timeout));
    }
    let websocket = req.headers().contains_key(header::UPGRADE);
    if req.method() == axum::http::Method::CONNECT || (websocket && websocket_accept(&req).is_err())
    {
        return (StatusCode::BAD_REQUEST, "invalid protocol upgrade").into_response();
    }
    if route.pass_host_header || route.forwarded_headers {
        let mut trusted = UpstreamHeaders::default();
        if let Some(original) = req.headers().get(header::HOST) {
            if route.pass_host_header {
                trusted.0.insert(header::HOST, original.clone());
            }
            if route.forwarded_headers {
                trusted.0.insert("x-forwarded-host", original.clone());
            }
        }
        if route.forwarded_headers {
            if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
                let ip = HeaderValue::from_str(&peer.ip().to_string()).expect("IP address");
                trusted.0.insert("x-forwarded-for", ip.clone());
                trusted.0.insert("x-real-ip", ip);
            }
            let proto = match (websocket, ingress.secure) {
                (true, true) => "wss",
                (true, false) => "ws",
                (false, _) => scheme,
            };
            trusted
                .0
                .insert("x-forwarded-proto", HeaderValue::from_static(proto));
            let port = host
                .as_ref()
                .and_then(Authority::port_u16)
                .unwrap_or(if ingress.secure { 443 } else { 80 });
            trusted
                .0
                .insert("x-forwarded-port", HeaderValue::from(port));
        }
        req.extensions_mut().insert(trusted);
    }
    let prepared = match within(deadline, route.middlewares.apply_request(&mut req, scheme)).await {
        Err(_) => {
            return (StatusCode::GATEWAY_TIMEOUT, "middleware deadline expired").into_response();
        }
        Ok(middleware::RequestOutcome::Respond(response)) => return response,
        Ok(middleware::RequestOutcome::Continue(prepared)) => prepared,
    };
    let mut response = within(
        deadline,
        dispatch(&ingress.app, &route, req, websocket, metrics),
    )
    .await
    .unwrap_or_else(|_| (StatusCode::GATEWAY_TIMEOUT, "route deadline expired").into_response());
    prepared.apply_response(&mut response);
    response
}

async fn dispatch(
    app: &App,
    route: &Route,
    mut req: Request<Body>,
    websocket: bool,
    metrics: &mut Option<ingress::RequestMetrics>,
) -> Response {
    if route.strip {
        match rewrite(req.uri(), &route.prefix) {
            Ok(uri) => *req.uri_mut() = uri,
            Err(_) => return (StatusCode::BAD_REQUEST, "invalid rewritten path").into_response(),
        }
    }
    let pin = || route.dest.instance.load_full();
    let admission = metrics.as_ref().map(|_| Instant::now());
    if let Some(m) = metrics {
        let current = route.dest.instance.load();
        m.state = match current.as_deref() {
            Some(i) if i.paused => "warm",
            Some(i) if i.origin.is_some() => "hot",
            _ => "cold",
        };
        m.wake_role = "pending";
    }
    let (guard, instance) = match &route.group {
        Some(group) => match group
            .admit_with(
                &route.dest.spec.service,
                if websocket { "websocket" } else { "http" },
                pin,
            )
            .await
        {
            Ok((guard, instance)) => (Some(guard), instance),
            Err(e) => {
                return (
                    StatusCode::from_u16(e.status_code()).unwrap(),
                    e.to_string(),
                )
                    .into_response();
            }
        },
        None => (None, pin()),
    };
    if let Some(m) = metrics {
        m.wake_role = guard.as_ref().map_or("untracked", |g| g.wake_role);
        if m.state == "hot" && matches!(m.wake_role, "started" | "joined") {
            m.state = "starting";
        }
        m.admission = admission.map(|t| t.elapsed());
    }
    let Some(origin) = instance.as_ref().and_then(|i| i.origin.as_ref()) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "no running enrolled destination",
        )
            .into_response();
    };
    app.forwarded.fetch_add(1, Relaxed);
    let observation = route
        .dest
        .observer
        .get()
        .map(|o| o.activity(if websocket { "websocket" } else { "http" }));
    let exchange = async {
        if websocket {
            return app
                .forwarder
                .forward_websocket(origin, req, (guard, observation))
                .await;
        }
        let response = app.forwarder.forward(origin, req).await?;
        Ok(match (guard, observation) {
            (None, None) => response,
            guards => hold_response(response, guards),
        })
    };
    let start = metrics.as_ref().map(|_| Instant::now());
    let result = exchange.await;
    if let Some(m) = metrics {
        m.upstream_headers = start.map(|t| t.elapsed());
    }
    match result {
        Err(_) => (StatusCode::BAD_GATEWAY, "upstream exchange failed").into_response(),
        Ok(response) => response,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strips_only_the_matched_prefix_and_preserves_the_encoded_query() {
        for (path, want) in [
            ("/catalog?x=1", "/?x=1"),
            ("/catalog/a%2Fb?x=%26&x=2", "/a%2Fb?x=%26&x=2"),
        ] {
            assert_eq!(
                rewrite(&path.parse().unwrap(), "/catalog")
                    .unwrap()
                    .to_string(),
                want
            );
        }
    }
}
