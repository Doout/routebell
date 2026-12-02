use super::rewrite::{FORWARDED_PREFIX, REPLACED_PATH};
use super::*;
use axum::http::Method;
use base64::{Engine, engine::general_purpose::STANDARD};
use wayframe_http::forward::UpstreamHeaders;

fn compile(json: &str) -> MiddlewareChain {
    MiddlewareChain::compile(&serde_json::from_str::<Vec<_>>(json).unwrap()).unwrap()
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
    let RequestOutcome::Respond(denied) = chain.apply_request(&mut denied, "https").await else {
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
    let RequestOutcome::Respond(response) = chain.apply_request(&mut request, "http").await else {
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
