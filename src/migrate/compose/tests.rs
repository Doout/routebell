use super::*;

fn inspect(services: Value) -> Migration {
    let compose = serde_json::from_value(json!({
        "name": "demo",
        "networks": {"default":{"name":"demo_default"}, "other":{"name":"demo_other"}},
        "services": services
    }))
    .unwrap();
    Migration::inspect(&compose, MigrationOptions::default())
}

#[test]
fn translates_ordered_middleware_and_separate_entrypoints() {
    let migration = inspect(json!({
        "app": {"labels": {
            "Traefik.Enable": "true",
            "traefik.http.routers.secure.rule": "Host(`app.demo`) && PathPrefix(`/app`)",
            "traefik.http.routers.secure.tls": "true",
            "traefik.http.routers.secure.entrypoints": "websecure",
            "traefik.http.routers.secure.middlewares": "strip,add,replace,headers",
            "traefik.http.routers.insecure.rule": "Path(\"/app\")",
            "traefik.http.routers.insecure.middlewares": "redirect",
            "traefik.http.services.myapp.loadbalancer.server.port": "8080",
            "traefik.http.middlewares.strip.stripprefix.prefixes": "/app",
            "traefik.http.middlewares.add.addprefix.prefix": "/api",
            "traefik.http.middlewares.replace.replacepath.path": "/v2",
            "traefik.http.middlewares.headers.headers.customresponseheaders.X-Example": "value",
            "traefik.http.middlewares.redirect.redirectscheme.scheme": "https",
            "traefik.http.middlewares.redirect.redirectscheme.port": "18443"
        }}
    }));
    assert!(
        migration.report.errors.is_empty(),
        "{:?}",
        migration.report.errors
    );
    assert!(migration.has_tls());
    let config = migration.config("demo", Some(json!({"cert":"cert.pem","key":"key.pem"})));
    let routes = config["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0]["entrypoint"], "web");
    assert_eq!(routes[0]["path_match"], "exact");
    assert_eq!(routes[1]["entrypoint"], "websecure");
    assert_eq!(routes[1]["path_match"], "prefix");
    assert_eq!(routes[1]["hosts"], json!(["app.demo"]));
    assert_eq!(routes[1]["priority"], 38);
    assert_eq!(routes[1]["middlewares"][0]["type"], "strip_prefix");
    assert_eq!(
        routes[1]["middlewares"][1],
        json!({"type":"add_prefix","prefix":"/api"})
    );
    assert_eq!(
        routes[1]["middlewares"][2],
        json!({"type":"replace_path","path":"/v2"})
    );
    assert_eq!(
        routes[1]["middlewares"][3]["custom_response_headers"]["x-example"],
        "value"
    );
    assert_eq!(config["http_listen"], "127.0.0.1:18080");
    assert_eq!(config["groups"][0]["members"][0]["network"], "demo_default");
    assert_eq!(config["groups"][0]["compose_only"], true);
    let parsed: crate::config::Config = serde_json::from_value(config).unwrap();
    parsed.validate().unwrap();
}

#[test]
fn rejects_unsupported_labels_references_and_ambiguous_network() {
    let migration = inspect(json!({
        "app": {"networks":{"default":null,"other":null},"labels": {
            "traefik.enable": "true",
            "traefik.tcp.routers.myapp.rule": "HostSNI(`*`)",
            "traefik.http.routers.myapp.rule": "Host(`app.demo`)",
            "traefik.http.routers.myapp.middlewares": "auth@file",
            "traefik.http.services.myapp.loadbalancer.server.port": "8080"
        }},
        "worker": {"deploy":{"labels":{"traefik.enable":"true"}}},
        "redirector": {"labels":{
            "traefik.enable":"true",
            "traefik.http.routers.redirector.rule":"PathPrefix(`/`)",
            "traefik.http.routers.redirector.service":"noop@internal"
        }}
    }));
    for expected in [
        "unsupported label traefik.tcp",
        "unsupported middleware reference auth@file",
        "multiple networks",
        "deploy.labels",
        "unsupported service reference noop@internal",
    ] {
        assert!(
            migration
                .report
                .errors
                .iter()
                .any(|error| error.contains(expected)),
            "{expected}"
        );
    }
}

#[test]
fn rejects_equal_priority_overlap_but_accepts_disjoint_hosts() {
    let migration = inspect(json!({
        "app": {"labels":{
            "traefik.enable":"true",
            "traefik.http.routers.a.rule":"Host(`a.demo`) && PathPrefix(`/x`)",
            "traefik.http.routers.b.rule":"Host(`b.demo`) && PathPrefix(`/x`)",
            "traefik.http.routers.c.rule":"Path(`/xy`)",
            "traefik.http.routers.c.priority":"1",
            "traefik.http.routers.d.rule":"PathPrefix(`/x`)",
            "traefik.http.routers.d.priority":"1",
            "traefik.http.services.app.loadbalancer.server.port":"8000"
        }}
    }));
    assert_eq!(
        migration.report.errors.len(),
        1,
        "{:?}",
        migration.report.errors
    );
    assert!(migration.report.errors[0].contains("router d ties on priority with app/c"));
}

#[test]
fn translates_forward_auth_and_rejects_unsupported_trust() {
    let mut labels = Labels::from([
        (
            "forwardauth.address".into(),
            "http://auth:8080/verify".into(),
        ),
        (
            "forwardauth.authrequestheaders".into(),
            "Cookie, Authorization".into(),
        ),
        (
            "forwardauth.authresponseheaders".into(),
            "Remote-User".into(),
        ),
        ("forwardauth.preserverequestmethod".into(), "true".into()),
        ("forwardauth.maxresponsebodysize".into(), "4096".into()),
    ]);
    let translated = middleware(&labels).unwrap();
    assert_eq!(translated["type"], "forward_auth");
    assert_eq!(
        translated["auth_request_headers"],
        json!(["Cookie", "Authorization"])
    );
    assert_eq!(translated["auth_response_headers"], json!(["Remote-User"]));
    assert_eq!(translated["preserve_request_method"], true);
    assert_eq!(translated["max_response_body_size"], 4096);

    labels.insert("forwardauth.trustforwardheader".into(), "true".into());
    assert!(middleware(&labels).is_err());
}

#[test]
fn requires_an_exposure_decision_for_unlabelled_services() {
    let compose = serde_json::from_value(json!({
        "name":"demo",
        "networks":{"default":{"name":"demo_default"}},
        "services":{
            "db":{},
            "app":{"labels":{
                "traefik.enable":"true",
                "traefik.http.routers.app.rule":"Host(`app.demo`)",
                "traefik.http.services.app.loadbalancer.server.port":"8080"
            }}
        }
    }))
    .unwrap();
    let default = Migration::inspect(
        &compose,
        MigrationOptions {
            exposed_by_default: true,
            ..MigrationOptions::default()
        },
    );
    assert!(
        default
            .report
            .errors
            .iter()
            .any(|error| error.contains("db: implicit Docker router"))
    );
    let opt_in = Migration::inspect(&compose, MigrationOptions::default());
    assert!(opt_in.report.errors.is_empty());
    assert!(opt_in.report.services["db"][0].contains("exposedByDefault=false"));
}

#[test]
fn requires_explicit_tls_resolver_mapping_and_preserves_pass_host_header() {
    let compose = serde_json::from_value(json!({
        "name":"demo",
        "networks":{"default":{"name":"demo_default"}},
        "services":{"app":{"labels":{
            "traefik.enable":"true",
            "traefik.http.routers.app.rule":"Host(`app.demo`)",
            "traefik.http.routers.app.tls.certresolver":"oldresolver",
            "traefik.http.services.app.loadbalancer.passhostheader":"false",
            "traefik.http.services.app.loadbalancer.server.port":"8080"
        }}}
    }))
    .unwrap();
    let unmapped = Migration::inspect(
        &compose,
        MigrationOptions {
            exposed_by_default: true,
            resolver: Some("different"),
            ..MigrationOptions::default()
        },
    );
    assert!(
        unmapped
            .report
            .errors
            .iter()
            .any(|error| error.contains("--resolver oldresolver"))
    );
    let mapped = Migration::inspect(
        &compose,
        MigrationOptions {
            exposed_by_default: true,
            resolver: Some("oldresolver"),
            ..MigrationOptions::default()
        },
    );
    assert!(mapped.report.errors.is_empty());
    assert!(mapped.has_tls());
    assert_eq!(mapped.routes[0].data["pass_host_header"], false);
}

#[test]
fn checks_source_tls_domains_and_provider_network_defaults() {
    let compose = serde_json::from_value(json!({
        "name":"demo",
        "networks":{"default":{"name":"demo_default"},"web":{"name":"web"}},
        "services":{"app":{"networks":{"default":null,"web":null},"labels":{
            "traefik.enable":"true",
            "traefik.http.routers.app.rule":"Host(`app.demo`)",
            "traefik.http.routers.app.tls.certresolver":"source",
            "traefik.http.routers.app.tls.domains[0].main":"app.demo",
            "traefik.http.routers.app.tls.domains[0].sans":"*.app.demo, www.app.demo",
            "traefik.http.services.app.loadbalancer.server.port":"8080"
        }}}
    }))
    .unwrap();
    let options = MigrationOptions {
        resolver: Some("source"),
        provider_network: Some("web"),
        ..MigrationOptions::default()
    };
    let blocked = Migration::inspect(&compose, options);
    assert!(
        blocked
            .report
            .errors
            .iter()
            .any(|error| error.contains("--accept-tls-domains"))
    );
    let accepted = Migration::inspect(
        &compose,
        MigrationOptions {
            accept_tls_domains: true,
            ..options
        },
    );
    assert!(
        accepted.report.errors.is_empty(),
        "{:?}",
        accepted.report.errors
    );
    assert_eq!(
        accepted.routes[0].domains,
        ["*.app.demo", "app.demo", "www.app.demo"]
    );
    assert_eq!(accepted.groups[0]["members"][0]["network"], "web");
}

#[test]
fn detects_sablier_workloads_without_traefik_routes() {
    let migration = inspect(json!({
        "database":{"labels":{"sablier.enable":"true","sablier.group":"app"}},
        "app":{"labels":{
            "traefik.enable":"true",
            "traefik.http.routers.app.rule":"Host(`app.demo`)",
            "traefik.http.services.app.loadbalancer.server.port":"8080"
        }}
    }));
    assert_eq!(migration.routes.len(), 1);
    assert!(migration.report.errors.iter().any(|error| {
        error.contains("database: Sablier workload labels")
            && error.contains("explicit native lifecycle enrollment")
    }));
}
