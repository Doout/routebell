use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Clone, Deserialize)]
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
