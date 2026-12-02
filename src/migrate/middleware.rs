use super::{
    Labels,
    fields::{boolean, known, list, optional_list},
};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

pub(super) fn middleware(fields: &Labels) -> Result<Value> {
    let kind = fields
        .keys()
        .next()
        .and_then(|key| key.split_once('.'))
        .map(|(kind, _)| kind)
        .context("missing middleware type")?;
    let value = match kind {
        "stripprefix" => {
            known(fields, &["stripprefix.prefixes"])?;
            let prefixes = list(
                fields
                    .get("stripprefix.prefixes")
                    .context("missing StripPrefix prefixes")?,
            )?;
            json!({"type":"strip_prefix","prefixes":prefixes})
        }
        "addprefix" => {
            known(fields, &["addprefix.prefix"])?;
            json!({"type":"add_prefix","prefix":fields.get("addprefix.prefix")
                .context("missing AddPrefix prefix")?})
        }
        "replacepath" => {
            known(fields, &["replacepath.path"])?;
            json!({"type":"replace_path","path":fields.get("replacepath.path")
                .context("missing ReplacePath path")?})
        }
        "basicauth" => {
            known(
                fields,
                &[
                    "basicauth.users",
                    "basicauth.realm",
                    "basicauth.removeheader",
                    "basicauth.headerfield",
                ],
            )?;
            let users = list(
                fields
                    .get("basicauth.users")
                    .context("missing inline BasicAuth users")?,
            )?;
            json!({
                "type":"basic_auth", "users":users, "realm":fields.get("basicauth.realm"),
                "remove_header":boolean(fields.get("basicauth.removeheader"), false, "basicauth.removeheader")?,
                "header_field":fields.get("basicauth.headerfield")
            })
        }
        "forwardauth" => {
            known(
                fields,
                &[
                    "forwardauth.address",
                    "forwardauth.trustforwardheader",
                    "forwardauth.authrequestheaders",
                    "forwardauth.authresponseheaders",
                    "forwardauth.addauthcookiestoresponse",
                    "forwardauth.preservelocationheader",
                    "forwardauth.preserverequestmethod",
                    "forwardauth.maxresponsebodysize",
                ],
            )?;
            let mut config = json!({
                "type":"forward_auth",
                "address":fields.get("forwardauth.address").context("missing ForwardAuth address")?,
                "trust_forward_header":boolean(fields.get("forwardauth.trustforwardheader"), false, "forwardauth.trustforwardheader")?,
                "auth_request_headers":optional_list(fields, "forwardauth.authrequestheaders")?,
                "auth_response_headers":optional_list(fields, "forwardauth.authresponseheaders")?,
                "add_auth_cookies_to_response":optional_list(fields, "forwardauth.addauthcookiestoresponse")?,
                "preserve_location_header":boolean(fields.get("forwardauth.preservelocationheader"), false, "forwardauth.preservelocationheader")?,
                "preserve_request_method":boolean(fields.get("forwardauth.preserverequestmethod"), false, "forwardauth.preserverequestmethod")?
            });
            if let Some(size) = fields.get("forwardauth.maxresponsebodysize") {
                config["max_response_body_size"] = json!(
                    size.parse::<usize>()
                        .context("invalid ForwardAuth maxResponseBodySize")?
                );
            }
            config
        }
        "redirectscheme" => {
            known(
                fields,
                &[
                    "redirectscheme.scheme",
                    "redirectscheme.port",
                    "redirectscheme.permanent",
                ],
            )?;
            json!({
                "type":"redirect_scheme", "scheme":fields.get("redirectscheme.scheme").context("missing RedirectScheme scheme")?,
                "port":fields.get("redirectscheme.port"),
                "permanent":boolean(fields.get("redirectscheme.permanent"), false, "redirectscheme.permanent")?
            })
        }
        "headers" => {
            let mut request = Labels::new();
            let mut response = Labels::new();
            for (key, value) in fields {
                if let Some(header) = key.strip_prefix("headers.customrequestheaders.") {
                    request.insert(header.into(), value.clone());
                } else if let Some(header) = key.strip_prefix("headers.customresponseheaders.") {
                    response.insert(header.into(), value.clone());
                } else {
                    bail!("unsupported field {key}");
                }
            }
            json!({"type":"headers","custom_request_headers":request,"custom_response_headers":response})
        }
        _ => bail!("unsupported middleware type {kind}"),
    };
    let config: crate::middleware::MiddlewareConfig = serde_json::from_value(value.clone())?;
    crate::middleware::MiddlewareChain::compile(&[config])?;
    Ok(value)
}
