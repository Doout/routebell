use super::{ComposeService, Labels, Report};
use crate::migrate::fields::{boolean, object_name};
use std::collections::BTreeMap;

type Objects = BTreeMap<String, Labels>;

#[derive(Default)]
pub(super) struct ServiceLabels {
    pub(super) routers: Objects,
    pub(super) backends: Objects,
    pub(super) middleware: Objects,
    pub(super) network: Option<String>,
}

fn traefik_label(key: &str) -> bool {
    key.to_ascii_lowercase().starts_with("traefik.")
}

fn sablier_label(key: &str) -> bool {
    key.starts_with("sablier.") || key.starts_with("sablierapp.dev/")
}

pub(super) fn read_labels(
    service: &str,
    spec: &ComposeService,
    exposed_by_default: bool,
    report: &mut Report,
) -> Option<ServiceLabels> {
    if spec.deploy.labels.keys().any(|key| traefik_label(key)) {
        report.reject(
            service,
            "deploy.labels contains Traefik configuration for a different provider",
        );
    }
    if !spec.label_file.is_empty() {
        report.reject(
            service,
            "label_file values must be resolved in Compose JSON",
        );
    }

    let sablier_labels: Vec<_> = spec
        .labels
        .keys()
        .chain(spec.deploy.labels.keys())
        .filter(|key| sablier_label(key))
        .map(String::as_str)
        .collect();
    if !sablier_labels.is_empty() {
        report.reject(
            service,
            format!(
                "Sablier workload labels {} require explicit native lifecycle enrollment",
                sablier_labels.join(", ")
            ),
        );
    }

    let mut labels = Labels::new();
    for (key, value) in spec.labels.iter().filter(|(key, _)| traefik_label(key)) {
        if labels
            .insert(key.to_ascii_lowercase(), value.clone())
            .is_some()
        {
            report.reject(service, format!("duplicate case-insensitive label {key}"));
        }
    }
    let enable = labels.remove("traefik.enable");
    match boolean(enable.as_ref(), exposed_by_default, "traefik.enable") {
        Ok(false) => {
            let reason = if enable.is_some() {
                "traefik.enable=false"
            } else {
                "exposedByDefault=false"
            };
            report.note(
                service,
                format!(
                    "excluded by {reason}; skipped {} Traefik label(s)",
                    labels.len()
                ),
            );
            return None;
        }
        Ok(true) => {}
        Err(error) => report.reject(service, error),
    }
    let mut result = ServiceLabels {
        network: labels.remove("traefik.docker.network"),
        ..ServiceLabels::default()
    };
    for (label, value) in labels {
        let mut fields = label.splitn(5, '.');
        let Some(("http", object, name, field)) = fields.next().and_then(|_| {
            Some((
                fields.next()?,
                fields.next()?,
                fields.next()?,
                fields.next()?,
            ))
        }) else {
            report.reject(service, format!("unsupported label {label}"));
            continue;
        };
        if !object_name(name) || field.is_empty() {
            report.reject(service, format!("unsupported label {label}"));
            continue;
        }
        let objects = match object {
            "routers" => &mut result.routers,
            "services" => &mut result.backends,
            "middlewares" => &mut result.middleware,
            _ => {
                report.reject(service, format!("unsupported label {label}"));
                continue;
            }
        };
        objects
            .entry(name.into())
            .or_default()
            .insert(field.into(), value);
    }
    Some(result)
}
