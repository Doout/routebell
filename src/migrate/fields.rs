use super::Labels;
use anyhow::{Result, bail, ensure};

pub(super) fn object_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub(super) fn boolean(value: Option<&String>, default: bool, field: &str) -> Result<bool> {
    match value.map(String::as_str) {
        None => Ok(default),
        Some("true" | "True" | "TRUE" | "1" | "t" | "T") => Ok(true),
        Some("false" | "False" | "FALSE" | "0" | "f" | "F") => Ok(false),
        Some(_) => bail!("invalid Boolean value for {field}"),
    }
}

pub(super) fn list(value: &str) -> Result<Vec<&str>> {
    let values: Vec<_> = value.split(',').map(str::trim).collect();
    ensure!(
        values.iter().all(|item| !item.is_empty()),
        "empty item in comma-separated list"
    );
    Ok(values)
}

pub(super) fn optional_list<'a>(fields: &'a Labels, key: &str) -> Result<Vec<&'a str>> {
    fields
        .get(key)
        .map(|value| list(value))
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(super) fn known(fields: &Labels, supported: &[&str]) -> Result<()> {
    let unknown = fields
        .keys()
        .filter(|key| !supported.contains(&key.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    ensure!(
        unknown.is_empty(),
        "unsupported fields {}",
        unknown.join(", ")
    );
    Ok(())
}
