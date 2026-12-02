use super::App;
use crate::lifecycle::AdmissionError;
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions, Permissions},
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering::Relaxed},
};
use tokio::net::{UnixListener, UnixStream};

pub(super) async fn status(State(app): State<Arc<App>>) -> Json<serde_json::Value> {
    let reads = app.status_reads.fetch_add(1, Relaxed) + 1;
    let groups: BTreeMap<_, _> = app
        .table
        .load()
        .groups
        .iter()
        .map(|(name, g)| (name.clone(), g.snapshot()))
        .collect();
    let writes: u64 = groups.values().map(|g| g.persistent_writes).sum();
    Json(json!({ "counters": {
        "docker_calls":app.docker.calls.load(Relaxed),
        "access_log_dropped":app.access_log.as_ref().map_or(0, |log| log.dropped.load(Relaxed)),
        "management_rpcs":app.management_rpcs.load(Relaxed), "status_reads":reads,
        "persistent_writes":writes, "forwarded":app.forwarded.load(Relaxed),
    }, "groups":groups }))
}

pub(super) async fn wake(
    State(app): State<Arc<App>>,
    AxumPath(name): AxumPath<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    app.management_rpcs.fetch_add(1, Relaxed);
    let Some(group) = app.table.load().groups.get(&name).cloned() else {
        return (StatusCode::NOT_FOUND, "unknown or untracked group").into_response();
    };
    let reason = match headers
        .get("x-routebell-reason")
        .and_then(|v| v.to_str().ok())
    {
        Some("schedule") => "schedule",
        Some("playback") => "playback",
        Some("background_job") => "background_job",
        Some("activity_probe") => "activity_probe",
        _ => "api",
    };
    match group.wake_for(reason).await {
        Ok(snapshot) => Json(snapshot).into_response(),
        Err(error) => {
            let code = match error {
                AdmissionError::Maintenance => StatusCode::CONFLICT,
                _ => StatusCode::from_u16(error.status_code()).expect("valid admission status"),
            };
            (code, error.to_string()).into_response()
        }
    }
}

pub(super) async fn manage(
    State(app): State<Arc<App>>,
    AxumPath((op, name)): AxumPath<(String, String)>,
) -> Response {
    app.management_rpcs.fetch_add(1, Relaxed);
    let enabled = match op.as_str() {
        "maintenance" => true,
        "resume" => false,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let Some(group) = app.table.load().groups.get(&name).cloned() else {
        return (StatusCode::NOT_FOUND, "unknown or untracked group").into_response();
    };
    match group.set_maintenance(enabled).await {
        Ok(()) => Json(group.snapshot()).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e).into_response(),
    }
}

pub(super) struct AdminSocket {
    path: PathBuf,
    _lock: File,
}
impl Drop for AdminSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub(super) async fn bind_admin(path: &Path, mode: u32) -> Result<(UnixListener, AdminSocket)> {
    let parent = path.parent().context("admin socket requires a directory")?;
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let mut lock_name = path.as_os_str().to_owned();
    lock_name.push(".lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_name)?;
    lock.try_lock().context("admin socket already in use")?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.file_type().is_socket(),
            "admin path exists and is not a socket"
        );
        match UnixStream::connect(path).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path)?
            }
            _ => bail!("admin socket already in use"),
        }
    }
    let listener = UnixListener::bind(path)?;
    let socket = AdminSocket {
        path: path.to_owned(),
        _lock: lock,
    };
    std::fs::set_permissions(path, Permissions::from_mode(mode))?;
    Ok((listener, socket))
}
