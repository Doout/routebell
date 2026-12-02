use super::Docker;
use crate::lifecycle::Backend;
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContainerInspection {
    state: ContainerState,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContainerState {
    running: bool,
    health: Option<ContainerHealth>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContainerHealth {
    status: String,
}

impl Docker {
    pub async fn healthy(&self, member: &str) -> bool {
        let dest = &self.destinations[member];
        let Some(instance) = dest.instance.load_full() else {
            return false;
        };
        let Some(addr) = instance.address else {
            return false;
        };
        let healthy = if dest.spec.docker_health {
            let Some(id) = instance.docker_id.as_deref() else {
                return false;
            };
            self.container_healthy(id).await.unwrap_or(false)
        } else if let Some(path) = &dest.spec.ready_path {
            self.probes
                .get(format!("http://{addr}{path}"))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
        } else {
            false
        };
        healthy
            && dest
                .instance
                .load()
                .as_ref()
                .is_some_and(|now| Arc::ptr_eq(now, &instance))
    }

    async fn container_healthy(&self, id: &str) -> Result<bool> {
        let inspection: ContainerInspection = self
            .request(Method::GET, &format!("/containers/{id}/json"))
            .timeout(Duration::from_secs(3))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(inspection.state.running
            && inspection
                .state
                .health
                .is_some_and(|health| health.status == "healthy"))
    }

    pub(super) async fn change_running(&self, member: &str, run: bool) -> Result<()> {
        let dest = self.destinations.get(member).context("unknown member")?;
        let discovery = dest
            .discovery
            .as_ref()
            .filter(|discovery| dest.group.get().is_some() && discovery.tracked)
            .context("service is not enrolled for lifecycle operations")?;
        self.refresh_project(&discovery.project).await?;
        let instance = dest.instance.load_full();
        let Some(instance) = instance else {
            ensure!(!run, "missing or ambiguous enrolled service {member}");
            return Ok(());
        };
        if instance.running == run {
            return Ok(());
        }
        let id = instance
            .docker_id
            .as_deref()
            .context("instance has no Docker ID")?;
        let (action, timeout) = if run {
            ("start".into(), 10)
        } else {
            let grace = dest.spec.stop_timeout_secs.unwrap_or(2);
            (format!("stop?t={grace}"), grace + 8)
        };
        let response = self
            .request(Method::POST, &format!("/containers/{id}/{action}"))
            .timeout(Duration::from_secs(timeout))
            .send()
            .await?;
        if response.status() != StatusCode::NOT_MODIFIED {
            response.error_for_status()?;
        }
        self.refresh_project(&discovery.project).await?;
        Ok(())
    }
}

#[async_trait]
impl Backend for Docker {
    async fn start(&self, member: &str) -> Result<(), String> {
        self.change_running(member, true)
            .await
            .map_err(|e| format!("{e:#}"))
    }
    async fn stop(&self, member: &str) -> Result<(), String> {
        self.change_running(member, false)
            .await
            .map_err(|e| format!("{e:#}"))
    }
    async fn ready(&self, member: &str) -> Result<(), String> {
        let poll_interval = if self.destinations[member].spec.docker_health {
            Duration::from_secs(1)
        } else {
            Duration::from_millis(30)
        };
        while !self.healthy(member).await {
            tokio::time::sleep(poll_interval).await;
        }
        Ok(())
    }
}
