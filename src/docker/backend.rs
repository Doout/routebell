use super::Docker;
use crate::{config::IdleAction, lifecycle::Backend};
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
        let healthy = if instance.resumed {
            let path = dest
                .spec
                .resume_ready_path
                .as_ref()
                .or(dest.spec.ready_path.as_ref());
            match path {
                Some(path) => self.probe_http(addr, path).await,
                // Docker may report an old health result until the next scheduled probe.
                None => true,
            }
        } else if dest.spec.docker_health {
            let Some(id) = instance.docker_id.as_deref() else {
                return false;
            };
            self.container_healthy(id).await.unwrap_or(false)
        } else if let Some(path) = &dest.spec.ready_path {
            self.probe_http(addr, path).await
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

    async fn probe_http(&self, addr: std::net::SocketAddr, path: &str) -> bool {
        self.probes
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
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

    pub(super) async fn change_running(&self, member: &str, run: bool) -> Result<bool> {
        let enabled = self.lifecycle_enabled.read().await;
        ensure!(*enabled, "discovered enrollment retired");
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
            return Ok(false);
        };
        let id = instance
            .docker_id
            .as_deref()
            .context("instance has no Docker ID")?;
        let changed = match (run, discovery.idle_action) {
            (true, _) if instance.paused => self.transition(id, "unpause", 10).await?,
            (true, _) if !instance.running => self.transition(id, "start", 10).await?,
            (false, IdleAction::Pause) if instance.running => {
                self.transition(id, "pause", 10).await?
            }
            (false, IdleAction::Stop) if instance.running || instance.paused => {
                if instance.paused {
                    self.transition(id, "unpause", 10).await?;
                }
                let grace = dest.spec.stop_timeout_secs.unwrap_or(2);
                self.transition(id, &format!("stop?t={grace}"), grace + 8)
                    .await?
            }
            _ => return Ok(false),
        };
        self.refresh_project(&discovery.project).await?;
        Ok(changed)
    }

    pub(super) async fn transition(
        &self,
        id: &str,
        action: &str,
        timeout_secs: u64,
    ) -> Result<bool> {
        let response = self
            .request(Method::POST, &format!("/containers/{id}/{action}"))
            .timeout(Duration::from_secs(timeout_secs))
            .send()
            .await?;
        if response.status() == StatusCode::NOT_MODIFIED {
            return Ok(false);
        }
        response.error_for_status()?;
        Ok(true)
    }
}

#[async_trait]
impl Backend for Docker {
    async fn start(&self, member: &str) -> Result<(), String> {
        self.change_running(member, true)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }
    async fn stop(&self, member: &str) -> Result<bool, String> {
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
