use super::Docker;
use crate::lifecycle::Backend;
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use reqwest::{Method, StatusCode};
use std::{sync::Arc, time::Duration};

impl Docker {
    pub async fn healthy(&self, member: &str) -> bool {
        let dest = &self.destinations[member];
        let Some(discovery) = &dest.discovery else {
            return false;
        };
        let Some(instance) = dest.instance.load_full() else {
            return false;
        };
        let Some(addr) = instance.address else {
            return false;
        };
        self.probes
            .get(format!("http://{addr}{}", discovery.ready_path))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
            && dest
                .instance
                .load()
                .as_ref()
                .is_some_and(|now| Arc::ptr_eq(now, &instance))
    }

    pub(super) async fn change_running(&self, member: &str, run: bool) -> Result<()> {
        let dest = self.destinations.get(member).context("unknown member")?;
        let discovery = dest
            .discovery
            .as_ref()
            .filter(|discovery| dest.group.get().is_some() && !discovery.compose_only)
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
        let action = if run { "start" } else { "stop?t=2" };
        let response = self
            .request(Method::POST, &format!("/containers/{id}/{action}"))
            .timeout(Duration::from_secs(10))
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
        while !self.healthy(member).await {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        Ok(())
    }
}
