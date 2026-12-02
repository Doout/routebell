use super::{Docker, PROJECT_LABEL};
use anyhow::Result;
use reqwest::Method;
use std::{sync::Arc, time::Duration};

impl Docker {
    /// Open the event stream before taking a snapshot. Repeat both after reconnect.
    pub async fn subscribe(&self) -> Result<Vec<(String, reqwest::Response)>> {
        let mut streams = Vec::new();
        for project in &self.projects {
            streams.push((project.clone(), self.subscribe_project(project).await?));
        }
        Ok(streams)
    }

    async fn subscribe_project(&self, project: &str) -> Result<reqwest::Response> {
        let filters = serde_json::json!({
            "type":["container"], "event":["create","start","die","destroy","rename","disconnect","pause","unpause"],
            "label":[format!("{PROJECT_LABEL}={project}")]
        }).to_string();
        Ok(tokio::time::timeout(
            Duration::from_secs(5),
            self.request(Method::GET, "/events")
                .query(&[("filters", filters)])
                .send(),
        )
        .await??
        .error_for_status()?)
    }

    pub(crate) async fn discovery_events(&self) -> Result<reqwest::Response> {
        let filters =
            serde_json::json!({"type":["container"],"label":["io.routebell.lifecycle.group"],
            "event":["create","start","die","destroy","rename","pause","unpause"]})
            .to_string();
        Ok(tokio::time::timeout(
            Duration::from_secs(5),
            self.request(Method::GET, "/events")
                .query(&[("filters", filters)])
                .send(),
        )
        .await??
        .error_for_status()?)
    }

    pub(crate) async fn labeled_containers(&self) -> Result<Vec<super::Container>> {
        let filters = serde_json::json!({"label":["io.routebell.lifecycle.group"]}).to_string();
        Ok(self
            .request(Method::GET, "/containers/json")
            .query(&[("all", "1"), ("filters", &filters)])
            .timeout(Duration::from_secs(5))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
    pub async fn watch(self: Arc<Self>, project: String, mut events: reqwest::Response) {
        loop {
            // Any nonempty chunk indicates a selected lifecycle event. Refreshing the whole
            // tiny enrolled set also covers multiple JSON events coalesced into one chunk.
            match events.chunk().await {
                Ok(Some(_)) => match self.refresh_project(&project).await {
                    Ok(()) => continue,
                    Err(e) => eprintln!("Docker discovery: {e:#}"),
                },
                Ok(None) => eprintln!("Docker event stream closed"),
                Err(e) => eprintln!("Docker events: {e}"),
            }
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if let Ok(new_stream) = self.subscribe_project(&project).await
                    && self.refresh_project(&project).await.is_ok()
                {
                    events = new_stream;
                    break;
                }
            }
        }
    }
}
