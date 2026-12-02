mod cloudflare;
mod propagation;

use crate::config::AutoTls;
use anyhow::Result;
use std::path::{Path, PathBuf};

pub(super) trait DnsProvider {
    /// Return the provider record ID so cleanup can resume after a restart.
    async fn create_txt(&self, name: &str, value: &str) -> Result<String>;
    async fn wait_for_txt(&self, name: &str, value: &str) -> Result<()>;
    /// Deleting a record that is already gone must succeed.
    async fn delete_txt(&self, record_id: &str) -> Result<()>;
}

pub(super) fn provider(spec: &AutoTls, cache: &Path) -> Result<(impl DnsProvider, PathBuf)> {
    let dns = cloudflare::CloudflareDns::new(&spec.cloudflare_zone_id, &spec.cloudflare_token_env)?;
    let pending_records = cache.join(format!("pending-dns-{}.json", spec.cloudflare_zone_id));
    Ok((dns, pending_records))
}
