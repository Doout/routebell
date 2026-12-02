use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, RequestBuilder, Url, header};
use serde::Deserialize;

const API: &str = "https://api.cloudflare.com/client/v4";
const DNS_QUERY: &str = "https://cloudflare-dns.com/dns-query";
const DNS_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) struct CloudflareDns {
    client: Client,
    records_url: Url,
    authorization: header::HeaderValue,
    #[cfg(feature = "tls-fixture")]
    skip_dns_probe: bool,
}

#[derive(Deserialize)]
struct RecordResponse {
    success: Option<bool>,
    result: Option<RecordId>,
}

#[derive(Deserialize)]
struct RecordId {
    id: String,
}

#[derive(Deserialize)]
struct DnsResponse {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(default, rename = "Answer")]
    answers: Vec<DnsAnswer>,
}

#[derive(Deserialize)]
struct DnsAnswer {
    name: String,
    #[serde(rename = "type")]
    record_type: u16,
    data: String,
}

impl CloudflareDns {
    pub(super) fn new(zone_id: &str, token_env: &str) -> Result<Self> {
        let token = std::env::var(token_env)
            .with_context(|| format!("read Cloudflare API token from {token_env}"))?;
        #[cfg(feature = "tls-fixture")]
        if let Some(address) = super::fixture_var("CLOUDFLARE_ADDR") {
            let address: std::net::SocketAddr = address
                .to_str()
                .and_then(|value| value.parse().ok())
                .context("invalid Cloudflare fixture API address")?;
            ensure!(
                address.ip().is_loopback(),
                "Cloudflare fixture API must use loopback"
            );
            ensure!(
                token == "fixture-token",
                "Cloudflare fixture API requires the fixture token"
            );
            let mut dns = Self::with_api(zone_id, &token, &format!("http://{address}/client/v4"))?;
            dns.skip_dns_probe = true;
            return Ok(dns);
        }
        Self::with_api(zone_id, &token, API)
    }

    fn with_api(zone_id: &str, token: &str, api: &str) -> Result<Self> {
        ensure!(valid_identifier(zone_id), "invalid Cloudflare zone ID");
        ensure!(
            !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()),
            "invalid Cloudflare API token"
        );
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {token}"))
            .context("invalid Cloudflare API authorization header")?;
        authorization.set_sensitive(true);
        let records_url = Url::parse(&format!("{api}/zones/{zone_id}/dns_records"))?;
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .build()
            .context("build Cloudflare DNS client")?;
        Ok(Self {
            client,
            records_url,
            authorization,
            #[cfg(feature = "tls-fixture")]
            skip_dns_probe: false,
        })
    }

    pub(super) async fn create_txt(&self, name: &str, value: &str) -> Result<String> {
        ensure!(
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "invalid ACME DNS challenge value"
        );
        let response = self
            .send(
                self.client
                    .post(self.records_url.clone())
                    .json(&serde_json::json!({
                        "type": "TXT",
                        "name": name,
                        "content": format!("\"{value}\""),
                        "ttl": 60,
                    })),
            )
            .await
            .context("create Cloudflare TXT record")?;
        ensure!(
            response.success == Some(true),
            "Cloudflare rejected TXT creation"
        );
        let record = response
            .result
            .context("Cloudflare omitted the new record ID")?;
        ensure!(
            valid_identifier(&record.id),
            "Cloudflare returned an invalid record ID"
        );
        Ok(record.id)
    }

    pub(super) async fn delete_txt(&self, record_id: &str) -> Result<()> {
        ensure!(valid_identifier(record_id), "invalid Cloudflare record ID");
        let mut url = self.records_url.clone();
        url.path_segments_mut()
            .expect("Cloudflare API URL has path segments")
            .push(record_id);
        let response = self
            .request(self.client.delete(url))
            .await
            .context("delete Cloudflare TXT record")?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let response = Self::decode(response)
            .await
            .context("delete Cloudflare TXT record")?;
        ensure!(
            response.success != Some(false),
            "Cloudflare rejected TXT deletion"
        );
        ensure!(
            response.result.is_some_and(|record| record.id == record_id),
            "Cloudflare did not confirm deletion of the TXT record"
        );
        Ok(())
    }

    async fn send(&self, request: RequestBuilder) -> Result<RecordResponse> {
        let response = self.request(request).await?;
        Self::decode(response).await
    }

    async fn request(&self, request: RequestBuilder) -> Result<reqwest::Response> {
        request
            .header(header::AUTHORIZATION, self.authorization.clone())
            .send()
            .await
            .map_err(|err| err.without_url().into())
    }

    async fn decode(response: reqwest::Response) -> Result<RecordResponse> {
        if !response.status().is_success() {
            bail!("Cloudflare API returned HTTP {}", response.status());
        }
        response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid Cloudflare API response"))
    }

    pub(super) async fn wait_for_txt(&self, name: &str, value: &str) -> Result<()> {
        #[cfg(feature = "tls-fixture")]
        if self.skip_dns_probe {
            return Ok(());
        }

        let expected_data = format!("\"{value}\"");
        tokio::time::timeout(DNS_PROPAGATION_TIMEOUT, async {
            loop {
                if self.txt_is_visible(name, &expected_data).await {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        })
        .await
        .with_context(|| format!("timed out waiting for ACME TXT record at {name}"))
    }

    async fn txt_is_visible(&self, name: &str, expected_data: &str) -> bool {
        let Ok(response) = self
            .client
            .get(DNS_QUERY)
            .query(&[("name", name), ("type", "TXT")])
            .header(header::ACCEPT, "application/dns-json")
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
        else {
            return false;
        };
        let Ok(result) = response.json::<DnsResponse>().await else {
            return false;
        };
        result.status == 0
            && result.answers.iter().any(|answer| {
                answer.record_type == 16
                    && answer.name.trim_end_matches('.').eq_ignore_ascii_case(name)
                    && (answer.data == expected_data
                        || answer.data == expected_data.trim_matches('"'))
            })
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
