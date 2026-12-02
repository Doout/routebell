use anyhow::{Context, Result};
use reqwest::{Client, header};
use serde::Deserialize;
use std::time::Duration;

const DNS_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(120);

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

pub(super) async fn wait_for_txt(
    client: &Client,
    resolver: &str,
    name: &str,
    value: &str,
) -> Result<()> {
    let expected_data = format!("\"{value}\"");
    tokio::time::timeout(DNS_PROPAGATION_TIMEOUT, async {
        loop {
            if txt_is_visible(client, resolver, name, &expected_data).await {
                return;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for ACME TXT record at {name}"))
}

async fn txt_is_visible(client: &Client, resolver: &str, name: &str, expected_data: &str) -> bool {
    let Ok(response) = client
        .get(resolver)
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
                && (answer.data == expected_data || answer.data == expected_data.trim_matches('"'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::get};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn only_matches_txt_records_for_the_challenge_name_and_value() {
        let app = Router::new().route(
            "/dns-query",
            get(|| async {
                Json(serde_json::json!({
                    "Status": 0,
                    "Answer": [
                        {"name": "_acme-challenge.Example.com.", "type": 16, "data": "\"current\""},
                        {"name": "_acme-challenge.example.com.", "type": 16, "data": "second"},
                        {"name": "_acme-challenge.example.com.", "type": 5, "data": "alias"},
                        {"name": "other.example.com.", "type": 16, "data": "unrelated"}
                    ]
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let resolver = format!("http://{}/dns-query", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = Client::builder().no_proxy().build().unwrap();
        let name = "_acme-challenge.example.com";
        for (value, visible) in [
            ("current", true),
            ("second", true),
            ("alias", false),
            ("unrelated", false),
        ] {
            assert_eq!(
                txt_is_visible(&client, &resolver, name, &format!("\"{value}\"")).await,
                visible
            );
        }
        server.abort();
    }
}
