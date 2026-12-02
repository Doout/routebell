use std::future::Future;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeStatus,
    ChallengeType, Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use tokio::time::timeout;

use super::dns::DnsProvider;
use super::storage::{read_json, save_json};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_TIMEOUT: Duration = Duration::from_secs(180);

pub(super) async fn create_account(
    directory_url: &str,
    email: &str,
) -> Result<(Account, AccountCredentials)> {
    let contact = format!("mailto:{email}");
    let registration = NewAccount {
        contact: &[&contact],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let builder = account_builder(directory_url)?;
    acme(
        "create ACME account",
        REQUEST_TIMEOUT,
        builder.create(&registration, directory_url.to_owned(), None),
    )
    .await
}

pub(super) async fn restore_account(
    directory_url: &str,
    credentials: AccountCredentials,
) -> Result<Account> {
    let builder = account_builder(directory_url)?;
    acme(
        "restore ACME account",
        REQUEST_TIMEOUT,
        builder.from_credentials(credentials),
    )
    .await
}

fn account_builder(_directory_url: &str) -> Result<AccountBuilder> {
    #[cfg(feature = "tls-fixture")]
    {
        let directory = reqwest::Url::parse(_directory_url).context("parse ACME directory URL")?;
        if directory.scheme() == "https" && directory.host_str().is_some_and(is_loopback) {
            let root = super::fixture_var("ACME_ROOT")
                .context("set ROUTEBELL_FIXTURE_ACME_ROOT for the loopback ACME directory")?;
            return Account::builder_with_root(root).context("build fixture ACME client");
        }
    }
    Account::builder().context("build ACME client")
}

#[cfg(feature = "tls-fixture")]
fn is_loopback(host: &str) -> bool {
    host.trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
        || host == "localhost"
}

pub(super) async fn issue(
    account: &Account,
    dns: &impl DnsProvider,
    domain: &str,
    include_apex: bool,
    pending_records: &Path,
) -> Result<(String, String)> {
    cleanup_pending(dns, pending_records).await?;

    let mut identifiers = vec![Identifier::Dns(format!("*.{domain}"))];
    if include_apex {
        identifiers.push(Identifier::Dns(domain.to_owned()));
    }
    let mut order = acme(
        "create ACME order",
        REQUEST_TIMEOUT,
        account.new_order(&NewOrder::new(&identifiers)),
    )
    .await?;

    let mut record_ids = Vec::new();
    let result = complete_order(
        &mut order,
        dns,
        domain,
        include_apex,
        pending_records,
        &mut record_ids,
    )
    .await;

    if let Err(error) = delete_records(dns, pending_records, record_ids).await {
        eprintln!("ACME DNS cleanup for {domain}: {error:#}");
    }
    result
}

pub(super) async fn cleanup_pending(dns: &impl DnsProvider, pending_records: &Path) -> Result<()> {
    let ids = read_json(pending_records).context("read pending ACME DNS records")?;
    delete_records(dns, pending_records, ids.unwrap_or_default()).await
}

async fn delete_records(dns: &impl DnsProvider, path: &Path, ids: Vec<String>) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }

    let mut remaining = Vec::new();
    let mut delete_error = None;
    for id in ids {
        if let Err(error) = dns.delete_txt(&id).await {
            remaining.push(id);
            delete_error.get_or_insert(error);
        }
    }

    // The previous journal remains safe to replay if the process stops during deletion.
    save_json(path, &remaining).context("save pending ACME DNS records")?;
    match delete_error {
        Some(error) => Err(error).context("clean up pending ACME DNS records"),
        None => Ok(()),
    }
}

async fn complete_order(
    order: &mut Order,
    dns: &impl DnsProvider,
    domain: &str,
    include_apex: bool,
    pending_records: &Path,
    record_ids: &mut Vec<String>,
) -> Result<(String, String)> {
    let retries = RetryPolicy::new().timeout(POLL_TIMEOUT);
    match order.state().status {
        OrderStatus::Pending => {
            let values = challenge_values(order, domain, include_apex).await?;
            let record_name = format!("_acme-challenge.{domain}");
            for value in &values {
                let id = dns.create_txt(&record_name, value).await?;
                record_ids.push(id);
                save_json(pending_records, record_ids).context("save new ACME DNS record ID")?;
            }
            if !values.is_empty() {
                for value in &values {
                    dns.wait_for_txt(&record_name, value).await?;
                }
                notify_challenges(order).await?;
            }

            let status = acme(
                "validate ACME order",
                POLL_TIMEOUT,
                order.poll_ready(&retries),
            )
            .await?;
            ensure!(status == OrderStatus::Ready, "ACME order is {status:?}");
        }
        OrderStatus::Ready => {}
        status => bail!("new ACME order is {status:?}"),
    }

    let key = acme("finalize ACME order", REQUEST_TIMEOUT, order.finalize()).await?;
    let certificate = acme(
        "download ACME certificate",
        POLL_TIMEOUT,
        order.poll_certificate(&retries),
    )
    .await?;
    Ok((certificate, key))
}

async fn challenge_values(
    order: &mut Order,
    domain: &str,
    include_apex: bool,
) -> Result<Vec<String>> {
    let mut values = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(result) = timeout(REQUEST_TIMEOUT, authorizations.next())
        .await
        .context("fetch ACME authorization timed out")?
    {
        let mut authorization = result.context("fetch ACME authorization")?;
        let identifier = authorization.identifier();
        ensure!(
            matches!(identifier.identifier, Identifier::Dns(name) if name.eq_ignore_ascii_case(domain))
                && (identifier.wildcard || include_apex),
            "unexpected ACME authorization for {identifier}"
        );
        match authorization.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            status => bail!("ACME authorization for {identifier} is {status:?}"),
        }
        let challenge = authorization
            .challenge(ChallengeType::Dns01)
            .context("ACME authorization omitted its DNS-01 challenge")?;
        match challenge.status {
            ChallengeStatus::Valid => continue,
            ChallengeStatus::Pending | ChallengeStatus::Processing => {}
            ChallengeStatus::Invalid => bail!("ACME DNS-01 challenge is invalid"),
        }
        let value = challenge.key_authorization().dns_value();
        if !values.contains(&value) {
            values.push(value);
        }
    }
    Ok(values)
}

async fn notify_challenges(order: &mut Order) -> Result<()> {
    // The order caches the authorizations fetched while preparing the TXT records.
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authorization = result.context("read ACME authorization")?;
        if authorization.status == AuthorizationStatus::Pending {
            let mut challenge = authorization
                .challenge(ChallengeType::Dns01)
                .context("ACME authorization omitted its DNS-01 challenge")?;
            if challenge.status == ChallengeStatus::Pending {
                acme(
                    "start ACME DNS-01 validation",
                    REQUEST_TIMEOUT,
                    challenge.set_ready(),
                )
                .await?;
            }
        }
    }
    Ok(())
}

async fn acme<T>(
    operation: &str,
    deadline: Duration,
    request: impl Future<Output = Result<T, instant_acme::Error>>,
) -> Result<T> {
    timeout(deadline, request)
        .await
        .with_context(|| format!("{operation} timed out"))?
        .with_context(|| operation.to_owned())
}
