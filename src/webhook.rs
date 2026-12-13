use std::future::Future;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::cache;
use laravel::config::Section;
use laravel::errors::Status;
use laravel::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::config::{MAX_WEBHOOK_TOLERANCE_SECS, MIN_WEBHOOK_TOLERANCE_SECS, ResendConfig};
use crate::events::{
    ResendEmailBounced, ResendEmailClicked, ResendEmailComplained, ResendEmailDelivered,
    ResendEmailDeliveryDelayed, ResendEmailOpened, ResendEmailSent, ResendWebhookReceived,
};

type HmacSha256 = Hmac<Sha256>;
const INFLIGHT_LOCK_TTL_SECS: u64 = 60;
const INFLIGHT_LOCK_RENEW_INTERVAL_SECS: u64 = INFLIGHT_LOCK_TTL_SECS / 3;

#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum WebhookError {
    #[error("Resend webhooks are disabled.")]
    #[status(404)]
    Disabled,

    #[error("Resend webhook secret or tolerance is invalid or not configured.")]
    #[status(503)]
    Unconfigured,

    #[error("Missing required Svix / Standard Webhooks headers.")]
    #[status(400)]
    MissingHeaders,

    #[error("Webhook timestamp is invalid or outside the allowed replay window.")]
    #[status(400)]
    InvalidTimestamp,

    #[error("Webhook signature verification failed.")]
    #[status(401)]
    InvalidSignature,

    #[error("Webhook body is not valid JSON.")]
    #[status(400)]
    InvalidPayload,

    #[error("Webhook payload is missing required fields for this event type.")]
    #[status(422)]
    InvalidEventData,

    #[error("Webhook delivery is currently being processed; please retry.")]
    #[status(503)]
    InProgress,
}

#[derive(Debug, Deserialize)]
struct WebhookEnvelope {
    #[serde(rename = "type")]
    event_type: String,
    data: Value,
}

enum ParsedTypedEvent {
    Sent(ResendEmailSent),
    Delivered(ResendEmailDelivered),
    DeliveryDelayed(ResendEmailDeliveryDelayed),
    Bounced(ResendEmailBounced),
    Complained(ResendEmailComplained),
    Opened(ResendEmailOpened),
    Clicked(ResendEmailClicked),
    Unknown,
}

/// Strictly decodes a Resend/Svix signing secret (`whsec_<base64>`).
/// Rejects empty secrets, empty decoded keys, and malformed base64 without fallback.
pub fn decode_webhook_secret(secret: &str) -> Result<Vec<u8>, WebhookError> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(WebhookError::Unconfigured);
    }
    let key = if let Some(encoded) = trimmed.strip_prefix("whsec_") {
        let encoded_trimmed = encoded.trim();
        if encoded_trimmed.is_empty() {
            return Err(WebhookError::Unconfigured);
        }
        STANDARD
            .decode(encoded_trimmed)
            .map_err(|_| WebhookError::Unconfigured)?
    } else {
        trimmed.as_bytes().to_vec()
    };
    if key.is_empty() {
        return Err(WebhookError::Unconfigured);
    }
    Ok(key)
}

fn sign_raw_timestamp(
    key: &[u8],
    svix_id: &str,
    timestamp_raw: &str,
    body: &[u8],
) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any non-empty key");
    mac.update(svix_id.as_bytes());
    mac.update(b".");
    mac.update(timestamp_raw.as_bytes());
    mac.update(b".");
    mac.update(body);
    let sig = STANDARD.encode(mac.finalize().into_bytes());
    format!("v1,{sig}")
}

/// Signs a payload using Svix / Standard Webhooks (`v1,<base64-hmac-sha256>`).
#[deprecated(
    note = "use `try_sign_resend_webhook` instead to handle invalid secrets without panicking"
)]
pub fn sign_resend_webhook(
    secret: &str,
    svix_id: &str,
    timestamp: i64,
    body: &[u8],
) -> String {
    try_sign_resend_webhook(secret, svix_id, timestamp, body)
        .expect("valid non-empty Resend webhook secret")
}

pub fn try_sign_resend_webhook(
    secret: &str,
    svix_id: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, WebhookError> {
    let key = decode_webhook_secret(secret)?;
    Ok(sign_raw_timestamp(
        &key,
        svix_id,
        &timestamp.to_string(),
        body,
    ))
}

/// Verifies a Resend Svix signature header against the exact raw request body.
/// Returns the verified Unix timestamp on success.
pub fn verify_resend_webhook(
    secret: &str,
    svix_id: &str,
    timestamp_str: &str,
    signature_header: &str,
    body: &[u8],
    now_unix: i64,
    tolerance_seconds: u64,
) -> Result<i64, WebhookError> {
    if svix_id.trim().is_empty() {
        return Err(WebhookError::MissingHeaders);
    }
    if !(MIN_WEBHOOK_TOLERANCE_SECS..=MAX_WEBHOOK_TOLERANCE_SECS).contains(&tolerance_seconds) {
        return Err(WebhookError::Unconfigured);
    }

    let ts_raw = timestamp_str.trim();
    let timestamp: i64 = ts_raw
        .parse()
        .map_err(|_| WebhookError::InvalidTimestamp)?;
    if now_unix.abs_diff(timestamp) > tolerance_seconds {
        return Err(WebhookError::InvalidTimestamp);
    }

    let key = decode_webhook_secret(secret)?;
    let expected = sign_raw_timestamp(&key, svix_id, ts_raw, body);
    let expected_sig = expected.strip_prefix("v1,").unwrap_or(&expected).as_bytes();

    let matched = signature_header
        .split_whitespace()
        .filter_map(|part| part.strip_prefix("v1,"))
        .any(|candidate| {
            let candidate_bytes = candidate.as_bytes();
            candidate_bytes.len() == expected_sig.len()
                && bool::from(candidate_bytes.ct_eq(expected_sig))
        });

    if matched {
        Ok(timestamp)
    } else {
        Err(WebhookError::InvalidSignature)
    }
}

pub async fn handle(config: Section<ResendConfig>, request: Request) -> laravel::Result<Response> {
    if !config.webhooks_enabled {
        return Err(WebhookError::Disabled.into());
    }

    let tolerance = config.tolerance_seconds().map_err(|err| {
        tracing::error!(error = %err, "Invalid RESEND_WEBHOOK_TOLERANCE_SECONDS");
        WebhookError::Unconfigured
    })?;
    let secret = config.webhook_secret().ok_or(WebhookError::Unconfigured)?;

    let body = request.content().ok_or(WebhookError::InvalidPayload)?;
    // Require a coherent Svix header triple (`svix-*`) or Standard Webhooks triple (`webhook-*`).
    let (svix_id, timestamp_header, signature) = if request.header("svix-id").is_some()
        || request.header("svix-timestamp").is_some()
        || request.header("svix-signature").is_some()
    {
        (
            request
                .header("svix-id")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or(WebhookError::MissingHeaders)?
                .to_owned(),
            request
                .header("svix-timestamp")
                .ok_or(WebhookError::MissingHeaders)?,
            request
                .header("svix-signature")
                .ok_or(WebhookError::MissingHeaders)?,
        )
    } else {
        (
            request
                .header("webhook-id")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or(WebhookError::MissingHeaders)?
                .to_owned(),
            request
                .header("webhook-timestamp")
                .ok_or(WebhookError::MissingHeaders)?,
            request
                .header("webhook-signature")
                .ok_or(WebhookError::MissingHeaders)?,
        )
    };

    let webhook_timestamp = verify_resend_webhook(
        secret,
        &svix_id,
        timestamp_header,
        signature,
        body.as_ref(),
        laravel::now().timestamp().as_second(),
        tolerance,
    )
    .inspect_err(|err| {
        tracing::warn!(svix_id = %svix_id, error = %err, "Resend webhook verification failed");
    })?;

    let envelope: WebhookEnvelope =
        serde_json::from_slice(body.as_ref()).map_err(|_| WebhookError::InvalidPayload)?;

    // Validate known email event payloads BEFORE claiming dedup key or dispatching listeners.
    let typed = parse_typed_event(
        &svix_id,
        webhook_timestamp,
        &envelope.event_type,
        envelope.data.clone(),
    )?;

    let dedup_key = format!("resend:webhook:{svix_id}");
    if cache::get::<bool>(&dedup_key).await? == Some(true) {
        tracing::info!(
            svix_id = %svix_id,
            event_type = %envelope.event_type,
            "Skipping duplicate Resend webhook delivery"
        );
        return Ok(Json(json!({ "received": true, "duplicate": true })).into_response());
    }

    let configured_ttl = config.dedup_ttl_seconds();
    let dedup_ttl = config.effective_dedup_ttl_seconds(tolerance);
    if dedup_ttl > configured_ttl {
        tracing::warn!(
            configured_ttl,
            effective_ttl = dedup_ttl,
            tolerance,
            "Clamped RESEND_WEBHOOK_DEDUP_TTL_SECONDS up to cover the full replay window"
        );
    }

    let lock_key = format!("resend:webhook:inflight:{svix_id}");
    let generic_done_key = format!("resend:webhook:generic:{svix_id}");
    let typed_done_key = format!("resend:webhook:typed:{svix_id}");
    let lock = cache::lock(&lock_key, Duration::from_secs(INFLIGHT_LOCK_TTL_SECS))?;
    let outcome = lock
        .get(|| async {
            run_with_lock_renewal(
                &lock,
                Duration::from_secs(INFLIGHT_LOCK_RENEW_INTERVAL_SECS),
                async {
                    if cache::get::<bool>(&dedup_key).await? == Some(true) {
                        return Ok(true);
                    }

                    let dedup_duration = Duration::from_secs(dedup_ttl);

                    if cache::get::<bool>(&generic_done_key).await? != Some(true) {
                        ResendWebhookReceived {
                            webhook_id: svix_id.clone(),
                            webhook_timestamp,
                            event_type: envelope.event_type.clone(),
                            data: envelope.data,
                        }
                        .dispatch()
                        .await?;
                        cache::put(&generic_done_key, true, dedup_duration).await?;
                    }

                    if !matches!(typed, ParsedTypedEvent::Unknown)
                        && cache::get::<bool>(&typed_done_key).await? != Some(true)
                    {
                        dispatch_parsed(typed).await?;
                        cache::put(&typed_done_key, true, dedup_duration).await?;
                    }

                    cache::put(&dedup_key, true, dedup_duration).await?;
                    Ok(false)
                },
            )
            .await
        })
        .await;

    match outcome {
        Ok(Some(true)) => {
            tracing::info!(
                svix_id = %svix_id,
                event_type = %envelope.event_type,
                "Skipping duplicate Resend webhook delivery"
            );
            Ok(Json(json!({ "received": true, "duplicate": true })).into_response())
        }
        Ok(Some(false)) => Ok(Json(json!({ "received": true })).into_response()),
        Ok(None) => {
            if cache::get::<bool>(&dedup_key).await? == Some(true) {
                return Ok(Json(json!({ "received": true, "duplicate": true })).into_response());
            }
            tracing::info!(
                svix_id = %svix_id,
                event_type = %envelope.event_type,
                "Resend webhook delivery is already in progress; requesting retry"
            );
            Err(WebhookError::InProgress.into())
        }
        Err(err) => {
            tracing::error!(
                svix_id = %svix_id,
                event_type = %envelope.event_type,
                error = %err,
                "Resend webhook listener failed; lock released without marking delivery complete"
            );
            Err(err)
        }
    }
}

fn parse_typed_event(
    webhook_id: &str,
    webhook_timestamp: i64,
    event_type: &str,
    data: Value,
) -> Result<ParsedTypedEvent, WebhookError> {
    match event_type {
        "email.sent" => Ok(ParsedTypedEvent::Sent(ResendEmailSent {
            webhook_id: webhook_id.to_owned(),
            webhook_timestamp,
            email_id: req_str(&data, "email_id")?,
            from: opt_str(&data, "from"),
            to: opt_str_list(&data, "to"),
            subject: opt_str(&data, "subject"),
            raw: data,
        })),
        "email.delivered" => Ok(ParsedTypedEvent::Delivered(ResendEmailDelivered {
            webhook_id: webhook_id.to_owned(),
            webhook_timestamp,
            email_id: req_str(&data, "email_id")?,
            from: opt_str(&data, "from"),
            to: opt_str_list(&data, "to"),
            subject: opt_str(&data, "subject"),
            raw: data,
        })),
        "email.delivery_delayed" => Ok(ParsedTypedEvent::DeliveryDelayed(
            ResendEmailDeliveryDelayed {
                webhook_id: webhook_id.to_owned(),
                webhook_timestamp,
                email_id: req_str(&data, "email_id")?,
                to: opt_str_list(&data, "to"),
                raw: data,
            },
        )),
        "email.bounced" => {
            let bounce = data.get("bounce");
            Ok(ParsedTypedEvent::Bounced(ResendEmailBounced {
                webhook_id: webhook_id.to_owned(),
                webhook_timestamp,
                email_id: req_str(&data, "email_id")?,
                to: req_recipients(&data)?,
                bounce_type: bounce.and_then(|b| opt_str(b, "type")),
                bounce_sub_type: bounce.and_then(|b| opt_str(b, "subType")),
                bounce_message: bounce.and_then(|b| opt_str(b, "message")),
                raw: data,
            }))
        }
        "email.complained" => Ok(ParsedTypedEvent::Complained(ResendEmailComplained {
            webhook_id: webhook_id.to_owned(),
            webhook_timestamp,
            email_id: req_str(&data, "email_id")?,
            to: req_recipients(&data)?,
            raw: data,
        })),
        "email.opened" => Ok(ParsedTypedEvent::Opened(ResendEmailOpened {
            webhook_id: webhook_id.to_owned(),
            webhook_timestamp,
            email_id: req_str(&data, "email_id")?,
            to: opt_str_list(&data, "to"),
            raw: data,
        })),
        "email.clicked" => {
            let click = data.get("click");
            Ok(ParsedTypedEvent::Clicked(ResendEmailClicked {
                webhook_id: webhook_id.to_owned(),
                webhook_timestamp,
                email_id: req_str(&data, "email_id")?,
                to: opt_str_list(&data, "to"),
                click_link: click.and_then(|c| opt_str(c, "link")),
                ip_address: click.and_then(|c| opt_str(c, "ipAddress")),
                user_agent: click.and_then(|c| opt_str(c, "userAgent")),
                raw: data,
            }))
        }
        other => {
            tracing::debug!(
                webhook_id = %webhook_id,
                event_type = %other,
                "Unhandled Resend event type; dispatched generic event only"
            );
            Ok(ParsedTypedEvent::Unknown)
        }
    }
}

async fn dispatch_parsed(event: ParsedTypedEvent) -> laravel::Result<()> {
    match event {
        ParsedTypedEvent::Sent(e) => e.dispatch().await?,
        ParsedTypedEvent::Delivered(e) => e.dispatch().await?,
        ParsedTypedEvent::DeliveryDelayed(e) => e.dispatch().await?,
        ParsedTypedEvent::Bounced(e) => e.dispatch().await?,
        ParsedTypedEvent::Complained(e) => e.dispatch().await?,
        ParsedTypedEvent::Opened(e) => e.dispatch().await?,
        ParsedTypedEvent::Clicked(e) => e.dispatch().await?,
        ParsedTypedEvent::Unknown => {}
    }
    Ok(())
}

fn opt_str(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn req_str(value: &Value, key: &str) -> Result<String, WebhookError> {
    opt_str(value, key).ok_or(WebhookError::InvalidEventData)
}

fn req_recipients(data: &Value) -> Result<Vec<String>, WebhookError> {
    let entries = match data.get("to") {
        Some(Value::Array(values)) if !values.is_empty() => values,
        Some(Value::String(s)) if !s.trim().is_empty() => return Ok(vec![s.trim().to_owned()]),
        _ => return Err(WebhookError::InvalidEventData),
    };

    entries
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .ok_or(WebhookError::InvalidEventData)
        })
        .collect()
}

fn opt_str_list(value: &Value, key: &str) -> Vec<String> {
    match value.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_owned()],
        _ => Vec::new(),
    }
}

async fn run_with_lock_renewal<T, Fut>(
    lock: &cache::Lock,
    renew_interval: Duration,
    work: Fut,
) -> laravel::Result<T>
where
    Fut: Future<Output = laravel::Result<T>>,
{
    tokio::pin!(work);
    let mut ticker = tokio::time::interval(renew_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        tokio::select! {
            result = &mut work => return result,
            _ = ticker.tick() => {
                match lock.refresh().await {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::warn!(
                            lock_name = %lock.name(),
                            "In-flight Resend webhook lock was lost before processing completed"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            lock_name = %lock.name(),
                            error = %err,
                            "Failed to renew in-flight Resend webhook lock"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ResendServiceProvider;

    fn lock_test_app() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(ResendServiceProvider);
            })
            .with_envs([
                ("CACHE_STORE", "memory"),
                ("RESEND_API_KEY", "re_test_123456"),
                ("RESEND_WEBHOOKS_ENABLED", "false"),
            ])
            .create()
    }

    #[laravel::test(app = lock_test_app)]
    async fn inflight_lock_renewal_prevents_concurrent_reacquisition_past_initial_ttl(
        _app: Application,
    ) -> laravel::Result<()> {
        let key = "resend:webhook:inflight:test_renew_1";
        let lock = cache::lock(key, Duration::from_millis(120))?;
        let acquired = lock
            .get(|| async {
                run_with_lock_renewal(&lock, Duration::from_millis(40), async {
                    // Sleep well past the initial 120ms lease so renewal must have fired.
                    tokio::time::sleep(Duration::from_millis(240)).await;
                    let contender = cache::lock(key, Duration::from_millis(120))?;
                    assert!(
                        !contender.acquire().await?,
                        "contender must not acquire lock while renewal keeps lease alive"
                    );
                    Ok(())
                })
                .await
            })
            .await?;
        assert!(acquired.is_some());

        // After completion, the lock is released cleanly.
        let after = cache::lock(key, Duration::from_millis(120))?;
        assert!(after.acquire().await?);
        assert!(after.release().await?);
        Ok(())
    }
}
