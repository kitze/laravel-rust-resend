use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::event;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_rust_resend::{
    ResendClient, ResendConfig, ResendEmailBounced, ResendEmailClicked, ResendEmailDelivered,
    ResendError, ResendServiceProvider, SendEmailRequest, UpsertContactRequest, WebhookError,
    decode_webhook_secret, sign_resend_webhook, verify_resend_webhook,
};
use serde_json::{Value, json};
use sha2::Sha256;

fn sample_secret() -> String {
    format!("whsec_{}", STANDARD.encode(b"super_secret_resend_key_32bytes!"))
}

fn create() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(ResendServiceProvider);
        })
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("RESEND_API_KEY", "re_test_123456"),
            ("RESEND_WEBHOOKS_ENABLED", "true"),
            ("RESEND_WEBHOOK_SECRET", &sample_secret()),
        ])
        .create()
}

fn create_disabled() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(ResendServiceProvider);
        })
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("RESEND_API_KEY", "re_test_123456"),
            ("RESEND_WEBHOOKS_ENABLED", "false"),
            ("RESEND_WEBHOOK_SECRET", &sample_secret()),
        ])
        .create()
}

#[test]
fn config_redaction_and_independent_svix_golden_vector() {
    let mut cfg = ResendConfig::new("re_live_secret_value");
    cfg.webhook_secret = Some(sample_secret());
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("re_live_secret_value"));
    assert!(!dbg.contains("whsec_"));
    assert!(dbg.contains("[REDACTED]"));

    cfg.api_base_url = "http://not-loopback.example.com".into();
    assert!(cfg.validated_api_base_url().is_err());

    assert!(decode_webhook_secret("whsec_!!!invalid!!!").is_err());
    assert!(decode_webhook_secret("").is_err());

    // Independent golden vector computed directly via raw HMAC-SHA256.
    let raw_key = b"super_secret_resend_key_32bytes!";
    let secret = sample_secret();
    let id = "msg_svix_golden_1";
    let ts_str = "1700000000";
    let body = br#"{"type":"email.delivered","data":{"email_id":"em_1"}}"#;

    let mut mac = Hmac::<Sha256>::new_from_slice(raw_key).unwrap();
    mac.update(format!("{id}.{ts_str}.").as_bytes());
    mac.update(body);
    let sig = format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()));

    assert_eq!(
        verify_resend_webhook(&secret, id, ts_str, &sig, body, 1_700_000_050, 300).unwrap(),
        1_700_000_000
    );
    assert!(matches!(
        verify_resend_webhook(&secret, id, ts_str, &sig, body, 1_700_001_000, 300),
        Err(WebhookError::InvalidTimestamp)
    ));
    assert!(matches!(
        verify_resend_webhook(&secret, id, &i64::MIN.to_string(), &sig, body, 1_700_000_010, 300),
        Err(WebhookError::InvalidTimestamp)
    ));
    assert!(matches!(
        verify_resend_webhook(
            &secret,
            id,
            ts_str,
            "v1,bad_signature",
            body,
            1_700_000_010,
            300
        ),
        Err(WebhookError::InvalidSignature)
    ));
}

#[laravel::test(app = create_disabled)]
async fn webhooks_fail_closed_when_disabled(app: Application) -> laravel::Result<()> {
    app.post("/webhooks/resend")
        .body("{}")
        .await
        .assert_not_found();
    Ok(())
}

#[laravel::test(app = create)]
async fn verified_svix_webhooks_dispatch_typed_events_and_deduplicate(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let secret = sample_secret();
    let now = laravel::now().timestamp().as_second();

    let bounce_body = json!({
        "type": "email.bounced",
        "data": {
            "email_id": "em_bounce_1",
            "to": ["bounced@example.com"],
            "bounce": {
                "type": "Permanent",
                "subType": "General",
                "message": "Mailbox does not exist"
            }
        }
    })
    .to_string();
    let bounce_sig = sign_resend_webhook(&secret, "svix_bounce_1", now, bounce_body.as_bytes());

    // First delivery dispatches ResendEmailBounced once.
    app.post("/webhooks/resend")
        .header("svix-id", "svix_bounce_1")
        .header("svix-timestamp", now.to_string())
        .header("svix-signature", &bounce_sig)
        .header("content-type", "application/json")
        .body(bounce_body.clone())
        .await
        .assert_ok();
    events.assert_dispatched_times::<ResendEmailBounced>(1);

    // Duplicate delivery is deduplicated cleanly.
    let dup = app
        .post("/webhooks/resend")
        .header("svix-id", "svix_bounce_1")
        .header("svix-timestamp", now.to_string())
        .header("svix-signature", &bounce_sig)
        .header("content-type", "application/json")
        .body(bounce_body)
        .await;
    dup.assert_ok();
    let dup_json: Value = dup.json();
    assert_eq!(dup_json["duplicate"], true);
    events.assert_dispatched_times::<ResendEmailBounced>(1);

    // Click event dispatches ResendEmailClicked.
    let click_body = json!({
        "type": "email.clicked",
        "data": {
            "email_id": "em_click_1",
            "to": ["alice@example.com"],
            "click": {
                "link": "https://flavors.design",
                "ipAddress": "1.2.3.4",
                "userAgent": "Mozilla/5.0"
            }
        }
    })
    .to_string();
    let click_sig = sign_resend_webhook(&secret, "svix_click_1", now, click_body.as_bytes());
    app.post("/webhooks/resend")
        .header("svix-id", "svix_click_1")
        .header("svix-timestamp", now.to_string())
        .header("svix-signature", click_sig)
        .header("content-type", "application/json")
        .body(click_body.clone())
        .await
        .assert_ok();
    events.assert_dispatched_times::<ResendEmailClicked>(1);

    // Malformed email.delivered missing email_id returns 422 before dispatching.
    let bad_body = json!({ "type": "email.delivered", "data": {} }).to_string();
    let bad_sig = sign_resend_webhook(&secret, "svix_bad_1", now, bad_body.as_bytes());
    app.post("/webhooks/resend")
        .header("svix-id", "svix_bad_1")
        .header("svix-timestamp", now.to_string())
        .header("svix-signature", bad_sig)
        .header("content-type", "application/json")
        .body(bad_body)
        .await
        .assert_unprocessable();
    events.assert_not_dispatched::<ResendEmailDelivered>();

    // Mixed svix-* and webhook-* headers must be rejected with 400.
    let mixed_sig = sign_resend_webhook(&secret, "svix_mix_1", now, click_body.as_bytes());
    app.post("/webhooks/resend")
        .header("svix-id", "svix_mix_1")
        .header("webhook-timestamp", now.to_string())
        .header("svix-signature", mixed_sig)
        .header("content-type", "application/json")
        .body(click_body)
        .await
        .assert_bad_request();

    Ok(())
}

#[laravel::test(app = create)]
async fn client_batch_scheduled_cancel_and_contacts_work(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake()
        .with(
            "https://api.resend.com/emails",
            client::response().status(200).json(json!({ "id": "em_sched_1" })),
        )
        .with(
            "https://api.resend.com/emails/batch",
            client::response()
                .status(200)
                .json(json!({ "data": [{ "id": "em_b1" }, { "id": "em_b2" }] })),
        )
        .with(
            "https://api.resend.com/emails/em_sched_1",
            client::response().status(200).json(json!({
                "id": "em_sched_1",
                "from": "hello@flavors.design",
                "to": ["alice@example.com"],
                "subject": "Scheduled",
                "last_event": "scheduled"
            })),
        )
        .with(
            "https://api.resend.com/emails/em_sched_1/cancel",
            client::response().status(200).json(json!({ "id": "em_sched_1" })),
        )
        .with(
            "https://api.resend.com/audiences/aud_1/contacts",
            client::response().status(200).json(json!({
                "id": "cnt_1",
                "email": "alice@example.com",
                "unsubscribed": false
            })),
        )
        .with(
            "https://api.resend.com/audiences/aud_1/contacts/cnt_1",
            client::response().status(200).json(json!({ "deleted": true })),
        );

    let resend = app.resolve::<ResendClient>().await;
    let sent = resend
        .send_email(
            &SendEmailRequest::new("Flavors <hello@flavors.design>", "alice@example.com", "Scheduled")
                .html("<p>Later</p>")
                .scheduled_at("2026-12-05T10:00:00Z")
                .tag("category", "digest")
                .idempotency_key("idem_sched_1"),
        )
        .await?;
    assert_eq!(sent.id, "em_sched_1");

    let batch = resend
        .send_batch(
            &[
                SendEmailRequest::new("hello@flavors.design", "a@example.com", "One").text("1"),
                SendEmailRequest::new("hello@flavors.design", "b@example.com", "Two").text("2"),
            ],
            Some("idem_batch_1"),
        )
        .await?;
    assert_eq!(batch.data.len(), 2);

    let detail = resend.get_email("em_sched_1").await?;
    assert_eq!(detail.last_event.as_deref(), Some("scheduled"));

    let canceled = resend.cancel_email("em_sched_1").await?;
    assert_eq!(canceled.id, "em_sched_1");

    let contact = resend
        .upsert_contact(
            "aud_1",
            &UpsertContactRequest::new("alice@example.com")
                .first_name("Alice")
                .unsubscribed(false),
        )
        .await?;
    assert_eq!(contact.id, "cnt_1");

    resend.remove_contact("aud_1", "cnt_1").await?;

    // Path traversal segment is rejected upfront.
    let bad = resend
        .get_email("../secret")
        .await
        .expect_err("path traversal blocked");
    assert!(matches!(bad, ResendError::InvalidRequest(_)));

    assert_eq!(http.recorded().len(), 6);
    assert_eq!(
        http.recorded()[0].0.header("idempotency-key"),
        Some("idem_sched_1")
    );

    Ok(())
}

#[test]
fn dedup_ttl_always_covers_full_replay_window() {
    let mut cfg = ResendConfig::new("re_test");
    cfg.webhook_tolerance_seconds = 300;
    cfg.webhook_dedup_ttl_seconds = 5;
    assert_eq!(cfg.effective_dedup_ttl_seconds(300), 601);

    cfg.webhook_dedup_ttl_seconds = 86_400;
    assert_eq!(cfg.effective_dedup_ttl_seconds(300), 86_400);

    cfg.webhook_path = "webhooks/no-slash".into();
    assert!(cfg.normalized_webhook_path().is_err());
    cfg.webhook_path = "/webhooks/resend?foo=1".into();
    assert!(cfg.normalized_webhook_path().is_err());
}

#[tokio::test]
async fn invalid_webhook_path_fails_boot_when_webhooks_enabled() {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(ResendServiceProvider);
        })
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("RESEND_API_KEY", "re_test_123456"),
            ("RESEND_WEBHOOKS_ENABLED", "true"),
            ("RESEND_WEBHOOK_SECRET", &sample_secret()),
            ("RESEND_WEBHOOK_PATH", "webhooks/no-leading-slash"),
        ])
        .create();

    let err = app
        .boot()
        .await
        .expect_err("invalid RESEND_WEBHOOK_PATH must fail boot when webhooks enabled");
    assert!(
        err.to_string().contains("Invalid RESEND_WEBHOOK_PATH"),
        "unexpected boot error: {err}"
    );
}

#[laravel::test(app = create)]
async fn inflight_webhook_returns_503_until_completed_instead_of_false_duplicate(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let secret = sample_secret();
    let now = laravel::now().timestamp().as_second();
    let svix_id = "svix_inflight_race_1";

    let body = json!({
        "type": "email.delivered",
        "data": { "email_id": "em_inflight_1", "to": ["alice@example.com"] }
    })
    .to_string();
    let sig = sign_resend_webhook(&secret, svix_id, now, body.as_bytes());

    // Simulate another worker currently holding the in-flight processing lock.
    let inflight = laravel::cache::lock(
        &format!("resend:webhook:inflight:{svix_id}"),
        std::time::Duration::from_secs(60),
    )?;
    assert!(inflight.acquire().await?);

    // Concurrent retry while in flight MUST receive 503 (retryable), NOT 200 duplicate!
    app.post("/webhooks/resend")
        .header("svix-id", svix_id)
        .header("svix-timestamp", now.to_string())
        .header("svix-signature", &sig)
        .header("content-type", "application/json")
        .body(body.clone())
        .await
        .assert_status(503);
    events.assert_not_dispatched::<ResendEmailDelivered>();

    // Once the failed/cancelled first attempt releases its lock without marking complete,
    // the retry succeeds and dispatches the event once.
    assert!(inflight.release().await?);

    app.post("/webhooks/resend")
        .header("svix-id", svix_id)
        .header("svix-timestamp", now.to_string())
        .header("svix-signature", &sig)
        .header("content-type", "application/json")
        .body(body.clone())
        .await
        .assert_ok();
    events.assert_dispatched_times::<ResendEmailDelivered>(1);

    // Subsequent delivery after completion returns 200 duplicate without re-dispatching.
    let dup = app
        .post("/webhooks/resend")
        .header("svix-id", svix_id)
        .header("svix-timestamp", now.to_string())
        .header("svix-signature", &sig)
        .header("content-type", "application/json")
        .body(body)
        .await;
    dup.assert_ok();
    let dup_json: Value = dup.json();
    assert_eq!(dup_json["duplicate"], true);
    events.assert_dispatched_times::<ResendEmailDelivered>(1);

    Ok(())
}
