#![forbid(unsafe_code)]
//! Full-featured Resend integration for Laravel for Rust.
//!
//! Complements `laravel-rust`'s built-in `MAIL_MAILER=resend` transport with:
//! - Typed [`ResendClient`] for single, scheduled, and batch emails (`POST /emails/batch`),
//!   status lookup (`GET /emails/{id}`), cancellation (`POST /emails/{id}/cancel`), and
//!   audience contact management.
//! - Verified Svix / Standard Webhooks HMAC-SHA256 endpoint at `POST /webhooks/resend` with
//!   replay protection, atomic cache-backed deduplication, and typed Laravel events
//!   (`email.sent`, `email.delivered`, `email.bounced`, `email.complained`, `email.opened`,
//!   `email.clicked`).

pub mod client;
pub mod config;
pub mod events;
pub mod types;
pub mod webhook;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use crate::client::ResendClient;
pub use crate::config::{DEFAULT_RESEND_API_URL, DEFAULT_RESEND_TIMEOUT_SECS, ResendConfig};
pub use crate::events::{
    ResendEmailBounced, ResendEmailClicked, ResendEmailComplained, ResendEmailDelivered,
    ResendEmailDeliveryDelayed, ResendEmailOpened, ResendEmailSent, ResendWebhookReceived,
};
pub use crate::types::{
    BatchSendResponse, EmailDetail, MAX_BATCH_EMAILS, ResendAttachment, ResendAudience,
    ResendContact, ResendDomain, ResendError, ResendTag, SendEmailRequest, SendEmailResponse,
    UpsertContactRequest,
};
#[allow(deprecated)]
pub use crate::webhook::sign_resend_webhook;
pub use crate::webhook::{
    WebhookError, decode_webhook_secret, try_sign_resend_webhook, verify_resend_webhook,
};

/// Registers [`ResendClient`] singleton and mounts `POST /webhooks/resend` (fail-closed until
/// `RESEND_WEBHOOKS_ENABLED=true`).
pub struct ResendServiceProvider;

impl ServiceProvider for ResendServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let resend_cfg = app.config().section::<ResendConfig>().clone();
        app.singleton(async |app| {
            let config = app.config().section::<ResendConfig>().clone();
            Ok(ResendClient::new(config))
        });

        let webhook_path = match resend_cfg.normalized_webhook_path() {
            Ok(path) => path,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "Invalid RESEND_WEBHOOK_PATH; falling back to '/webhooks/resend'"
                );
                "/webhooks/resend".into()
            }
        };
        app.routing().routes(move |route| {
            route.post(&webhook_path, webhook::handle);
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let cfg = app.config().section::<ResendConfig>();
        if cfg.webhooks_enabled {
            cfg.normalized_webhook_path()
                .map_err(ResendError::InvalidConfig)?;
            cfg.tolerance_seconds()
                .map_err(ResendError::InvalidConfig)?;
            let secret = cfg.webhook_secret().ok_or_else(|| {
                ResendError::InvalidConfig(
                    "RESEND_WEBHOOK_SECRET is required when webhooks are enabled.".into(),
                )
            })?;
            decode_webhook_secret(secret).map_err(|_| {
                ResendError::InvalidConfig("Invalid RESEND_WEBHOOK_SECRET.".into())
            })?;
        }
        Ok(())
    }
}
