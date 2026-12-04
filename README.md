# laravel-rust-resend

Resend REST API client (batch, scheduled, cancel, audiences/contacts), verified Svix / Standard Webhooks HMAC-SHA256 endpoint with cache deduplication, and typed Laravel events for **Laravel for Rust** (`laravel-rust >= 0.2.0`).

## Features

- Complements `laravel-rust`'s built-in `MAIL_MAILER=resend` transport using the same `RESEND_API_KEY`.
- Typed `ResendClient`:
  - `send_email` (supports `scheduled_at`, tags, attachments, `Idempotency-Key`)
  - `send_batch` (`POST /emails/batch`, 1..=100 validation + idempotency key)
  - `get_email` (`GET /emails/{id}`) and `cancel_email` (`POST /emails/{id}/cancel`)
  - `upsert_contact` & `remove_contact` for Resend Audiences
- Inbound `POST /webhooks/resend` handler (fail-closed `404` until `RESEND_WEBHOOKS_ENABLED=true`):
  - Constant-time Svix / Standard Webhooks HMAC-SHA256 verification over raw body bytes (`svix-id`, `svix-timestamp`, `svix-signature`).
  - Overflow-safe replay window (`RESEND_WEBHOOK_TOLERANCE_SECONDS`, 1..=3600s).
  - Atomic cache-backed deduplication via `laravel::cache::add`, automatically releasing claims if a listener fails so Resend retries succeed.
  - Typed Laravel events: `ResendEmailSent`, `ResendEmailDelivered`, `ResendEmailDeliveryDelayed`, `ResendEmailBounced`, `ResendEmailComplained`, `ResendEmailOpened`, `ResendEmailClicked`, and catch-all `ResendWebhookReceived`.
- Redacted `Debug` implementations and `#![forbid(unsafe_code)]`.

## Install

```toml
[dependencies]
laravel-rust-resend = { git = "https://github.com/kitze/laravel-rust-resend", tag = "v0.2.0" }
```

Register `ResendServiceProvider` in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_resend::ResendServiceProvider);
    })
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `RESEND_API_KEY` | — | Resend API key (shared with built-in `MAIL_MAILER=resend`). |
| `RESEND_API_BASE_URL` | `https://api.resend.com` | Resend API origin (strict HTTPS). |
| `RESEND_ALLOW_INSECURE_API_URL` | `false` | Allow `http://` only for loopback hosts in local dev/tests. |
| `RESEND_TIMEOUT_SECS` | `15` | Request timeout (`1..=120`). |
| `RESEND_WEBHOOKS_ENABLED` | `false` | Kill switch for inbound `POST /webhooks/resend` (`404` when `false`). |
| `RESEND_WEBHOOK_SECRET` | — | Svix signing secret (`whsec_<base64>`). |
| `RESEND_WEBHOOK_PATH` | `/webhooks/resend` | Mounted POST webhook path. |
| `RESEND_WEBHOOK_TOLERANCE_SECONDS` | `300` | Replay window (`1..=3600`s). |
| `RESEND_WEBHOOK_DEDUP_TTL_SECONDS` | `86400` | Cache TTL for `svix-id` deduplication. |

## License

MIT — see [LICENSE](LICENSE).
