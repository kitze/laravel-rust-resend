use std::fmt;
use std::time::Duration;

use laravel::config::Section;
use url::{Host, Url};

pub const DEFAULT_RESEND_API_URL: &str = "https://api.resend.com";
pub const DEFAULT_RESEND_TIMEOUT_SECS: u64 = 15;
pub const MIN_RESEND_TIMEOUT_SECS: u64 = 1;
pub const MAX_RESEND_TIMEOUT_SECS: u64 = 120;
pub const MIN_WEBHOOK_TOLERANCE_SECS: u64 = 1;
pub const MAX_WEBHOOK_TOLERANCE_SECS: u64 = 3600;
pub const DEFAULT_WEBHOOK_DEDUP_TTL_SECS: u64 = 86_400;

/// Configuration for `laravel-rust-resend`, discovered automatically by [`crate::ResendServiceProvider`].
///
/// Works seamlessly alongside `laravel-rust`'s built-in `MAIL_MAILER=resend` transport, sharing
/// `RESEND_API_KEY` while adding batch/scheduled/cancel/audience APIs and verified Svix webhooks.
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct ResendConfig {
    /// Resend API key (`re_...`), redacted in `Debug`.
    #[env("RESEND_API_KEY", default = "")]
    pub api_key: String,

    /// Resend API base URL (`https://api.resend.com`).
    #[env("RESEND_API_BASE_URL", default = "https://api.resend.com")]
    pub api_base_url: String,

    /// Allow `http://` ONLY for loopback hosts (`localhost`, `127.0.0.1`, `::1`) in local dev/tests.
    #[env("RESEND_ALLOW_INSECURE_API_URL", default = false)]
    pub allow_insecure_api_url: bool,

    /// Request timeout in seconds (clamped to `1..=120`, default `15`).
    #[env("RESEND_TIMEOUT_SECS", default = 15)]
    pub timeout_secs: u64,

    /// Master switch for the inbound Svix webhook route (`false` by default — returns `404` fail-closed).
    #[env("RESEND_WEBHOOKS_ENABLED", default = false)]
    pub webhooks_enabled: bool,

    /// Resend/Svix signing secret (`whsec_<base64>`), redacted in `Debug`.
    #[env("RESEND_WEBHOOK_SECRET")]
    pub webhook_secret: Option<String>,

    /// Mounted POST route path for inbound Resend webhooks (default `/webhooks/resend`).
    #[env("RESEND_WEBHOOK_PATH", default = "/webhooks/resend")]
    pub webhook_path: String,

    /// Replay protection window in seconds (`1..=3600`, default `300`).
    #[env("RESEND_WEBHOOK_TOLERANCE_SECONDS", default = 300)]
    pub webhook_tolerance_seconds: i64,

    /// Cache deduplication TTL in seconds for `svix-id` deliveries (default `86400`).
    #[env("RESEND_WEBHOOK_DEDUP_TTL_SECONDS", default = 86400)]
    pub webhook_dedup_ttl_seconds: i64,
}

impl fmt::Debug for ResendConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResendConfig")
            .field(
                "api_key",
                &if self.api_key.trim().is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("api_base_url", &sanitize_url_for_debug(&self.api_base_url))
            .field("allow_insecure_api_url", &self.allow_insecure_api_url)
            .field("timeout_secs", &self.timeout_secs)
            .field("webhooks_enabled", &self.webhooks_enabled)
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("webhook_path", &self.webhook_path)
            .field("webhook_tolerance_seconds", &self.webhook_tolerance_seconds)
            .field("webhook_dedup_ttl_seconds", &self.webhook_dedup_ttl_seconds)
            .finish()
    }
}

impl ResendConfig {
    #[must_use]
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            api_base_url: DEFAULT_RESEND_API_URL.to_owned(),
            allow_insecure_api_url: false,
            timeout_secs: DEFAULT_RESEND_TIMEOUT_SECS,
            webhooks_enabled: false,
            webhook_secret: None,
            webhook_path: "/webhooks/resend".to_owned(),
            webhook_tolerance_seconds: 300,
            webhook_dedup_ttl_seconds: DEFAULT_WEBHOOK_DEDUP_TTL_SECS as i64,
        }
    }

    pub fn validated_api_key(&self) -> Result<&str, String> {
        let key = self.api_key.trim();
        if key.is_empty() {
            return Err("RESEND_API_KEY is not configured.".into());
        }
        if key.bytes().any(|b| b.is_ascii_control()) {
            return Err("RESEND_API_KEY must not contain control characters.".into());
        }
        Ok(key)
    }

    pub fn validated_api_base_url(&self) -> Result<String, String> {
        let raw = self.api_base_url.trim();
        if raw.is_empty() {
            return Err("RESEND_API_BASE_URL must not be empty.".into());
        }
        if raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(
                "RESEND_API_BASE_URL must not contain control characters or whitespace.".into(),
            );
        }
        let parsed = Url::parse(raw).map_err(|err| format!("Invalid RESEND_API_BASE_URL: {err}"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("RESEND_API_BASE_URL must not contain embedded credentials.".into());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err("RESEND_API_BASE_URL must not contain query or fragment.".into());
        }
        if parsed.host_str().is_none() {
            return Err("RESEND_API_BASE_URL must include a host.".into());
        }
        match parsed.scheme() {
            "https" => {}
            "http" if self.allow_insecure_api_url && is_loopback(&parsed) => {}
            "http" => {
                return Err(
                    "RESEND_API_BASE_URL must use https:// (plain http:// is only allowed for loopback hosts when RESEND_ALLOW_INSECURE_API_URL=true)."
                        .into(),
                );
            }
            other => {
                return Err(format!(
                    "RESEND_API_BASE_URL scheme '{other}' is not allowed; expected https."
                ));
            }
        }
        Ok(parsed.as_str().trim_end_matches('/').to_owned())
    }

    #[must_use]
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(
            self.timeout_secs
                .clamp(MIN_RESEND_TIMEOUT_SECS, MAX_RESEND_TIMEOUT_SECS),
        )
    }

    pub fn webhook_secret(&self) -> Option<&str> {
        self.webhook_secret
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    pub fn tolerance_seconds(&self) -> Result<u64, String> {
        let secs = u64::try_from(self.webhook_tolerance_seconds).map_err(|_| {
            "RESEND_WEBHOOK_TOLERANCE_SECONDS must be between 1 and 3600.".to_owned()
        })?;
        if !(MIN_WEBHOOK_TOLERANCE_SECS..=MAX_WEBHOOK_TOLERANCE_SECS).contains(&secs) {
            return Err(format!(
                "RESEND_WEBHOOK_TOLERANCE_SECONDS must be between {MIN_WEBHOOK_TOLERANCE_SECS} and {MAX_WEBHOOK_TOLERANCE_SECS}."
            ));
        }
        Ok(secs)
    }

    #[must_use]
    pub fn dedup_ttl_seconds(&self) -> u64 {
        u64::try_from(self.webhook_dedup_ttl_seconds)
            .ok()
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_WEBHOOK_DEDUP_TTL_SECS)
    }

    /// Returns the effective deduplication TTL, guaranteed to cover the entire
    /// `[-tolerance, +tolerance]` signature replay window (`>= 2 * tolerance + 1` seconds).
    #[must_use]
    pub fn effective_dedup_ttl_seconds(&self, tolerance_seconds: u64) -> u64 {
        let min_ttl = tolerance_seconds.saturating_mul(2).saturating_add(1);
        self.dedup_ttl_seconds().max(min_ttl)
    }

    pub fn normalized_webhook_path(&self) -> Result<String, String> {
        let trimmed = self.webhook_path.trim().trim_end_matches('/');
        if !trimmed.starts_with('/')
            || trimmed.len() < 2
            || trimmed.contains("//")
            || trimmed.contains("..")
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(format!(
                "Invalid RESEND_WEBHOOK_PATH '{trimmed}'; must be a clean root-relative path starting with '/'."
            ));
        }
        Ok(trimmed.to_owned())
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn sanitize_url_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match Url::parse(trimmed) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("[REDACTED]");
                let _ = parsed.set_password(None);
            }
            if parsed.query().is_some() {
                parsed.set_query(Some("[REDACTED]"));
            }
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "[INVALID_URL]".into(),
    }
}
