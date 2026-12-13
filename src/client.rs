use std::fmt;
use std::sync::LazyLock;

use laravel::http::client::{Client, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::form_urlencoded;

use crate::config::ResendConfig;
use crate::types::{
    BatchSendResponse, EmailDetail, MAX_BATCH_EMAILS, ResendContact, ResendError,
    SendEmailRequest, SendEmailResponse, UpsertContactRequest,
};

static HTTP_CLIENT: LazyLock<Client> = LazyLock::new(Client::for_provider);

/// Typed async HTTP client for Resend's full REST API (emails, batch, scheduled, cancel,
/// audiences/contacts).
///
/// Uses `laravel::http::client::Client::for_provider()` so `laravel::http::client::fake()` works
/// automatically in tests.
#[derive(Clone)]
pub struct ResendClient {
    config: ResendConfig,
}

impl fmt::Debug for ResendClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResendClient")
            .field("config", &self.config)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct ResendApiErrorBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DeleteContactResponse {
    deleted: bool,
}

impl ResendClient {
    #[must_use]
    pub fn new(config: ResendConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &ResendConfig {
        &self.config
    }

    /// Sends a single transactional or scheduled email (`POST /emails`).
    pub async fn send_email(
        &self,
        request: &SendEmailRequest,
    ) -> Result<SendEmailResponse, ResendError> {
        validate_email_request(request)?;
        let idem = validate_optional_idempotency_key(request.idempotency_key.as_deref())?;
        let (base, key) = self.ready()?;
        let url = format!("{base}/emails");
        let mut req = HTTP_CLIENT
            .post(&url)
            .token(key)
            .timeout(self.config.timeout())
            .json(request);
        if let Some(idem) = idem {
            req = req.header("Idempotency-Key", idem);
        }
        let response = req
            .send()
            .await
            .map_err(|err| ResendError::Http(err.to_string()))?;
        parse_json_response(response)
    }

    /// Sends up to 100 emails in a single batch (`POST /emails/batch`).
    pub async fn send_batch(
        &self,
        emails: &[SendEmailRequest],
        idempotency_key: Option<&str>,
    ) -> Result<BatchSendResponse, ResendError> {
        if emails.is_empty() || emails.len() > MAX_BATCH_EMAILS {
            return Err(ResendError::InvalidRequest(format!(
                "Batch size must be between 1 and {MAX_BATCH_EMAILS} emails."
            )));
        }
        let idem = validate_optional_idempotency_key(idempotency_key)?;
        for item in emails {
            validate_batch_item(item)?;
        }

        let (base, key) = self.ready()?;
        let url = format!("{base}/emails/batch");
        let mut req = HTTP_CLIENT
            .post(&url)
            .token(key)
            .timeout(self.config.timeout())
            .json(emails);
        if let Some(idem) = idem {
            req = req.header("Idempotency-Key", idem);
        }
        let response = req
            .send()
            .await
            .map_err(|err| ResendError::Http(err.to_string()))?;
        let status = response.status().as_u16();
        let result: BatchSendResponse = parse_json_response(response)?;
        if result.data.len() != emails.len() {
            return Err(ResendError::Api {
                status_code: status,
                name: "unexpected_response".into(),
                message: format!(
                    "Expected {} batch results, received {}.",
                    emails.len(),
                    result.data.len()
                ),
            });
        }
        Ok(result)
    }

    /// Fetches delivery status and metadata for a sent or scheduled email (`GET /emails/{id}`).
    pub async fn get_email(&self, email_id: &str) -> Result<EmailDetail, ResendError> {
        let encoded_id = encode_path_segment(email_id, "email_id")?;
        let (base, key) = self.ready()?;
        let url = format!("{base}/emails/{encoded_id}");
        let response = HTTP_CLIENT
            .get(&url)
            .token(key)
            .timeout(self.config.timeout())
            .send()
            .await
            .map_err(|err| ResendError::Http(err.to_string()))?;
        parse_json_response(response)
    }

    /// Cancels a previously scheduled email (`POST /emails/{id}/cancel`).
    pub async fn cancel_email(&self, email_id: &str) -> Result<SendEmailResponse, ResendError> {
        let encoded_id = encode_path_segment(email_id, "email_id")?;
        let (base, key) = self.ready()?;
        let url = format!("{base}/emails/{encoded_id}/cancel");
        let response = HTTP_CLIENT
            .post(&url)
            .token(key)
            .timeout(self.config.timeout())
            .json(serde_json::json!({}))
            .send()
            .await
            .map_err(|err| ResendError::Http(err.to_string()))?;
        parse_json_response(response)
    }

    /// Creates or updates a contact in a Resend audience (`POST /audiences/{audience_id}/contacts`).
    pub async fn upsert_contact(
        &self,
        audience_id: &str,
        request: &UpsertContactRequest,
    ) -> Result<ResendContact, ResendError> {
        let encoded_aud = encode_path_segment(audience_id, "audience_id")?;
        if request.email.trim().is_empty() {
            return Err(ResendError::InvalidRequest(
                "Contact email must not be empty.".into(),
            ));
        }
        let (base, key) = self.ready()?;
        let url = format!("{base}/audiences/{encoded_aud}/contacts");
        let response = HTTP_CLIENT
            .post(&url)
            .token(key)
            .timeout(self.config.timeout())
            .json(request)
            .send()
            .await
            .map_err(|err| ResendError::Http(err.to_string()))?;
        parse_json_response(response)
    }

    /// Removes a contact by email or ID from a Resend audience (`DELETE /audiences/{audience_id}/contacts/{contact}`).
    pub async fn remove_contact(
        &self,
        audience_id: &str,
        contact_email_or_id: &str,
    ) -> Result<(), ResendError> {
        let encoded_aud = encode_path_segment(audience_id, "audience_id")?;
        let encoded_contact = encode_path_segment(contact_email_or_id, "contact")?;
        let (base, key) = self.ready()?;
        let url = format!("{base}/audiences/{encoded_aud}/contacts/{encoded_contact}");
        let response = HTTP_CLIENT
            .delete(&url)
            .token(key)
            .timeout(self.config.timeout())
            .send()
            .await
            .map_err(|err| ResendError::Http(err.to_string()))?;
        let status = response.status().as_u16();
        if status == 204 {
            return Ok(());
        }
        let result: DeleteContactResponse = parse_json_response(response)?;
        if !result.deleted {
            return Err(ResendError::Api {
                status_code: status,
                name: "deletion_not_confirmed".into(),
                message: "Resend did not confirm contact deletion.".into(),
            });
        }
        Ok(())
    }

    fn ready(&self) -> Result<(String, &str), ResendError> {
        let key = self
            .config
            .validated_api_key()
            .map_err(ResendError::InvalidConfig)?;
        let base = self
            .config
            .validated_api_base_url()
            .map_err(ResendError::InvalidConfig)?;
        Ok((base, key))
    }
}

fn validate_optional_idempotency_key(raw: Option<&str>) -> Result<Option<&str>, ResendError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ResendError::InvalidRequest(
            "`idempotency_key` must not be blank when provided.".into(),
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(ResendError::InvalidRequest(
            "`idempotency_key` must not contain control characters.".into(),
        ));
    }
    Ok(Some(trimmed))
}

fn validate_batch_item(req: &SendEmailRequest) -> Result<(), ResendError> {
    validate_email_request(req)?;
    if req.idempotency_key.is_some() {
        return Err(ResendError::InvalidRequest(
            "Per-email idempotency keys are not supported in batches; provide a batch-level idempotency key instead."
                .into(),
        ));
    }
    if !req.attachments.is_empty() {
        return Err(ResendError::InvalidRequest(
            "Attachments are not supported in batch emails.".into(),
        ));
    }
    if req.scheduled_at.is_some() {
        return Err(ResendError::InvalidRequest(
            "Scheduled delivery is not supported in batch emails.".into(),
        ));
    }
    Ok(())
}

fn validate_email_request(req: &SendEmailRequest) -> Result<(), ResendError> {
    if req.from.trim().is_empty() {
        return Err(ResendError::InvalidRequest("`from` must not be empty.".into()));
    }
    if req.to.is_empty() || req.to.iter().any(|t| t.trim().is_empty()) {
        return Err(ResendError::InvalidRequest(
            "At least one non-empty `to` recipient is required.".into(),
        ));
    }
    if req.subject.trim().is_empty() {
        return Err(ResendError::InvalidRequest(
            "`subject` must not be empty.".into(),
        ));
    }
    let has_html = req.html.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_text = req.text.as_deref().is_some_and(|s| !s.trim().is_empty());
    if !has_html && !has_text {
        return Err(ResendError::InvalidRequest(
            "Email must include `html` or `text`.".into(),
        ));
    }
    Ok(())
}

fn encode_path_segment(raw: &str, field: &str) -> Result<String, ResendError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(['/', '\\'])
        || trimmed == "."
        || trimmed == ".."
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(ResendError::InvalidRequest(format!(
            "Invalid `{field}` path segment."
        )));
    }
    let encoded: String = form_urlencoded::byte_serialize(trimmed.as_bytes()).collect();
    Ok(encoded.replace('+', "%20"))
}

fn parse_json_response<T: DeserializeOwned>(response: Response) -> Result<T, ResendError> {
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(api_error_from_response(response));
    }
    let body = response.text();
    serde_json::from_str::<T>(&body).map_err(|_| ResendError::Api {
        status_code: status,
        name: "unexpected_response".into(),
        message: format!(
            "Resend returned HTTP {status} with an unrecognised body: {}",
            truncate_body(&body)
        ),
    })
}

fn api_error_from_response(response: Response) -> ResendError {
    let status = response.status().as_u16();
    let body = response.text();
    if let Ok(parsed) = serde_json::from_str::<ResendApiErrorBody>(&body) {
        return ResendError::Api {
            status_code: status,
            name: parsed.name.unwrap_or_else(|| "api_error".into()),
            message: parsed
                .message
                .unwrap_or_else(|| truncate_body(&body)),
        };
    }
    let fallback = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(ToOwned::to_owned))
        .unwrap_or_else(|| truncate_body(&body));
    ResendError::Api {
        status_code: status,
        name: "api_error".into(),
        message: fallback,
    }
}

fn truncate_body(body: &str) -> String {
    const LIMIT: usize = 240;
    let trimmed = body.trim();
    if trimmed.chars().count() <= LIMIT {
        trimmed.to_owned()
    } else {
        let mut out: String = trimmed.chars().take(LIMIT).collect();
        out.push('…');
        out
    }
}
