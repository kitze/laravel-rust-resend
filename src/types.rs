use std::collections::BTreeMap;

use laravel::errors::Status;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_BATCH_EMAILS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResendTag {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResendAttachment {
    pub filename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// Request payload for `POST /emails` and items in `POST /emails/batch`.
#[derive(Debug, Clone, Serialize)]
pub struct SendEmailRequest {
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cc: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bcc: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reply_to: Vec<String>,
    /// ISO 8601 timestamp or natural schedule accepted by Resend (e.g. `"2026-12-05T09:00:00Z"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheduled_at: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<ResendTag>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<ResendAttachment>,
    /// Sent as `Idempotency-Key` HTTP header (never serialized in JSON body).
    #[serde(skip)]
    pub idempotency_key: Option<String>,
}

impl SendEmailRequest {
    pub fn new(
        from: impl Into<String>,
        to: impl Into<String>,
        subject: impl Into<String>,
    ) -> Self {
        Self {
            from: from.into(),
            to: vec![to.into()],
            subject: subject.into(),
            html: None,
            text: None,
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            scheduled_at: None,
            headers: BTreeMap::new(),
            tags: Vec::new(),
            attachments: Vec::new(),
            idempotency_key: None,
        }
    }

    #[must_use]
    pub fn html(mut self, html: impl Into<String>) -> Self {
        self.html = Some(html.into());
        self
    }

    #[must_use]
    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.text = Some(text.into());
        self
    }

    #[must_use]
    pub fn scheduled_at(mut self, scheduled_at: impl Into<String>) -> Self {
        self.scheduled_at = Some(scheduled_at.into());
        self
    }

    #[must_use]
    pub fn tag(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.tags.push(ResendTag {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    #[must_use]
    pub fn idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SendEmailResponse {
    pub id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BatchSendResponse {
    #[serde(default)]
    pub data: Vec<SendEmailResponse>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EmailDetail {
    pub id: String,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub last_event: Option<String>,
    #[serde(default)]
    pub scheduled_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpsertContactRequest {
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsubscribed: Option<bool>,
}

impl UpsertContactRequest {
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            first_name: None,
            last_name: None,
            unsubscribed: None,
        }
    }

    #[must_use]
    pub fn first_name(mut self, name: impl Into<String>) -> Self {
        self.first_name = Some(name.into());
        self
    }

    #[must_use]
    pub fn last_name(mut self, name: impl Into<String>) -> Self {
        self.last_name = Some(name.into());
        self
    }

    #[must_use]
    pub fn unsubscribed(mut self, unsubscribed: bool) -> Self {
        self.unsubscribed = Some(unsubscribed);
        self
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResendContact {
    pub id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub unsubscribed: Option<bool>,
    #[serde(default)]
    pub object: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResendAudience {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResendDomain {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub extra: Value,
}

#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum ResendError {
    #[error("Invalid Resend configuration: {0}")]
    #[status(500)]
    InvalidConfig(String),

    #[error("Invalid Resend request: {0}")]
    #[status(422)]
    InvalidRequest(String),

    #[error("Resend API error ({status_code}, {name}): {message}")]
    #[status(502)]
    Api {
        status_code: u16,
        name: String,
        message: String,
    },

    #[error("Resend HTTP request failed: {0}")]
    #[status(502)]
    Http(String),
}
