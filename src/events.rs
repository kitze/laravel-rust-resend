use laravel::event::Event;
use serde_json::Value;

/// Catch-all event dispatched for every verified Resend webhook delivery.
#[derive(Debug, Clone, Event)]
pub struct ResendWebhookReceived {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub event_type: String,
    pub data: Value,
}

/// Dispatched for `email.sent`.
#[derive(Debug, Clone, Event)]
pub struct ResendEmailSent {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub email_id: String,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub subject: Option<String>,
    pub raw: Value,
}

/// Dispatched for `email.delivered`.
#[derive(Debug, Clone, Event)]
pub struct ResendEmailDelivered {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub email_id: String,
    pub from: Option<String>,
    pub to: Vec<String>,
    pub subject: Option<String>,
    pub raw: Value,
}

/// Dispatched for `email.delivery_delayed`.
#[derive(Debug, Clone, Event)]
pub struct ResendEmailDeliveryDelayed {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub email_id: String,
    pub to: Vec<String>,
    pub raw: Value,
}

/// Dispatched for `email.bounced` (ideal for maintaining automatic suppression lists).
#[derive(Debug, Clone, Event)]
pub struct ResendEmailBounced {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub email_id: String,
    pub to: Vec<String>,
    pub bounce_type: Option<String>,
    pub bounce_sub_type: Option<String>,
    pub bounce_message: Option<String>,
    pub raw: Value,
}

/// Dispatched for `email.complained` (spam complaint — suppress recipient immediately).
#[derive(Debug, Clone, Event)]
pub struct ResendEmailComplained {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub email_id: String,
    pub to: Vec<String>,
    pub raw: Value,
}

/// Dispatched for `email.opened`.
#[derive(Debug, Clone, Event)]
pub struct ResendEmailOpened {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub email_id: String,
    pub to: Vec<String>,
    pub raw: Value,
}

/// Dispatched for `email.clicked`.
#[derive(Debug, Clone, Event)]
pub struct ResendEmailClicked {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub email_id: String,
    pub to: Vec<String>,
    pub click_link: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub raw: Value,
}
