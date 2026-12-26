//! Domain errors with stable API codes (contract preserved from the Go backend,
//! see `internal/domain/errors.go`).

use serde::Serialize;

pub const CODE_VALIDATION_ERROR: &str = "VALIDATION_ERROR";
pub const CODE_UNAUTHORIZED: &str = "AUTH_INVALID_TOKEN";
pub const CODE_INVALID_CREDENTIALS: &str = "AUTH_INVALID_CREDENTIALS";
pub const CODE_TOKEN_EXPIRED: &str = "AUTH_TOKEN_EXPIRED";
pub const CODE_TOKEN_REVOKED: &str = "AUTH_TOKEN_REVOKED";
pub const CODE_REFRESH_REUSED: &str = "AUTH_REFRESH_REUSED";
pub const CODE_FORBIDDEN: &str = "FORBIDDEN";
pub const CODE_FORBIDDEN_SCOPE: &str = "FORBIDDEN_SCOPE";
pub const CODE_NOT_FOUND: &str = "NOT_FOUND";
pub const CODE_CONFLICT: &str = "CONFLICT";
pub const CODE_EMAIL_ALREADY_EXISTS: &str = "EMAIL_ALREADY_REGISTERED";
pub const CODE_INVITATION_INVALID: &str = "INVITATION_INVALID";
pub const CODE_INVITATION_EXPIRED: &str = "INVITATION_EXPIRED";
pub const CODE_INVITATION_USED: &str = "INVITATION_USED";
pub const CODE_CONFIRMATION_INVALID: &str = "CONFIRMATION_INVALID";
pub const CODE_CONFIRMATION_EXPIRED: &str = "CONFIRMATION_EXPIRED";
pub const CODE_CONFIRMATION_COMPLETED: &str = "CONFIRMATION_COMPLETED";
pub const CODE_RATE_LIMITED: &str = "RATE_LIMITED";
pub const CODE_INTERNAL: &str = "INTERNAL";
pub const CODE_PAIRING_INVALID: &str = "PAIRING_INVALID";
pub const CODE_PAIRING_NOT_FOUND: &str = "PAIRING_NOT_FOUND";
pub const CODE_PAIRING_EXPIRED: &str = "PAIRING_EXPIRED";
pub const CODE_PAIRING_ALREADY_USED: &str = "PAIRING_ALREADY_USED";
pub const CODE_PAIRING_REVOKED: &str = "PAIRING_REVOKED";
pub const CODE_DEVICE_ALREADY_ENROLLED: &str = "DEVICE_ALREADY_ENROLLED";
pub const CODE_DEVICE_INVALID_STATE: &str = "DEVICE_INVALID_STATE";
pub const CODE_CREDENTIAL_INVALID_STATE: &str = "CREDENTIAL_INVALID_STATE";
pub const CODE_CREDENTIAL_EXPIRED: &str = "CREDENTIAL_EXPIRED";
pub const CODE_CREDENTIAL_NOT_YET_VALID: &str = "CREDENTIAL_NOT_YET_VALID";
pub const CODE_CREDENTIAL_SIGNATURE_INVALID: &str = "CREDENTIAL_SIGNATURE_INVALID";

/// Application error carried through services and handlers.
#[derive(Debug, Clone)]
pub struct AppError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

impl AppError {
    pub fn new(code: &'static str, status: u16, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into(), details: None }
    }
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(CODE_VALIDATION_ERROR, 400, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(CODE_NOT_FOUND, 404, message)
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(CODE_FORBIDDEN, 403, message)
    }
    pub fn forbidden_scope(message: impl Into<String>) -> Self {
        Self::new(CODE_FORBIDDEN_SCOPE, 403, message)
    }
    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, 401, message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(CODE_INTERNAL, 500, message)
    }
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, 409, message)
    }
    pub fn pairing_invalid(message: impl Into<String>) -> Self {
        Self::new(CODE_PAIRING_INVALID, 400, message)
    }
    pub fn pairing_not_found(message: impl Into<String>) -> Self {
        Self::new(CODE_PAIRING_NOT_FOUND, 404, message)
    }
    pub fn pairing_expired(message: impl Into<String>) -> Self {
        Self::new(CODE_PAIRING_EXPIRED, 409, message)
    }
    pub fn pairing_already_used(message: impl Into<String>) -> Self {
        Self::new(CODE_PAIRING_ALREADY_USED, 409, message)
    }
    pub fn pairing_revoked(message: impl Into<String>) -> Self {
        Self::new(CODE_PAIRING_REVOKED, 409, message)
    }
    pub fn device_already_enrolled(message: impl Into<String>) -> Self {
        Self::new(CODE_DEVICE_ALREADY_ENROLLED, 409, message)
    }
    pub fn device_invalid_state(message: impl Into<String>) -> Self {
        Self::new(CODE_DEVICE_INVALID_STATE, 409, message)
    }
    pub fn credential_invalid_state(message: impl Into<String>) -> Self {
        Self::new(CODE_CREDENTIAL_INVALID_STATE, 409, message)
    }
    pub fn credential_expired(message: impl Into<String>) -> Self {
        Self::new(CODE_CREDENTIAL_EXPIRED, 401, message)
    }
    pub fn credential_not_yet_valid(message: impl Into<String>) -> Self {
        Self::new(CODE_CREDENTIAL_NOT_YET_VALID, 401, message)
    }
    pub fn credential_signature_invalid(message: impl Into<String>) -> Self {
        Self::new(CODE_CREDENTIAL_SIGNATURE_INVALID, 401, message)
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for AppError {}

/// RFC 9457-style problem body. Field order matches the Go `problem` struct.
#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub type_: &'static str,
    pub status: u16,
    pub title: &'static str,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

pub fn title_default(status: u16) -> &'static str {
    match status {
        400 => "Permintaan tidak valid",
        401 => "Tidak diautentikasi",
        403 => "Ditolak",
        404 => "Tidak ditemukan",
        409 => "Bentrok",
        429 => "Terlalu banyak permintaan",
        _ => "Kesalahan",
    }
}

impl AppError {
    pub fn problem(&self, request_id: Option<String>) -> Problem {
        Problem {
            type_: "about:blank",
            status: self.status,
            title: title_default(self.status),
            code: self.code.to_string(),
            details: self.details.clone(),
            request_id,
        }
    }
}

pub type AppResult<T> = Result<T, AppError>;
