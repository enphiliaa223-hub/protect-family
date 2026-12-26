//! HTTP plumbing shared by all handlers: problem+json, strict JSON body
//! parsing, request IDs and the bearer-token extractor.

use axum::extract::FromRequestParts;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use fcp_core::error::{title_default, AppError, Problem};
use fcp_core::pairing::hash_opaque_token;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::state::AppState;

/// Correlation id attached to every request (`X-Request-Id`).
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// JSON response with the same content type as the Go backend.
pub struct ApiJson<T>(pub StatusCode, pub T);

impl<T: Serialize> IntoResponse for ApiJson<T> {
    fn into_response(self) -> Response {
        let body = serde_json::to_vec(&self.1).unwrap_or_else(|_| b"null".to_vec());
        let mut resp = (self.0, body).into_response();
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        resp
    }
}

pub fn ok<T: Serialize>(v: T) -> Response {
    ApiJson(StatusCode::OK, v).into_response()
}
pub fn created<T: Serialize>(v: T) -> Response {
    ApiJson(StatusCode::CREATED, v).into_response()
}
pub fn accepted<T: Serialize>(v: T) -> Response {
    ApiJson(StatusCode::ACCEPTED, v).into_response()
}
pub fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

/// Handler-level error wrapper so we can implement `IntoResponse` locally
/// (orphan rules forbid implementing axum's trait for `fcp_core::AppError`).
#[derive(Debug)]
pub struct ApiError(pub AppError);

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        ApiError(e)
    }
}

impl From<ApiError> for AppError {
    fn from(e: ApiError) -> Self {
        e.0
    }
}

impl ApiError {
    pub fn new(code: &'static str, status: u16, message: impl Into<String>) -> Self {
        ApiError(AppError::new(code, status, message))
    }
    pub fn validation(message: impl Into<String>) -> Self { ApiError(AppError::validation(message)) }
    pub fn not_found(message: impl Into<String>) -> Self { ApiError(AppError::not_found(message)) }
    pub fn forbidden(message: impl Into<String>) -> Self { ApiError(AppError::forbidden(message)) }
    pub fn forbidden_scope(message: impl Into<String>) -> Self { ApiError(AppError::forbidden_scope(message)) }
    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self { ApiError(AppError::unauthorized(code, message)) }
    pub fn internal(message: impl Into<String>) -> Self { ApiError(AppError::internal(message)) }
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self { ApiError(AppError::conflict(code, message)) }
    pub fn pairing_invalid(message: impl Into<String>) -> Self { ApiError(AppError::pairing_invalid(message)) }
    pub fn pairing_not_found(message: impl Into<String>) -> Self { ApiError(AppError::pairing_not_found(message)) }
    pub fn pairing_expired(message: impl Into<String>) -> Self { ApiError(AppError::pairing_expired(message)) }
    pub fn pairing_already_used(message: impl Into<String>) -> Self { ApiError(AppError::pairing_already_used(message)) }
    pub fn pairing_revoked(message: impl Into<String>) -> Self { ApiError(AppError::pairing_revoked(message)) }
    pub fn device_already_enrolled(message: impl Into<String>) -> Self { ApiError(AppError::device_already_enrolled(message)) }
    pub fn device_invalid_state(message: impl Into<String>) -> Self { ApiError(AppError::device_invalid_state(message)) }
    pub fn credential_invalid_state(message: impl Into<String>) -> Self { ApiError(AppError::credential_invalid_state(message)) }
    pub fn credential_signature_invalid(message: impl Into<String>) -> Self { ApiError(AppError::credential_signature_invalid(message)) }
    pub fn credential_expired(message: impl Into<String>) -> Self { ApiError(AppError::credential_expired(message)) }
    pub fn credential_not_yet_valid(message: impl Into<String>) -> Self { ApiError(AppError::credential_not_yet_valid(message)) }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let err = self.0;
        let problem = Problem {
            type_: "about:blank",
            status: err.status,
            title: title_default(err.status),
            code: err.code.to_string(),
            details: err.details.clone(),
            request_id: None,
        };
        let body = serde_json::to_vec(&problem).unwrap_or_else(|_| b"{}".to_vec());
        let mut resp = (
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            body,
        )
            .into_response();
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json; charset=utf-8"),
        );
        resp.headers_mut()
            .insert("X-Content-Type-Options", HeaderValue::from_static("nosniff"));
        resp
    }
}

pub fn validation(message: &str) -> ApiError {
    ApiError::validation(message)
}
pub fn internal() -> ApiError {
    ApiError::internal("Terjadi kesalahan pada sistem")
}

/// Maps unexpected SQLx errors to a generic 500 (never leaks driver details).
pub fn db_err<E: std::fmt::Display>(e: E) -> ApiError {
    tracing::error!(error = %e, "database error");
    internal()
}

/// True when a SQLx error is a PostgreSQL unique violation (23505).
pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505"))
}

/// True when a SQLx error is a PostgreSQL serialization/deadlock error.
pub fn is_retryable_tx(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if matches!(db.code().as_deref(), Some("40001") | Some("40P01")))
}

/// Strict single-JSON-document parser with a byte cap, matching the Go
/// `decodeBody` contract (unknown fields rejected via `deny_unknown_fields`).
pub fn parse_body<T: DeserializeOwned>(body: &[u8], max: usize) -> Result<T, ApiError> {
    if body.len() > max {
        return Err(validation("Ukuran permintaan terlalu besar"));
    }
    if body.is_empty() {
        return Err(validation("Format permintaan tidak valid"));
    }
    match serde_json::from_slice::<T>(body) {
        Ok(v) => Ok(v),
        Err(e) => {
            if e.to_string().contains("trailing characters") {
                Err(validation("Terdapat data tambahan dalam permintaan"))
            } else {
                Err(validation("Format permintaan tidak valid"))
            }
        }
    }
}

/// Per-bucket fixed-window limiter applied inside handlers (auth endpoints,
/// pairing redeem/create), mirroring the Go route-level middleware ordering.
pub fn enforce_rate(
    st: &AppState,
    m: &Meta,
    bucket: &str,
    limit: u32,
    window: std::time::Duration,
) -> Result<(), ApiError> {
    if !st.cfg.rate_limit_enabled {
        return Ok(());
    }
    match st.limiter.check(bucket, &m.ip, limit, window) {
        Ok(()) => Ok(()),
        Err(_) => Err(ApiError::new(
            fcp_core::error::CODE_RATE_LIMITED,
            429,
            "Terlalu banyak permintaan",
        )),
    }
}

/// Request context captured for audit rows.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    pub ip: String,
    pub user_agent: String,
    pub request_id: String,
}

/// Axum extraction helper that captures IP + user agent + request id.
pub fn meta(parts: &Parts, state: &AppState) -> Meta {
    let ip = state.client_ip(parts);
    let user_agent = parts
        .headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let request_id = parts
        .extensions
        .get::<RequestId>()
        .map(|r| r.0.clone())
        .unwrap_or_default();
    Meta { ip, user_agent, request_id }
}

/// Validated bearer session.
#[derive(Debug, Clone, Copy)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub session_id: Uuid,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let token = match header.strip_prefix("Bearer ") {
            Some(t) if !t.is_empty() => t,
            _ => return Err(ApiError::unauthorized(fcp_core::error::CODE_UNAUTHORIZED, "Sesi tidak valid")),
        };
        let hash = hash_opaque_token(token);
        let row = sqlx::query(
            "SELECT s.session_id, s.user_id, s.access_expires_at, s.revoked_at, u.status
             FROM auth_sessions s JOIN users u ON u.user_id = s.user_id
             WHERE s.access_hash = $1",
        )
        .bind(&hash)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?;
        let Some(row) = row else {
            return Err(ApiError::unauthorized(fcp_core::error::CODE_UNAUTHORIZED, "Sesi tidak valid"));
        };
        let revoked: Option<OffsetDateTime> = row.try_get("revoked_at").map_err(db_err)?;
        if revoked.is_some() {
            return Err(ApiError::unauthorized(fcp_core::error::CODE_TOKEN_REVOKED, "Sesi tidak lagi valid"));
        }
        let expires: OffsetDateTime = row.try_get("access_expires_at").map_err(db_err)?;
        if OffsetDateTime::now_utc() > expires {
            return Err(ApiError::unauthorized(fcp_core::error::CODE_TOKEN_EXPIRED, "Sesi kedaluwarsa"));
        }
        let status: String = row.try_get("status").map_err(db_err)?;
        if status != "ACTIVE" {
            return Err(ApiError::unauthorized(fcp_core::error::CODE_TOKEN_REVOKED, "Akun tidak aktif"));
        }
        Ok(AuthUser {
            user_id: row.try_get("user_id").map_err(db_err)?,
            session_id: row.try_get("session_id").map_err(db_err)?,
        })
    }
}
