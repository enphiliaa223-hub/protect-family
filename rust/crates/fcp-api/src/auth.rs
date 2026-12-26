//! Authentication: register, login, refresh rotation with reuse detection,
//! logout, and `/me`. Contracts mirror `internal/authn/service.go`.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use crate::http::ApiError;
use fcp_core::error::{CODE_EMAIL_ALREADY_EXISTS};
use fcp_core::pairing::{generate_opaque_token, hash_opaque_token};
use serde::Serialize;
use serde_json::json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::{self, AuditEntry};
use crate::http::{
    accepted, created, db_err, is_unique_violation, meta, no_content, ok, parse_body, validation, ApiJson,
    AuthUser, Meta, RequestId,
};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Password hashing (argon2id, v=19, m=65536, t=3, p=4, key=32, salt=16)
// ---------------------------------------------------------------------------

fn argon2() -> Argon2<'static> {
    let params = Params::new(64 * 1024, 3, 4, Some(32)).expect("valid argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes a password into the PHC string. Enforces 10..=128 bytes like Go.
pub fn hash_password(password: &str) -> Result<String, String> {
    if password.len() < 10 {
        return Err("password harus minimal 10 karakter".to_string());
    }
    if password.len() > 128 {
        return Err("password terlalu panjang".to_string());
    }
    let salt_bytes = fcp_core::crypto::new_salt16().map_err(|e| e.to_string())?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| e.to_string())?;
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// Verifies a password against a stored PHC string.
pub fn verify_password(encoded: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded) else {
        return false;
    };
    if parsed.algorithm.as_str() != "argon2id" {
        return false;
    }
    argon2().verify_password(password.as_bytes(), &parsed).is_ok()
}

/// Validates + normalizes an email (trim + lowercase). Simple equivalent of the
/// Go regexp `^[^@\s]+@[^@\s]+\.[^@\s]+$` plus max length 320.
pub fn validate_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_lowercase();
    if email.is_empty() || email.len() > 320 || email.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let mut parts = email.split('@');
    let local = parts.next()?;
    let domain = parts.next()?;
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return None;
    }
    let mut labels = domain.split('.');
    let first = labels.next()?;
    if first.is_empty() || !labels.clone().all(|l| !l.is_empty()) || labels.clone().count() == 0 {
        return None;
    }
    Some(email)
}

fn truthy_status(status: &str) -> bool {
    status == "ACTIVE"
}

// ---------------------------------------------------------------------------
// Token issuance
// ---------------------------------------------------------------------------

async fn create_tokens_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    access_ttl_secs: f64,
    refresh_ttl_secs: f64,
    m: &Meta,
) -> Result<(String, String), ApiError> {
    let (acc_raw, acc_hash) = generate_opaque_token().map_err(|_| crate::http::internal())?;
    let (ref_raw, ref_hash) = generate_opaque_token().map_err(|_| crate::http::internal())?;
    let session_id: Uuid = sqlx::query_scalar(
        "INSERT INTO auth_sessions (user_id, access_hash, access_expires_at, ip, user_agent)
         VALUES ($1, $2, now() + make_interval(secs => $3), $4, $5)
         RETURNING session_id",
    )
    .bind(user_id)
    .bind(&acc_hash)
    .bind(access_ttl_secs)
    .bind(&m.ip)
    .bind(&m.user_agent)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;

    sqlx::query(
        "INSERT INTO refresh_tokens (user_id, session_id, chain_id, token_hash, expires_at)
         VALUES ($1, $2, gen_random_uuid(), $3, now() + make_interval(secs => $4))",
    )
    .bind(user_id)
    .bind(session_id)
    .bind(&ref_hash)
    .bind(refresh_ttl_secs)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok((acc_raw, ref_raw))
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct UserDto {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub locale: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct FamilySummaryDto {
    pub family_id: Uuid,
    pub name: String,
    pub owner_user_id: Uuid,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct AuthResultDto {
    pub access_token: String,
    pub refresh_token: String,
    pub user: UserDto,
}

fn row_to_user(row: &sqlx::postgres::PgRow) -> Result<UserDto, ApiError> {
    let created: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
    Ok(UserDto {
        user_id: row.try_get("user_id").map_err(db_err)?,
        email: row.try_get("email").map_err(db_err)?,
        display_name: row.try_get("display_name").map_err(db_err)?,
        locale: row.try_get("locale").map_err(db_err)?,
        status: row.try_get("status").map_err(db_err)?,
        created_at: audit::format_ts(created),
    })
}

pub async fn fetch_user(pool: &PgPool, user_id: Uuid) -> Result<UserDto, ApiError> {
    let row = sqlx::query(
        "SELECT user_id, email, display_name, locale, status, created_at
         FROM users WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?
    .ok_or_else(crate::http::internal)?;
    row_to_user(&row)
}

pub async fn list_families_for_user(pool: &PgPool, user_id: Uuid) -> Result<Vec<FamilySummaryDto>, ApiError> {
    let rows = sqlx::query(
        "SELECT f.family_id, f.name, f.owner_user_id, f.status, f.created_at, f.updated_at, fm.role_key
         FROM families f
         JOIN family_members fm ON fm.family_id = f.family_id AND fm.user_id = $1 AND fm.status = 'ACTIVE'
         ORDER BY f.created_at ASC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let created: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
        let updated: OffsetDateTime = row.try_get("updated_at").map_err(db_err)?;
        out.push(FamilySummaryDto {
            family_id: row.try_get("family_id").map_err(db_err)?,
            name: row.try_get("name").map_err(db_err)?,
            owner_user_id: row.try_get("owner_user_id").map_err(db_err)?,
            status: row.try_get("status").map_err(db_err)?,
            created_at: audit::format_ts(created),
            updated_at: audit::format_ts(updated),
            role: row.try_get("role_key").map_err(db_err)?,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterReq {
    email: String,
    password: String,
    display_name: String,
    #[serde(default)]
    locale: String,
}

pub async fn register(
    State(st): State<AppState>,
    parts: axum::http::request::Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: RegisterReq = parse_body(&body, 16 << 10)?;
    let email = validate_email(&req.email).ok_or_else(|| validation("Email tidak valid"))?;
    if req.password.chars().count() < 10 {
        return Err(validation("Password minimal 10 karakter"));
    }
    let display_name = req.display_name.trim().to_string();
    if display_name.is_empty() || display_name.chars().count() > 120 {
        return Err(validation("Nama tampilan wajib diisi (maks 120 karakter)"));
    }
    let locale = if req.locale.is_empty() { "id".to_string() } else { req.locale.clone() };

    let password = req.password.clone();
    let hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| crate::http::internal())?
        .map_err(|_| crate::http::internal())?;

    let m = meta(&parts, &st);
    crate::http::enforce_rate(&st, &m, "auth", st.cfg.auth_limit, st.cfg.auth_window)?;
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let inserted = sqlx::query(
        "INSERT INTO users (email, display_name, password_hash, locale)
         VALUES ($1, $2, $3, $4) RETURNING user_id, created_at",
    )
    .bind(&email)
    .bind(&display_name)
    .bind(&hash)
    .bind(&locale)
    .fetch_one(&mut *tx)
    .await;
    let row = match inserted {
        Ok(r) => r,
        Err(e) if is_unique_violation(&e) => {
            return Err(ApiError::conflict(CODE_EMAIL_ALREADY_EXISTS, "Email sudah terdaftar"));
        }
        Err(e) => return Err(db_err(e)),
    };
    let user_id: Uuid = row.try_get("user_id").map_err(db_err)?;
    let created_at: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
    let (access_token, refresh_token) = create_tokens_tx(
        &mut tx,
        user_id,
        st.cfg.access_token_ttl.as_secs_f64(),
        st.cfg.refresh_token_ttl.as_secs_f64(),
        &m,
    )
    .await?;
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            None,
            "SYSTEM",
            &user_id.to_string(),
            "auth.register",
            "activity",
            "user",
            &user_id.to_string(),
            "SUCCESS",
            &m,
        ),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    let user = UserDto {
        user_id,
        email,
        display_name,
        locale,
        status: "ACTIVE".to_string(),
        created_at: audit::format_ts(created_at),
    };
    Ok(created(json!({
        "user": user,
        "access_token": access_token,
        "refresh_token": refresh_token,
    })))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginReq {
    email: String,
    password: String,
}

async fn audit_login_denied(pool: &PgPool, email: &str, m: &Meta, action: &str) {
    let actor = format!("unknown:{email}");
    audit::write_best_effort(
        pool,
        AuditEntry::new(None, "SYSTEM", &actor, action, "security", "user", email, "DENIED", m),
    )
    .await;
}

pub async fn login(
    State(st): State<AppState>,
    parts: axum::http::request::Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: LoginReq = parse_body(&body, 16 << 10)?;
    let m = meta(&parts, &st);
    crate::http::enforce_rate(&st, &m, "auth", st.cfg.auth_limit, st.cfg.auth_window)?;
    let Some(email) = validate_email(&req.email) else {
        return Err(ApiError::unauthorized(
            fcp_core::error::CODE_INVALID_CREDENTIALS,
            "Email atau kata sandi salah",
        ));
    };
    let row = sqlx::query(
        "SELECT user_id, email, display_name, locale, status, password_hash, created_at
         FROM users WHERE email = $1",
    )
    .bind(&email)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        audit_login_denied(&st.pool, &email, &m, "auth.login").await;
        return Err(ApiError::unauthorized(
            fcp_core::error::CODE_INVALID_CREDENTIALS,
            "Email atau kata sandi salah",
        ));
    };
    let status: String = row.try_get("status").map_err(db_err)?;
    if !truthy_status(&status) {
        audit_login_denied(&st.pool, &email, &m, "auth.login").await;
        return Err(ApiError::unauthorized(fcp_core::error::CODE_TOKEN_REVOKED, "Akun tidak aktif"));
    }
    let hash: String = row.try_get("password_hash").map_err(db_err)?;
    let password = req.password.clone();
    let ok = tokio::task::spawn_blocking(move || verify_password(&hash, &password))
        .await
        .map_err(|_| crate::http::internal())?;
    if !ok {
        audit_login_denied(&st.pool, &email, &m, "auth.login").await;
        return Err(ApiError::unauthorized(
            fcp_core::error::CODE_INVALID_CREDENTIALS,
            "Email atau kata sandi salah",
        ));
    }
    let user_id: Uuid = row.try_get("user_id").map_err(db_err)?;

    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let (access_token, refresh_token) = create_tokens_tx(
        &mut tx,
        user_id,
        st.cfg.access_token_ttl.as_secs_f64(),
        st.cfg.refresh_token_ttl.as_secs_f64(),
        &m,
    )
    .await?;
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            None,
            "USER",
            &user_id.to_string(),
            "auth.login",
            "activity",
            "user",
            &user_id.to_string(),
            "SUCCESS",
            &m,
        ),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    let user = row_to_user(&row)?;
    Ok(ok_json(AuthResultDto { access_token, refresh_token, user }))
}

fn ok_json<T: Serialize>(v: T) -> Response {
    ApiJson(axum::http::StatusCode::OK, v).into_response()
}

use axum::response::IntoResponse;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshReq {
    refresh_token: String,
}

pub async fn refresh(
    State(st): State<AppState>,
    parts: axum::http::request::Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: RefreshReq = parse_body(&body, 16 << 10)?;
    let m = meta(&parts, &st);
    crate::http::enforce_rate(&st, &m, "auth", st.cfg.auth_limit, st.cfg.auth_window)?;
    let hash = hash_opaque_token(&req.refresh_token);
    let row = sqlx::query(
        "SELECT token_id, chain_id, session_id, user_id, expires_at, replaced_at, revoked_at
         FROM refresh_tokens WHERE token_hash = $1",
    )
    .bind(&hash)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        return Err(ApiError::unauthorized(fcp_core::error::CODE_UNAUTHORIZED, "Token tidak valid"));
    };
    let token_id: Uuid = row.try_get("token_id").map_err(db_err)?;
    let chain_id: Uuid = row.try_get("chain_id").map_err(db_err)?;
    let session_id: Option<Uuid> = row.try_get("session_id").map_err(db_err)?;
    let user_id: Uuid = row.try_get("user_id").map_err(db_err)?;
    let expires_at: OffsetDateTime = row.try_get("expires_at").map_err(db_err)?;
    let replaced_at: Option<OffsetDateTime> = row.try_get("replaced_at").map_err(db_err)?;
    let revoked_at: Option<OffsetDateTime> = row.try_get("revoked_at").map_err(db_err)?;

    if revoked_at.is_some() {
        return Err(ApiError::unauthorized(fcp_core::error::CODE_TOKEN_REVOKED, "Token tidak lagi valid"));
    }
    if replaced_at.is_some() {
        // Reuse detection: revoke the whole chain, then deny. Atomic so a
        // revoked chain is always accompanied by an audit record.
        let mut tx = st.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = now() WHERE chain_id = $1 AND revoked_at IS NULL",
        )
        .bind(chain_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        audit::write_in_tx(
            &mut tx,
            AuditEntry::new(
                None,
                "USER",
                &user_id.to_string(),
                "auth.refresh.reuse",
                "security",
                "session",
                &session_id.map(|u| u.to_string()).unwrap_or_default(),
                "DENIED",
                &m,
            ),
        )
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        return Err(ApiError::unauthorized(
            fcp_core::error::CODE_REFRESH_REUSED,
            "Token sudah digunakan. Sesi Anda dicabut karena kemungkinan pencurian token.",
        ));
    }
    if OffsetDateTime::now_utc() > expires_at {
        return Err(ApiError::unauthorized(fcp_core::error::CODE_TOKEN_EXPIRED, "Sesi kedaluwarsa"));
    }
    let Some(session_id) = session_id else {
        return Err(ApiError::unauthorized(fcp_core::error::CODE_TOKEN_REVOKED, "Sesi tidak lagi valid"));
    };

    let (new_raw, new_hash) = generate_opaque_token().map_err(|_| crate::http::internal())?;
    let (acc_raw, acc_hash) = generate_opaque_token().map_err(|_| crate::http::internal())?;

    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let updated = sqlx::query(
        "UPDATE auth_sessions
         SET access_hash = $1, access_expires_at = now() + make_interval(secs => $2), ip = $3, user_agent = $4
         WHERE session_id = $5 AND revoked_at IS NULL
         RETURNING session_id",
    )
    .bind(&acc_hash)
    .bind(st.cfg.access_token_ttl.as_secs_f64())
    .bind(&m.ip)
    .bind(&m.user_agent)
    .bind(session_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    if updated.is_none() {
        return Err(ApiError::unauthorized(fcp_core::error::CODE_TOKEN_REVOKED, "Sesi tidak lagi valid"));
    }
    sqlx::query("UPDATE refresh_tokens SET replaced_at = now() WHERE token_id = $1")
        .bind(token_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO refresh_tokens (user_id, session_id, chain_id, parent_token_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
    )
    .bind(user_id)
    .bind(session_id)
    .bind(chain_id)
    .bind(token_id)
    .bind(&new_hash)
    .bind(st.cfg.refresh_token_ttl.as_secs_f64())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            None,
            "USER",
            &user_id.to_string(),
            "auth.refresh",
            "activity",
            "session",
            &session_id.to_string(),
            "SUCCESS",
            &m,
        ),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    let user = fetch_user(&st.pool, user_id).await?;
    Ok(ok_json(AuthResultDto { access_token: acc_raw, refresh_token: new_raw, user }))
}

pub async fn logout(
    State(st): State<AppState>,
    user: AuthUser,
    parts: axum::http::request::Parts,
) -> Result<Response, ApiError> {
    let m = meta(&parts, &st);
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "UPDATE auth_sessions SET revoked_at = now()
         WHERE session_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(user.session_id)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = now()
         WHERE session_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(user.session_id)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            None,
            "USER",
            &user.user_id.to_string(),
            "auth.logout",
            "activity",
            "session",
            &user.session_id.to_string(),
            "SUCCESS",
            &m,
        ),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(no_content())
}

pub async fn me(State(st): State<AppState>, user: AuthUser) -> Result<Response, ApiError> {
    let u = fetch_user(&st.pool, user.user_id).await?;
    let families = list_families_for_user(&st.pool, user.user_id).await?;
    Ok(ok(json!({ "user": u, "families": families })))
}

// Silence unused import warnings for helpers used across handler modules.
#[allow(dead_code)]
fn _unused(_: Request<()>, _: RequestId, _: &dyn Fn() -> Response) {
    let _ = accepted(());
    let _ = ok(());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_validation_matches_go_regex_semantics() {
        assert_eq!(validate_email("  User@Example.COM "), Some("user@example.com".into()));
        assert_eq!(validate_email("a@b.co"), Some("a@b.co".into()));
        assert!(validate_email("no-at-sign").is_none());
        assert!(validate_email("a@b").is_none(), "domain must contain a dot");
        assert!(validate_email("a b@c.de").is_none());
        assert!(validate_email("a@b..de").is_none());
        assert!(validate_email("@b.de").is_none());
        assert!(validate_email("a@.de").is_none());
        assert!(validate_email(&format!("{}@x.de", "a".repeat(320))).is_none());
    }

    #[test]
    fn argon2id_phc_format_and_verification() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"), "got {hash}");
        assert_eq!(hash.split('$').count(), 6);
        assert!(verify_password(&hash, "correct horse battery"));
        assert!(!verify_password(&hash, "wrong password!!"));
        assert!(hash_password("short").is_err());
        assert!(!verify_password("not-a-hash", "whatever"));
    }

    #[test]
    fn random_salts_make_hashes_differ() {
        let a = hash_password("same password 123").unwrap();
        let b = hash_password("same password 123").unwrap();
        assert_ne!(a, b);
        assert!(verify_password(&a, "same password 123"));
        assert!(verify_password(&b, "same password 123"));
    }
}
