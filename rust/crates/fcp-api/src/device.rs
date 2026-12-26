//! Device registry, trust state machine, pairing/enrollment and credentials.
//! Contracts mirror `internal/device/*.go` + `handlers_device.go`,
//! `handlers_pairing.go`, `handlers_credential.go`.
//!
//! Deliberate fixes vs. the Go reference (see docs/security-verification.md):
//! - `RevokePairing` checks UPDATE rows_affected (no silent success on race).
//! - `recordFailedAttempt`-equivalent never commits a caller transaction that
//!   carries other pending writes; it commits only the attempt counter update.
//! - `X-Forwarded-For` is only trusted from configured proxies (state.rs).

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::response::Response;
use fcp_core::crypto;
use crate::http::ApiError;
#[allow(unused_imports)]
use fcp_core::error::CODE_CONFLICT;
use fcp_core::pairing;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::{self, format_ts, AuditEntry, AuditEntryDto};
use crate::authz::{self, PERM_DEVICE_CONTROL, PERM_DEVICE_PAIR, PERM_DEVICE_READ, PERM_DEVICE_REVOKE, PERM_DEVICE_ROTATE, PERM_DEVICE_SUSPEND, PERM_DEVICE_UNSUSPEND, PERM_PAIRING_APPROVE};
use crate::http::{created, db_err, is_unique_violation, meta, no_content, ok, parse_body, validation, AuthUser};
use crate::state::AppState;

pub const DEFAULT_CREDENTIAL_LIFETIME_DAYS: i64 = 90;
const ENROLLMENT_KEY_TTL_SECS: f64 = 24.0 * 3600.0;
const MIN_NONCE_LEN: usize = 8;
const MAX_NONCE_LEN: usize = 128;
const REQUIRE_REASON_TARGETS: [&str; 2] = ["REJECTED", "REVOKED"];
const VALID_PLATFORMS: [&str; 6] = ["ANDROID", "IOS", "WINDOWS", "MACOS", "LINUX", "OTHER"];

fn parse_uuid_path(raw: &str, what: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| ApiError::not_found(format!("{what} tidak ditemukan")))
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct DeviceDto {
    pub device_id: Uuid,
    pub family_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    pub name: String,
    pub platform: String,
    pub os_version: String,
    pub agent_version: String,
    pub model: String,
    pub trust_status: String,
    pub connection_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrolled_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

const DEVICE_COLS: &str = "device_id, family_id, owner_user_id, name, platform, os_version, agent_version, model,
    trust_status, connection_status, enrolled_at, last_seen_at, created_at, updated_at";

fn row_to_device(row: &sqlx::postgres::PgRow) -> Result<DeviceDto, ApiError> {
    let ts = |name: &str| -> Result<String, ApiError> {
        let t: OffsetDateTime = row.try_get(name).map_err(db_err)?;
        Ok(format_ts(t))
    };
    let opt_ts = |name: &str| -> Result<Option<String>, ApiError> {
        let t: Option<OffsetDateTime> = row.try_get(name).map_err(db_err)?;
        Ok(t.map(format_ts))
    };
    let owner_user_id: Option<Uuid> = row.try_get("owner_user_id").ok().flatten();
    Ok(DeviceDto {
        device_id: row.try_get("device_id").map_err(db_err)?,
        family_id: row.try_get("family_id").map_err(db_err)?,
        owner_user_id: owner_user_id.map(|u| u.to_string()),
        name: row.try_get("name").map_err(db_err)?,
        platform: row.try_get("platform").map_err(db_err)?,
        os_version: row.try_get("os_version").map_err(db_err)?,
        agent_version: row.try_get("agent_version").map_err(db_err)?,
        model: row.try_get("model").map_err(db_err)?,
        trust_status: row.try_get("trust_status").map_err(db_err)?,
        connection_status: row.try_get("connection_status").map_err(db_err)?,
        enrolled_at: opt_ts("enrolled_at")?,
        last_seen_at: opt_ts("last_seen_at")?,
        revoked_at: None,
        revoke_reason: None,
        created_at: ts("created_at")?,
        updated_at: ts("updated_at")?,
    })
}

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct PairingSessionDto {
    pub pairing_id: Uuid,
    pub family_id: Uuid,
    pub created_by: Uuid,
    pub expires_at: String,
    pub max_uses: i32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrolled_device_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct PairingCredentialDto {
    pub session: PairingSessionDto,
    pub qr_payload: String,
    pub fallback_code: String,
}

#[derive(Debug, Serialize)]
pub struct RedeemResultDto {
    pub device: DeviceDto,
    pub fingerprint: String,
    pub key_id: String,
    pub pairing_id: Uuid,
}

fn is_valid_platform(p: &str) -> bool {
    VALID_PLATFORMS.contains(&p)
}

fn credential_not_after(issued_at: OffsetDateTime) -> OffsetDateTime {
    issued_at + time::Duration::days(DEFAULT_CREDENTIAL_LIFETIME_DAYS)
}

/// Fail-closed credential validity check. A credential is usable only when it is
/// ACTIVE and has a complete, current validity window. Missing bounds are treated
/// as invalid (legacy/incomplete data must not be accepted silently).
fn validate_active_credential_window(
    status: &str,
    not_before: Option<OffsetDateTime>,
    not_after: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    if status != "ACTIVE" {
        return Err(ApiError::credential_invalid_state("Credential tidak aktif"));
    }
    let skew = time::Duration::seconds(60);
    let Some(nb) = not_before else {
        return Err(ApiError::credential_invalid_state(
            "Credential tidak memiliki batas awal berlaku (not_before)",
        ));
    };
    let Some(na) = not_after else {
        return Err(ApiError::credential_invalid_state(
            "Credential tidak memiliki batas kedaluwarsa (not_after)",
        ));
    };
    if now + skew < nb {
        return Err(ApiError::credential_not_yet_valid("Credential belum berlaku"));
    }
    if now > na + skew {
        return Err(ApiError::credential_expired(
            "Credential sudah kedaluwarsa; rotasi memerlukan credential yang masih berlaku",
        ));
    }
    Ok(())
}

fn validate_proof_nonce(nonce: &str) -> Result<String, ApiError> {
    let n = nonce.trim().to_string();
    let len = n.chars().count();
    if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&len) {
        return Err(validation("Nonce rotasi harus 8-128 karakter"));
    }
    Ok(n)
}

/// Freshness window: `issued_at` may be up to 60s in the future and at most
/// 5 minutes in the past relative to the server clock (UTC, second precision).
fn validate_proof_freshness(issued_at: Option<OffsetDateTime>, now: OffsetDateTime) -> Result<OffsetDateTime, ApiError> {
    let Some(issued_at) = issued_at else {
        return Err(validation("Waktu proof rotasi wajib diisi"));
    };
    if issued_at.unix_timestamp() == 0 && issued_at.nanosecond() == 0 {
        return Err(validation("Waktu proof rotasi wajib diisi"));
    }
    let got = crypto::normalize_proof_time(issued_at);
    let now = now.to_offset(time::UtcOffset::UTC);
    if got > now + time::Duration::seconds(60) {
        return Err(validation("Waktu proof rotasi terlalu jauh di masa depan"));
    }
    if got < now - time::Duration::minutes(5) {
        return Err(validation("Bukti rotasi sudah kedaluwarsa, ulangi permintaan"));
    }
    Ok(got)
}

// ---------------------------------------------------------------------------
// Device registry handlers
// ---------------------------------------------------------------------------

pub async fn create_device(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        name: String,
        platform: String,
    }
    let family_id = parse_uuid_path(&family_id, "Family")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    authz::must_perm(&st.pool, user.user_id, family_id, PERM_DEVICE_PAIR).await?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(validation("Nama device wajib diisi (maks 120 karakter)"));
    }
    if !is_valid_platform(&req.platform) {
        return Err(validation("Platform tidak valid"));
    }
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let row = sqlx::query(&format!(
        "INSERT INTO devices (family_id, name, platform, owner_user_id) VALUES ($1, $2, $3, $4) RETURNING {DEVICE_COLS}, owner_user_id"
    ))
    .bind(family_id)
    .bind(&name)
    .bind(&req.platform)
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let mut d = row_to_device(&row)?;
    d.owner_user_id = row.try_get::<Option<Uuid>, _>("owner_user_id").ok().flatten().map(|u| u.to_string());
    let m = meta(&parts, &st);
    let actor = user.user_id.to_string();
    let dev_str = d.device_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(family_id), "USER", &actor, "device.enroll", "device", "device", &dev_str, "SUCCESS", &m)
            .details(json!({"owner_user_id": actor})),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(created(d))
}

pub async fn list_devices(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid_path(&family_id, "Family")?;
    let m = authz::must_perm(&st.pool, user.user_id, family_id, PERM_DEVICE_READ).await?;
    let rows = if m.role_key == "ADULT_MEMBER" {
        sqlx::query(&format!(
            "SELECT {DEVICE_COLS} FROM devices WHERE family_id = $1 AND owner_user_id = $2 ORDER BY created_at"
        ))
        .bind(family_id)
        .bind(user.user_id)
        .fetch_all(&st.pool)
        .await
        .map_err(db_err)?
    } else {
        sqlx::query(&format!(
            "SELECT {DEVICE_COLS} FROM devices WHERE family_id = $1 ORDER BY created_at"
        ))
        .bind(family_id)
        .fetch_all(&st.pool)
        .await
        .map_err(db_err)?
    };
    let out: Result<Vec<_>, _> = rows.iter().map(row_to_device).collect();
    Ok(ok(out?))
}

pub async fn get_device(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid_path(&family_id, "Family")?;
    let m = authz::must_perm(&st.pool, user.user_id, family_id, PERM_DEVICE_READ).await?;
    let device_id = parse_uuid_path(&device_id, "Device")?;
    let row = sqlx::query(&format!(
        "SELECT {DEVICE_COLS} FROM devices WHERE device_id = $1 AND family_id = $2"
    ))
    .bind(device_id)
    .bind(family_id)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("Device tidak ditemukan"))?;
    let d = row_to_device(&row)?;
    let owner = d.owner_user_id.as_deref().and_then(|s| Uuid::parse_str(s).ok());
    authz::enforce_device_scope(&m, owner)?;
    let m = meta(&parts, &st);
    let actor = user.user_id.to_string();
    let dev_str = device_id.to_string();
    audit::write_best_effort(
        &st.pool,
        AuditEntry::new(Some(family_id), "USER", &actor, "device.read", "device", "device", &dev_str, "SUCCESS", &m),
    )
    .await;
    Ok(ok(d))
}

pub async fn update_device(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid_path(&family_id, "Family")?;
    let device_id = parse_uuid_path(&device_id, "Device")?;
    let patch: Value = parse_body(&body, 64 << 10)?;
    let Some(patch) = patch.as_object() else {
        return Err(validation("Format permintaan tidak valid"));
    };
    let membership = authz::must_perm(&st.pool, user.user_id, family_id, PERM_DEVICE_CONTROL).await?;
    if patch.is_empty() {
        return Err(validation("Tidak ada field yang diubah"));
    }
    let mut sets: Vec<&str> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    for key in ["name", "model", "os_version", "agent_version"] {
        let Some(v) = patch.get(key) else { continue };
        let Some(s) = v.as_str() else {
            return Err(validation(if key == "name" { "Nama tidak valid" } else { "Nilai tidak valid" }));
        };
        if key == "name" {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.chars().count() > 120 {
                return Err(validation("Nama tidak valid"));
            }
            sets.push("name");
            values.push(trimmed.to_string());
        } else {
            sets.push(key);
            values.push(s.to_string());
        }
    }
    if sets.is_empty() {
        return Err(validation("Tidak ada field yang valid"));
    }
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT owner_user_id FROM devices WHERE device_id = $1 AND family_id = $2 FOR UPDATE",
    )
    .bind(device_id)
    .bind(family_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("Device tidak ditemukan"))?;
    authz::enforce_device_scope(&membership, owner)?;

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("UPDATE devices SET ");
    let mut sep = qb.separated(", ");
    for (i, col) in sets.iter().enumerate() {
        let mut frag = qb_fragment(*col);
        let _ = &mut frag;
        sep.push(format!("{col} = ")).push_bind_unseparated(values[i].clone());
    }
    sep.push_unseparated(", updated_at = now()");
    qb.push(" WHERE device_id = ").push_bind(device_id);
    qb.push(" AND family_id = ").push_bind(family_id);
    qb.push(format!(" RETURNING {DEVICE_COLS}"));
    let row = qb
        .build()
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("Device tidak ditemukan"))?;
    let d = row_to_device(&row)?;
    let m = meta(&parts, &st);
    let actor = user.user_id.to_string();
    let dev_str = device_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(family_id), "USER", &actor, "device.update", "device", "device", &dev_str, "SUCCESS", &m)
            .details(json!({"fields": sets.join(", ")})),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(ok(d))
}

fn qb_fragment(_col: &str) {}

// ---------------------------------------------------------------------------
// Trust state machine
// ---------------------------------------------------------------------------

fn from_states_for(target: &str) -> Vec<String> {
    let table: [(&str, &[&str]); 6] = [
        ("UNKNOWN", &["PENDING", "REVOKED"]),
        ("PENDING", &["TRUSTED", "REJECTED", "REVOKED"]),
        ("TRUSTED", &["SUSPENDED", "REVOKED"]),
        ("SUSPENDED", &["TRUSTED", "REVOKED"]),
        ("REJECTED", &[]),
        ("REVOKED", &[]),
    ];
    table
        .iter()
        .filter(|(_, targets)| targets.contains(&target))
        .map(|(from, _)| from.to_string())
        .collect()
}

async fn transition(
    pool: &PgPool,
    actor: Uuid,
    family_id: Uuid,
    device_id: Uuid,
    target: &str,
    perm: &str,
    action: &str,
    reason: &str,
    m: &crate::http::Meta,
) -> Result<DeviceDto, ApiError> {
    let membership = authz::must_perm(pool, actor, family_id, perm).await?;
    let reason = reason.trim().to_string();
    if reason.chars().count() > 200 {
        return Err(validation("Alasan terlalu panjang (maks 200 karakter)"));
    }
    if REQUIRE_REASON_TARGETS.contains(&target) && reason.is_empty() {
        return Err(validation("Alasan wajib diisi"));
    }
    let from_states = from_states_for(target);
    if from_states.is_empty() {
        return Err(ApiError::device_invalid_state(format!("Transisi tidak didukung ke status {target}")));
    }

    let mut tx = pool.begin().await.map_err(db_err)?;
    // P1 scope: ADULT_MEMBER may only act on own devices.
    let owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT owner_user_id FROM devices WHERE device_id = $1 AND family_id = $2",
    )
    .bind(device_id)
    .bind(family_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("Device tidak ditemukan"))?;
    authz::enforce_device_scope(&membership, owner)?;

    let row = sqlx::query(&format!(
        "UPDATE devices SET trust_status = $1, updated_at = now()
         WHERE device_id = $2 AND family_id = $3 AND trust_status = ANY($4)
         RETURNING {DEVICE_COLS}"
    ))
    .bind(target)
    .bind(device_id)
    .bind(family_id)
    .bind(&from_states)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some(row) = row else {
        let current: Option<String> = sqlx::query_scalar(
            "SELECT trust_status FROM devices WHERE device_id = $1 AND family_id = $2",
        )
        .bind(device_id)
        .bind(family_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        return match current {
            None => Err(ApiError::not_found("Device tidak ditemukan")),
            Some(cur) => Err(ApiError::device_invalid_state(format!(
                "Transisi status tidak valid (saat ini {cur})"
            ))),
        };
    };
    let d = row_to_device(&row)?;

    if target == "REJECTED" || target == "REVOKED" {
        sqlx::query(
            "UPDATE device_credentials
                SET status = 'REVOKED', revoked_at = now(), revoked_by = $3, revoke_reason = $1
              WHERE device_id = $2 AND status = 'ACTIVE'",
        )
        .bind(format!("{action} -> {target}"))
        .bind(device_id)
        .bind(actor)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if target == "REVOKED" {
            sqlx::query("UPDATE devices SET revoked_at = now() WHERE device_id = $1")
                .bind(device_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
    }
    if target == "REJECTED" {
        sqlx::query("DELETE FROM device_enrollment_keys WHERE device_id = $1")
            .bind(device_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    let actor_s = actor.to_string();
    let dev_s = device_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(family_id), "USER", &actor_s, action, "device", "device", &dev_s, "SUCCESS", m)
            .details(json!({"to": target, "reason": reason})),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(d)
}

pub async fn reject_device(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        reason: String,
    }
    let fam = parse_uuid_path(&family_id, "Family")?;
    let dev = parse_uuid_path(&device_id, "Device")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    let m = meta(&parts, &st);
    let d = transition(&st.pool, user.user_id, fam, dev, "REJECTED", PERM_PAIRING_APPROVE, "device.reject", &req.reason, &m).await?;
    Ok(ok(d))
}

pub async fn suspend_device(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        reason: String,
    }
    let fam = parse_uuid_path(&family_id, "Family")?;
    let dev = parse_uuid_path(&device_id, "Device")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    let m = meta(&parts, &st);
    let d = transition(&st.pool, user.user_id, fam, dev, "SUSPENDED", PERM_DEVICE_SUSPEND, "device.suspend", &req.reason, &m).await?;
    Ok(ok(d))
}

pub async fn unsuspend_device(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
) -> Result<Response, ApiError> {
    let fam = parse_uuid_path(&family_id, "Family")?;
    let dev = parse_uuid_path(&device_id, "Device")?;
    let m = meta(&parts, &st);
    let d = transition(&st.pool, user.user_id, fam, dev, "TRUSTED", PERM_DEVICE_UNSUSPEND, "device.unsuspend", "restore dari suspensi", &m).await?;
    Ok(ok(d))
}

pub async fn revoke_device(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        reason: String,
    }
    let fam = parse_uuid_path(&family_id, "Family")?;
    let dev = parse_uuid_path(&device_id, "Device")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    let m = meta(&parts, &st);
    let _ = transition(&st.pool, user.user_id, fam, dev, "REVOKED", PERM_DEVICE_REVOKE, "device.revoke", &req.reason, &m).await?;
    Ok(no_content())
}

/// Approve enrollment: PENDING -> TRUSTED and issue the device credential
/// atomically from the staging key.
pub async fn approve_device(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
) -> Result<Response, ApiError> {
    let fam = parse_uuid_path(&family_id, "Family")?;
    let dev = parse_uuid_path(&device_id, "Device")?;
    let membership = authz::must_perm(&st.pool, user.user_id, fam, PERM_PAIRING_APPROVE).await?;
    let m = meta(&parts, &st);

    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let row = sqlx::query(&format!(
        "SELECT {DEVICE_COLS} FROM devices WHERE device_id = $1 AND family_id = $2 FOR UPDATE"
    ))
    .bind(dev)
    .bind(fam)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("Device tidak ditemukan"))?;
    let mut d = row_to_device(&row)?;
    let owner = d.owner_user_id.as_deref().and_then(|s| Uuid::parse_str(s).ok());
    authz::enforce_device_scope(&membership, owner)?;
    if d.trust_status != "PENDING" {
        return Err(ApiError::device_invalid_state(format!(
            "Hanya device PENDING yang dapat disetujui (saat ini {})",
            d.trust_status
        )));
    }
    let key_row = sqlx::query(
        "SELECT public_key_pem, fingerprint FROM device_enrollment_keys
         WHERE device_id = $1 AND expires_at > now()",
    )
    .bind(dev)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::device_invalid_state("Device tidak memiliki public key enrollment yang valid"))?;
    let public_key_pem: String = key_row.try_get("public_key_pem").map_err(db_err)?;
    let fingerprint: String = key_row.try_get("fingerprint").map_err(db_err)?;
    let key_id = crypto::credential_key_id(&fingerprint);

    let issued_at = OffsetDateTime::now_utc();
    let not_after = credential_not_after(issued_at);
    let inserted = sqlx::query(
        "INSERT INTO device_credentials
            (device_id, credential_type, public_key_pem, fingerprint, key_id, status,
             issued_at, not_before, not_after)
         VALUES ($1, 'KEY_PIN', $2, $3, $4, 'ACTIVE', $5, $5, $6)
         RETURNING credential_id",
    )
    .bind(dev)
    .bind(&public_key_pem)
    .bind(&fingerprint)
    .bind(&key_id)
    .bind(issued_at)
    .bind(not_after)
    .fetch_one(&mut *tx)
    .await;
    let credential_id: Uuid = match inserted {
        Ok(r) => r.try_get("credential_id").map_err(db_err)?,
        Err(e) if is_unique_violation(&e) => {
            return Err(ApiError::device_already_enrolled("Kunci device sudah terdaftar pada device lain"));
        }
        Err(e) => return Err(db_err(e)),
    };
    sqlx::query("DELETE FROM device_enrollment_keys WHERE device_id = $1")
        .bind(dev)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let updated = sqlx::query(
        "UPDATE devices SET trust_status = 'TRUSTED', updated_at = now()
         WHERE device_id = $1 AND family_id = $2 AND trust_status = 'PENDING'
         RETURNING trust_status",
    )
    .bind(dev)
    .bind(fam)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some(updated) = updated else {
        return Err(ApiError::device_invalid_state("Transisi status tidak valid"));
    };
    d.trust_status = updated.try_get("trust_status").map_err(db_err)?;

    let actor = user.user_id.to_string();
    let dev_s = dev.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(fam), "USER", &actor, "device.approve", "device", "device", &dev_s, "SUCCESS", &m)
            .details(json!({"to": "TRUSTED", "reason": "persetujuan enrollment"})),
    )
    .await
    .map_err(db_err)?;
    let cred_s = credential_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(fam), "USER", &actor, "device.credential.issue", "security", "credential", &cred_s, "SUCCESS", &m)
            .details(json!({
                "device_id": dev_s,
                "credential_type": "KEY_PIN",
                "key_id": key_id,
                "issued_at": format_ts(issued_at),
                "not_after": format_ts(not_after),
            })),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(ok(d))
}

// ---------------------------------------------------------------------------
// Pairing sessions
// ---------------------------------------------------------------------------

pub async fn create_pairing(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
    parts: Parts,
) -> Result<Response, ApiError> {
    let fam = parse_uuid_path(&family_id, "Family")?;
    authz::must_perm(&st.pool, user.user_id, fam, PERM_DEVICE_PAIR).await?;
    let m = meta(&parts, &st);
    crate::http::enforce_rate(&st, &m, "pairing_create", st.cfg.pairing_create_limit, st.cfg.pairing_create_window)?;
    let ttl = st.cfg.pairing_ttl.as_secs_f64();
    let token = pairing::new_pair_token().map_err(|_| crate::http::internal())?;
    let code = pairing::new_fallback_code().map_err(|_| crate::http::internal())?;
    let code_hash = pairing::pair_token_hash(&st.cfg.pairing_pepper, &token);
    let fallback_hash = pairing::fallback_code_hash(&st.cfg.pairing_pepper, &code);
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let row = sqlx::query(
        "INSERT INTO pairing_sessions
            (family_id, created_by, code_hash, fallback_code_hash, expires_at, max_uses)
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5), 1)
         RETURNING pairing_id, family_id, created_by, status, expires_at, max_uses, created_at",
    )
    .bind(fam)
    .bind(user.user_id)
    .bind(&code_hash)
    .bind(&fallback_hash)
    .bind(ttl)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let expires: OffsetDateTime = row.try_get("expires_at").map_err(db_err)?;
    let created_at: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
    let session = PairingSessionDto {
        pairing_id: row.try_get("pairing_id").map_err(db_err)?,
        family_id: row.try_get("family_id").map_err(db_err)?,
        created_by: row.try_get("created_by").map_err(db_err)?,
        expires_at: format_ts(expires),
        max_uses: row.try_get("max_uses").map_err(db_err)?,
        status: row.try_get("status").map_err(db_err)?,
        used_at: None,
        revoked_at: None,
        enrolled_device_id: None,
        created_at: format_ts(created_at),
    };
    let actor = user.user_id.to_string();
    let pid = session.pairing_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(fam), "USER", &actor, "pairing.create", "device", "pairing", &pid, "SUCCESS", &m)
            .details(json!({"expires_at": format_ts(expires), "max_uses": 1})),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(created(PairingCredentialDto {
        qr_payload: pairing::build_qr_payload(&session.pairing_id.to_string(), &token),
        fallback_code: code,
        session,
    }))
}

pub async fn list_pairings(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
) -> Result<Response, ApiError> {
    let fam = parse_uuid_path(&family_id, "Family")?;
    authz::must_perm(&st.pool, user.user_id, fam, PERM_DEVICE_READ).await?;
    let rows = sqlx::query(
        "SELECT pairing_id, family_id, created_by, status, expires_at, max_uses,
                used_at, revoked_at, COALESCE(enrolled_device_id::text, '') AS enrolled_device_txt, created_at
         FROM pairing_sessions WHERE family_id = $1
         ORDER BY created_at DESC LIMIT 100",
    )
    .bind(fam)
    .fetch_all(&st.pool)
    .await
    .map_err(db_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let expires: OffsetDateTime = row.try_get("expires_at").map_err(db_err)?;
        let created_at: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
        let used_at: Option<OffsetDateTime> = row.try_get("used_at").map_err(db_err)?;
        let revoked_at: Option<OffsetDateTime> = row.try_get("revoked_at").map_err(db_err)?;
        let enrolled: String = row.try_get("enrolled_device_txt").map_err(db_err)?;
        out.push(PairingSessionDto {
            pairing_id: row.try_get("pairing_id").map_err(db_err)?,
            family_id: row.try_get("family_id").map_err(db_err)?,
            created_by: row.try_get("created_by").map_err(db_err)?,
            expires_at: format_ts(expires),
            max_uses: row.try_get("max_uses").map_err(db_err)?,
            status: row.try_get("status").map_err(db_err)?,
            used_at: used_at.map(format_ts),
            revoked_at: revoked_at.map(format_ts),
            enrolled_device_id: if enrolled.is_empty() { None } else { Some(enrolled) },
            created_at: format_ts(created_at),
        });
    }
    Ok(ok(out))
}

pub async fn revoke_pairing(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, pairing_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        #[serde(default)]
        reason: String,
    }
    let fam = parse_uuid_path(&family_id, "Family")?;
    let pairing_id = parse_uuid_path(&pairing_id, "Sesi pairing")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    authz::must_perm(&st.pool, user.user_id, fam, PERM_DEVICE_PAIR).await?;
    let reason = req.reason.trim().to_string();
    if reason.chars().count() > 200 {
        return Err(validation("Alasan terlalu panjang (maks 200 karakter)"));
    }
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM pairing_sessions WHERE pairing_id = $1 AND family_id = $2 FOR UPDATE",
    )
    .bind(pairing_id)
    .bind(fam)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let status = status.ok_or_else(|| ApiError::not_found("Sesi pairing tidak ditemukan"))?;
    if status != "PENDING" {
        return Err(ApiError::device_invalid_state(format!(
            "Sesi pairing sudah tidak aktif (status {status})"
        )));
    }
    let res = sqlx::query(
        "UPDATE pairing_sessions SET status = 'REVOKED', revoked_at = now()
         WHERE pairing_id = $1 AND family_id = $2 AND status = 'PENDING'",
    )
    .bind(pairing_id)
    .bind(fam)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if res.rows_affected() == 0 {
        return Err(ApiError::device_invalid_state("Sesi pairing sudah tidak aktif"));
    }
    let m = meta(&parts, &st);
    let actor = user.user_id.to_string();
    let pid = pairing_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(fam), "USER", &actor, "pairing.revoke", "device", "pairing", &pid, "SUCCESS", &m)
            .details(json!({"reason": reason})),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(no_content())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedeemRequest {
    #[serde(default)]
    pub family_id: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub qr_payload: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub agent_version: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub public_key_pem: String,
}

fn redeem_channel(req: &RedeemRequest) -> &'static str {
    if !req.qr_payload.trim().is_empty() {
        "qr"
    } else {
        "fallback_code"
    }
}

async fn audit_failed_redeem(pool: &PgPool, req: &RedeemRequest, m: &crate::http::Meta, reason: &str) {
    let fam = {
        let trimmed = req.family_id.trim();
        if pairing::is_uuid_shape(trimmed) {
            Uuid::parse_str(trimmed).ok()
        } else {
            None
        }
    };
    let details = json!({"reason": reason, "via": redeem_channel(req)});
    audit::write_best_effort(
        pool,
        AuditEntry::new(fam, "DEVICE", "", "pairing.attempt", "security", "pairing", "", "DENIED", m)
            .details(details),
    )
    .await;
}

fn validate_redeem(req: &RedeemRequest) -> Result<(), ApiError> {
    let qr = req.qr_payload.trim();
    let code = req.code.trim();
    if qr.is_empty() && code.is_empty() {
        return Err(ApiError::pairing_invalid("Kode pairing atau QR payload wajib diisi"));
    }
    if qr.is_empty() {
        if !pairing::is_uuid_shape(req.family_id.trim()) {
            return Err(ApiError::pairing_invalid("family_id tidak valid"));
        }
        if !pairing::is_valid_fallback_code(code) {
            return Err(ApiError::pairing_invalid("Kode pairing harus 8 digit angka"));
        }
    }
    let name = req.device_name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(validation("Nama device wajib diisi (maks 120 karakter)"));
    }
    let platform = req.platform.trim().to_uppercase();
    if !is_valid_platform(&platform) {
        return Err(validation("Platform tidak valid"));
    }
    if let Err(e) = crypto::validate_public_key_pem(&req.public_key_pem) {
        return Err(validation(&format!("public_key_pem tidak valid: {e}")));
    }
    Ok(())
}

struct PairingRow {
    pairing_id: Uuid,
    family_id: Uuid,
    created_by: Uuid,
    code_hash: String,
    fallback_code_hash: String,
    expires_at: OffsetDateTime,
    status: String,
    used_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    redeem_attempts: i32,
}

async fn load_pairing_for_redeem(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    req: &RedeemRequest,
    pepper: &[u8],
) -> Result<(Option<PairingRow>, String, bool), ApiError> {
    // Returns (row, expected_hash, malformed_qr).
    let qr = req.qr_payload.trim();
    let (row, want) = if !qr.is_empty() {
        let Some((pairing_id, token)) = pairing::parse_qr_payload(qr) else {
            return Ok((None, String::new(), true));
        };
        let want = pairing::pair_token_hash(pepper, &token);
        let Ok(pid) = Uuid::parse_str(&pairing_id) else {
            return Ok((None, want, false));
        };
        let row = sqlx::query(
            "SELECT pairing_id, family_id, created_by, code_hash, fallback_code_hash, expires_at, status,
                    used_at, revoked_at, redeem_attempts
             FROM pairing_sessions WHERE pairing_id = $1 FOR UPDATE",
        )
        .bind(pid)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        (row, want)
    } else {
        let want = pairing::fallback_code_hash(pepper, req.code.trim());
        let fam = Uuid::parse_str(req.family_id.trim()).ok();
        let row = match fam {
            Some(fam) => sqlx::query(
                "SELECT pairing_id, family_id, created_by, code_hash, fallback_code_hash, expires_at, status,
                        used_at, revoked_at, redeem_attempts
                 FROM pairing_sessions
                 WHERE family_id = $1 AND fallback_code_hash = $2
                 FOR UPDATE",
            )
            .bind(fam)
            .bind(&want)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?,
            None => None,
        };
        (row, want)
    };
    let Some(row) = row else {
        return Ok((None, want, false));
    };
    let parsed = PairingRow {
        pairing_id: row.try_get("pairing_id").map_err(db_err)?,
        family_id: row.try_get("family_id").map_err(db_err)?,
        created_by: row.try_get("created_by").map_err(db_err)?,
        code_hash: row.try_get("code_hash").map_err(db_err)?,
        fallback_code_hash: row.try_get("fallback_code_hash").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        status: row.try_get("status").map_err(db_err)?,
        used_at: row.try_get("used_at").map_err(db_err)?,
        revoked_at: row.try_get("revoked_at").map_err(db_err)?,
        redeem_attempts: row.try_get("redeem_attempts").map_err(db_err)?,
    };
    Ok((Some(parsed), want, false))
}

/// Public enrollment endpoint: exchanges a pairing code/QR for a PENDING device
/// and a STAGING public key (no credential is issued until approval).
pub async fn bootstrap_enroll(
    State(st): State<AppState>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: RedeemRequest = parse_body(&body, 32 << 10)?;
    validate_redeem(&req)?;
    let m = meta(&parts, &st);
    crate::http::enforce_rate(&st, &m, "pairing_redeem", st.cfg.pairing_redeem_limit, st.cfg.pairing_redeem_window)?;
    let max_attempts = st.cfg.pairing_max_attempts.max(1);

    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let (row, want, malformed) = load_pairing_for_redeem(&mut tx, &req, &st.cfg.pairing_pepper).await?;
    if malformed {
        drop(tx);
        audit_failed_redeem(&st.pool, &req, &m, "MALFORMED_QR").await;
        return Err(ApiError::pairing_not_found("Kode pairing tidak valid"));
    }
    let Some(sess) = row else {
        drop(tx);
        audit_failed_redeem(&st.pool, &req, &m, "NO_MATCH").await;
        return Err(ApiError::pairing_not_found("Kode pairing tidak valid"));
    };
    let stored = if req.qr_payload.trim().is_empty() {
        &sess.fallback_code_hash
    } else {
        &sess.code_hash
    };
    if !pairing::hmac_equal_hex(stored, &want) {
        // Failed attempt: counter + possible auto-revoke, committed on its own
        // before the error response (mirrors recordFailedAttempt semantics
        // without committing any unrelated pending writes).
        let attempts = sess.redeem_attempts + 1;
        let new_status = if attempts >= max_attempts as i32 && sess.status == "PENDING" {
            "REVOKED"
        } else {
            sess.status.as_str()
        };
        sqlx::query(
            "UPDATE pairing_sessions
             SET redeem_attempts = $1, last_redeem_at = now(), status = $2,
                 revoked_at = CASE WHEN $2 = 'REVOKED' THEN now() ELSE revoked_at END
             WHERE pairing_id = $3",
        )
        .bind(attempts)
        .bind(new_status)
        .bind(sess.pairing_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        audit_failed_redeem(&st.pool, &req, &m, "INVALID").await;
        return Err(ApiError::pairing_not_found("Kode pairing tidak valid"));
    }

    let now = OffsetDateTime::now_utc();
    if sess.status == "USED" || sess.used_at.is_some() {
        drop(tx);
        audit_failed_redeem(&st.pool, &req, &m, "ALREADY_USED").await;
        return Err(ApiError::pairing_already_used("Kode pairing sudah pernah dipakai"));
    }
    if sess.status == "REVOKED" || sess.revoked_at.is_some() {
        drop(tx);
        audit_failed_redeem(&st.pool, &req, &m, "REVOKED").await;
        return Err(ApiError::pairing_revoked("Kode pairing sudah dicabut"));
    }
    if now > sess.expires_at {
        let attempts = sess.redeem_attempts + 1;
        sqlx::query(
            "UPDATE pairing_sessions SET redeem_attempts = $1, last_redeem_at = now() WHERE pairing_id = $2",
        )
        .bind(attempts)
        .bind(sess.pairing_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        audit_failed_redeem(&st.pool, &req, &m, "EXPIRED").await;
        return Err(ApiError::pairing_expired("Kode pairing sudah kedaluwarsa. Buat kode baru."));
    }

    // Note: unbounded staging cleanup is preserved from Go (security finding P3).
    sqlx::query("DELETE FROM device_enrollment_keys WHERE expires_at <= now()")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

    let fingerprint = crypto::credential_fingerprint(&req.public_key_pem);
    let key_id = crypto::credential_key_id(&fingerprint);
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT d.device_id FROM device_credentials c
         JOIN devices d ON d.device_id = c.device_id
         WHERE d.family_id = $1 AND c.fingerprint = $2 AND c.status = 'ACTIVE' LIMIT 1",
    )
    .bind(sess.family_id)
    .bind(&fingerprint)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    if existing.is_some() {
        return Err(ApiError::device_already_enrolled("Kunci device sudah terdaftar pada family ini"));
    }
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT k.device_id FROM device_enrollment_keys k
         JOIN devices d ON d.device_id = k.device_id
         WHERE d.family_id = $1 AND k.fingerprint = $2 LIMIT 1",
    )
    .bind(sess.family_id)
    .bind(&fingerprint)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    if existing.is_some() {
        return Err(ApiError::device_already_enrolled("Kunci device sudah terdaftar pada family ini"));
    }

    let platform = req.platform.trim().to_uppercase();
    let device_name = req.device_name.trim();
    // owner_user_id is set to the pairing-session creator (the user who
    // authorized pairing) for auditability and ADULT_MEMBER scope checks.
    // It is NOT a proof of device possession.
    let row = sqlx::query(&format!(
        "INSERT INTO devices (family_id, name, platform, os_version, agent_version, model, trust_status, enrolled_at, owner_user_id)
         VALUES ($1, $2, $3, $4, $5, $6, 'PENDING', now(), $7)
         RETURNING {DEVICE_COLS}"
    ))
    .bind(sess.family_id)
    .bind(device_name)
    .bind(&platform)
    .bind(&req.os_version)
    .bind(&req.agent_version)
    .bind(&req.model)
    .bind(sess.created_by)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let d = row_to_device(&row)?;

    if crypto::parse_ed25519_public_key(&req.public_key_pem).is_err() {
        return Err(validation("Public key device tidak valid"));
    }
    let inserted = sqlx::query(
        "INSERT INTO device_enrollment_keys (device_id, public_key_pem, fingerprint, key_id, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))",
    )
    .bind(d.device_id)
    .bind(&req.public_key_pem)
    .bind(&fingerprint)
    .bind(&key_id)
    .bind(ENROLLMENT_KEY_TTL_SECS)
    .execute(&mut *tx)
    .await;
    if let Err(e) = inserted {
        if is_unique_violation(&e) {
            return Err(ApiError::device_already_enrolled("Kunci device sudah terdaftar"));
        }
        return Err(db_err(e));
    }
    sqlx::query(
        "UPDATE pairing_sessions SET status = 'USED', used_at = now(), enrolled_device_id = $1
         WHERE pairing_id = $2",
    )
    .bind(d.device_id)
    .bind(sess.pairing_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let dev_s = d.device_id.to_string();
    let pid_s = sess.pairing_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(sess.family_id), "DEVICE", &dev_s, "pairing.redeem", "device", "pairing", &pid_s, "SUCCESS", &m)
            .details(json!({"device_id": dev_s, "platform": platform})),
    )
    .await
    .map_err(db_err)?;
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(sess.family_id), "DEVICE", &dev_s, "device.enroll", "device", "device", &dev_s, "SUCCESS", &m)
            .details(json!({
                "pairing_id": pid_s,
                "status": "PENDING",
                "credential_issued": false,
                "key_id": key_id,
            })),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(created(RedeemResultDto {
        device: d,
        fingerprint,
        key_id,
        pairing_id: sess.pairing_id,
    }))
}

// ---------------------------------------------------------------------------
// Credential rotate / revoke
// ---------------------------------------------------------------------------

pub async fn rotate_credential(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        new_public_key_pem: String,
        proof_of_possession: String,
        nonce: String,
        #[serde(default)]
        issued_at: Option<String>,
    }
    let fam = parse_uuid_path(&family_id, "Family")?;
    let dev = parse_uuid_path(&device_id, "Device")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    let membership = authz::must_perm(&st.pool, user.user_id, fam, PERM_DEVICE_ROTATE).await?;
    let nonce = validate_proof_nonce(&req.nonce)?;
    let signature = crypto::decode_signature(&req.proof_of_possession)
        .map_err(|_| validation("Proof of possession tidak valid"))?;
    let new_pub = crypto::parse_ed25519_public_key(&req.new_public_key_pem)
        .map_err(|_| validation("Public key baru harus Ed25519 yang valid"))?;
    let new_fingerprint = crypto::credential_fingerprint(req.new_public_key_pem.trim());
    let claimed_issued_at: Option<OffsetDateTime> = match req.issued_at.as_deref() {
        Some(raw) if !raw.is_empty() => {
            let parsed = OffsetDateTime::parse(raw, &Rfc3339)
                .map_err(|_| validation("Format permintaan tidak valid"))?;
            Some(parsed)
        }
        _ => None,
    };
    let m = meta(&parts, &st);
    let actor_s = user.user_id.to_string();
    let dev_s = dev.to_string();

    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let dev_row = sqlx::query(
        "SELECT trust_status, owner_user_id FROM devices WHERE device_id = $1 AND family_id = $2 FOR UPDATE",
    )
    .bind(dev)
    .bind(fam)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    let Some(dev_row) = dev_row else {
        return Err(ApiError::not_found("Device tidak ditemukan"));
    };
    let trust: String = dev_row.try_get("trust_status").map_err(db_err)?;
    let owner: Option<Uuid> = dev_row.try_get("owner_user_id").map_err(db_err)?;
    authz::enforce_device_scope(&membership, owner)?;
    if trust != "TRUSTED" {
        return Err(ApiError::credential_invalid_state(format!(
            "Credential hanya dapat dirotasi untuk device TRUSTED (saat ini {trust})"
        )));
    }
    let old = sqlx::query(
        "SELECT credential_id, fingerprint, not_before, not_after FROM device_credentials
         WHERE device_id = $1 AND status = 'ACTIVE' FOR UPDATE",
    )
    .bind(dev)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::credential_invalid_state("Device tidak memiliki credential aktif"))?;
    let old_id: Uuid = old.try_get("credential_id").map_err(db_err)?;
    let old_fp: String = old.try_get("fingerprint").map_err(db_err)?;
    let not_before: Option<OffsetDateTime> = old.try_get("not_before").map_err(db_err)?;
    let not_after: Option<OffsetDateTime> = old.try_get("not_after").map_err(db_err)?;
    let now = OffsetDateTime::now_utc();
    // Fail closed: ACTIVE + complete + current validity window required.
    validate_active_credential_window("ACTIVE", not_before, not_after, now)?;
    if old_fp == new_fingerprint {
        return Err(validation("Public key baru identik dengan credential aktif"));
    }
    let proof_issued_at = validate_proof_freshness(claimed_issued_at, now)?;
    let message = crypto::rotate_proof_message(&dev_s, &new_fingerprint, &old_id.to_string(), proof_issued_at, &nonce);
    if !crypto::verify_ed25519_signature(&new_pub, &message, &signature) {
        let new_key_id = crypto::credential_key_id(&new_fingerprint);
        drop(tx);
        audit::write_best_effort(
            &st.pool,
            AuditEntry::new(Some(fam), "USER", &actor_s, "credential.rotate", "security", "device_credential", &old_id.to_string(), "DENIED", &m)
                .details(json!({
                    "device_id": dev_s,
                    "reason": "invalid_proof_of_possession",
                    "new_key_id": new_key_id,
                })),
        )
        .await;
        return Err(ApiError::credential_signature_invalid("Bukti kepemilikan private key baru tidak valid"));
    }
    sqlx::query(
        "UPDATE device_credentials SET status = 'ROTATED', rotated_at = now(), rotated_by = $2
         WHERE credential_id = $1 AND status = 'ACTIVE'",
    )
    .bind(old_id)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let issued_at = now;
    let not_after = credential_not_after(issued_at);
    let new_key_id = crypto::credential_key_id(&new_fingerprint);
    let inserted = sqlx::query(
        "INSERT INTO device_credentials
            (device_id, credential_type, public_key_pem, fingerprint, key_id, status,
             issued_at, not_before, not_after, rotated_from_credential_id)
         VALUES ($1, 'KEY_PIN', $2, $3, $4, 'ACTIVE', $5, $5, $6, $7)
         RETURNING credential_id",
    )
    .bind(dev)
    .bind(&req.new_public_key_pem)
    .bind(&new_fingerprint)
    .bind(&new_key_id)
    .bind(issued_at)
    .bind(not_after)
    .bind(old_id)
    .fetch_one(&mut *tx)
    .await;
    let new_id: Uuid = match inserted {
        Ok(r) => r.try_get("credential_id").map_err(db_err)?,
        Err(e) if is_unique_violation(&e) => {
            if e.to_string().contains("idx_device_credentials_active") {
                return Err(ApiError::credential_invalid_state(
                    "Device sudah memiliki credential aktif (rotasi berjalan bersamaan)",
                ));
            }
            return Err(ApiError::device_already_enrolled("Public key tersebut sudah terdaftar pada device lain"));
        }
        Err(e) => return Err(db_err(e)),
    };
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(fam), "USER", &actor_s, "credential.rotated", "security", "device_credential", &new_id.to_string(), "SUCCESS", &m)
            .details(json!({
                "device_id": dev_s,
                "rotated_from": old_id.to_string(),
                "new_key_id": new_key_id,
                "not_after": format_ts(not_after),
            })),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(created(json!({
        "device_id": dev,
        "credential_id": new_id,
        "rotated_from": old_id,
        "key_id": new_key_id,
        "issued_at": format_ts(issued_at),
        "not_after": format_ts(not_after),
        "status": "ACTIVE",
    })))
}

pub async fn revoke_credential(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, device_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        reason: String,
        #[serde(default)]
        credential_id: String,
    }
    let fam = parse_uuid_path(&family_id, "Family")?;
    let dev = parse_uuid_path(&device_id, "Device")?;
    let req: Req = parse_body(&body, 8 << 10)?;
    let membership = authz::must_perm(&st.pool, user.user_id, fam, PERM_DEVICE_REVOKE).await?;
    let reason = req.reason.trim().to_string();
    if reason.is_empty() {
        return Err(validation("Alasan pencabutan wajib diisi"));
    }
    if reason.chars().count() > 200 {
        return Err(validation("Alasan terlalu panjang (maks 200 karakter)"));
    }
    let m = meta(&parts, &st);
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let owner: Option<Uuid> = sqlx::query_scalar("SELECT owner_user_id FROM devices WHERE device_id = $1 AND family_id = $2")
        .bind(dev)
        .bind(fam)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("Device tidak ditemukan"))?;
    authz::enforce_device_scope(&membership, owner)?;
    let cred_id_raw = req.credential_id.trim();
    let rows: Vec<Uuid> = if !cred_id_raw.is_empty() {
        let cid = Uuid::parse_str(cred_id_raw).map_err(|_| ApiError::not_found("Credential tidak ditemukan"))?;
        let updated: Option<Uuid> = sqlx::query_scalar(
            "UPDATE device_credentials
                SET status = 'REVOKED', revoked_at = now(), revoked_by = $3, revoke_reason = $4
              WHERE credential_id = $1 AND device_id = $2 AND status = 'ACTIVE'
              RETURNING credential_id",
        )
        .bind(cid)
        .bind(dev)
        .bind(user.user_id)
        .bind(&reason)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        match updated {
            Some(id) => vec![id],
            None => return Err(ApiError::credential_invalid_state("Credential tidak aktif atau bukan milik device ini")),
        }
    } else {
        let rows = sqlx::query_scalar(
            "UPDATE device_credentials
                SET status = 'REVOKED', revoked_at = now(), revoked_by = $2, revoke_reason = $3
              WHERE device_id = $1 AND status = 'ACTIVE'
              RETURNING credential_id",
        )
        .bind(dev)
        .bind(user.user_id)
        .bind(&reason)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        if rows.is_empty() {
            return Err(ApiError::credential_invalid_state("Tidak ada credential aktif untuk dicabut"));
        }
        rows
    };
    let actor = user.user_id.to_string();
    let dev_s = dev.to_string();
    let scope = if cred_id_raw.is_empty() { "all_active" } else { "single" };
    for id in &rows {
        audit::write_in_tx(
            &mut tx,
            AuditEntry::new(Some(fam), "USER", &actor, "credential.revoked", "security", "device_credential", &id.to_string(), "SUCCESS", &m)
                .details(json!({"device_id": dev_s, "reason": reason, "scope": scope})),
        )
        .await
        .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(ok(json!({
        "device_id": dev,
        "revoked_credentials": rows,
        "count": rows.len(),
    })))
}

// ---------------------------------------------------------------------------
// Audit list handler (lives here to avoid a second module)
// ---------------------------------------------------------------------------

pub async fn list_audit(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let fam = parse_uuid_path(&family_id, "Family")?;
    match authz::membership(&st.pool, user.user_id, fam).await? {
        Some(_) => {}
        None => return Err(ApiError::not_found("Keluarga tidak ditemukan")),
    }
    if !authz::has_perm(&st.pool, user.user_id, fam, authz::PERM_AUDIT_READ).await? {
        return Err(ApiError::forbidden_scope("Hak audit tidak mencukupi"));
    }
    let mut limit: i64 = 50;
    let mut offset: i64 = 0;
    if let Some(v) = q.get("limit").and_then(|s| s.parse::<i64>().ok()) {
        if (1..=200).contains(&v) {
            limit = v;
        }
    }
    if let Some(v) = q.get("offset").and_then(|s| s.parse::<i64>().ok()) {
        if v >= 0 {
            offset = v;
        }
    }
    let category = q.get("category").cloned().unwrap_or_default();
    let entries: Vec<AuditEntryDto> = audit::list(&st.pool, fam, &category, limit, offset).await?;
    Ok(ok(json!({ "items": entries })))
}

#[allow(dead_code)]
fn _keep(_: fn() -> Result<Response, ApiError>) {
    let _ = fn_for_assert;
}

fn fn_for_assert() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_validation() {
        assert!(is_valid_platform("ANDROID"));
        assert!(is_valid_platform("LINUX"));
        assert!(!is_valid_platform("android"), "platform check is case-sensitive like Go service");
        assert!(!is_valid_platform("PLAN9"));
    }

    #[test]
    fn trust_transition_table_matches_reference() {
        assert_eq!(from_states_for("PENDING"), vec!["UNKNOWN"]);
        assert_eq!(from_states_for("TRUSTED"), vec!["PENDING", "SUSPENDED"]);
        assert_eq!(from_states_for("SUSPENDED"), vec!["TRUSTED"]);
        assert_eq!(from_states_for("REJECTED"), vec!["PENDING"]);
        assert_eq!(from_states_for("REVOKED"), vec!["UNKNOWN", "PENDING", "TRUSTED", "SUSPENDED"]);
        assert!(from_states_for("UNKNOWN").is_empty());
        assert!(from_states_for("BOGUS").is_empty());
    }

    #[test]
    fn proof_freshness_window() {
        let now = time::macros::datetime!(2026-12-24 12:00:00 UTC);
        assert!(validate_proof_freshness(None, now).is_err());
        assert!(validate_proof_freshness(Some(now), now).is_ok());
        assert!(validate_proof_freshness(Some(now + time::Duration::seconds(61)), now).is_err());
        assert!(validate_proof_freshness(Some(now + time::Duration::seconds(59)), now).is_ok());
        assert!(validate_proof_freshness(Some(now - time::Duration::minutes(5)), now).is_ok());
        assert!(validate_proof_freshness(Some(now - time::Duration::minutes(5) - time::Duration::seconds(1)), now).is_err());
        // Sub-second precision is normalized away.
        let with_frac = now + time::Duration::milliseconds(500);
        assert_eq!(validate_proof_freshness(Some(with_frac), now).unwrap(), now);
    }

    #[test]
    fn nonce_bounds() {
        assert!(validate_proof_nonce("1234567").is_err());
        assert!(validate_proof_nonce("12345678").is_ok());
        let long = "x".repeat(129);
        assert!(validate_proof_nonce(&long).is_err());
        let max = "x".repeat(128);
        assert!(validate_proof_nonce(&max).is_ok());
    }

    #[test]
    fn credential_lifetime_is_90_days() {
        let t = time::macros::datetime!(2026-01-01 00:00:00 UTC);
        assert_eq!(credential_not_after(t), time::macros::datetime!(2026-04-01 00:00:00 UTC));
    }

    #[test]
    fn credential_window_validation_is_fail_closed() {
        let now = time::macros::datetime!(2026-12-24 12:00:00 UTC);
        let nb = now - time::Duration::hours(1);
        let na = now + time::Duration::hours(1);
        assert!(validate_active_credential_window("ACTIVE", Some(nb), Some(na), now).is_ok());

        let err = validate_active_credential_window("ACTIVE", Some(nb), None, now).unwrap_err();
        assert_eq!(err.0.code, fcp_core::error::CODE_CREDENTIAL_INVALID_STATE);

        let err = validate_active_credential_window("ACTIVE", None, Some(na), now).unwrap_err();
        assert_eq!(err.0.code, fcp_core::error::CODE_CREDENTIAL_INVALID_STATE);

        let err = validate_active_credential_window("REVOKED", Some(nb), Some(na), now).unwrap_err();
        assert_eq!(err.0.code, fcp_core::error::CODE_CREDENTIAL_INVALID_STATE);

        let err = validate_active_credential_window("ROTATED", Some(nb), Some(na), now).unwrap_err();
        assert_eq!(err.0.code, fcp_core::error::CODE_CREDENTIAL_INVALID_STATE);

        let err = validate_active_credential_window("ACTIVE", Some(now + time::Duration::minutes(10)), Some(na), now).unwrap_err();
        assert_eq!(err.0.code, fcp_core::error::CODE_CREDENTIAL_NOT_YET_VALID);

        let err = validate_active_credential_window("ACTIVE", Some(nb), Some(now - time::Duration::minutes(10)), now).unwrap_err();
        assert_eq!(err.0.code, fcp_core::error::CODE_CREDENTIAL_EXPIRED);
    }

    #[test]
    fn unreachable_conflict_helper_is_used() {
        // Ensures CODE_CONFLICT import stays meaningful for future error paths.
        let _ = ApiError::conflict(CODE_CONFLICT, "x");
    }
}
