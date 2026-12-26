//! Family Space: families, members, roles, invitations, confirmations, settings.
//! Contracts mirror `internal/family/service.go` + `handlers_family.go`.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::response::Response;
use crate::http::ApiError;
use fcp_core::error::{CODE_CONFIRMATION_COMPLETED, CODE_CONFIRMATION_EXPIRED, CODE_CONFLICT};
use fcp_core::pairing::{generate_opaque_token, hash_opaque_token};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::{self, format_ts, AuditEntry};
use crate::auth::validate_email;
use crate::authz::{self, PERM_FAMILY_READ, PERM_MEMBER_INVITE, PERM_MEMBER_MANAGE, PERM_SETTINGS_MANAGE};
use crate::http::{accepted, created, db_err, is_unique_violation, meta, ok, parse_body, validation, AuthUser};
use crate::state::AppState;

pub const CONFIRM_KIND_ROLE_CHANGE: &str = "member_role_change";
pub const ASSIGNABLE_ROLES: [&str; 3] = ["GUARDIAN", "ADULT_MEMBER", "RESTRICTED_MEMBER"];

// ---------------------------------------------------------------------------
// Authorization helpers (family service semantics: membership only, 404 if not a member)
// ---------------------------------------------------------------------------

async fn must_member(pool: &PgPool, user_id: Uuid, family_id: Uuid) -> Result<authz::Membership, ApiError> {
    match authz::membership(pool, user_id, family_id).await? {
        Some(m) => Ok(m),
        None => Err(ApiError::not_found("Family tidak ditemukan")),
    }
}

async fn member_or_perm(pool: &PgPool, user_id: Uuid, family_id: Uuid, perm: &str) -> Result<authz::Membership, ApiError> {
    let m = must_member(pool, user_id, family_id).await?;
    authz::require_perm(pool, user_id, family_id, perm).await?;
    Ok(m)
}

fn parse_uuid(raw: &str, what: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| ApiError::not_found(format!("{what} tidak ditemukan")))
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct FamilyDto {
    pub family_id: Uuid,
    pub name: String,
    pub owner_user_id: Uuid,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

fn row_to_family(row: &sqlx::postgres::PgRow) -> Result<FamilyDto, ApiError> {
    let created: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
    let updated: OffsetDateTime = row.try_get("updated_at").map_err(db_err)?;
    Ok(FamilyDto {
        family_id: row.try_get("family_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        owner_user_id: row.try_get("owner_user_id").map_err(db_err)?,
        status: row.try_get("status").map_err(db_err)?,
        created_at: format_ts(created),
        updated_at: format_ts(updated),
    })
}

#[derive(Debug, Serialize)]
pub struct MemberDto {
    pub family_member_id: Uuid,
    pub family_id: Uuid,
    pub user_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub role: String,
    pub status: String,
    pub age_band: String,
    pub joined_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
pub struct RoleDto {
    pub role_key: String,
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct InvitationDto {
    pub invitation_id: Uuid,
    pub family_id: Uuid,
    pub invited_email: String,
    pub role: String,
    pub status: String,
    pub expires_at: String,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct InviteResultDto {
    #[serde(flatten)]
    pub invitation: InvitationDto,
    pub token: String,
}

#[derive(Debug, Serialize)]
pub struct ConfirmationDto {
    pub confirmation_id: Uuid,
    pub family_id: Uuid,
    pub kind: String,
    pub status: String,
    pub expires_at: String,
    pub created_at: String,
    pub payload: Value,
}

// ---------------------------------------------------------------------------
// Families
// ---------------------------------------------------------------------------

pub async fn list_families(State(st): State<AppState>, user: AuthUser) -> Result<Response, ApiError> {
    let list = crate::auth::list_families_for_user(&st.pool, user.user_id).await?;
    Ok(ok(list))
}

pub async fn create_family(
    State(st): State<AppState>,
    user: AuthUser,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        name: String,
    }
    let req: Req = parse_body(&body, 16 << 10)?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(validation("Nama family wajib diisi (maks 120 karakter)"));
    }
    let m = meta(&parts, &st);
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let fam = sqlx::query(
        "INSERT INTO families (name, owner_user_id) VALUES ($1, $2)
         RETURNING family_id, name, owner_user_id, status, created_at, updated_at",
    )
    .bind(&name)
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let fam = row_to_family(&fam)?;
    sqlx::query("INSERT INTO family_members (family_id, user_id, role_key) VALUES ($1, $2, 'OWNER')")
        .bind(fam.family_id)
        .bind(user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query("INSERT INTO family_settings (family_id) VALUES ($1)")
        .bind(fam.family_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let actor = user.user_id.to_string();
    let target = fam.family_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            Some(fam.family_id),
            "USER",
            &actor,
            "family.create",
            "activity",
            "family",
            &target,
            "SUCCESS",
            &m,
        ),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(created(fam))
}

pub async fn get_family(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid(&family_id, "Family")?;
    let membership = must_member(&st.pool, user.user_id, family_id).await?;
    let row = sqlx::query(
        "SELECT family_id, name, owner_user_id, status, created_at, updated_at
         FROM families WHERE family_id = $1",
    )
    .bind(family_id)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("Family tidak ditemukan"))?;
    let fam = row_to_family(&row)?;
    Ok(ok(json!({
        "family": fam,
        "membership": {"role": membership.role_key, "status": membership.status},
    })))
}

pub async fn list_members(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid(&family_id, "Family")?;
    member_or_perm(&st.pool, user.user_id, family_id, PERM_FAMILY_READ).await?;
    let rows = sqlx::query(
        "SELECT fm.family_member_id, fm.family_id, fm.user_id, u.display_name, u.email,
                fm.role_key, fm.status, fm.age_band, fm.joined_at, fm.updated_at
         FROM family_members fm JOIN users u ON u.user_id = fm.user_id
         WHERE fm.family_id = $1 AND fm.status = 'ACTIVE'
         ORDER BY fm.joined_at ASC",
    )
    .bind(family_id)
    .fetch_all(&st.pool)
    .await
    .map_err(db_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let joined: OffsetDateTime = row.try_get("joined_at").map_err(db_err)?;
        let updated: OffsetDateTime = row.try_get("updated_at").map_err(db_err)?;
        out.push(MemberDto {
            family_member_id: row.try_get("family_member_id").map_err(db_err)?,
            family_id: row.try_get("family_id").map_err(db_err)?,
            user_id: row.try_get("user_id").map_err(db_err)?,
            display_name: Some(row.try_get("display_name").map_err(db_err)?),
            email: Some(row.try_get("email").map_err(db_err)?),
            role: row.try_get("role_key").map_err(db_err)?,
            status: row.try_get("status").map_err(db_err)?,
            age_band: row.try_get("age_band").map_err(db_err)?,
            joined_at: format_ts(joined),
            updated_at: format_ts(updated),
        });
    }
    Ok(ok(out))
}

pub async fn list_roles(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid(&family_id, "Family")?;
    member_or_perm(&st.pool, user.user_id, family_id, PERM_FAMILY_READ).await?;
    let rows = sqlx::query(
        "SELECT r.role_key, r.name, r.description, rp.permission_key
         FROM roles r LEFT JOIN role_permissions rp ON rp.role_key = r.role_key
         WHERE r.is_system
         ORDER BY r.role_key, rp.permission_key",
    )
    .fetch_all(&st.pool)
    .await
    .map_err(db_err)?;
    let mut out: Vec<RoleDto> = Vec::new();
    for row in rows {
        let key: String = row.try_get("role_key").map_err(db_err)?;
        let perm: Option<String> = row.try_get("permission_key").map_err(db_err)?;
        if let Some(existing) = out.iter_mut().find(|r| r.role_key == key) {
            if let Some(p) = perm {
                existing.permissions.push(p);
            }
        } else {
            out.push(RoleDto {
                role_key: key,
                name: row.try_get("name").map_err(db_err)?,
                description: row.try_get("description").map_err(db_err)?,
                permissions: perm.into_iter().collect(),
            });
        }
    }
    Ok(ok(out))
}

// ---------------------------------------------------------------------------
// Invitations
// ---------------------------------------------------------------------------

pub async fn create_invitation(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        email: String,
        role: String,
    }
    let family_id = parse_uuid(&family_id, "Family")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    member_or_perm(&st.pool, user.user_id, family_id, PERM_MEMBER_INVITE).await?;
    let email = validate_email(&req.email).ok_or_else(|| validation("Email tidak valid"))?;
    if !ASSIGNABLE_ROLES.contains(&req.role.as_str()) {
        return Err(validation("Role undangan tidak valid"));
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM family_members fm JOIN users u ON u.user_id = fm.user_id
                       WHERE fm.family_id = $1 AND u.email = $2 AND fm.status = 'ACTIVE')",
    )
    .bind(family_id)
    .bind(&email)
    .fetch_one(&st.pool)
    .await
    .map_err(db_err)?;
    if exists {
        return Err(ApiError::conflict(CODE_CONFLICT, "Email tersebut sudah menjadi anggota keluarga ini"));
    }
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM invitations WHERE family_id = $1 AND invited_email = $2
                       AND status = 'PENDING' AND expires_at > now())",
    )
    .bind(family_id)
    .bind(&email)
    .fetch_one(&st.pool)
    .await
    .map_err(db_err)?;
    if pending {
        return Err(ApiError::conflict(CODE_CONFLICT, "Undangan untuk email ini masih berlaku"));
    }
    let (raw, hash) = generate_opaque_token().map_err(|_| crate::http::internal())?;
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let row = sqlx::query(
        "INSERT INTO invitations (family_id, invited_email, role_key, token_hash, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))
         RETURNING invitation_id, family_id, invited_email, role_key, status, expires_at, created_at",
    )
    .bind(family_id)
    .bind(&email)
    .bind(&req.role)
    .bind(&hash)
    .bind(user.user_id)
    .bind(st.cfg.invitation_ttl.as_secs_f64())
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let m = meta(&parts, &st);
    let actor = user.user_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(Some(family_id), "USER", &actor, "member.invite", "member", "user", &email, "SUCCESS", &m),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    let expires: OffsetDateTime = row.try_get("expires_at").map_err(db_err)?;
    let created_at: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
    Ok(created(InviteResultDto {
        invitation: InvitationDto {
            invitation_id: row.try_get("invitation_id").map_err(db_err)?,
            family_id: row.try_get("family_id").map_err(db_err)?,
            invited_email: row.try_get("invited_email").map_err(db_err)?,
            role: row.try_get("role_key").map_err(db_err)?,
            status: row.try_get("status").map_err(db_err)?,
            expires_at: format_ts(expires),
            created_at: format_ts(created_at),
        },
        token: raw,
    }))
}

pub async fn list_invitations(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid(&family_id, "Family")?;
    member_or_perm(&st.pool, user.user_id, family_id, PERM_MEMBER_INVITE).await?;
    let rows = sqlx::query(
        "SELECT invitation_id, family_id, invited_email, role_key, status, expires_at, created_at
         FROM invitations WHERE family_id = $1 ORDER BY created_at DESC LIMIT 100",
    )
    .bind(family_id)
    .fetch_all(&st.pool)
    .await
    .map_err(db_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let expires: OffsetDateTime = row.try_get("expires_at").map_err(db_err)?;
        let created_at: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
        out.push(InvitationDto {
            invitation_id: row.try_get("invitation_id").map_err(db_err)?,
            family_id: row.try_get("family_id").map_err(db_err)?,
            invited_email: row.try_get("invited_email").map_err(db_err)?,
            role: row.try_get("role_key").map_err(db_err)?,
            status: row.try_get("status").map_err(db_err)?,
            expires_at: format_ts(expires),
            created_at: format_ts(created_at),
        });
    }
    Ok(ok(out))
}

pub async fn accept_invitation(
    State(st): State<AppState>,
    user: AuthUser,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        token: String,
        #[serde(default)]
        age_band: String,
    }
    let req: Req = parse_body(&body, 16 << 10)?;
    if !req.age_band.is_empty() && req.age_band != "ADULT" && req.age_band != "MINOR" {
        return Err(validation("age_band harus ADULT atau MINOR"));
    }
    let effective_age_band = if req.age_band.is_empty() { "UNSPECIFIED".to_string() } else { req.age_band };
    let hash = hash_opaque_token(&req.token);
    let m = meta(&parts, &st);
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let inv = sqlx::query(
        "SELECT invitation_id, family_id, role_key, expires_at, status, created_by
         FROM invitations WHERE token_hash = $1 FOR UPDATE",
    )
    .bind(&hash)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::new("INVITATION_INVALID", 400, "Undangan tidak valid"))?;
    let inv_id: Uuid = inv.try_get("invitation_id").map_err(db_err)?;
    let family_id: Uuid = inv.try_get("family_id").map_err(db_err)?;
    let role_key: String = inv.try_get("role_key").map_err(db_err)?;
    let expires: OffsetDateTime = inv.try_get("expires_at").map_err(db_err)?;
    let status: String = inv.try_get("status").map_err(db_err)?;
    let invited_by: Option<Uuid> = inv.try_get("created_by").map_err(db_err)?;
    if status != "PENDING" {
        return Err(ApiError::new("INVITATION_USED", 409, "Undangan sudah digunakan"));
    }
    if OffsetDateTime::now_utc() > expires {
        return Err(ApiError::new("INVITATION_EXPIRED", 400, "Undangan sudah kedaluwarsa"));
    }
    let inserted = sqlx::query(
        "INSERT INTO family_members (family_id, user_id, role_key, age_band, invited_by)
         VALUES ($1, $2, $3, $4, $5) RETURNING family_member_id",
    )
    .bind(family_id)
    .bind(user.user_id)
    .bind(&role_key)
    .bind(&effective_age_band)
    .bind(invited_by)
    .fetch_one(&mut *tx)
    .await;
    if let Err(e) = inserted {
        if is_unique_violation(&e) {
            return Err(ApiError::conflict(CODE_CONFLICT, "Anda sudah menjadi anggota keluarga ini"));
        }
        return Err(db_err(e));
    }
    sqlx::query("UPDATE invitations SET status = 'ACCEPTED', used_at = now() WHERE invitation_id = $1")
        .bind(inv_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let fam_row = sqlx::query(
        "SELECT family_id, name, owner_user_id, status, created_at, updated_at
         FROM families WHERE family_id = $1",
    )
    .bind(family_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let fam = row_to_family(&fam_row)?;
    let actor = user.user_id.to_string();
    let inv_str = inv_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            Some(family_id),
            "USER",
            &actor,
            "member.accepted",
            "member",
            "invitation",
            &inv_str,
            "SUCCESS",
            &m,
        )
        .details(json!({"role": role_key, "age_band": effective_age_band})),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(ok(json!({
        "family": fam,
        "membership": {"role": role_key, "status": "ACTIVE"},
    })))
}

// ---------------------------------------------------------------------------
// Confirmations (dual confirmation for role changes)
// ---------------------------------------------------------------------------

pub async fn update_member_role(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, member_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        role: String,
    }
    let family_id = parse_uuid(&family_id, "Family")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    member_or_perm(&st.pool, user.user_id, family_id, PERM_MEMBER_MANAGE).await?;
    if !ASSIGNABLE_ROLES.contains(&req.role.as_str()) {
        return Err(validation("Role tujuan tidak valid"));
    }
    let member_id = Uuid::parse_str(&member_id).map_err(|_| ApiError::not_found("Anggota tidak ditemukan"))?;
    let target = sqlx::query(
        "SELECT user_id, role_key FROM family_members
         WHERE family_member_id = $1 AND family_id = $2 AND status = 'ACTIVE'",
    )
    .bind(member_id)
    .bind(family_id)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("Anggota tidak ditemukan"))?;
    let target_user_id: Uuid = target.try_get("user_id").map_err(db_err)?;
    let from_role: String = target.try_get("role_key").map_err(db_err)?;
    if from_role == "OWNER" {
        return Err(ApiError::forbidden("Peran pemilik family tidak dapat diubah"));
    }
    if from_role == req.role {
        return Err(ApiError::conflict(CODE_CONFLICT, "Anggota sudah memiliki peran tersebut"));
    }
    let payload = json!({
        "member_id": member_id.to_string(),
        "user_id": target_user_id.to_string(),
        "family_id": family_id.to_string(),
        "from_role": from_role,
        "to_role": req.role,
    });
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    let row = sqlx::query(
        "INSERT INTO confirmations (family_id, kind, payload, actor_user_id, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))
         RETURNING confirmation_id, family_id, kind, status, expires_at, created_at, payload",
    )
    .bind(family_id)
    .bind(CONFIRM_KIND_ROLE_CHANGE)
    .bind(sqlx::types::Json(&payload))
    .bind(user.user_id)
    .bind(st.cfg.confirmation_ttl.as_secs_f64())
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let dto = row_to_confirmation(&row)?;
    let m = meta(&parts, &st);
    let actor = user.user_id.to_string();
    let member_str = member_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            Some(family_id),
            "USER",
            &actor,
            "member.role_change.initiated",
            "member",
            "family_member",
            &member_str,
            "SUCCESS",
            &m,
        )
        .details(json!({"from_role": from_role, "to_role": req.role})),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(accepted(dto))
}

fn row_to_confirmation(row: &sqlx::postgres::PgRow) -> Result<ConfirmationDto, ApiError> {
    let expires: OffsetDateTime = row.try_get("expires_at").map_err(db_err)?;
    let created_at: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
    let payload: Value = row.try_get("payload").map_err(db_err)?;
    Ok(ConfirmationDto {
        confirmation_id: row.try_get("confirmation_id").map_err(db_err)?,
        family_id: row.try_get("family_id").map_err(db_err)?,
        kind: row.try_get("kind").map_err(db_err)?,
        status: row.try_get("status").map_err(db_err)?,
        expires_at: format_ts(expires),
        created_at: format_ts(created_at),
        payload: if payload.is_null() { json!({}) } else { payload },
    })
}

pub async fn approve_confirmation(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id, confirmation_id)): Path<(String, String)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        approved: Option<bool>,
    }
    let family_id = parse_uuid(&family_id, "Family")?;
    let req: Req = parse_body(&body, 16 << 10)?;
    let approved = req.approved.ok_or_else(|| validation("approved wajib diisi"))?;
    member_or_perm(&st.pool, user.user_id, family_id, PERM_MEMBER_MANAGE).await?;
    let confirmation_id = Uuid::parse_str(&confirmation_id)
        .map_err(|_| ApiError::not_found("Konfirmasi tidak ditemukan"))?;
    let row = sqlx::query(
        "SELECT confirmation_id, family_id, kind, status, expires_at, created_at, payload, actor_user_id
         FROM confirmations WHERE confirmation_id = $1 AND family_id = $2",
    )
    .bind(confirmation_id)
    .bind(family_id)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("Konfirmasi tidak ditemukan"))?;
    let mut dto = row_to_confirmation(&row)?;
    let initiator: Uuid = row.try_get("actor_user_id").map_err(db_err)?;
    if dto.status != "PENDING" {
        return Err(ApiError::conflict(CODE_CONFIRMATION_COMPLETED, "Konfirmasi sudah diproses"));
    }
    let expires: OffsetDateTime = row.try_get("expires_at").map_err(db_err)?;
    if OffsetDateTime::now_utc() > expires {
        return Err(ApiError::new(CODE_CONFIRMATION_EXPIRED, 400, "Konfirmasi sudah kedaluwarsa"));
    }
    if initiator == user.user_id {
        return Err(ApiError::forbidden("Pemrakarsa tidak dapat menyetujui konfirmasi sendiri"));
    }
    let target_user_id = dto
        .payload
        .get("user_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(crate::http::internal)?;
    if target_user_id == user.user_id {
        return Err(ApiError::forbidden("Anda tidak dapat menyetujui perubahan peran Anda sendiri"));
    }
    let m = meta(&parts, &st);
    let actor = user.user_id.to_string();
    let conf_str = confirmation_id.to_string();

    if !approved {
        let mut tx = st.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "UPDATE confirmations SET status = 'REJECTED', completed_at = now(), completed_by = $1
             WHERE confirmation_id = $2",
        )
        .bind(user.user_id)
        .bind(confirmation_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        audit::write_in_tx(
            &mut tx,
            AuditEntry::new(
                Some(family_id),
                "USER",
                &actor,
                "member.role_change.rejected",
                "member",
                "confirmation",
                &conf_str,
                "DENIED",
                &m,
            )
            .details(dto.payload.clone()),
        )
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        dto.status = "REJECTED".to_string();
        return Ok(ok(dto));
    }

    let from_role = dto.payload.get("from_role").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let to_role = dto.payload.get("to_role").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let member_id = dto
        .payload
        .get("member_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(crate::http::internal)?;
    let current = sqlx::query(
        "SELECT role_key FROM family_members
         WHERE family_member_id = $1 AND family_id = $2 AND status = 'ACTIVE'",
    )
    .bind(member_id)
    .bind(family_id)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_err)?;
    let Some(current) = current else {
        return Err(ApiError::conflict(CODE_CONFLICT, "Anggota target tidak lagi aktif"));
    };
    let current_role: String = current.try_get("role_key").map_err(db_err)?;
    if current_role != from_role {
        return Err(ApiError::conflict(CODE_CONFLICT, "State berubah sejak konfirmasi dibuat"));
    }

    let mut tx = st.pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "UPDATE family_members SET role_key = $1, updated_by = $2, updated_at = now()
         WHERE family_member_id = $3",
    )
    .bind(&to_role)
    .bind(user.user_id)
    .bind(member_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "UPDATE confirmations SET status = 'APPROVED', completed_at = now(), completed_by = $1
         WHERE confirmation_id = $2",
    )
    .bind(user.user_id)
    .bind(confirmation_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let member_str = member_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            Some(family_id),
            "USER",
            &actor,
            "member.role_change",
            "member",
            "family_member",
            &member_str,
            "SUCCESS",
            &m,
        )
        .details(json!({"from_role": from_role, "to_role": to_role})),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    dto.status = "APPROVED".to_string();
    Ok(ok(dto))
}

pub async fn list_confirmations(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid(&family_id, "Family")?;
    member_or_perm(&st.pool, user.user_id, family_id, PERM_MEMBER_MANAGE).await?;
    let status_filter = q.get("status").cloned().unwrap_or_default();
    let rows = if status_filter.is_empty() {
        sqlx::query(
            "SELECT confirmation_id, family_id, kind, status, expires_at, created_at, payload
             FROM confirmations WHERE family_id = $1 ORDER BY created_at DESC LIMIT 50",
        )
        .bind(family_id)
        .fetch_all(&st.pool)
        .await
        .map_err(db_err)?
    } else {
        sqlx::query(
            "SELECT confirmation_id, family_id, kind, status, expires_at, created_at, payload
             FROM confirmations WHERE family_id = $1 AND status = $2 ORDER BY created_at DESC LIMIT 50",
        )
        .bind(family_id)
        .bind(&status_filter)
        .fetch_all(&st.pool)
        .await
        .map_err(db_err)?
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_confirmation(&row)?);
    }
    Ok(ok(out))
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

pub async fn get_settings(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
) -> Result<Response, ApiError> {
    let family_id = parse_uuid(&family_id, "Family")?;
    member_or_perm(&st.pool, user.user_id, family_id, PERM_FAMILY_READ).await?;
    let row = sqlx::query("SELECT prefs, updated_at FROM family_settings WHERE family_id = $1")
        .bind(family_id)
        .fetch_optional(&st.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("Family tidak ditemukan"))?;
    let prefs: Value = row.try_get("prefs").map_err(db_err)?;
    let updated: OffsetDateTime = row.try_get("updated_at").map_err(db_err)?;
    Ok(ok(json!({
        "prefs": if prefs.is_null() { json!({}) } else { prefs },
        "updated_at": format_ts(updated),
    })))
}

pub async fn update_settings(
    State(st): State<AppState>,
    user: AuthUser,
    Path((family_id,)): Path<(String,)>,
    parts: Parts,
    body: Bytes,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Req {
        prefs: Option<Value>,
    }
    let family_id = parse_uuid(&family_id, "Family")?;
    let req: Req = parse_body(&body, 64 << 10)?;
    let prefs = req.prefs.ok_or_else(|| validation("prefs wajib diisi"))?;
    if !prefs.is_object() {
        return Err(validation("Format permintaan tidak valid"));
    }
    member_or_perm(&st.pool, user.user_id, family_id, PERM_SETTINGS_MANAGE).await?;
    let mut tx = st.pool.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE family_settings SET prefs = $1, updated_at = now() WHERE family_id = $2")
        .bind(sqlx::types::Json(&prefs))
        .bind(family_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let m = meta(&parts, &st);
    let actor = user.user_id.to_string();
    let fam_str = family_id.to_string();
    audit::write_in_tx(
        &mut tx,
        AuditEntry::new(
            Some(family_id),
            "USER",
            &actor,
            "family.settings.update",
            "activity",
            "family",
            &fam_str,
            "SUCCESS",
            &m,
        ),
    )
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(ok(json!({
        "prefs": prefs,
        "updated_at": format_ts(OffsetDateTime::now_utc()),
    })))
}


