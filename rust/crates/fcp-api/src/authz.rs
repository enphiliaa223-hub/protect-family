//! RBAC helpers (membership + role permissions), server-side only.
//!
//! NOTE: like the Go reference, the scope check for ADULT_MEMBER
//! (`owner_user_id` on devices) is intentionally NOT invented here; it is
//! tracked as security finding P1 in docs/security-verification.md.

use fcp_core::error::AppError;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub const PERM_FAMILY_READ: &str = "family:read";
pub const PERM_FAMILY_MANAGE: &str = "family:manage";
pub const PERM_MEMBER_INVITE: &str = "member:invite";
pub const PERM_MEMBER_MANAGE: &str = "member:manage";
pub const PERM_SETTINGS_MANAGE: &str = "settings:manage";
pub const PERM_AUDIT_READ: &str = "audit:read";
pub const PERM_ACCOUNT_SELF: &str = "acct:self";
pub const PERM_DEVICE_READ: &str = "device:read";
pub const PERM_DEVICE_PAIR: &str = "device:pair";
pub const PERM_DEVICE_CONTROL: &str = "device:control";
pub const PERM_DEVICE_SUSPEND: &str = "device:suspend";
pub const PERM_DEVICE_UNSUSPEND: &str = "device:unsuspend";
pub const PERM_DEVICE_REVOKE: &str = "device:revoke";
pub const PERM_DEVICE_ROTATE: &str = "device:rotate";
pub const PERM_PAIRING_APPROVE: &str = "pairing:approve";

#[derive(Debug, Clone)]
pub struct Membership {
    pub member_id: Uuid,
    pub user_id: Uuid,
    pub role_key: String,
    pub status: String,
    pub age_band: String,
}

/// Active membership (no user/family status check) — family service semantics.
pub async fn membership(pool: &PgPool, user_id: Uuid, family_id: Uuid) -> Result<Option<Membership>, AppError> {
    let row = sqlx::query(
        "SELECT family_member_id, user_id, role_key, status, age_band
         FROM family_members
         WHERE family_id = $1 AND user_id = $2 AND status = 'ACTIVE'",
    )
    .bind(family_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| crate::http::db_err(e))?;
    Ok(row.map(|r| Membership {
        member_id: r.try_get("family_member_id").unwrap_or_default(),
        user_id: r.try_get("user_id").unwrap_or_default(),
        role_key: r.try_get("role_key").unwrap_or_default(),
        status: r.try_get("status").unwrap_or_default(),
        age_band: r.try_get("age_band").unwrap_or_default(),
    }))
}

/// Device-service `mustMember`: membership + active user + active family.
/// Non-members get 404 to avoid family enumeration.
pub async fn must_member(pool: &PgPool, user_id: Uuid, family_id: Uuid) -> Result<Membership, AppError> {
    let row = sqlx::query(
        "SELECT u.status AS user_status, f.status AS family_status
         FROM users u, families f
         WHERE u.user_id = $1 AND f.family_id = $2",
    )
    .bind(user_id)
    .bind(family_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| crate::http::db_err(e))?;
    let Some(row) = row else {
        return Err(AppError::not_found("Family tidak ditemukan"));
    };
    let user_status: String = row.try_get("user_status").map_err(|e| crate::http::db_err(e))?;
    let family_status: String = row.try_get("family_status").map_err(|e| crate::http::db_err(e))?;
    if user_status != "ACTIVE" || family_status != "ACTIVE" {
        return Err(AppError::forbidden("Akun atau family tidak aktif"));
    }
    match membership(pool, user_id, family_id).await? {
        Some(m) => Ok(m),
        None => Err(AppError::not_found("Family tidak ditemukan")),
    }
}

pub async fn permissions(pool: &PgPool, user_id: Uuid, family_id: Uuid) -> Result<Vec<String>, AppError> {
    let rows = sqlx::query(
        "SELECT rp.permission_key
         FROM family_members fm
         JOIN role_permissions rp ON rp.role_key = fm.role_key
         WHERE fm.family_id = $1 AND fm.user_id = $2 AND fm.status = 'ACTIVE'",
    )
    .bind(family_id)
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| crate::http::db_err(e))?;
    rows.into_iter()
        .map(|r| r.try_get::<String, _>("permission_key").map_err(|e| <AppError as From<_>>::from(crate::http::db_err(e))))
        .collect()
}

pub async fn has_perm(pool: &PgPool, user_id: Uuid, family_id: Uuid, perm: &str) -> Result<bool, AppError> {
    Ok(permissions(pool, user_id, family_id).await?.iter().any(|p| p == perm))
}

pub async fn require_perm(pool: &PgPool, user_id: Uuid, family_id: Uuid, perm: &str) -> Result<(), AppError> {
    if has_perm(pool, user_id, family_id, perm).await? {
        Ok(())
    } else {
        Err(AppError::forbidden_scope("Tindakan ini tidak diizinkan untuk peran Anda"))
    }
}

/// mustPerm = mustMember + permission.
pub async fn must_perm(pool: &PgPool, user_id: Uuid, family_id: Uuid, perm: &str) -> Result<Membership, AppError> {
    let m = must_member(pool, user_id, family_id).await?;
    require_perm(pool, user_id, family_id, perm).await?;
    Ok(m)
}

/// Enforces ADULT_MEMBER device ownership scope (P1 fix).
/// ADULT_MEMBER may only act on devices they own (`owner_user_id == user_id`).
/// OWNER/GUARDIAN remain family-wide by default (open decision B3).
/// If owner_user_id is NULL, ADULT_MEMBER is denied (fail closed).
pub fn enforce_device_scope(m: &Membership, owner_user_id: Option<Uuid>) -> Result<(), AppError> {
    if m.role_key != "ADULT_MEMBER" {
        return Ok(());
    }
    match owner_user_id {
        Some(owner) if owner == m.user_id => Ok(()),
        _ => Err(AppError::forbidden_scope(
            "ADULT_MEMBER hanya boleh mengakses perangkat miliknya sendiri",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(role: &str, user: Uuid) -> Membership {
        Membership { member_id: Uuid::new_v4(), user_id: user, role_key: role.to_string(), status: "ACTIVE".into(), age_band: "ADULT".into() }
    }

    #[test]
    fn adult_member_scope_is_owner_only() {
        let user = Uuid::new_v4();
        let other = Uuid::new_v4();
        let m = member("ADULT_MEMBER", user);
        assert!(enforce_device_scope(&m, Some(user)).is_ok());
        assert!(enforce_device_scope(&m, Some(other)).is_err());
        assert!(enforce_device_scope(&m, None).is_err(), "null owner must fail closed");
    }

    #[test]
    fn owner_and_guardian_are_family_wide() {
        let user = Uuid::new_v4();
        let other = Uuid::new_v4();
        assert!(enforce_device_scope(&member("OWNER", user), Some(other)).is_ok());
        assert!(enforce_device_scope(&member("GUARDIAN", user), None).is_ok());
    }
}
