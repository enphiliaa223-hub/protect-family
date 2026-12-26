//! Append-only audit writer + reader (hash chain compatible with Go).
//!
//! Known limitation preserved from the reference: audit is written in its own
//! transaction *after* the business transaction commits and failures are
//! swallowed (`let _ = ...`). This is security finding P1 (audit gap); closing
//! it requires moving audit inserts into the business transaction, which is a
//! follow-up tracked in docs/security-verification.md.

use fcp_core::audit::compute_entry_hash;
use fcp_core::error::AppError;
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::http::db_err;

#[derive(Debug, Clone)]
pub struct AuditEntry<'a> {
    pub family_id: Option<Uuid>,
    pub actor_type: &'a str,
    pub actor_id: &'a str,
    pub action: &'a str,
    pub category: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub result: &'a str,
    pub request_id: &'a str,
    pub ip: &'a str,
    pub user_agent: &'a str,
    pub details: Value,
}

impl<'a> AuditEntry<'a> {
    pub fn new(
        family_id: Option<Uuid>,
        actor_type: &'a str,
        actor_id: &'a str,
        action: &'a str,
        category: &'a str,
        target_type: &'a str,
        target_id: &'a str,
        result: &'a str,
        meta: &'a crate::http::Meta,
    ) -> Self {
        Self {
            family_id,
            actor_type,
            actor_id,
            action,
            category,
            target_type,
            target_id,
            result,
            request_id: &meta.request_id,
            ip: &meta.ip,
            user_agent: &meta.user_agent,
            details: json!({}),
        }
    }

    pub fn details(mut self, details: Value) -> Self {
        self.details = if details.is_null() { json!({}) } else { details };
        self
    }
}

/// Writes one audit entry inside an existing business transaction under the
/// per-chain advisory lock. The caller owns commit/rollback; this makes the
/// audit record and the business mutation atomic (P1 audit-integrity fix).
pub async fn write_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    e: AuditEntry<'_>,
) -> Result<String, sqlx::Error> {
    let created_at = fcp_core::audit::truncate_micros(OffsetDateTime::now_utc());
    let details = if e.details.is_null() { json!({}) } else { e.details.clone() };
    let details_json = fcp_core::audit::details_json(&details);
    let family_str = e.family_id.map(|u| u.to_string()).unwrap_or_default();
    let chain_key = fcp_core::audit::chain_key(&family_str);

    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(&chain_key)
        .execute(&mut **tx)
        .await?;

    let head = sqlx::query(
        "SELECT seq, entry_hash FROM audit_logs
         WHERE family_id IS NOT DISTINCT FROM $1
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(e.family_id)
    .fetch_optional(&mut **tx)
    .await?;
    let (prev_seq, prev_hash): (i64, String) = match head {
        Some(row) => (row.try_get("seq")?, row.try_get("entry_hash")?),
        None => (0, String::new()),
    };
    let seq = prev_seq + 1;
    let entry_hash = compute_entry_hash(&fcp_core::audit::AuditHashInput {
        prev_hash: &prev_hash,
        seq,
        created_at,
        family_id: &family_str,
        actor_type: e.actor_type,
        actor_id: e.actor_id,
        action: e.action,
        category: e.category,
        target_type: e.target_type,
        target_id: e.target_id,
        result: e.result,
        request_id: e.request_id,
        details: &details,
    });

    sqlx::query(
        "INSERT INTO audit_logs
            (family_id, actor_type, actor_id, action, category, target_type,
             target_id, result, request_id, ip, user_agent, details,
             seq, prev_hash, entry_hash, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14,$15,$16)",
    )
    .bind(e.family_id)
    .bind(e.actor_type)
    .bind(e.actor_id)
    .bind(e.action)
    .bind(e.category)
    .bind(e.target_type)
    .bind(e.target_id)
    .bind(e.result)
    .bind(e.request_id)
    .bind(e.ip)
    .bind(e.user_agent)
    .bind(details_json)
    .bind(seq)
    .bind(&prev_hash)
    .bind(&entry_hash)
    .bind(created_at)
    .execute(&mut **tx)
    .await?;
    Ok(entry_hash)
}

/// Writes one audit entry in its own transaction (legacy/best-effort path).
/// Prefer `write_in_tx` for state-changing operations that require audit
/// atomicity.
pub async fn write(pool: &PgPool, e: AuditEntry<'_>) -> Result<String, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let hash = write_in_tx(&mut tx, e).await?;
    tx.commit().await?;
    Ok(hash)
}

/// Fire-and-forget audit write: failures are logged, never returned.
pub async fn write_best_effort(pool: &PgPool, e: AuditEntry<'_>) {
    let action = e.action.to_string();
    if let Err(err) = write(pool, e).await {
        tracing::error!(error = %err, action = %action, "audit write failed (main operation already committed)");
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntryDto {
    pub audit_id: Uuid,
    pub family_id: String,
    pub actor_type: String,
    pub actor_id: String,
    pub action: String,
    pub category: String,
    pub target_type: String,
    pub target_id: String,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub details: Value,
    pub seq: i64,
    pub created_at: String,
}

pub fn format_ts(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

pub async fn list(
    pool: &PgPool,
    family_id: Uuid,
    category: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<AuditEntryDto>, AppError> {
    let limit = if !(1..=200).contains(&limit) { 50 } else { limit };
    let offset = offset.max(0);
    let sql = if category.is_empty() {
        "SELECT audit_id, family_id, actor_type, actor_id, action, category,
                target_type, target_id, result, request_id, ip, user_agent,
                details, seq, created_at
         FROM audit_logs WHERE family_id = $1
         ORDER BY seq DESC LIMIT $2 OFFSET $3"
    } else {
        "SELECT audit_id, family_id, actor_type, actor_id, action, category,
                target_type, target_id, result, request_id, ip, user_agent,
                details, seq, created_at
         FROM audit_logs WHERE family_id = $1 AND category = $2
         ORDER BY seq DESC LIMIT $3 OFFSET $4"
    };
    let rows = if category.is_empty() {
        sqlx::query(sql)
            .bind(family_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await
            .map_err(db_err)?
    } else {
        sqlx::query(sql)
            .bind(family_id)
            .bind(category)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await
            .map_err(db_err)?
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let fam: Option<Uuid> = row.try_get("family_id").map_err(db_err)?;
        let details: Value = row.try_get("details").map_err(db_err)?;
        let created: OffsetDateTime = row.try_get("created_at").map_err(db_err)?;
        out.push(AuditEntryDto {
            audit_id: row.try_get("audit_id").map_err(db_err)?,
            family_id: fam.map(|u| u.to_string()).unwrap_or_default(),
            actor_type: row.try_get("actor_type").map_err(db_err)?,
            actor_id: row.try_get("actor_id").map_err(db_err)?,
            action: row.try_get("action").map_err(db_err)?,
            category: row.try_get("category").map_err(db_err)?,
            target_type: row.try_get("target_type").map_err(db_err)?,
            target_id: row.try_get("target_id").map_err(db_err)?,
            result: row.try_get("result").map_err(db_err)?,
            request_id: row.try_get("request_id").map_err(db_err)?,
            ip: row.try_get("ip").map_err(db_err)?,
            user_agent: row.try_get("user_agent").map_err(db_err)?,
            details: if details.is_null() { json!({}) } else { details },
            seq: row.try_get("seq").map_err(db_err)?,
            created_at: format_ts(created),
        });
    }
    Ok(out)
}
