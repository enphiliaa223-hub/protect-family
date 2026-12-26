//! PostgreSQL pool + forward-only migration runner.
//!
//! Reuses the EXISTING, UNCHANGED migrations `database/migrations/0001..0008`
//! (embedded at compile time). The `schema_migrations` bookkeeping table is
//! identical to the Go backend's, so both backends can run against the same
//! database without re-applying or diverging schema.

use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Postgres, Transaction};

use crate::config::Config;

/// (version, file name, SQL body). Versions are parsed from the `000N_` prefix.
const MIGRATIONS: &[(i32, &str, &str)] = &[
    (1, "0001_init.sql", include_str!("../../../../database/migrations/0001_init.sql")),
    (2, "0002_partitions_guardian.sql", include_str!("../../../../database/migrations/0002_partitions_guardian.sql")),
    (3, "0003_device_core.sql", include_str!("../../../../database/migrations/0003_device_core.sql")),
    (4, "0004_device_registry.sql", include_str!("../../../../database/migrations/0004_device_registry.sql")),
    (5, "0005_pairing_enroll.sql", include_str!("../../../../database/migrations/0005_pairing_enroll.sql")),
    (6, "0006_credential_lifecycle.sql", include_str!("../../../../database/migrations/0006_credential_lifecycle.sql")),
    (7, "0007_enrollment_key_staging.sql", include_str!("../../../../database/migrations/0007_enrollment_key_staging.sql")),
    (8, "0008_credential_not_before.sql", include_str!("../../../../database/migrations/0008_credential_not_before.sql")),
];

pub async fn connect(cfg: &Config) -> Result<PgPool, String> {
    let mut opts = PgConnectOptions::from_str(&cfg.database_url)
        .map_err(|e| format!("FCP_DATABASE_URL tidak valid: {e}"))?;
    if !cfg.search_path.trim().is_empty() {
        opts = opts.options([("search_path", cfg.search_path.trim().to_string())]);
    }
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(300))
        .max_lifetime(Duration::from_secs(1800))
        .connect_with(opts)
        .await
        .map_err(|e| format!("gagal konek ke database: {e}"))?;
    Ok(pool)
}

/// Applies pending migrations atomically under an advisory lock. Safe to run
/// concurrently from multiple API instances (the second waits, then sees the
/// versions already recorded).
pub async fn migrate(pool: &PgPool, search_path: &str) -> Result<(), String> {
    let mut tx: Transaction<'_, Postgres> = pool.begin().await.map_err(|e| e.to_string())?;
    if !search_path.trim().is_empty() {
        // search_path is validated by Config::from_env (identifier list only).
        sqlx::query(&format!("SET LOCAL search_path TO {}", search_path.trim()))
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("set search_path: {e}"))?;
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('fcp:migrate'))")
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version integer PRIMARY KEY,
            name text NOT NULL,
            applied_at timestamptz NOT NULL DEFAULT now()
        )",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("create schema_migrations: {e}"))?;

    let applied: Vec<i32> = sqlx::query_scalar("SELECT version FROM schema_migrations")
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

    for (version, name, body) in MIGRATIONS {
        if applied.contains(version) {
            continue;
        }
        sqlx::raw_sql(body)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("apply migration {name}: {e}"))?;
        sqlx::query("INSERT INTO schema_migrations (version, name) VALUES ($1, $2)")
            .bind(version)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("record migration {name}: {e}"))?;
    }
    tx.commit().await.map_err(|e| format!("commit migrations: {e}"))?;
    Ok(())
}
