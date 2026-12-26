//! Runtime configuration. Environment variable names mirror the Go backend
//! (`FCP_*`, see PROTECTION_FAMILY_HANDOFF.md Appendix A) so deployments and
//! test harnesses can switch binaries without changing configuration.

use std::net::SocketAddr;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    pub env: String,
    pub http_addr: String,
    pub database_url: String,
    /// PostgreSQL `search_path` (e.g. `public` or a test schema). Validated to a
    /// simple identifier list before being interpolated into `SET search_path`.
    pub search_path: String,
    pub run_migrations: bool,
    pub access_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    pub invitation_ttl: Duration,
    pub confirmation_ttl: Duration,
    pub pairing_ttl: Duration,
    pub pairing_max_attempts: i64,
    pub pairing_pepper: Vec<u8>,
    pub rate_limit_enabled: bool,
    pub auth_limit: u32,
    pub auth_window: Duration,
    pub general_limit: u32,
    pub general_window: Duration,
    pub pairing_redeem_limit: u32,
    pub pairing_redeem_window: Duration,
    pub pairing_create_limit: u32,
    pub pairing_create_window: Duration,
    /// Comma-separated peer IPs / CIDRs allowed to supply `X-Forwarded-For`.
    /// Empty by default: the header is ignored and the TCP peer address is used
    /// (fixes the Go finding where XFF was trusted unconditionally).
    pub trusted_proxies: Vec<String>,
}

fn env_str(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_u32(key: &str, default: u32) -> u32 {
    std::env::var(key).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn env_i64(key: &str, default: i64) -> i64 {
    std::env::var(key).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Parses durations like Go's `config.EnvDur`: accepts `60s`, `15m`, `24h`, `7d`,
/// or a bare integer (seconds).
pub fn parse_duration(raw: &str) -> Option<Duration> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let (num, unit) = raw.split_at(raw.len() - 1);
    let n: u64 = num.trim().parse().ok()?;
    match unit {
        "s" => Some(Duration::from_secs(n)),
        "m" => Some(Duration::from_secs(n * 60)),
        "h" => Some(Duration::from_secs(n * 3600)),
        "d" => Some(Duration::from_secs(n * 86400)),
        _ => None,
    }
}

fn env_dur(key: &str, default: Duration) -> Duration {
    std::env::var(key).ok().and_then(|v| parse_duration(&v)).unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}

/// Validates a `search_path` value: comma-separated SQL identifiers, optionally
/// with `pg_catalog`/`public`/quoted-free names. Rejects anything else to
/// prevent SQL injection through configuration.
pub fn validate_search_path(path: &str) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    for part in trimmed.split(',') {
        let ident = part.trim().trim_matches('"');
        if ident.is_empty()
            || ident.len() > 63
            || !ident.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
            || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        {
            return Err(format!("FCP_SEARCH_PATH tidak valid: {path:?}"));
        }
    }
    Ok(())
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let env = env_str("FCP_ENV", "dev");
        let database_url = std::env::var("FCP_DATABASE_URL")
            .map_err(|_| "FCP_DATABASE_URL wajib diisi".to_string())?;
        if database_url.trim().is_empty() {
            return Err("FCP_DATABASE_URL wajib diisi".to_string());
        }
        let search_path = env_str("FCP_SEARCH_PATH", "public");
        validate_search_path(&search_path)?;
        let pepper = std::env::var("FCP_PAIRING_PEPPER").unwrap_or_default();
        if pepper.len() < fcp_core::pairing::MIN_PEPPER_BYTES {
            return Err(format!(
                "FCP_PAIRING_PEPPER wajib diisi minimal {} byte",
                fcp_core::pairing::MIN_PEPPER_BYTES
            ));
        }
        let http_addr = env_str("FCP_HTTP_ADDR", "0.0.0.0:8080");
        // Bind address is validated early so a typo fails at startup.
        let _: SocketAddr = http_addr
            .parse()
            .map_err(|_| format!("FCP_HTTP_ADDR tidak valid: {http_addr}"))?;
        Ok(Self {
            run_migrations: env_bool("FCP_RUN_MIGRATIONS", env == "dev" || env == "test"),
            env,
            http_addr,
            database_url,
            search_path,
            access_token_ttl: env_dur("FCP_ACCESS_TOKEN_TTL", Duration::from_secs(15 * 60)),
            refresh_token_ttl: env_dur("FCP_REFRESH_TOKEN_TTL", Duration::from_secs(30 * 86400)),
            invitation_ttl: env_dur("FCP_INVITATION_TTL", Duration::from_secs(7 * 86400)),
            confirmation_ttl: env_dur("FCP_CONFIRMATION_TTL", Duration::from_secs(15 * 60)),
            pairing_ttl: env_dur("FCP_PAIRING_TTL", Duration::from_secs(600)),
            pairing_max_attempts: env_i64("FCP_PAIRING_MAX_ATTEMPTS", 5),
            pairing_pepper: pepper.into_bytes(),
            rate_limit_enabled: env_bool("FCP_RATE_LIMIT_ENABLED", true),
            auth_limit: env_u32("FCP_AUTH_RATE_LIMIT", 10),
            auth_window: env_dur("FCP_AUTH_RATE_WINDOW", Duration::from_secs(60)),
            general_limit: env_u32("FCP_GENERAL_RATE_LIMIT", 600),
            general_window: env_dur("FCP_GENERAL_RATE_WINDOW", Duration::from_secs(60)),
            pairing_redeem_limit: env_u32("FCP_PAIRING_REDEEM_RATE_LIMIT", 5),
            pairing_redeem_window: env_dur("FCP_PAIRING_REDEEM_RATE_WINDOW", Duration::from_secs(60)),
            pairing_create_limit: env_u32("FCP_PAIRING_CREATE_RATE_LIMIT", 10),
            pairing_create_window: env_dur("FCP_PAIRING_CREATE_RATE_WINDOW", Duration::from_secs(60)),
            trusted_proxies: env_str("FCP_TRUSTED_PROXIES", "")
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_parser_matches_go_style_units() {
        assert_eq!(parse_duration("60s"), Some(Duration::from_secs(60)));
        assert_eq!(parse_duration("15m"), Some(Duration::from_secs(900)));
        assert_eq!(parse_duration("24h"), Some(Duration::from_secs(86400)));
        assert_eq!(parse_duration("7d"), Some(Duration::from_secs(7 * 86400)));
        assert_eq!(parse_duration("120"), Some(Duration::from_secs(120)));
        assert_eq!(parse_duration(""), None);
        assert_eq!(parse_duration("abc"), None);
        assert_eq!(parse_duration("5x"), None);
    }

    #[test]
    fn search_path_is_restricted_to_identifiers() {
        assert!(validate_search_path("public").is_ok());
        assert!(validate_search_path("fcp_t123, public").is_ok());
        assert!(validate_search_path("\"fcp_t123\"").is_ok());
        assert!(validate_search_path("public; DROP TABLE users").is_err());
        assert!(validate_search_path("public, 1bad").is_err());
        assert!(validate_search_path("").is_ok());
    }
}
