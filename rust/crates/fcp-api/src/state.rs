//! Shared application state: PostgreSQL pool + runtime configuration.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::http::request::Parts;
use sqlx::PgPool;

use crate::config::Config;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub cfg: Arc<Config>,
    pub limiter: Arc<RateLimiter>,
}

impl AppState {
    pub fn new(pool: PgPool, cfg: Config) -> Self {
        Self {
            pool,
            cfg: Arc::new(cfg),
            limiter: Arc::new(RateLimiter::default()),
        }
    }

    /// Client IP as seen by the server. `X-Forwarded-For` is honoured ONLY when
    /// the TCP peer is in `FCP_TRUSTED_PROXIES` (empty list = ignore the header).
    /// This closes the Go finding "X-Forwarded-For without trusted-proxy check".
    pub fn client_ip(&self, parts: &Parts) -> String {
        let peer = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| ci.0.ip());
        let forwarded = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok());
        self.resolve_client_ip(peer, forwarded)
    }

    /// Trusted-proxy aware client IP resolution (shared by middleware + handlers).
    pub fn resolve_client_ip(&self, peer: Option<IpAddr>, forwarded: Option<&str>) -> String {
        let forwarded_first = forwarded
            .and_then(|s| s.split(',').next())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let (Some(peer), Some(fwd)) = (peer, forwarded_first) {
            if self.is_trusted_proxy(peer) {
                return fwd;
            }
        }
        peer.map(|p| p.to_string()).unwrap_or_default()
    }

    fn is_trusted_proxy(&self, peer: IpAddr) -> bool {
        self.cfg
            .trusted_proxies
            .iter()
            .any(|entry| parse_cidr(entry).map(|(net, len)| cidr_contains(net, len, peer)).unwrap_or(false))
    }
}

/// Minimal in-memory fixed-window limiter keyed by bucket + client key.
/// Single-instance only (Redis-backed distributed limiting is not yet ported).
#[derive(Default)]
pub struct RateLimiter {
    hits: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    /// Returns `Err(retry_after_secs)` when the limit is exceeded.
    pub fn check(&self, bucket: &str, key: &str, limit: u32, window: std::time::Duration) -> Result<(), u64> {
        if limit == 0 {
            return Ok(());
        }
        let mut map = self.hits.lock().unwrap();
        let entry_key = format!("{bucket}:{key}");
        let now = Instant::now();
        let entry = map.entry(entry_key).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        if entry.1 >= limit {
            let remaining = window.saturating_sub(now.duration_since(entry.0));
            return Err(remaining.as_secs().max(1));
        }
        entry.1 += 1;
        Ok(())
    }
}

fn parse_cidr(entry: &str) -> Option<(IpAddr, u8)> {
    let trimmed = entry.trim();
    if let Some((addr, len)) = trimmed.split_once('/') {
        let ip: IpAddr = addr.parse().ok()?;
        let len: u8 = len.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if len > max {
            return None;
        }
        Some((ip, len))
    } else {
        let ip: IpAddr = trimmed.parse().ok()?;
        let len = if ip.is_ipv4() { 32 } else { 128 };
        Some((ip, len))
    }
}

fn cidr_contains(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching() {
        assert!(parse_cidr("127.0.0.1").is_some());
        assert!(parse_cidr("10.0.0.0/8").is_some());
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("nonsense").is_none());
        let net: IpAddr = "10.0.0.0".parse().unwrap();
        assert!(cidr_contains(net, 8, "10.1.2.3".parse().unwrap()));
        assert!(!cidr_contains(net, 8, "11.0.0.1".parse().unwrap()));
        let v6: IpAddr = "2001:db8::".parse().unwrap();
        assert!(cidr_contains(v6, 32, "2001:db8::1".parse().unwrap()));
        assert!(!cidr_contains(v6, 32, "2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn limiter_blocks_after_limit_and_recovers() {
        let limiter = RateLimiter::default();
        let window = std::time::Duration::from_secs(60);
        for _ in 0..3 {
            assert!(limiter.check("auth", "1.2.3.4", 3, window).is_ok());
        }
        assert!(limiter.check("auth", "1.2.3.4", 3, window).is_err());
        assert!(limiter.check("auth", "5.6.7.8", 3, window).is_ok());
        assert!(limiter.check("general", "1.2.3.4", 3, window).is_ok());
    }
}
