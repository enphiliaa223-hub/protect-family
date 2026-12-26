//! Append-only audit hash chain, byte-compatible with the Go reference
//! (`internal/audit/service.go`).
//!
//! For each family (or the global `system` chain when `family_id` is empty):
//! `seq` starts at 1, `prev_hash` is the previous entry's `entry_hash` (`""`
//! for the first entry), and
//!
//! ```text
//! entry_hash = hex(sha256(
//!     prev_hash \0 created_at_unix_nanos \0 family_id \0 actor_type \0
//!     actor_id \0 action \0 category \0 target_type \0 target_id \0
//!     result \0 request_id \0 details_json \0 seq))
//! ```
//!
//! `created_at` is truncated to microseconds (PostgreSQL `timestamptz`
//! precision) before hashing so the hash can be recomputed from a stored row.

use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

/// Input to the hash-chain computation.
#[derive(Debug, Clone)]
pub struct AuditHashInput<'a> {
    pub prev_hash: &'a str,
    pub seq: i64,
    pub created_at: OffsetDateTime,
    pub family_id: &'a str,
    pub actor_type: &'a str,
    pub actor_id: &'a str,
    pub action: &'a str,
    pub category: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub result: &'a str,
    pub request_id: &'a str,
    pub details: &'a Value,
}

/// Truncates a timestamp to PostgreSQL microsecond precision (UTC).
pub fn truncate_micros(t: OffsetDateTime) -> OffsetDateTime {
    let nanos = t.nanosecond();
    let micros = (nanos / 1_000) * 1_000;
    t.replace_nanosecond(micros).unwrap_or(t).to_offset(time::UtcOffset::UTC)
}

/// Serializes audit details with Go `encoding/json` compatible escaping:
/// compact, object keys sorted (serde_json's default `Map` is a `BTreeMap`),
/// `<`, `>`, `&` and U+2028/U+2029 escaped.
pub fn details_json(details: &Value) -> String {
    let rendered = match details {
        Value::Null => "{}".to_string(),
        other => serde_json::to_string(other).unwrap_or_else(|_| "{}".to_string()),
    };
    rendered
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Computes the entry hash for the chain.
pub fn compute_entry_hash(input: &AuditHashInput<'_>) -> String {
    let created = truncate_micros(input.created_at);
    let unix_nanos = created.unix_timestamp_nanos();
    let details = details_json(input.details);
    let parts = [
        input.prev_hash.to_string(),
        unix_nanos.to_string(),
        input.family_id.to_string(),
        input.actor_type.to_string(),
        input.actor_id.to_string(),
        input.action.to_string(),
        input.category.to_string(),
        input.target_type.to_string(),
        input.target_id.to_string(),
        input.result.to_string(),
        input.request_id.to_string(),
        details,
        input.seq.to_string(),
    ];
    let joined = parts.join("\0");
    hex::encode(Sha256::digest(joined.as_bytes()))
}

/// Advisory-lock chain key used by the writer: `system` or `family:<uuid>`.
pub fn chain_key(family_id: &str) -> String {
    if family_id.is_empty() {
        "system".to_string()
    } else {
        format!("family:{family_id}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn details_json_is_sorted_compact_and_go_escaped() {
        let v = json!({"b": 1, "a": "<x>&y", "nested": {"z": true, "m": "ok"}});
        assert_eq!(
            details_json(&v),
            r#"{"a":"\u003cx\u003e\u0026y","b":1,"nested":{"m":"ok","z":true}}"#
        );
        assert_eq!(details_json(&Value::Null), "{}");
        assert_eq!(details_json(&json!({})), "{}");
    }

    #[test]
    fn hash_is_stable_and_sensitive_to_every_field() {
        let t = time::macros::datetime!(2026-12-24 21:47:36.123456 UTC);
        let details = json!({"device_id": "d1"});
        let base = AuditHashInput {
            prev_hash: "",
            seq: 1,
            created_at: t,
            family_id: "fam1",
            actor_type: "USER",
            actor_id: "u1",
            action: "device.enroll",
            category: "device",
            target_type: "device",
            target_id: "d1",
            result: "SUCCESS",
            request_id: "req1",
            details: &details,
        };
        let h = compute_entry_hash(&base);
        assert_eq!(h.len(), 64);

        // Sub-microsecond differences must not change the hash (Postgres precision).
        let t_plus = t.replace_nanosecond(123456_999).unwrap();
        let same = AuditHashInput { created_at: t_plus, ..base.clone() };
        assert_eq!(compute_entry_hash(&same), h);

        // Any field change must change the hash.
        let mut variant = base.clone();
        variant.seq = 2;
        assert_ne!(compute_entry_hash(&variant), h);
        let mut variant = base.clone();
        variant.prev_hash = "abc";
        assert_ne!(compute_entry_hash(&variant), h);
        let mut variant = base.clone();
        variant.action = "device.revoke";
        assert_ne!(compute_entry_hash(&variant), h);
        // Different field boundary (NUL join) must not collide.
        let mut v1 = base.clone();
        v1.family_id = "a";
        v1.actor_type = "bc";
        let mut v2 = base.clone();
        v2.family_id = "ab";
        v2.actor_type = "c";
        assert_ne!(compute_entry_hash(&v1), compute_entry_hash(&v2));
    }

    #[test]
    fn known_answer_vector_is_stable() {
        // Vector computed independently with Python:
        // hashlib.sha256("\x00".join([...]).encode()).hexdigest()
        let t = time::macros::datetime!(2026-01-01 00:00:00 UTC);
        let details = json!({"a":1});
        let input = AuditHashInput {
            prev_hash: "",
            seq: 1,
            created_at: t,
            family_id: "f",
            actor_type: "USER",
            actor_id: "u",
            action: "x",
            category: "device",
            target_type: "device",
            target_id: "d",
            result: "SUCCESS",
            request_id: "r",
            details: &details,
        };
        // Expectation computed independently with .NET SHA256 over the NUL-joined
        // parts (see docs/rust-migration-plan.md §Audit hash chain).
        let expect = "c25bf25bc0ac526c515ab246ee70b7df53757268b2f6ab43f6037d977ee19469";
        assert_eq!(compute_entry_hash(&input), expect);
    }

    #[test]
    fn chain_key_is_system_or_family() {
        assert_eq!(chain_key(""), "system");
        assert_eq!(chain_key("abc"), "family:abc");
    }
}
