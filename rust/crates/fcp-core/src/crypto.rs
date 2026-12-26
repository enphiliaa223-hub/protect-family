//! Device credential cryptography, preserved bit-for-bit from the Go reference
//! (`internal/device/paircode.go`, `credential.go`, `rotateRevoke.go`).
//!
//! Cryptographic choices (see docs/rust-migration-plan.md):
//! - Ed25519 public keys are stored as PEM `PUBLIC KEY` (SubjectPublicKeyInfo).
//! - Fingerprint = SHA-256 hex over the canonical PKIX DER of the key (NOT over
//!   the PEM text), so whitespace / line-ending variants of the same key can
//!   never produce two different fingerprints.
//! - Private keys never reach the server; rotation is proven by an Ed25519
//!   signature made with the NEW private key over a domain-separated message.

use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

/// Ed25519 SubjectPublicKeyInfo DER prefix (RFC 8410): SEQUENCE { SEQUENCE {
/// OID 1.3.101.112 }, BIT STRING (32 bytes) }.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub const MAX_PUBLIC_KEY_PEM: usize = 4096;
pub const ROTATE_PROOF_DOMAIN: &str = "fcp-rotate-v1";
pub const ROTATE_PROOF_VERSION: u32 = 1;

/// Decoded PEM block (first block in the input, like Go's `pem.Decode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemBlock {
    pub label: String,
    pub der: Vec<u8>,
}

/// Decodes the first PEM block in `input`. Requires the matching END marker.
pub fn decode_pem(input: &str) -> Option<PemBlock> {
    let begin_idx = input.find("-----BEGIN ")?;
    let rest = &input[begin_idx + "-----BEGIN ".len()..];
    let label_end = rest.find("-----")?;
    let label = &rest[..label_end];
    if label.is_empty() || label.contains('\n') || label.contains('\r') {
        return None;
    }
    let body_start = label_end + "-----".len();
    let end_marker = format!("-----END {label}-----");
    // Go's pem.Decode skips preamble lines but otherwise wants the footer after
    // the body. We search the footer after the body start.
    let after_header = rest[body_start..].strip_prefix("\r\n").or_else(|| rest[body_start..].strip_prefix('\n')).unwrap_or(&rest[body_start..]);
    let end_rel = after_header.find(&end_marker)?;
    let b64: String = after_header[..end_rel].chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    Some(PemBlock { label: label.to_string(), der })
}

/// Minimal PEM shape validation (same checks as Go `validatePublicKeyPem`).
pub fn validate_public_key_pem(pem: &str) -> Result<(), &'static str> {
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Err("public key wajib diisi");
    }
    if trimmed.len() > MAX_PUBLIC_KEY_PEM {
        return Err("public key terlalu besar");
    }
    if !trimmed.contains("-----BEGIN") || !trimmed.contains("-----END") {
        return Err("public key bukan PEM");
    }
    Ok(())
}

/// Parses a PEM `PUBLIC KEY` and returns the 32-byte Ed25519 key.
/// Non-Ed25519 keys are rejected explicitly (no algorithm confusion).
pub fn parse_ed25519_public_key(pem: &str) -> Result<[u8; 32], &'static str> {
    validate_public_key_pem(pem)?;
    let block = decode_pem(pem).ok_or("public key tidak dapat diurai")?;
    if block.label != "PUBLIC KEY" {
        return Err("public key tidak valid");
    }
    let der = &block.der;
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        // Either not PKIX SPKI at all or a different algorithm (RSA/ECDSA...).
        if der.len() > 12 && der[0] == 0x30 {
            // Looks like SPKI but not Ed25519: check if it is a valid Ed25519
            // layout. If not, report "harus algoritma Ed25519" like the Go code.
            return Err("public key harus algoritma Ed25519");
        }
        return Err("public key tidak valid");
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&der[12..44]);
    // Reject encodings that the curve arithmetic refuses (e.g. non-canonical y).
    VerifyingKey::from_bytes(&key).map_err(|_| "public key tidak valid")?;
    Ok(key)
}

/// Canonical SPKI DER for an Ed25519 key (matches Go `x509.MarshalPKIXPublicKey`).
pub fn ed25519_spki_der(key: &[u8; 32]) -> Vec<u8> {
    let mut der = Vec::with_capacity(44);
    der.extend_from_slice(&ED25519_SPKI_PREFIX);
    der.extend_from_slice(key);
    der
}

/// SHA-256 hex over canonical PKIX DER; falls back to SHA-256 of the raw text
/// when the PEM cannot be parsed (total function, like the Go reference).
pub fn credential_fingerprint(public_key_pem: &str) -> String {
    if let Some(block) = decode_pem(public_key_pem) {
        if block.label == "PUBLIC KEY" && block.der.len() == 44 && block.der[..12] == ED25519_SPKI_PREFIX {
            let mut key = [0u8; 32];
            key.copy_from_slice(&block.der[12..44]);
            if VerifyingKey::from_bytes(&key).is_ok() {
                let der = ed25519_spki_der(&key);
                return hex::encode(Sha256::digest(der));
            }
        }
    }
    hex::encode(Sha256::digest(public_key_pem.as_bytes()))
}

/// Short key identifier used in logs/audit (first 16 hex chars of fingerprint).
pub fn credential_key_id(fingerprint: &str) -> String {
    fingerprint.chars().take(16).collect()
}

/// Decodes a base64 Ed25519 signature from the wire. Exactly 64 bytes.
pub fn decode_signature(encoded: &str) -> Result<[u8; 64], &'static str> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| "signature bukan base64 yang valid")?;
    if raw.len() != 64 {
        return Err("signature Ed25519 harus 64 byte");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&raw);
    Ok(sig)
}

/// Verifies an Ed25519 signature with the registered public key.
pub fn verify_ed25519_signature(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    vk.verify(message, &sig).is_ok()
}

/// Verifies a base64 signature directly (convenience for handlers).
pub fn verify_ed25519_b64(public_key: &[u8; 32], message: &[u8], signature_b64: &str) -> bool {
    match decode_signature(signature_b64) {
        Ok(sig) => verify_ed25519_signature(public_key, message, &sig),
        Err(_) => false,
    }
}

/// Normalizes a timestamp to UTC seconds precision (proof timestamps are
/// truncated to the second so sub-second formatting differences cannot break
/// signature verification).
pub fn normalize_proof_time(t: OffsetDateTime) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(t.unix_timestamp()).unwrap_or(t)
}

/// RFC 3339 in UTC with second precision, matching Go `t.UTC().Format(time.RFC3339)`
/// for whole seconds: `2026-12-24T21:47:36Z`.
pub fn format_rfc3339_utc_seconds(t: OffsetDateTime) -> String {
    let t = normalize_proof_time(t);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// Canonical rotation proof message (domain-separated):
/// ```text
/// fcp-rotate-v1\n1\n{device_id}\n{fingerprint}\n{previous_credential_id}\n{issued_at}\n{nonce}
/// ```
pub fn rotate_proof_message(
    device_id: &str,
    fingerprint: &str,
    previous_credential_id: &str,
    issued_at: OffsetDateTime,
    nonce: &str,
) -> Vec<u8> {
    format!(
        "{ROTATE_PROOF_DOMAIN}\n{ROTATE_PROOF_VERSION}\n{device_id}\n{fingerprint}\n{previous_credential_id}\n{}\n{nonce}",
        format_rfc3339_utc_seconds(issued_at)
    )
    .into_bytes()
}

/// Decodes a PKIX DER Ed25519 public key (for tests / interoperability).
pub fn ed25519_from_der(der: &[u8]) -> Option<[u8; 32]> {
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&der[12..44]);
    VerifyingKey::from_bytes(&key).ok()?;
    Some(key)
}

/// Standard Base64 (no padding) used for opaque tokens.
pub fn b64_url_nopad(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Standard Base64 (with padding), used by the argon2 PHC format.
pub fn b64_std_nopad(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
}

/// SHA-256 hex helper.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// 16 random bytes for argon2 salts (Go `argonSaltLen`).
pub fn new_salt16() -> Result<[u8; 16], getrandom::Error> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt)?;
    Ok(salt)
}

/// Fills `buf` with cryptographically secure random bytes.
pub fn fill_random(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    getrandom::fill(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Deterministic Ed25519 test identity (seed = bytes 0x01..0x20).
    fn test_key() -> (ed25519_dalek::SigningKey, [u8; 32], String) {
        let seed = [7u8; 32];
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key().to_bytes();
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(ed25519_spki_der(&vk))
        );
        (sk, vk, pem)
    }

    #[test]
    fn pem_parses_to_ed25519_key_and_fingerprint_is_der_based() {
        let (_sk, vk, pem) = test_key();
        assert_eq!(parse_ed25519_public_key(&pem), Ok(vk));
        let expected = hex::encode(Sha256::digest(ed25519_spki_der(&vk)));
        assert_eq!(credential_fingerprint(&pem), expected);
        assert_eq!(expected.len(), 64);

        // Whitespace / CRLF / reflowed variants of the SAME key must hash identically.
        let der_b64 = base64::engine::general_purpose::STANDARD.encode(ed25519_spki_der(&vk));
        let crlf = format!("-----BEGIN PUBLIC KEY-----\r\n{}\r\n-----END PUBLIC KEY-----\r\n", der_b64);
        let spaced = format!("-----BEGIN PUBLIC KEY-----\n  {}  \n-----END PUBLIC KEY-----\n", der_b64);
        assert_eq!(credential_fingerprint(&crlf), expected);
        assert_eq!(credential_fingerprint(&spaced), expected);
    }

    #[test]
    fn fingerprint_falls_back_to_raw_text_for_unparseable_input() {
        let raw = "not a pem at all";
        assert_eq!(credential_fingerprint(raw), hex::encode(Sha256::digest(raw.as_bytes())));
    }

    #[test]
    fn non_ed25519_keys_are_rejected() {
        // A syntactically valid PKIX SPKI with an RSA OID must be rejected.
        let rsa_like_der = {
            let mut d = ED25519_SPKI_PREFIX.to_vec();
            d[7] = 0x01; // break the Ed25519 OID
            d.extend_from_slice(&[9u8; 32]);
            d
        };
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(rsa_like_der)
        );
        assert_eq!(parse_ed25519_public_key(&pem), Err("public key harus algoritma Ed25519"));
        assert_eq!(validate_public_key_pem(""), Err("public key wajib diisi"));
        assert_eq!(validate_public_key_pem("hello"), Err("public key bukan PEM"));
    }

    #[test]
    fn signature_verification_roundtrip_and_tamper() {
        use ed25519_dalek::Signer;
        let (sk, vk, _pem) = test_key();
        let msg = b"hello device";
        let sig = sk.sign(msg);
        let b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        assert!(verify_ed25519_b64(&vk, msg, &b64));
        assert!(!verify_ed25519_b64(&vk, b"other", &b64));
        assert!(!verify_ed25519_b64(&vk, msg, "not-base64!"));
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 10]);
        assert_eq!(decode_signature(&short), Err("signature Ed25519 harus 64 byte"));
    }

    #[test]
    fn rotate_proof_message_matches_go_format_exactly() {
        let issued = time::macros::datetime!(2026-12-24 21:47:36.987 UTC);
        let msg = rotate_proof_message(
            "11111111-1111-1111-1111-111111111111",
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "22222222-2222-2222-2222-222222222222",
            issued,
            "nonce-123",
        );
        let text = String::from_utf8(msg).unwrap();
        assert_eq!(
            text,
            "fcp-rotate-v1\n1\n11111111-1111-1111-1111-111111111111\nabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n22222222-2222-2222-2222-222222222222\n2026-12-24T21:47:36Z\nnonce-123"
        );
        // Same instant in another offset (+07:00) normalizes to the same UTC text.
        let jakarta = issued.to_offset(time::UtcOffset::from_hms(7, 0, 0).unwrap());
        assert_eq!(
            format_rfc3339_utc_seconds(jakarta),
            "2026-12-24T21:47:36Z"
        );
    }

    #[test]
    fn key_id_is_first_16_chars() {
        assert_eq!(credential_key_id("0123456789abcdefdeadbeef"), "0123456789abcdef");
        assert_eq!(credential_key_id("short"), "short");
    }
}
