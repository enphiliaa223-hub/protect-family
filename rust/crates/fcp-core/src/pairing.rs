//! Pairing code formats, HMAC storage hashes and QR payloads.
//! Preserved from the Go reference (`internal/device/paircode.go`, `pairing.go`).
//!
//! - Secrets are never stored: only `HMAC-SHA256(pepper, domain || 0x00 || value)`.
//! - Domain separation (`pair-token-v1` vs `pair-fallback-v1`) prevents a QR
//!   token hash from ever equalling a fallback code hash.
//! - Comparison is constant-time (`subtle::ConstantTimeEq`).

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const FALLBACK_CODE_DIGITS: usize = 8;
pub const QR_TOKEN_BYTES: usize = 20;
pub const MIN_PEPPER_BYTES: usize = 16;
pub const HMAC_DOMAIN_TOKEN: &str = "pair-token-v1";
pub const HMAC_DOMAIN_FALLBACK: &str = "pair-fallback-v1";
pub const QR_PAYLOAD_PREFIX: &str = "fcp-pair:v1:";

/// Pepper must be at least 16 bytes (mirrors Go `newPepper`).
pub fn validate_pepper(pepper: &[u8]) -> Result<(), String> {
    if pepper.len() < MIN_PEPPER_BYTES {
        return Err(format!("pepper pairing wajib diisi (minimal {MIN_PEPPER_BYTES} byte)"));
    }
    Ok(())
}

/// `HMAC-SHA256(pepper, domain || 0x00 || value)` as lowercase hex.
pub fn hmac_code(pepper: &[u8], domain: &str, value: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(domain.as_bytes());
    mac.update(&[0u8]);
    mac.update(value.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn pair_token_hash(pepper: &[u8], raw_token: &str) -> String {
    hmac_code(pepper, HMAC_DOMAIN_TOKEN, raw_token)
}

pub fn fallback_code_hash(pepper: &[u8], code: &str) -> String {
    hmac_code(pepper, HMAC_DOMAIN_FALLBACK, code)
}

/// Constant-time comparison of two hex HMAC strings (length is not secret).
pub fn hmac_equal_hex(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

pub fn is_valid_fallback_code(code: &str) -> bool {
    code.len() == FALLBACK_CODE_DIGITS && code.bytes().all(|b| b.is_ascii_digit())
}

/// RFC 4648 base32 alphabet, uppercase, no padding (Go `base32.StdEncoding.WithPadding(NoPadding)`).
pub fn base32_encode_nopad(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((data.len() * 8 + 4) / 5);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// 20 random bytes -> 32-char base32 token (160 bits of entropy).
pub fn new_pair_token() -> Result<String, String> {
    let mut buf = [0u8; QR_TOKEN_BYTES];
    crate::crypto::fill_random(&mut buf).map_err(|e| e.to_string())?;
    Ok(base32_encode_nopad(&buf))
}

/// 8 uniformly random digits using rejection sampling (no modulo bias).
pub fn new_fallback_code() -> Result<String, String> {
    let mut out = String::with_capacity(FALLBACK_CODE_DIGITS);
    let mut byte = [0u8; 1];
    while out.len() < FALLBACK_CODE_DIGITS {
        crate::crypto::fill_random(&mut byte).map_err(|e| e.to_string())?;
        if byte[0] < 250 {
            out.push((b'0' + (byte[0] % 10)) as char);
        }
    }
    Ok(out)
}

/// `fcp-pair:v1:{pairing_id}:{token}`.
pub fn build_qr_payload(pairing_id: &str, token: &str) -> String {
    format!("{QR_PAYLOAD_PREFIX}{pairing_id}:{token}")
}

/// Splits a QR payload; returns `None` for malformed input (same rules as Go).
pub fn parse_qr_payload(raw: &str) -> Option<(String, String)> {
    let rest = raw.strip_prefix(QR_PAYLOAD_PREFIX)?;
    let idx = rest.find(':')?;
    if idx == 0 || idx == rest.len() - 1 {
        return None;
    }
    let (pid, token) = (&rest[..idx], &rest[idx + 1..]);
    if !is_uuid_shape(pid) {
        return None;
    }
    Some((pid.to_string(), token.to_string()))
}

/// UUID shape check (36 chars, 8-4-4-4-12 hex). Mirrors Go `isUUIDShape`.
pub fn is_uuid_shape(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Opaque session token: 32 random bytes -> base64url (no pad) + sha256 hex for storage.
pub fn generate_opaque_token() -> Result<(String, String), String> {
    let mut buf = [0u8; 32];
    crate::crypto::fill_random(&mut buf).map_err(|e| e.to_string())?;
    let raw = crate::crypto::b64_url_nopad(&buf);
    let hash = crate::crypto::sha256_hex(raw.as_bytes());
    Ok((raw, hash))
}

/// Hash of a presented opaque token for lookup.
pub fn hash_opaque_token(raw: &str) -> String {
    crate::crypto::sha256_hex(raw.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_vectors_and_length() {
        assert_eq!(base32_encode_nopad(b""), "");
        assert_eq!(base32_encode_nopad(b"f"), "MY");
        assert_eq!(base32_encode_nopad(b"foobar"), "MZXW6YTBOI");
        let token = new_pair_token().unwrap();
        assert_eq!(token.len(), 32);
        assert!(token.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)));
    }

    #[test]
    fn fallback_code_is_8_digits() {
        for _ in 0..50 {
            let code = new_fallback_code().unwrap();
            assert!(is_valid_fallback_code(&code), "bad code {code}");
        }
        assert!(!is_valid_fallback_code("1234567"));
        assert!(!is_valid_fallback_code("1234567a"));
    }

    #[test]
    fn hmac_is_domain_separated_and_stable() {
        let pepper = b"0123456789abcdef";
        let v = "value";
        let t = pair_token_hash(pepper, v);
        let f = fallback_code_hash(pepper, v);
        assert_eq!(t.len(), 64);
        assert_eq!(f.len(), 64);
        assert_ne!(t, f, "domains must separate token and fallback hashes");
        assert_eq!(t, pair_token_hash(pepper, v));
        assert!(hmac_equal_hex(&t, &t));
        assert!(!hmac_equal_hex(&t, &f));

        // Known-answer vector (independently computed with .NET HMACSHA256):
        // HMAC-SHA256(b"0123456789abcdef", b"pair-token-v1\x00value")
        assert_eq!(t, "4945627d928a53d2a0760cc96cf15d3704737f8590ac9ce5a7e7086e1858adec");
        assert_eq!(f, "55038e8ed19c0cb12103e1aece28f9c22ba4d218b1839e41c0f954925475a299");
    }

    #[test]
    fn qr_payload_roundtrip_and_rejection() {
        let pid = "11111111-2222-3333-4444-555555555555";
        let token = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let payload = build_qr_payload(pid, token);
        assert_eq!(payload, format!("fcp-pair:v1:{pid}:{token}"));
        assert_eq!(parse_qr_payload(&payload), Some((pid.to_string(), token.to_string())));

        assert_eq!(parse_qr_payload("garbage"), None);
        assert_eq!(parse_qr_payload("fcp-pair:v1:not-a-uuid:tok"), None);
        assert_eq!(parse_qr_payload(&format!("fcp-pair:v1:{pid}:")), None);
        assert_eq!(parse_qr_payload(&format!("fcp-pair:v1::{token}")), None);
        assert_eq!(parse_qr_payload(&format!("fcp-pair:v1:{pid}:tok:extra")), Some((pid.to_string(), "tok:extra".to_string())));
    }

    #[test]
    fn uuid_shape() {
        assert!(is_uuid_shape("11111111-2222-3333-4444-555555555555"));
        assert!(is_uuid_shape("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"));
        assert!(!is_uuid_shape("11111111-2222-3333-4444-55555555555"));
        assert!(!is_uuid_shape("111111112222-3333-4444-555555555555"));
        assert!(!is_uuid_shape("11111111-2222-3333-4444-55555555555g"));
    }

    #[test]
    fn opaque_tokens_are_random_and_hash_roundtrips() {
        let (raw1, hash1) = generate_opaque_token().unwrap();
        let (raw2, _hash2) = generate_opaque_token().unwrap();
        assert_ne!(raw1, raw2);
        assert_eq!(raw1.len(), 43);
        assert_eq!(hash1, hash_opaque_token(&raw1));
        assert_eq!(hash1.len(), 64);
    }

    #[test]
    fn pepper_is_validated() {
        assert!(validate_pepper(b"short").is_err());
        assert!(validate_pepper(b"0123456789abcdef").is_ok());
    }
}
