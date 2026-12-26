//! Protection Family core domain (Rust).
//!
//! This crate is the cryptography/domain foundation of the Rust backend and
//! the Android client. It preserves the Go reference contracts:
//! - Ed25519 device credential parsing / fingerprint / signature verification
//!   (`crypto`),
//! - pairing code formats and HMAC storage hashes (`pairing`),
//! - append-only audit hash chain (`audit`),
//! - stable API error codes and RFC 9457 problem bodies (`error`).
//!
//! It contains no database or transport code so it can be shared with the
//! Slint Android client (e.g. to generate device keys and sign rotation
//! proofs locally).

pub mod audit;
pub mod crypto;
pub mod error;
pub mod pairing;

pub use error::{AppError, AppResult, Problem};
