//! Protection Family HTTP API — Rust/Axum port of the Go reference backend
//! (`internal/httpapi`). Route table, problem+json error shape, RBAC semantics
//! and audit log hash-chain format are preserved so the two can be compared
//! side by side during migration (see docs/rust-migration-plan.md).

pub mod audit;
pub mod auth;
pub mod authz;
pub mod config;
pub mod db;
pub mod device;
pub mod family;
pub mod http;
pub mod router;
pub mod state;

pub use router::router;
pub use state::AppState;
