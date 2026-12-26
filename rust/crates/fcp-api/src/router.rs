//! Router assembly. Route table mirrors `internal/httpapi/server.go` one-to-one.

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{HeaderName, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::Router;

use crate::http::{ApiJson, RequestId};
use crate::state::AppState;
use crate::{auth, device, family};

/// Hard cap above the largest accepted body (64 KiB settings); individual
/// handlers enforce their own tighter limits via `parse_body`.
const MAX_BODY_BYTES: usize = 128 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        // public
        .route("/api/v1/auth/register", post(auth::register))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/refresh", post(auth::refresh))
        .route("/api/v1/bootstrap/enroll", post(device::bootstrap_enroll))
        // authenticated
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/me", get(auth::me))
        .route(
            "/api/v1/families",
            get(family::list_families).post(family::create_family),
        )
        .route("/api/v1/family/{family_id}", get(family::get_family))
        .route(
            "/api/v1/family/{family_id}/members",
            get(family::list_members),
        )
        .route(
            "/api/v1/family/{family_id}/members/{member_id}",
            patch(family::update_member_role),
        )
        .route(
            "/api/v1/family/{family_id}/invitations",
            get(family::list_invitations).post(family::create_invitation),
        )
        .route(
            "/api/v1/invitations/accept",
            post(family::accept_invitation),
        )
        .route(
            "/api/v1/family/{family_id}/confirmations",
            get(family::list_confirmations),
        )
        .route(
            "/api/v1/family/{family_id}/confirmations/{confirmation_id}",
            post(family::approve_confirmation),
        )
        .route("/api/v1/family/{family_id}/roles", get(family::list_roles))
        .route(
            "/api/v1/family/{family_id}/settings",
            get(family::get_settings).patch(family::update_settings),
        )
        .route(
            "/api/v1/family/{family_id}/audit",
            get(device::list_audit),
        )
        // devices
        .route(
            "/api/v1/family/{family_id}/devices",
            get(device::list_devices).post(device::create_device),
        )
        .route(
            "/api/v1/family/{family_id}/devices/{device_id}",
            get(device::get_device).patch(device::update_device),
        )
        .route(
            "/api/v1/family/{family_id}/devices/{device_id}/approve",
            post(device::approve_device),
        )
        .route(
            "/api/v1/family/{family_id}/devices/{device_id}/reject",
            post(device::reject_device),
        )
        .route(
            "/api/v1/family/{family_id}/devices/{device_id}/suspend",
            post(device::suspend_device),
        )
        .route(
            "/api/v1/family/{family_id}/devices/{device_id}/unsuspend",
            post(device::unsuspend_device),
        )
        .route(
            "/api/v1/family/{family_id}/devices/{device_id}/revoke",
            post(device::revoke_device),
        )
        .route(
            "/api/v1/family/{family_id}/devices/{device_id}/credentials/rotate",
            post(device::rotate_credential),
        )
        .route(
            "/api/v1/family/{family_id}/devices/{device_id}/credentials/revoke",
            post(device::revoke_credential),
        )
        // pairing sessions
        .route(
            "/api/v1/family/{family_id}/pairing-sessions",
            get(device::list_pairings).post(device::create_pairing),
        )
        .route(
            "/api/v1/family/{family_id}/pairing-sessions/{pairing_id}/revoke",
            post(device::revoke_pairing),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(state.clone(), request_context))
        .with_state(state)
}

async fn health() -> Response {
    ApiJson(StatusCode::OK, serde_json::json!({"status": "ok"})).into_response()
}

static REQUEST_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_request_id() -> String {
    use std::sync::atomic::Ordering;
    let n = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as u64;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut out = String::with_capacity(32);
    for part in [n.wrapping_mul(0x9E37_79B9_7F4A_7C15), nanos ^ pid.rotate_left(17)] {
        out.push_str(&format!("{part:016x}"));
    }
    out
}

fn problem_429(retry: u64, rid: &str) -> Response {
    let body = serde_json::json!({
        "type": "",
        "status": 429,
        "title": "Terlalu banyak permintaan",
        "code": "RATE_LIMITED",
    });
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json; charset=utf-8"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(rid) {
        resp.headers_mut().insert(HeaderName::from_static("x-request-id"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&retry.max(1).to_string()) {
        resp.headers_mut().insert("retry-after", v);
    }
    resp
}

/// Assigns/echoes `X-Request-Id`, applies the general per-IP rate limit for
/// `/api/` traffic and exposes the request id on every response.
async fn request_context(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let incoming = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    let rid = incoming.unwrap_or_else(next_request_id);
    req.extensions_mut().insert(RequestId(rid.clone()));
    let path = req.uri().path().to_string();
    if st.cfg.rate_limit_enabled && path.starts_with("/api/") {
        let peer_ip = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip());
        let fwd = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let peer_ip = st.resolve_client_ip(peer_ip, fwd.as_deref());
        if let Err(retry) = st
            .limiter
            .check("general", &peer_ip, st.cfg.general_limit, st.cfg.general_window)
        {
            return problem_429(retry, &rid);
        }
    }
    let mut resp = next.run(req).await;
    if let Ok(v) = HeaderValue::from_str(&rid) {
        resp.headers_mut().insert(HeaderName::from_static("x-request-id"), v);
    }
    resp
}
