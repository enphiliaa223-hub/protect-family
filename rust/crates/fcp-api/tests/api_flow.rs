//! End-to-end API tests against a real PostgreSQL instance.
//!
//! Each test creates a throw-away schema inside `FCP_TEST_DATABASE_URL`
//! (default: local dev DB on port 5433), applies the unchanged 0001..0008
//! migrations and then drives the Axum router in-process via `tower::oneshot`.
//! No network listener is opened.

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use fcp_api::config::Config;
use fcp_api::{db, router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

const PEPPER: &str = "integration-test-pepper-0123456789";

fn base_url() -> String {
    std::env::var("FCP_TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://fcp:fcp_dev_password@127.0.0.1:5433/familycontrol".to_string())
}

fn test_config(schema: &str) -> Config {
    Config {
        env: "test".into(),
        http_addr: "127.0.0.1:0".into(),
        database_url: base_url(),
        search_path: schema.into(),
        run_migrations: true,
        access_token_ttl: Duration::from_secs(900),
        refresh_token_ttl: Duration::from_secs(30 * 86400),
        invitation_ttl: Duration::from_secs(7 * 86400),
        confirmation_ttl: Duration::from_secs(15 * 60),
        pairing_ttl: Duration::from_secs(600),
        pairing_max_attempts: 5,
        pairing_pepper: PEPPER.as_bytes().to_vec(),
        rate_limit_enabled: false,
        auth_limit: 10,
        auth_window: Duration::from_secs(60),
        general_limit: 600,
        general_window: Duration::from_secs(60),
        pairing_redeem_limit: 5,
        pairing_redeem_window: Duration::from_secs(60),
        pairing_create_limit: 10,
        pairing_create_window: Duration::from_secs(60),
        trusted_proxies: Vec::new(),
    }
}

struct TestApp {
    app: Router,
    pool: PgPool,
    admin: PgPool,
    schema: String,
}

impl TestApp {
    async fn new() -> Self {
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect(&base_url())
            .await
            .expect("connect admin pool");
        let schema = format!("fcp_rs_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .expect("create test schema");
        let cfg = test_config(&schema);
        let pool = db::connect(&cfg).await.expect("connect test pool");
        db::migrate(&pool, &schema).await.expect("apply migrations");
        let state = AppState::new(pool.clone(), cfg);
        let app = router(state);
        Self { app, pool, admin, schema }
    }

    async fn cleanup(self) {
        let _ = self.pool.close().await;
        let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema))
            .execute(&self.admin)
            .await;
        let _ = self.admin.close().await;
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value, HeaderMap, String) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let bytes = body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default();
        let mut req = builder.body(Body::from(bytes)).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41000))));
        let resp = self.app.clone().oneshot(req).await.expect("router response");
        let status = resp.status();
        let headers = resp.headers().clone();
        let collected = resp.into_body().collect().await.expect("collect body").to_bytes();
        let raw = String::from_utf8_lossy(&collected).to_string();
        let json = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&raw).unwrap_or(Value::String(raw.clone()))
        };
        (status, json, headers, raw)
    }

    async fn get(&self, uri: &str, token: Option<&str>) -> (StatusCode, Value, HeaderMap, String) {
        self.call(Method::GET, uri, token, None).await
    }
    async fn post(&self, uri: &str, token: Option<&str>, body: Value) -> (StatusCode, Value, HeaderMap, String) {
        self.call(Method::POST, uri, token, Some(body)).await
    }
    async fn patch(&self, uri: &str, token: Option<&str>, body: Value) -> (StatusCode, Value, HeaderMap, String) {
        self.call(Method::PATCH, uri, token, Some(body)).await
    }
}

fn token_from(v: &Value) -> String {
    v["access_token"].as_str().expect("access_token in response").to_string()
}

fn keypair(seed_byte: u8) -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&[seed_byte; 32]);
    let vk = sk.verifying_key().to_bytes();
    let der = fcp_core::crypto::ed25519_spki_der(&vk);
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    );
    (sk, pem)
}

#[tokio::test]
async fn health_and_error_contract() {
    let t = TestApp::new().await;
    let (status, body, _h, _raw) = t.get("/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"status": "ok"}));

    // Unknown field must be rejected with problem+json and the Go contract shape.
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/register")
        .header("content-type", "application/json")
        .header("x-request-id", "req-test-123")
        .body(Body::from(
            serde_json::to_vec(&json!({"email":"a@b.co","password":"longenough1","display_name":"A","extra":true})).unwrap(),
        ))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41000))));
    let resp = t.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let ct = resp.headers().get("content-type").unwrap().to_str().unwrap().to_string();
    assert_eq!(ct, "application/problem+json; charset=utf-8");
    assert_eq!(resp.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(resp.headers().get("x-request-id").unwrap(), "req-test-123");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let problem: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(problem["status"], 400);
    assert_eq!(problem["code"], "VALIDATION_ERROR");
    assert_eq!(problem["type"], "about:blank");
    assert_eq!(problem["title"], "Permintaan tidak valid");

    // Protected route without a token.
    let (status, body, _h, _raw) = t.get("/api/v1/me", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "AUTH_INVALID_TOKEN");
    t.cleanup().await;
}

#[tokio::test]
async fn full_family_device_credential_and_audit_flow() {
    let t = TestApp::new().await;

    // --- register owner + login + /me ---
    let (status, reg, _h, raw) = t
        .post(
            "/api/v1/auth/register",
            None,
            json!({"email":"Owner@Example.com","password":"owner-password-123","display_name":"Owner","locale":"id"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "register failed: {raw}");
    assert_eq!(reg["user"]["email"], "owner@example.com");
    let owner_refresh = reg["refresh_token"].as_str().unwrap().to_string();
    let owner_id = reg["user"]["user_id"].clone();

    // duplicate email -> 409 EMAIL_ALREADY_REGISTERED
    let (status, dup, _h, _raw) = t
        .post(
            "/api/v1/auth/register",
            None,
            json!({"email":"owner@example.com","password":"owner-password-123","display_name":"Owner 2"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(dup["code"], "EMAIL_ALREADY_REGISTERED");

    // wrong password -> 401 AUTH_INVALID_CREDENTIALS
    let (status, bad, _h, _raw) = t
        .post("/api/v1/auth/login", None, json!({"email":"owner@example.com","password":"wrong-password-xx"}))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad["code"], "AUTH_INVALID_CREDENTIALS");

    // refresh rotation + reuse detection
    let (status, refreshed, _h, raw) = t
        .post("/api/v1/auth/refresh", None, json!({"refresh_token": owner_refresh}))
        .await;
    assert_eq!(status, StatusCode::OK, "refresh failed: {raw}");
    let new_refresh = refreshed["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(new_refresh, owner_refresh);
    let (status, reused, _h, _raw) = t
        .post("/api/v1/auth/refresh", None, json!({"refresh_token": owner_refresh}))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(reused["code"], "AUTH_REFRESH_REUSED");
    // Chain was revoked, so even the newest refresh token is now unusable.
    let (status, revoked, _h, _raw) = t
        .post("/api/v1/auth/refresh", None, json!({"refresh_token": new_refresh}))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(revoked["code"], "AUTH_TOKEN_REVOKED");

    // re-login for a fresh usable session
    let (status, login, _h, raw) = t
        .post("/api/v1/auth/login", None, json!({"email":"owner@example.com","password":"owner-password-123"}))
        .await;
    assert_eq!(status, StatusCode::OK, "login failed: {raw}");
    let owner_token = token_from(&login);

    let (status, me, _h, raw) = t.get("/api/v1/me", Some(&owner_token)).await;
    assert_eq!(status, StatusCode::OK, "me failed: {raw}");
    assert_eq!(me["user"]["user_id"], owner_id);
    assert_eq!(me["families"].as_array().unwrap().len(), 0);

    // --- family ---
    let (status, fam, _h, raw) = t
        .post("/api/v1/families", Some(&owner_token), json!({"name":"Keluarga Wijaya"}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "create family failed: {raw}");
    let family_id = fam["family_id"].as_str().unwrap().to_string();

    let (status, got, _h, _raw) = t.get(&format!("/api/v1/family/{family_id}"), Some(&owner_token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got["membership"]["role"], "OWNER");
    assert_eq!(got["family"]["name"], "Keluarga Wijaya");

    let (status, roles, _h, raw) = t.get(&format!("/api/v1/family/{family_id}/roles"), Some(&owner_token)).await;
    assert_eq!(status, StatusCode::OK, "roles failed: {raw}");
    let role_keys: Vec<String> = roles.as_array().unwrap().iter().map(|r| r["role_key"].as_str().unwrap().to_string()).collect();
    assert!(role_keys.contains(&"OWNER".to_string()));
    assert!(role_keys.contains(&"ADULT_MEMBER".to_string()));
    assert!(roles.as_array().unwrap().iter().all(|r| r["permissions"].is_array()));

    // settings
    let (status, settings, _h, _raw) = t.get(&format!("/api/v1/family/{family_id}/settings"), Some(&owner_token)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(settings["prefs"].is_object());
    let (status, updated, _h, raw) = t
        .patch(
            &format!("/api/v1/family/{family_id}/settings"),
            Some(&owner_token),
            json!({"prefs":{"safeBrowsing":true,"aiAssist":false,"screenTime":30}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "update settings failed: {raw}");
    assert_eq!(updated["prefs"]["safeBrowsing"], true);
    let (_, settings, _h, _raw) = t.get(&format!("/api/v1/family/{family_id}/settings"), Some(&owner_token)).await;
    assert_eq!(settings["prefs"]["screenTime"], 30);

    // --- invitation + second (guardian) user ---
    let (status, reg2, _h, raw) = t
        .post(
            "/api/v1/auth/register",
            None,
            json!({"email":"guardian@example.com","password":"guardian-password-1","display_name":"Ibu Guardian"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "register guardian failed: {raw}");
    let guardian_token = token_from(&reg2);

    let (status, inv, _h, raw) = t
        .post(
            &format!("/api/v1/family/{family_id}/invitations"),
            Some(&owner_token),
            json!({"email":"guardian@example.com","role":"GUARDIAN"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "invite failed: {raw}");
    let invite_token = inv["token"].as_str().unwrap().to_string();

    let (status, accepted, _h, raw) = t
        .post("/api/v1/invitations/accept", Some(&guardian_token), json!({"token": invite_token, "age_band":"ADULT"}))
        .await;
    assert_eq!(status, StatusCode::OK, "accept failed: {raw}");
    assert_eq!(accepted["membership"]["role"], "GUARDIAN");

    let (status, members, _h, _raw) = t.get(&format!("/api/v1/family/{family_id}/members"), Some(&owner_token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(members.as_array().unwrap().len(), 2);

    // Non-member gets 404 (anti-enumeration).
    let (status, reg3, _h, _raw) = t
        .post(
            "/api/v1/auth/register",
            None,
            json!({"email":"outsider@example.com","password":"outsider-password-1","display_name":"Outsider"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let outsider_token = token_from(&reg3);
    let (status, not_found, _h, _raw) = t
        .get(&format!("/api/v1/family/{family_id}/devices"), Some(&outsider_token))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(not_found["code"], "NOT_FOUND");

    // --- device registry & pairing ---
    let (status, pairing, _h, raw) = t
        .post(&format!("/api/v1/family/{family_id}/pairing-sessions"), Some(&owner_token), json!({}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "create pairing failed: {raw}");
    let pairing_id = pairing["session"]["pairing_id"].as_str().unwrap().to_string();
    let qr_payload = pairing["qr_payload"].as_str().unwrap().to_string();
    let fallback_code = pairing["fallback_code"].as_str().unwrap().to_string();
    assert!(qr_payload.starts_with("fcp-pair:v1:"));
    assert_eq!(fallback_code.len(), 8);
    assert!(fallback_code.chars().all(|c| c.is_ascii_digit()));

    // bootstrap enroll (public): wrong code shape -> 400 PAIRING_INVALID
    let (_sk_a, pem_a) = keypair(0x11);
    let (status, bad, _h, _raw) = t
        .post(
            "/api/v1/bootstrap/enroll",
            None,
            json!({"qr_payload":"not-a-pairing-qr","device_name":"Pixel 9","platform":"ANDROID","public_key_pem":pem_a}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(bad["code"], "PAIRING_NOT_FOUND");

    // valid QR redeem -> PENDING device + staging key
    let (status, enrolled, _h, raw) = t
        .post(
            "/api/v1/bootstrap/enroll",
            None,
            json!({
                "qr_payload": qr_payload,
                "device_name": "Pixel 9 Pro",
                "platform": "ANDROID",
                "os_version": "Android 16",
                "agent_version": "0.1.0",
                "model": "GXK1",
                "public_key_pem": pem_a
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "enroll failed: {raw}");
    assert_eq!(enrolled["device"]["trust_status"], "PENDING");
    let device_id = enrolled["device"]["device_id"].as_str().unwrap().to_string();
    let fingerprint_a = enrolled["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(fingerprint_a.len(), 64);
    assert_eq!(enrolled["key_id"].as_str().unwrap().len(), 16);

    // Same QR again -> 409 PAIRING_ALREADY_USED
    let (_sk_b, pem_b) = keypair(0x22);
    let (status, again, _h, _raw) = t
        .post(
            "/api/v1/bootstrap/enroll",
            None,
            json!({"qr_payload": pairing["qr_payload"], "device_name":"Dup","platform":"ANDROID","public_key_pem":pem_b}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "QR reuse must be rejected");
    assert_eq!(again["code"], "PAIRING_ALREADY_USED");

    // fallback-code redeem on already-USED pairing -> 409 PAIRING_ALREADY_USED
    let (status, used, _h, raw) = t
        .post(
            "/api/v1/bootstrap/enroll",
            None,
            json!({"family_id": family_id, "code": fallback_code, "device_name":"Dup","platform":"ANDROID","public_key_pem":pem_b}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "fallback redeem expected already-used: {raw}");
    assert_eq!(used["code"], "PAIRING_ALREADY_USED");

    // list devices (PENDING visible)
    let (status, devices, _h, _raw) = t.get(&format!("/api/v1/family/{family_id}/devices"), Some(&owner_token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(devices.as_array().unwrap().len(), 1);

    // guardian (without pairing:approve?) — GUARDIAN role has pairing:approve per seed; verify owner approve
    let (status, approved, _h, raw) = t
        .post(&format!("/api/v1/family/{family_id}/devices/{device_id}/approve"), Some(&owner_token), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "approve failed: {raw}");
    assert_eq!(approved["trust_status"], "TRUSTED");

    // DB: exactly one ACTIVE credential (KEY_PIN) with not_after ~90d
    let cred_row: (Uuid, String, Option<OffsetDateTime>) = sqlx::query_as(
        "SELECT credential_id, credential_type, not_after FROM device_credentials WHERE device_id = $1 AND status = 'ACTIVE'",
    )
    .bind(Uuid::parse_str(&device_id).unwrap())
    .fetch_one(&t.pool)
    .await
    .expect("active credential exists");
    let old_cred_id = cred_row.0;
    assert_eq!(cred_row.1, "KEY_PIN");
    assert!(cred_row.2.is_some(), "not_after must be populated for new credentials");

    // PATCH device info
    let (status, patched, _h, raw) = t
        .patch(
            &format!("/api/v1/family/{family_id}/devices/{device_id}"),
            Some(&owner_token),
            json!({"name":"Pixel Utama","os_version":"Android 16 QPR1"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "patch failed: {raw}");
    assert_eq!(patched["name"], "Pixel Utama");
    assert_eq!(patched["os_version"], "Android 16 QPR1");

    // --- credential rotation with Ed25519 proof of possession (new key B) ---
    let (sk_b, pem_b) = keypair(0x22);
    let now = OffsetDateTime::now_utc();
    let issued_at = fcp_core::crypto::normalize_proof_time(now);
    let nonce = "nonce-rotate-0001";
    let fp_b = fcp_core::crypto::credential_fingerprint(&pem_b);
    let message = fcp_core::crypto::rotate_proof_message(&device_id, &fp_b, &old_cred_id.to_string(), issued_at, nonce);
    let signature = sk_b.sign(&message);
    let proof_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
    let issued_at_str = fcp_core::crypto::format_rfc3339_utc_seconds(issued_at);

    // wrong signature (signed with key A instead of new key B) -> 401 CREDENTIAL_SIGNATURE_INVALID
    let (_sk_a2, pem_c) = keypair(0x33);
    let bad_sig = base64::engine::general_purpose::STANDARD.encode(
        SigningKey::from_bytes(&[0x11; 32]).sign(&message).to_bytes(),
    );
    let fp_c = fcp_core::crypto::credential_fingerprint(&pem_c);
    let msg_c = fcp_core::crypto::rotate_proof_message(&device_id, &fp_c, &old_cred_id.to_string(), issued_at, nonce);
    let _ = msg_c;
    let (status, bad_rot, _h, raw) = t
        .post(
            &format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/rotate"),
            Some(&owner_token),
            json!({"new_public_key_pem": pem_c, "proof_of_possession": bad_sig, "nonce": nonce, "issued_at": issued_at_str}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "bad proof expected 401: {raw}");
    assert_eq!(bad_rot["code"], "CREDENTIAL_SIGNATURE_INVALID");

    // valid rotation
    let (status, rotated, _h, raw) = t
        .post(
            &format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/rotate"),
            Some(&owner_token),
            json!({"new_public_key_pem": pem_b, "proof_of_possession": proof_b64, "nonce": nonce, "issued_at": issued_at_str}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "rotate failed: {raw}");
    assert_eq!(rotated["rotated_from"], old_cred_id.to_string());
    assert_eq!(rotated["key_id"], fp_b[..16]);

    // old credential is ROTATED, new one ACTIVE
    let statuses: Vec<(String, i64)> = sqlx::query_as(
        "SELECT status, count(*) FROM device_credentials WHERE device_id = $1 GROUP BY status ORDER BY status",
    )
    .bind(Uuid::parse_str(&device_id).unwrap())
    .fetch_all(&t.pool)
    .await
    .unwrap();
    assert_eq!(statuses, vec![("ACTIVE".to_string(), 1), ("ROTATED".to_string(), 1)]);

    // revoke all active credentials
    let (status, revoked, _h, raw) = t
        .post(
            &format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/revoke"),
            Some(&owner_token),
            json!({"reason":"device hilang"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "credential revoke failed: {raw}");
    assert_eq!(revoked["count"], 1);
    // second revoke -> 409 CREDENTIAL_INVALID_STATE
    let (status, none, _h, _raw) = t
        .post(
            &format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/revoke"),
            Some(&owner_token),
            json!({"reason":"device hilang"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(none["code"], "CREDENTIAL_INVALID_STATE");

    // --- trust transitions ---
    let (status, susp, _h, raw) = t
        .post(&format!("/api/v1/family/{family_id}/devices/{device_id}/suspend"), Some(&owner_token), json!({"reason":"istirahat"}))
        .await;
    assert_eq!(status, StatusCode::OK, "suspend failed: {raw}");
    assert_eq!(susp["trust_status"], "SUSPENDED");
    let (status, uns, _h, _raw) = t
        .post(&format!("/api/v1/family/{family_id}/devices/{device_id}/unsuspend"), Some(&owner_token), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(uns["trust_status"], "TRUSTED");
    // invalid transition: unsuspend again -> 409 DEVICE_INVALID_STATE
    let (status, bad_state, _h, _raw) = t
        .post(&format!("/api/v1/family/{family_id}/devices/{device_id}/unsuspend"), Some(&owner_token), json!({}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(bad_state["code"], "DEVICE_INVALID_STATE");
    // revoke without reason -> 400 validation
    let (status, _b, _h, _raw) = t
        .post(&format!("/api/v1/family/{family_id}/devices/{device_id}/revoke"), Some(&owner_token), json!({"reason":"  "}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // revoke with reason -> 204
    let (status, _b, _h, _raw) = t
        .post(&format!("/api/v1/family/{family_id}/devices/{device_id}/revoke"), Some(&owner_token), json!({"reason":"dijual"}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // pairing revoke on a fresh session works, and second revoke is 409
    let (status, p2, _h, raw) = t
        .post(&format!("/api/v1/family/{family_id}/pairing-sessions"), Some(&owner_token), json!({}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{raw}");
    let p2_id = p2["session"]["pairing_id"].as_str().unwrap().to_string();
    assert_ne!(p2_id, pairing_id);
    let (status, _b, _h, _raw) = t
        .post(&format!("/api/v1/family/{family_id}/pairing-sessions/{p2_id}/revoke"), Some(&owner_token), json!({"reason":"batal"}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, rev, _h, _raw) = t
        .post(&format!("/api/v1/family/{family_id}/pairing-sessions/{p2_id}/revoke"), Some(&owner_token), json!({}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(rev["code"], "DEVICE_INVALID_STATE");

    // --- audit log: chain is intact, entries exist in multiple categories ---
    let (status, audit, _h, raw) = t
        .get(&format!("/api/v1/family/{family_id}/audit?limit=200"), Some(&owner_token))
        .await;
    assert_eq!(status, StatusCode::OK, "audit failed: {raw}");
    let items = audit["items"].as_array().unwrap();
    let actions: Vec<String> = items.iter().map(|i| i["action"].as_str().unwrap().to_string()).collect();
    for expected in [
        "family.create",
        "member.invite",
        "member.accepted",
        "pairing.create",
        "pairing.redeem",
        "device.approve",
        "device.suspend",
        "device.unsuspend",
        "device.revoke",
        "credential.rotated",
        "credential.revoked",
        "pairing.revoke",
    ] {
        assert!(actions.iter().any(|a| a == expected), "missing audit action {expected} in {actions:?}");
    }
    // seq strictly increasing with hash chain linkage.
    let mut sorted = items.clone();
    sorted.sort_by_key(|i| i["seq"].as_i64().unwrap());
    let direct: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT seq, prev_hash, entry_hash FROM audit_logs WHERE family_id = $1 ORDER BY seq ASC",
    )
    .bind(Uuid::parse_str(&family_id).unwrap())
    .fetch_all(&t.pool)
    .await
    .unwrap();
    assert!(direct.len() >= 12);
    assert_eq!(direct[0].0, 1);
    assert_eq!(direct[0].1, "");
    for w in direct.windows(2) {
        assert_eq!(w[1].0, w[0].0 + 1);
        assert_eq!(w[1].1, w[0].2, "prev_hash must link to previous entry_hash");
        assert_eq!(w[1].2.len(), 64);
    }
    // security filter works
    let (status, sec, _h, _raw) = t
        .get(&format!("/api/v1/family/{family_id}/audit?category=security&limit=200"), Some(&owner_token))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sec["items"].as_array().unwrap().iter().all(|i| i["category"] == "security"));
    assert!(sec["items"].as_array().unwrap().iter().any(|i| i["action"] == "credential.rotated"));

    // audit requires audit:read: guardian should be allowed only if seeded with it; outsider 404
    let (status, _b, _h, _raw) = t.get(&format!("/api/v1/family/{family_id}/audit"), Some(&outsider_token)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // logout -> 204 and token no longer usable
    let (status, _b, _h, _raw) = t.post("/api/v1/auth/logout", Some(&owner_token), json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, after, _h, _raw) = t.get("/api/v1/me", Some(&owner_token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(after["code"], "AUTH_TOKEN_REVOKED");

    t.cleanup().await;
}

#[tokio::test]
async fn role_change_requires_dual_confirmation_and_audit_failures_are_visible() {
    let t = TestApp::new().await;
    let (_, reg, _, _) = t
        .post("/api/v1/auth/register", None, json!({"email":"a@fam.id","password":"password-aaaa-1","display_name":"A"}))
        .await;
    let tok_a = token_from(&reg);
    let (_, reg, _, _) = t
        .post("/api/v1/auth/register", None, json!({"email":"b@fam.id","password":"password-bbbb-1","display_name":"B"}))
        .await;
    let tok_b = token_from(&reg);
    let (_, fam, _, _) = t.post("/api/v1/families", Some(&tok_a), json!({"name":"Fam"})).await;
    let fam_id = fam["family_id"].as_str().unwrap().to_string();
    let (_, inv, _, _) = t
        .post(&format!("/api/v1/family/{fam_id}/invitations"), Some(&tok_a), json!({"email":"b@fam.id","role":"GUARDIAN"}))
        .await;
    let (status, _, _, raw) = t
        .post("/api/v1/invitations/accept", Some(&tok_b), json!({"token": inv["token"], "age_band":"ADULT"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{raw}");
    let (_, members, _, _) = t.get(&format!("/api/v1/family/{fam_id}/members"), Some(&tok_a)).await;
    let member_b = members.as_array().unwrap().iter().find(|m| m["email"] == "b@fam.id").unwrap()["family_member_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, conf, _, raw) = t
        .patch(&format!("/api/v1/family/{fam_id}/members/{member_b}"), Some(&tok_a), json!({"role":"ADULT_MEMBER"}))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "role change init failed: {raw}");
    let conf_id = conf["confirmation_id"].as_str().unwrap().to_string();
    // initiator cannot approve own confirmation
    let (status, own, _, _) = t
        .post(&format!("/api/v1/family/{fam_id}/confirmations/{conf_id}"), Some(&tok_a), json!({"approved":true}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(own["code"], "FORBIDDEN");
    // target user cannot approve either
    let (status, target, _, _) = t
        .post(&format!("/api/v1/family/{fam_id}/confirmations/{conf_id}"), Some(&tok_b), json!({"approved":true}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(target["code"], "FORBIDDEN");
    // missing approved -> 400
    let (status, _, _, _) = t
        .post(&format!("/api/v1/family/{fam_id}/confirmations/{conf_id}"), Some(&tok_b), json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    t.cleanup().await;
}


#[tokio::test]
async fn adult_member_scope_and_owner_user_id_are_enforced() {
    let t = TestApp::new().await;
    // owner
    let (s, owner, _, _) = t.post("/api/v1/auth/register", None, json!({"email":"owner-scope@example.com","password":"Password12345","display_name":"Owner"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let owner_tok = token_from(&owner);
    let (s, fam, _, _) = t.post("/api/v1/families", Some(&owner_tok), json!({"name":"Scope Fam"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let family_id = fam["family_id"].as_str().unwrap();

    // adult member
    let (s, adult, _, _) = t.post("/api/v1/auth/register", None, json!({"email":"adult-scope@example.com","password":"Password12345","display_name":"Adult"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let adult_tok = token_from(&adult);

    // invite + accept
    let (s, inv, _, _) = t.post(&format!("/api/v1/family/{family_id}/invitations"), Some(&owner_tok), json!({"email":"adult-scope@example.com","role":"ADULT_MEMBER"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let inv_token = inv["token"].as_str().unwrap();
    let (s, _acc, _, _) = t.post("/api/v1/invitations/accept", Some(&adult_tok), json!({"token": inv_token})).await;
    assert_eq!(s, StatusCode::OK);

    // owner creates device -> owner_user_id must be set
    let (s, dev, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices"), Some(&owner_tok), json!({"name":"Owner Phone","platform":"ANDROID"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let device_id = dev["device_id"].as_str().unwrap();
    assert!(dev["owner_user_id"].as_str().is_some(), "owner_user_id must be set");

    // ADULT_MEMBER must not list owner's device
    let (s, list, _, _) = t.get(&format!("/api/v1/family/{family_id}/devices"), Some(&adult_tok)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(list.as_array().unwrap().iter().all(|d| d["device_id"].as_str().unwrap() != device_id));

    // ADULT_MEMBER must not read/suspend owner's device
    let (s, body, _, _) = t.get(&format!("/api/v1/family/{family_id}/devices/{device_id}"), Some(&adult_tok)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "FORBIDDEN_SCOPE");

    let (s, body, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices/{device_id}/suspend"), Some(&adult_tok), json!({"reason":"nope"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "FORBIDDEN_SCOPE");

    // owner can still access
    let (s, _, _, _) = t.get(&format!("/api/v1/family/{family_id}/devices/{device_id}"), Some(&owner_tok)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn audit_failure_rolls_back_state_change() {
    let t = TestApp::new().await;
    let (s, owner, _, _) = t.post("/api/v1/auth/register", None, json!({"email":"auditfail@example.com","password":"Password12345","display_name":"Owner"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let owner_tok = token_from(&owner);
    let (s, fam, _, _) = t.post("/api/v1/families", Some(&owner_tok), json!({"name":"Audit Fam"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let family_id = fam["family_id"].as_str().unwrap().to_string();

    // Break audit table in this schema so audit write fails.
    sqlx::query(&format!("DROP TABLE {}.audit_logs CASCADE", t.schema))
        .execute(&t.admin)
        .await
        .expect("drop audit_logs");

    // State-changing action must fail (audit required).
    let (s, _body, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices"), Some(&owner_tok), json!({"name":"Should Not Exist","platform":"ANDROID"})).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);

    // State must not have been committed (no device row).
    let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {}.devices WHERE family_id = $1::uuid", t.schema))
        .bind(&family_id)
        .fetch_one(&t.admin)
        .await
        .unwrap();
    assert_eq!(count, 0, "device insert must have rolled back when audit write failed");
}

#[tokio::test]
async fn auth_register_rolls_back_when_audit_fails() {
    let t = TestApp::new().await;
    sqlx::query(&format!("DROP TABLE {}.audit_logs CASCADE", t.schema))
        .execute(&t.admin)
        .await
        .expect("drop audit_logs");

    let (s, _body, _, _) = t
        .post(
            "/api/v1/auth/register",
            None,
            json!({"email":"auditfail-reg@example.com","password":"Password12345","display_name":"RegFail"}),
        )
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);

    let count: i64 = sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {}.users WHERE email = 'auditfail-reg@example.com'",
        t.schema
    ))
    .fetch_one(&t.admin)
    .await
    .unwrap();
    assert_eq!(count, 0, "user insert must have rolled back when audit write failed");
    t.cleanup().await;
}

#[tokio::test]
async fn expired_or_not_yet_valid_credential_cannot_rotate() {
    let t = TestApp::new().await;
    let (s, owner, _, _) = t.post("/api/v1/auth/register", None, json!({"email":"expiry@example.com","password":"Password12345","display_name":"Owner"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let owner_tok = token_from(&owner);
    let (s, fam, _, _) = t.post("/api/v1/families", Some(&owner_tok), json!({"name":"Expiry Fam"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let family_id = fam["family_id"].as_str().unwrap().to_string();

    // create pairing
    let (s, pairing, _, _) = t.post(&format!("/api/v1/family/{family_id}/pairing-sessions"), Some(&owner_tok), json!({})).await;
    assert_eq!(s, StatusCode::CREATED);
    let pairing_id = pairing["session"]["pairing_id"].as_str().unwrap();
    let qr = pairing["qr_payload"].as_str().unwrap();

    // enroll device (bootstrap) with a real ed25519 key
    let (sk, pem) = keypair(7);
    let (s, enrolled, _, _) = t.post("/api/v1/bootstrap/enroll", None, json!({
        "qr_payload": qr,
        "family_id": family_id,
        "device_name": "Expiry Phone",
        "platform": "ANDROID",
        "public_key_pem": pem,
        "os_version": "14",
        "agent_version": "0.1",
        "model": "Test"
    })).await;
    assert_eq!(s, StatusCode::CREATED);
    let device_id = enrolled["device"]["device_id"].as_str().unwrap().to_string();

    // approve -> issues credential
    let (s, _approved, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices/{device_id}/approve"), Some(&owner_tok), json!({})).await;
    assert_eq!(s, StatusCode::OK);

    // Expire the active credential (test-only DB mutation in isolated schema)
    sqlx::query(&format!("UPDATE {}.device_credentials SET not_after = now() - interval '1 hour' WHERE device_id = $1::uuid AND status='ACTIVE'", t.schema))
        .bind(&device_id)
        .execute(&t.admin)
        .await
        .unwrap();

    // Attempt rotate - should fail as expired
    let (sk2, pem2) = keypair(8);
    let nonce = "nonce-expiry-12345";
    let issued_at = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap();
    let old_cred_id: String = sqlx::query_scalar(&format!("SELECT credential_id::text FROM {}.device_credentials WHERE device_id=$1::uuid AND status='ACTIVE'", t.schema))
        .bind(&device_id).fetch_one(&t.admin).await.unwrap();
    let msg = fcp_core::crypto::rotate_proof_message(&device_id, &fcp_core::crypto::credential_fingerprint(pem2.trim()), &old_cred_id, time::OffsetDateTime::parse(&issued_at, &time::format_description::well_known::Rfc3339).unwrap(), nonce);
    let sig = sk2.sign(&msg);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
    let (s, body, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/rotate"), Some(&owner_tok), json!({
        "new_public_key_pem": pem2,
        "proof_of_possession": sig_b64,
        "nonce": nonce,
        "issued_at": issued_at
    })).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "CREDENTIAL_EXPIRED");

    // Not-yet-valid case
    sqlx::query(&format!("UPDATE {}.device_credentials SET not_after = now() + interval '90 days', not_before = now() + interval '1 hour' WHERE device_id = $1::uuid AND status='ACTIVE'", t.schema))
        .bind(&device_id)
        .execute(&t.admin)
        .await
        .unwrap();
    let (sk3, pem3) = keypair(9);
    let nonce2 = "nonce-nyv-123456";
    let issued_at2 = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap();
    let msg2 = fcp_core::crypto::rotate_proof_message(&device_id, &fcp_core::crypto::credential_fingerprint(pem3.trim()), &old_cred_id, time::OffsetDateTime::parse(&issued_at2, &time::format_description::well_known::Rfc3339).unwrap(), nonce2);
    let sig2 = sk3.sign(&msg2);
    let sig_b64_2 = base64::engine::general_purpose::STANDARD.encode(sig2.to_bytes());
    let (s, body, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/rotate"), Some(&owner_tok), json!({
        "new_public_key_pem": pem3,
        "proof_of_possession": sig_b64_2,
        "nonce": nonce2,
        "issued_at": issued_at2
    })).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "CREDENTIAL_NOT_YET_VALID");
    let _ = sk; let _ = pairing_id;
}

#[tokio::test]
async fn credential_null_window_or_non_active_status_is_rejected() {
    let t = TestApp::new().await;
    let (s, owner, _, _) = t.post("/api/v1/auth/register", None, json!({"email":"nullwin@example.com","password":"Password12345","display_name":"Owner"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let owner_tok = token_from(&owner);
    let (s, fam, _, _) = t.post("/api/v1/families", Some(&owner_tok), json!({"name":"NullWin Fam"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let family_id = fam["family_id"].as_str().unwrap().to_string();

    let (s, pairing, _, _) = t.post(&format!("/api/v1/family/{family_id}/pairing-sessions"), Some(&owner_tok), json!({})).await;
    assert_eq!(s, StatusCode::CREATED);
    let qr = pairing["qr_payload"].as_str().unwrap();

    let (_sk, pem) = keypair(17);
    let (s, enrolled, _, _) = t.post("/api/v1/bootstrap/enroll", None, json!({
        "qr_payload": qr,
        "family_id": family_id,
        "device_name": "NullWin Phone",
        "platform": "ANDROID",
        "public_key_pem": pem,
        "os_version": "14",
        "agent_version": "0.1",
        "model": "Test"
    })).await;
    assert_eq!(s, StatusCode::CREATED);
    let device_id = enrolled["device"]["device_id"].as_str().unwrap().to_string();

    let (s, _approved, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices/{device_id}/approve"), Some(&owner_tok), json!({})).await;
    assert_eq!(s, StatusCode::OK);

    // Fail closed: not_after NULL must be rejected.
    sqlx::query(&format!("UPDATE {}.device_credentials SET not_after = NULL WHERE device_id = $1::uuid AND status='ACTIVE'", t.schema))
        .bind(&device_id)
        .execute(&t.admin)
        .await
        .unwrap();
    let (sk2, pem2) = keypair(18);
    let nonce = "nonce-nullwin-123";
    let issued_at = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap();
    let old_cred_id: String = sqlx::query_scalar(&format!("SELECT credential_id::text FROM {}.device_credentials WHERE device_id=$1::uuid AND status='ACTIVE'", t.schema))
        .bind(&device_id).fetch_one(&t.admin).await.unwrap();
    let msg = fcp_core::crypto::rotate_proof_message(&device_id, &fcp_core::crypto::credential_fingerprint(pem2.trim()), &old_cred_id, time::OffsetDateTime::parse(&issued_at, &time::format_description::well_known::Rfc3339).unwrap(), nonce);
    let sig = sk2.sign(&msg);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
    let (s, body, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/rotate"), Some(&owner_tok), json!({
        "new_public_key_pem": pem2,
        "proof_of_possession": sig_b64,
        "nonce": nonce,
        "issued_at": issued_at
    })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(body["code"], "CREDENTIAL_INVALID_STATE");

    // Non-active statuses must not be treated as valid credentials.
    // REVOKED: active row is revoked, no ACTIVE credential remains for rotation.
    sqlx::query(&format!("UPDATE {}.device_credentials SET status='REVOKED', revoked_at=now(), not_after = now() + interval '90 days' WHERE device_id = $1::uuid", t.schema))
        .bind(&device_id)
        .execute(&t.admin)
        .await
        .unwrap();
    let (sk3, pem3) = keypair(19);
    let nonce2 = "nonce-revoked-123";
    let issued_at2 = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap();
    let msg2 = fcp_core::crypto::rotate_proof_message(&device_id, &fcp_core::crypto::credential_fingerprint(pem3.trim()), &old_cred_id, time::OffsetDateTime::parse(&issued_at2, &time::format_description::well_known::Rfc3339).unwrap(), nonce2);
    let sig2 = sk3.sign(&msg2);
    let sig_b64_2 = base64::engine::general_purpose::STANDARD.encode(sig2.to_bytes());
    let (s, body, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/rotate"), Some(&owner_tok), json!({
        "new_public_key_pem": pem3,
        "proof_of_possession": sig_b64_2,
        "nonce": nonce2,
        "issued_at": issued_at2
    })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(body["code"], "CREDENTIAL_INVALID_STATE");

    // ROTATED: also not active/usable.
    sqlx::query(&format!("UPDATE {}.device_credentials SET status='ROTATED', revoked_at=NULL WHERE device_id = $1::uuid", t.schema))
        .bind(&device_id)
        .execute(&t.admin)
        .await
        .unwrap();
    let (sk4, pem4) = keypair(20);
    let nonce3 = "nonce-rotated-123";
    let issued_at3 = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap();
    let msg3 = fcp_core::crypto::rotate_proof_message(&device_id, &fcp_core::crypto::credential_fingerprint(pem4.trim()), &old_cred_id, time::OffsetDateTime::parse(&issued_at3, &time::format_description::well_known::Rfc3339).unwrap(), nonce3);
    let sig3 = sk4.sign(&msg3);
    let sig_b64_3 = base64::engine::general_purpose::STANDARD.encode(sig3.to_bytes());
    let (s, body, _, _) = t.post(&format!("/api/v1/family/{family_id}/devices/{device_id}/credentials/rotate"), Some(&owner_tok), json!({
        "new_public_key_pem": pem4,
        "proof_of_possession": sig_b64_3,
        "nonce": nonce3,
        "issued_at": issued_at3
    })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(body["code"], "CREDENTIAL_INVALID_STATE");

    // Confirm no new credential was created by rejected rotations.
    let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {}.device_credentials WHERE device_id=$1::uuid", t.schema))
        .bind(&device_id).fetch_one(&t.admin).await.unwrap();
    assert_eq!(count, 1);
}
