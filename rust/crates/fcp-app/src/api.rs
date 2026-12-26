//! Typed client for the `fcp-api` REST contract (Axum backend in this
//! workspace). Endpoints and payloads mirror `rust/crates/fcp-api/src/router.rs`.
//! Only the calls the client actually needs are wrapped; no fake fallbacks.

use std::fmt;
use std::sync::Mutex;

use serde_json::{json, Value};

use crate::http;

#[derive(Debug, Clone)]
pub struct ApiErr {
    pub status: u16,
    pub code: String,
    pub title: String,
    pub detail: Option<String>,
}

impl fmt::Display for ApiErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.status == 0 {
            return write!(f, "{}", self.title);
        }
        let mut s = self.title.clone();
        if !self.code.is_empty() {
            s.push_str(&format!(" ({})", self.code));
        }
        if let Some(d) = &self.detail {
            if !d.is_empty() {
                s.push_str(&format!(": {d}"));
            }
        }
        write!(f, "{s}")
    }
}

pub struct ApiClient {
    base: String,
    access: Mutex<Option<String>>,
}

impl ApiClient {
    pub fn new(base: String) -> Self {
        Self {
            base,
            access: Mutex::new(None),
        }
    }

    pub fn set_tokens(&self, access: Option<String>, _refresh: Option<String>) {
        if let Ok(mut g) = self.access.lock() {
            *g = access;
        }
    }

    fn token(&self) -> Option<String> {
        self.access.lock().ok().and_then(|g| g.clone())
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        auth: bool,
    ) -> Result<Value, ApiErr> {
        let body_text = body.map(|v| v.to_string());
        let token = if auth { self.token() } else { None };
        let resp = http::request(
            method,
            &self.base,
            path,
            token.as_deref(),
            body_text.as_deref(),
        )
        .map_err(|m| ApiErr {
            status: 0,
            code: "NETWORK".to_string(),
            title: m,
            detail: None,
        })?;
        let parsed: Value = if resp.body.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&resp.body).unwrap_or(Value::Null)
        };
        if (200..300).contains(&resp.status) {
            return Ok(parsed);
        }
        let title = parsed
            .get("title")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("Permintaan gagal (HTTP {})", resp.status));
        let code = parsed
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let detail = parsed
            .get("detail")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Err(ApiErr {
            status: resp.status,
            code,
            title,
            detail,
        })
    }

    fn get(&self, path: &str) -> Result<Value, ApiErr> {
        self.call("GET", path, None, true)
    }

    fn post(&self, path: &str, body: Value) -> Result<Value, ApiErr> {
        self.call("POST", path, Some(body), true)
    }

    // ---- health & auth ---------------------------------------------------

    pub fn health(&self) -> bool {
        match http::request("GET", &self.base, "/healthz", None, None) {
            Ok(r) => r.status == 200,
            Err(_) => false,
        }
    }

    pub fn register(
        &self,
        email: &str,
        password: &str,
        display_name: &str,
    ) -> Result<Value, ApiErr> {
        self.call(
            "POST",
            "/api/v1/auth/register",
            Some(json!({
                "email": email,
                "password": password,
                "display_name": display_name,
            })),
            false,
        )
    }

    pub fn login(&self, email: &str, password: &str) -> Result<Value, ApiErr> {
        self.call(
            "POST",
            "/api/v1/auth/login",
            Some(json!({ "email": email, "password": password })),
            false,
        )
    }

    pub fn logout(&self) -> Result<Value, ApiErr> {
        self.call("POST", "/api/v1/auth/logout", Some(json!({})), true)
    }

    // ---- families --------------------------------------------------------

    pub fn list_families(&self) -> Result<Value, ApiErr> {
        self.get("/api/v1/families")
    }

    pub fn create_family(&self, name: &str) -> Result<Value, ApiErr> {
        self.post("/api/v1/families", json!({ "name": name }))
    }

    pub fn get_family(&self, family_id: &str) -> Result<Value, ApiErr> {
        self.get(&format!("/api/v1/family/{family_id}"))
    }

    pub fn list_members(&self, family_id: &str) -> Result<Value, ApiErr> {
        self.get(&format!("/api/v1/family/{family_id}/members"))
    }

    pub fn get_settings(&self, family_id: &str) -> Result<Value, ApiErr> {
        self.get(&format!("/api/v1/family/{family_id}/settings"))
    }

    pub fn update_settings(&self, family_id: &str, prefs: Value) -> Result<Value, ApiErr> {
        self.call(
            "PATCH",
            &format!("/api/v1/family/{family_id}/settings"),
            Some(json!({ "prefs": prefs })),
            true,
        )
    }

    pub fn list_confirmations(&self, family_id: &str) -> Result<Value, ApiErr> {
        self.get(&format!("/api/v1/family/{family_id}/confirmations"))
    }

    pub fn approve_confirmation(
        &self,
        family_id: &str,
        confirmation_id: &str,
        approved: bool,
    ) -> Result<Value, ApiErr> {
        self.post(
            &format!("/api/v1/family/{family_id}/confirmations/{confirmation_id}"),
            json!({ "approved": approved }),
        )
    }

    // ---- devices ---------------------------------------------------------

    pub fn list_devices(&self, family_id: &str) -> Result<Value, ApiErr> {
        self.get(&format!("/api/v1/family/{family_id}/devices"))
    }

    pub fn approve_device(&self, family_id: &str, device_id: &str) -> Result<Value, ApiErr> {
        self.call(
            "POST",
            &format!("/api/v1/family/{family_id}/devices/{device_id}/approve"),
            Some(json!({})),
            true,
        )
    }

    pub fn suspend_device(
        &self,
        family_id: &str,
        device_id: &str,
        reason: &str,
    ) -> Result<Value, ApiErr> {
        self.post(
            &format!("/api/v1/family/{family_id}/devices/{device_id}/suspend"),
            json!({ "reason": reason }),
        )
    }

    pub fn unsuspend_device(&self, family_id: &str, device_id: &str) -> Result<Value, ApiErr> {
        self.call(
            "POST",
            &format!("/api/v1/family/{family_id}/devices/{device_id}/unsuspend"),
            None,
            true,
        )
    }

    pub fn revoke_device(
        &self,
        family_id: &str,
        device_id: &str,
        reason: &str,
    ) -> Result<Value, ApiErr> {
        self.post(
            &format!("/api/v1/family/{family_id}/devices/{device_id}/revoke"),
            json!({ "reason": reason }),
        )
    }

    pub fn create_pairing(&self, family_id: &str) -> Result<Value, ApiErr> {
        self.call(
            "POST",
            &format!("/api/v1/family/{family_id}/pairing-sessions"),
            Some(json!({})),
            true,
        )
    }

    // ---- audit -----------------------------------------------------------

    pub fn list_audit(&self, family_id: &str, category: &str) -> Result<Value, ApiErr> {
        let suffix = if category.is_empty() {
            String::new()
        } else {
            format!("?category={category}")
        };
        self.get(&format!("/api/v1/family/{family_id}/audit{suffix}"))
    }
}
