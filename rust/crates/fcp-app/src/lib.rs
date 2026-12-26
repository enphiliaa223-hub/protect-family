//! Protection Family — Rust + Slint client.
//!
//! State model: `AppState` (shared, thread-safe) owns the API client and the
//! in-memory session (tokens are never written to disk). Network work runs on
//! plain OS threads; results are marshalled back to the UI thread through
//! `Weak<AppWindow>::upgrade_in_event_loop` and applied atomically as a
//! `Snapshot`.
//!
//! Data modes shown in the UI:
//!   * `LIVE`          — data fetched from `fcp-api`
//!   * `DEMO`          — local sample data, explicitly labelled, no server call
//!   * `NOT CONNECTED` — backend configured but unreachable

slint::include_modules!();

mod api;
mod http;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use api::{ApiClient, ApiErr};
use serde_json::Value;
use slint::{ComponentHandle, Model, ModelRc, VecModel, Weak};

const MODE_DEMO: &str = "DEMO";
const MODE_LIVE: &str = "LIVE";
const MODE_OFFLINE: &str = "NOT CONNECTED";

// ---------------------------------------------------------------------------
// Plain data rows (Send, independent of Slint generated types)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DevRow {
    device_id: String,
    name: String,
    kind: String,
    status: String,
    attention: bool,
    battery: i32,
    battery_label: String,
    has_storage: bool,
    storage_free: String,
    storage_pct: i32,
    trust: String,
    os: String,
    agent: String,
    model: String,
    last_seen: String,
    key_id: String,
    credential: String,
}

#[derive(Clone)]
struct AuditRow {
    action: String,
    title: String,
    detail: String,
    time: String,
    category: String,
    result: String,
    tone: String,
}

#[derive(Clone)]
struct NotifRow {
    title: String,
    body: String,
    time: String,
    unread: bool,
    tone: String,
}

#[derive(Clone)]
struct MemberRow {
    initial: String,
    name: String,
    email: String,
    role: String,
    status: String,
}

#[derive(Clone)]
struct ConfirmRow {
    confirmation_id: String,
    kind: String,
    status: String,
    title: String,
    detail: String,
    expires: String,
}

#[derive(Clone)]
struct Snapshot {
    mode: String,
    user_name: String,
    user_initial: String,
    user_email: String,
    user_role: String,
    family_id: String,
    family_name: String,
    greeting: String,
    online_label: String,
    alert_label: String,
    summary_label: String,
    security_score: String,
    security_hint: String,
    trusted_label: String,
    credential_label: String,
    family_meta: String,
    device_count_label: String,
    member_count_label: String,
    pref_safe_browsing: bool,
    pref_ai_assistant: bool,
    pref_screen_time: bool,
    pref_notifications: bool,
    devices: Vec<DevRow>,
    audit: Vec<AuditRow>,
    security_audit: Vec<AuditRow>,
    notifications: Vec<NotifRow>,
    members: Vec<MemberRow>,
    confirmations: Vec<ConfirmRow>,
}

// ---------------------------------------------------------------------------
// Session / shared state
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Session {
    signed_in: bool,
    demo: bool,
    name: String,
    email: String,
    role: String,
    family_id: String,
    family_name: String,
    /// Number of most-recent notifications acknowledged locally in this run.
    read_count: usize,
}

struct AppState {
    api: ApiClient,
    session: Mutex<Session>,
}

impl AppState {
    fn session(&self) -> Session {
        self.session.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn with_session<F: FnOnce(&mut Session)>(&self, f: F) {
        if let Ok(mut guard) = self.session.lock() {
            f(&mut guard);
        }
    }
}

enum DeviceAction {
    Approve,
    Suspend,
    Resume,
    Revoke,
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn sv(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn arr(v: &Value) -> &[Value] {
    v.as_array().map(|a| a.as_slice()).unwrap_or(&[])
}

fn on_ui<F>(weak: &Weak<AppWindow>, f: F)
where
    F: FnOnce(&AppWindow) + Send + 'static,
{
    let _ = weak.upgrade_in_event_loop(move |ui| f(&ui));
}

fn toast(weak: &Weak<AppWindow>, msg: String) {
    on_ui(weak, move |ui| ui.set_toast(msg.into()));
}

/// `2026-12-24T10:11:12.123Z` -> `24/12 10:11` (best effort, never panics).
fn short_time(ts: &str) -> String {
    let b = ts.as_bytes();
    if b.len() >= 16 && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' {
        format!("{}/{} {}", &ts[8..10], &ts[5..7], &ts[11..16])
    } else {
        ts.to_string()
    }
}

fn initial_of(name: &str) -> String {
    name.chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string())
}

fn greeting_for_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // WIB (UTC+7) is the primary audience; purely a greeting, not a timestamp.
    let hour = (secs / 3600 + 7) % 24;
    match hour {
        4..=10 => "Selamat pagi",
        11..=14 => "Selamat siang",
        15..=17 => "Selamat sore",
        _ => "Selamat malam",
    }
    .to_string()
}

fn resolve_base() -> String {
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(v) = std::env::var("FCP_API_BASE") {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return v;
            }
        }
    }
    if let Some(v) = option_env!("FCP_API_BASE") {
        let v = v.trim().to_string();
        if !v.is_empty() {
            return v;
        }
    }
    if cfg!(target_os = "android") {
        // Android emulator loopback to the host machine; override at build time
        // with FCP_API_BASE (e.g. a device on the LAN or `adb reverse`).
        "http://10.0.2.2:8080".to_string()
    } else {
        "http://127.0.0.1:8080".to_string()
    }
}

// ---------------------------------------------------------------------------
// Audit presentation helpers
// ---------------------------------------------------------------------------

fn action_title(action: &str) -> String {
    let mapped = match action {
        "device.enroll" => "Perangkat didaftarkan",
        "pairing.redeem" => "Perangkat dihubungkan",
        "device.approve" => "Enrollment disetujui",
        "device.reject" => "Enrollment ditolak",
        "device.suspend" => "Perangkat ditangguhkan",
        "device.unsuspend" => "Perangkat diaktifkan kembali",
        "device.revoke" => "Perangkat dicabut",
        "device.update" | "device.patch" => "Perangkat diperbarui",
        "pairing.create" => "Sesi pairing dibuat",
        "pairing.revoke" => "Sesi pairing dicabut",
        "credential.rotate" => "Kredensial dirotasi",
        "credential.revoke" => "Kredensial dicabut",
        "member.role.update" => "Perubahan peran diminta",
        "confirmation.approve" => "Persetujuan ganda disetujui",
        "confirmation.reject" => "Persetujuan ganda ditolak",
        "auth.register" => "Akun baru terdaftar",
        "auth.login" => "Login berhasil",
        "auth.logout" => "Logout",
        "auth.refresh" => "Token disegarkan",
        "family.create" => "Family dibuat",
        "family.settings.update" => "Pengaturan family diperbarui",
        "invitation.create" => "Undangan dibuat",
        "invitation.accept" => "Undangan diterima",
        _ => return action.to_string(),
    };
    mapped.to_string()
}

fn audit_tone(action: &str, result: &str) -> &'static str {
    if result != "SUCCESS" {
        return "danger";
    }
    match action {
        "device.approve" | "credential.rotate" | "family.create" | "invitation.accept"
        | "auth.register" | "auth.login" | "auth.refresh" => "ok",
        "device.suspend" | "device.revoke" | "device.reject" | "credential.revoke"
        | "pairing.revoke" | "confirmation.reject" => "warn",
        _ => "info",
    }
}

fn audit_detail(details: &Value) -> String {
    let Some(obj) = details.as_object() else {
        return String::new();
    };
    let mut parts: Vec<String> = Vec::new();
    for (k, v) in obj {
        let val = match v {
            Value::String(s) => s.clone(),
            Value::Null => "—".to_string(),
            other => other.to_string(),
        };
        let val = if val.chars().count() > 42 {
            val.chars().take(40).collect::<String>() + "…"
        } else {
            val
        };
        parts.push(format!("{k}: {val}"));
    }
    let joined = parts.join(" · ");
    if joined.chars().count() > 110 {
        joined.chars().take(108).collect::<String>() + "…"
    } else {
        joined
    }
}

fn audit_rows_from(items: &[Value]) -> Vec<AuditRow> {
    items
        .iter()
        .map(|it| {
            let action = sv(it, "action");
            let result = sv(it, "result");
            let details = it.get("details").cloned().unwrap_or(Value::Null);
            AuditRow {
                title: action_title(&action),
                detail: audit_detail(&details),
                time: short_time(&sv(it, "created_at")),
                category: sv(it, "category"),
                tone: audit_tone(&action, &result).to_string(),
                result,
                action,
            }
        })
        .collect()
}

fn notifications_from(audit: &[AuditRow], read_count: usize) -> Vec<NotifRow> {
    audit
        .iter()
        .take(12)
        .enumerate()
        .map(|(idx, a)| NotifRow {
            title: a.title.clone(),
            body: if a.result != "SUCCESS" {
                format!("{} · hasil: {}", a.action, a.result)
            } else if a.detail.is_empty() {
                a.action.clone()
            } else {
                format!("{} · {}", a.action, a.detail)
            },
            time: a.time.clone(),
            unread: idx >= read_count,
            tone: a.tone.clone(),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// LIVE snapshot
// ---------------------------------------------------------------------------

fn ensure_family(api: &ApiClient) -> Result<(String, String, String), ApiErr> {
    let fams = api.list_families()?;
    let list = arr(&fams);
    let (family_id, fallback_name, fallback_role) = if let Some(first) = list.first() {
        (
            sv(first, "family_id"),
            sv(first, "name"),
            sv(first, "role"),
        )
    } else {
        // First login on a fresh account: create the default family. This is a
        // real mutation and is audited by the backend as `family.create`.
        let created = api.create_family("Keluarga Saya")?;
        let id = sv(&created, "family_id");
        let name = sv(&created, "name");
        (id, name, "OWNER".to_string())
    };
    if family_id.is_empty() {
        return Err(ApiErr {
            status: 0,
            code: "NO_FAMILY".to_string(),
            title: "Family tidak dapat ditentukan".to_string(),
            detail: None,
        });
    }
    // Confirm membership and pick up the authoritative role/name.
    let detail = api.get_family(&family_id)?;
    let name = detail
        .pointer("/family/name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or(fallback_name);
    let role = detail
        .pointer("/membership/role")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or(fallback_role);
    Ok((family_id, name, role))
}

fn fetch_live_snapshot(st: &AppState) -> Result<Snapshot, ApiErr> {
    let sess = st.session();
    let family_id = sess.family_id.clone();

    let detail = st.api.get_family(&family_id)?;
    let family_name = detail
        .pointer("/family/name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| sess.family_name.clone());
    let role = detail
        .pointer("/membership/role")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| sess.role.clone());

    let members_v = st.api.list_members(&family_id)?;
    let devices_v = st.api.list_devices(&family_id)?;
    let audit_v = st.api.list_audit(&family_id, "")?;
    let settings_v = st.api.get_settings(&family_id).ok();
    let prefs = settings_v
        .as_ref()
        .and_then(|v| v.get("prefs"))
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let pref_bool = |k: &str, def: bool| -> bool {
        prefs.get(k).and_then(|v| v.as_bool()).unwrap_or(def)
    };
    let confirmations_v = st.api.list_confirmations(&family_id).ok();

    // Devices
    let mut devices: Vec<DevRow> = Vec::new();
    for d in arr(&devices_v) {
        let platform = sv(d, "platform").to_uppercase();
        let kind = match platform.as_str() {
            "ANDROID" | "IOS" => "phone",
            "MACOS" => "laptop",
            "WINDOWS" | "LINUX" => "pc",
            _ => "phone",
        };
        let trust = sv(d, "trust_status");
        let conn = sv(d, "connection_status");
        let attention = matches!(trust.as_str(), "PENDING" | "SUSPENDED" | "REJECTED");
        let last_seen_raw = sv(d, "last_seen_at");
        devices.push(DevRow {
            device_id: sv(d, "device_id"),
            name: {
                let n = sv(d, "name");
                if n.is_empty() {
                    "Tanpa nama".to_string()
                } else {
                    n
                }
            },
            kind: kind.to_string(),
            status: if conn.is_empty() {
                "UNKNOWN".to_string()
            } else {
                conn
            },
            attention,
            battery: 0,
            battery_label: String::new(),
            has_storage: false,
            storage_free: String::new(),
            storage_pct: 0,
            trust,
            os: sv(d, "os_version"),
            agent: sv(d, "agent_version"),
            model: sv(d, "model"),
            last_seen: if last_seen_raw.is_empty() {
                String::new()
            } else {
                short_time(&last_seen_raw)
            },
            key_id: String::new(),
            // The current backend contract does not expose credential state on
            // the device DTO; shown transparently as N/A instead of guessing.
            credential: "N/A".to_string(),
        });
    }

    // Audit
    let items = audit_v.get("items").cloned().unwrap_or(Value::Null);
    let audit = audit_rows_from(arr(&items));
    let security_audit: Vec<AuditRow> = audit
        .iter()
        .filter(|a| a.category == "security")
        .take(10)
        .cloned()
        .collect();
    let notifications = notifications_from(&audit, sess.read_count);

    // Confirmations (pending)
    let mut confirmations: Vec<ConfirmRow> = Vec::new();
    if let Some(cv) = confirmations_v {
        for c in arr(&cv) {
            let status = sv(c, "status");
            if status != "PENDING" { continue; }
            let kind = sv(c, "kind");
            let title = match kind.as_str() {
                "member_role_change" => "Perubahan peran anggota".to_string(),
                _ => kind.clone(),
            };
            let payload = c.get("payload").cloned().unwrap_or(Value::Null);
            let detail = {
                let from = payload.get("from_role").and_then(|v| v.as_str()).unwrap_or("");
                let to = payload.get("to_role").and_then(|v| v.as_str()).unwrap_or("");
                let target = payload.get("target_user_id").and_then(|v| v.as_str()).unwrap_or("");
                if !from.is_empty() || !to.is_empty() {
                    format!("Target: {target} · {from} → {to}")
                } else {
                    String::new()
                }
            };
            confirmations.push(ConfirmRow {
                confirmation_id: sv(c, "confirmation_id"),
                kind,
                status,
                title,
                detail,
                expires: short_time(&sv(c, "expires_at")),
            });
        }
    }

    // Members
    let mut members: Vec<MemberRow> = Vec::new();
    for m in arr(&members_v) {
        let name = {
            let n = sv(m, "display_name");
            if n.is_empty() {
                let e = sv(m, "email");
                if e.is_empty() {
                    "Anggota".to_string()
                } else {
                    e
                }
            } else {
                n
            }
        };
        members.push(MemberRow {
            initial: initial_of(&name),
            name,
            email: sv(m, "email"),
            role: sv(m, "role"),
            status: sv(m, "status"),
        });
    }

    let total = devices.len();
    let online = devices.iter().filter(|d| d.status == "ONLINE").count();
    let alerts = devices.iter().filter(|d| d.attention).count();
    let trusted = devices.iter().filter(|d| d.trust == "TRUSTED").count();
    let score = if total == 0 {
        0
    } else {
        (trusted * 100).checked_div(total).unwrap_or(0)
    };
    let security_hint = if total == 0 {
        "Belum ada perangkat".to_string()
    } else if alerts > 0 {
        format!("{alerts} perangkat perlu perhatian")
    } else {
        "Semua perangkat tepercaya".to_string()
    };

    Ok(Snapshot {
        mode: MODE_LIVE.to_string(),
        user_name: sess.name.clone(),
        user_initial: initial_of(&sess.name),
        user_email: sess.email.clone(),
        user_role: role.clone(),
        family_id: family_id.clone(),
        family_name: family_name.clone(),
        greeting: greeting_for_now(),
        online_label: format!("{online} Online"),
        alert_label: format!("{alerts} Alert"),
        summary_label: format!(
            "{total} perangkat · {trusted} tepercaya · {alerts} perlu perhatian"
        ),
        security_score: format!("{score}%"),
        security_hint,
        trusted_label: trusted.to_string(),
        credential_label: "n/a".to_string(),
        family_meta: format!("{} anggota · {total} perangkat", members.len()),
        device_count_label: total.to_string(),
        member_count_label: members.len().to_string(),
        pref_safe_browsing: pref_bool("safe_browsing", true),
        pref_ai_assistant: pref_bool("ai_family_assistant", true),
        pref_screen_time: pref_bool("screen_time_reminders", false),
        pref_notifications: pref_bool("activity_notifications", true),
        devices,
        audit,
        security_audit,
        notifications,
        members,
        confirmations,
    })
}

// ---------------------------------------------------------------------------
// DEMO snapshot (local sample data, explicitly labelled)
// ---------------------------------------------------------------------------

fn demo_snapshot(read_count: usize) -> Snapshot {
    let devices = vec![
        DevRow {
            device_id: "demo-phone-ibu".into(),
            name: "HP Ibu Sari".into(),
            kind: "phone".into(),
            status: "ONLINE".into(),
            attention: false,
            battery: 82,
            battery_label: "82%".into(),
            has_storage: true,
            storage_free: "42 GB bebas".into(),
            storage_pct: 58,
            trust: "TRUSTED".into(),
            os: "Android 15".into(),
            agent: "0.1.0".into(),
            model: "Samsung Galaxy A55".into(),
            last_seen: "Hari ini 09:41".into(),
            key_id: "a3f9c2e18b70d451".into(),
            credential: "ACTIVE".into(),
        },
        DevRow {
            device_id: "demo-tablet-raka".into(),
            name: "Tablet Raka".into(),
            kind: "tablet".into(),
            status: "ONLINE".into(),
            attention: false,
            battery: 64,
            battery_label: "64%".into(),
            has_storage: true,
            storage_free: "18 GB bebas".into(),
            storage_pct: 41,
            trust: "TRUSTED".into(),
            os: "Android 14".into(),
            agent: "0.1.0".into(),
            model: "Lenovo Tab M11".into(),
            last_seen: "Hari ini 09:38".into(),
            key_id: "7b2e0d4c9a1f6e83".into(),
            credential: "ACTIVE".into(),
        },
        DevRow {
            device_id: "demo-laptop-ayah".into(),
            name: "Laptop Ayah".into(),
            kind: "laptop".into(),
            status: "OFFLINE".into(),
            attention: true,
            battery: 15,
            battery_label: "15%".into(),
            has_storage: true,
            storage_free: "6 GB bebas".into(),
            storage_pct: 88,
            trust: "SUSPENDED".into(),
            os: "Windows 11".into(),
            agent: "0.1.0".into(),
            model: "Lenovo IdeaPad 3".into(),
            last_seen: "Kemarin 21:10".into(),
            key_id: "c58d1f0a2e9b4476".into(),
            credential: "REVOKED".into(),
        },
    ];

    let audit = vec![
        AuditRow {
            action: "credential.rotate".into(),
            title: "Kredensial dirotasi".into(),
            detail: "device: HP Ibu Sari · key_id: a3f9c2e1".into(),
            time: "Hari ini 09:41".into(),
            category: "security".into(),
            result: "SUCCESS".into(),
            tone: "ok".into(),
        },
        AuditRow {
            action: "device.approve".into(),
            title: "Enrollment disetujui".into(),
            detail: "to: TRUSTED · oleh: Ibu Sari".into(),
            time: "Hari ini 08:15".into(),
            category: "device".into(),
            result: "SUCCESS".into(),
            tone: "ok".into(),
        },
        AuditRow {
            action: "device.suspend".into(),
            title: "Perangkat ditangguhkan".into(),
            detail: "reason: Melewati batas screen time".into(),
            time: "Kemarin 21:12".into(),
            category: "device".into(),
            result: "SUCCESS".into(),
            tone: "warn".into(),
        },
        AuditRow {
            action: "member.role.update".into(),
            title: "Perubahan peran diminta".into(),
            detail: "from: MEMBER · to: GUARDIAN".into(),
            time: "Kemarin 19:03".into(),
            category: "member".into(),
            result: "SUCCESS".into(),
            tone: "info".into(),
        },
        AuditRow {
            action: "auth.login".into(),
            title: "Login berhasil".into(),
            detail: "ip: 192.168.1.20".into(),
            time: "Kemarin 07:30".into(),
            category: "security".into(),
            result: "SUCCESS".into(),
            tone: "ok".into(),
        },
    ];
    let security_audit: Vec<AuditRow> = audit
        .iter()
        .filter(|a| a.category == "security")
        .cloned()
        .collect();
    let notifications = notifications_from(&audit, read_count);
    let members = vec![
        MemberRow {
            initial: "S".into(),
            name: "Ibu Sari".into(),
            email: "sari@keluargacontoh.id".into(),
            role: "OWNER".into(),
            status: "ACTIVE".into(),
        },
        MemberRow {
            initial: "A".into(),
            name: "Ayah Budi".into(),
            email: "budi@keluargacontoh.id".into(),
            role: "GUARDIAN".into(),
            status: "ACTIVE".into(),
        },
        MemberRow {
            initial: "R".into(),
            name: "Raka".into(),
            email: "raka@keluargacontoh.id".into(),
            role: "MEMBER".into(),
            status: "ACTIVE".into(),
        },
        MemberRow {
            initial: "N".into(),
            name: "Nadia".into(),
            email: "nadia@keluargacontoh.id".into(),
            role: "ADULT_MEMBER".into(),
            status: "ACTIVE".into(),
        },
    ];

    Snapshot {
        mode: MODE_DEMO.to_string(),
        user_name: "Ibu Sari".into(),
        user_initial: "S".into(),
        user_email: "sari@keluargacontoh.id".into(),
        user_role: "OWNER".into(),
        family_id: "demo-family".into(),
        family_name: "Keluarga Sari".into(),
        greeting: greeting_for_now(),
        online_label: "2 Online".into(),
        alert_label: "1 Alert".into(),
        summary_label: "3 perangkat · 2 tepercaya · 1 perlu perhatian".into(),
        security_score: "67%".into(),
        security_hint: "1 perangkat perlu perhatian".into(),
        trusted_label: "2".into(),
        credential_label: "2".into(),
        family_meta: "4 anggota · 3 perangkat".into(),
        device_count_label: "3".into(),
        member_count_label: "4".into(),
        pref_safe_browsing: true,
        pref_ai_assistant: true,
        pref_screen_time: false,
        pref_notifications: true,
        devices,
        audit,
        security_audit,
        notifications,
        members,
        confirmations: vec![
            ConfirmRow {
                confirmation_id: "demo-confirm-1".into(),
                kind: "member_role_change".into(),
                status: "PENDING".into(),
                title: "Perubahan peran anggota".into(),
                detail: "Target: Nadia · MEMBER → GUARDIAN (contoh DEMO)".into(),
                expires: "Besok 08:00".into(),
            }
        ],
    }
}

// ---------------------------------------------------------------------------
// Applying snapshots to Slint
// ---------------------------------------------------------------------------

fn device_items(rows: &[DevRow]) -> Vec<DeviceItem> {
    rows.iter()
        .enumerate()
        .map(|(i, d)| DeviceItem {
            idx: i as i32,
            device_id: d.device_id.clone().into(),
            name: d.name.clone().into(),
            kind: d.kind.clone().into(),
            status: d.status.clone().into(),
            attention: d.attention,
            battery: d.battery,
            battery_label: d.battery_label.clone().into(),
            has_storage: d.has_storage,
            storage_free: d.storage_free.clone().into(),
            storage_pct: d.storage_pct,
            trust: d.trust.clone().into(),
            os: d.os.clone().into(),
            agent: d.agent.clone().into(),
            model: d.model.clone().into(),
            last_seen: d.last_seen.clone().into(),
            key_id: d.key_id.clone().into(),
            credential: d.credential.clone().into(),
        })
        .collect()
}

fn audit_items(rows: &[AuditRow]) -> Vec<AuditItem> {
    rows.iter()
        .enumerate()
        .map(|(i, a)| AuditItem {
            idx: i as i32,
            action: a.action.clone().into(),
            title: a.title.clone().into(),
            detail: a.detail.clone().into(),
            time: a.time.clone().into(),
            category: a.category.clone().into(),
            result: a.result.clone().into(),
            tone: a.tone.clone().into(),
        })
        .collect()
}

fn notification_items(rows: &[NotifRow]) -> Vec<NotificationItem> {
    rows.iter()
        .enumerate()
        .map(|(i, n)| NotificationItem {
            idx: i as i32,
            title: n.title.clone().into(),
            body: n.body.clone().into(),
            time: n.time.clone().into(),
            unread: n.unread,
            tone: n.tone.clone().into(),
        })
        .collect()
}

fn member_items(rows: &[MemberRow]) -> Vec<MemberItem> {
    rows.iter()
        .enumerate()
        .map(|(i, m)| MemberItem {
            idx: i as i32,
            initial: m.initial.clone().into(),
            name: m.name.clone().into(),
            email: m.email.clone().into(),
            role: m.role.clone().into(),
            status: m.status.clone().into(),
        })
        .collect()
}

fn confirmation_items(rows: &[ConfirmRow]) -> Vec<ConfirmationItem> {
    rows.iter()
        .enumerate()
        .map(|(i, c)| ConfirmationItem {
            idx: i as i32,
            confirmation_id: c.confirmation_id.clone().into(),
            kind: c.kind.clone().into(),
            status: c.status.clone().into(),
            title: c.title.clone().into(),
            detail: c.detail.clone().into(),
            expires: c.expires.clone().into(),
        })
        .collect()
}

fn apply_snapshot(ui: &AppWindow, s: Snapshot) {
    let devices = device_items(&s.devices);
    let activity = audit_items(&s.audit.iter().take(4).cloned().collect::<Vec<_>>());
    let audit = audit_items(&s.audit);
    let security_audit = audit_items(&s.security_audit);
    let notifications = notification_items(&s.notifications);
    let members = member_items(&s.members);
    let confirmations = confirmation_items(&s.confirmations);

    ui.set_mode(s.mode.into());
    ui.set_user_name(s.user_name.into());
    ui.set_user_initial(s.user_initial.into());
    ui.set_user_email(s.user_email.into());
    ui.set_user_role(s.user_role.into());
    ui.set_family_id(s.family_id.into());
    ui.set_family_name(s.family_name.into());
    ui.set_greeting(s.greeting.into());
    ui.set_online_label(s.online_label.into());
    ui.set_alert_label(s.alert_label.into());
    ui.set_summary_label(s.summary_label.into());
    ui.set_security_score(s.security_score.into());
    ui.set_security_hint(s.security_hint.into());
    ui.set_trusted_label(s.trusted_label.into());
    ui.set_credential_label(s.credential_label.into());
    ui.set_family_meta(s.family_meta.into());
    ui.set_device_count_label(s.device_count_label.into());
    ui.set_member_count_label(s.member_count_label.into());
    ui.set_pref_safe_browsing(s.pref_safe_browsing);
    ui.set_pref_ai_assistant(s.pref_ai_assistant);
    ui.set_pref_screen_time(s.pref_screen_time);
    ui.set_pref_notifications(s.pref_notifications);
    ui.set_empty_notif_hint(
        if s.notifications.is_empty() {
            "Belum ada aktivitas tercatat."
        } else {
            "Semua notifikasi sudah dibaca."
        }
        .into(),
    );

    // Keep the open detail view in sync after trust transitions.
    let selected_id = ui.get_selected_id().to_string();
    if !selected_id.is_empty() {
        if let Some(found) = devices.iter().find(|d| d.device_id == selected_id) {
            ui.set_selected_device(found.clone());
        }
    }

    ui.set_devices(ModelRc::new(VecModel::from(devices)));
    ui.set_activity(ModelRc::new(VecModel::from(activity)));
    ui.set_audit(ModelRc::new(VecModel::from(audit)));
    ui.set_security_audit(ModelRc::new(VecModel::from(security_audit)));
    ui.set_notifications(ModelRc::new(VecModel::from(notifications)));
    ui.set_members(ModelRc::new(VecModel::from(members)));
    ui.set_confirmations(ModelRc::new(VecModel::from(confirmations)));
    ui.set_signed_in(true);
}

fn clear_data(ui: &AppWindow) {
    ui.set_signed_in(false);
    ui.set_user_name("".into());
    ui.set_user_initial("A".into());
    ui.set_user_email("".into());
    ui.set_user_role("".into());
    ui.set_family_id("".into());
    ui.set_family_name("".into());
    ui.set_selected_id("".into());
    ui.set_detail_notice("".into());
    ui.set_toast("".into());
    ui.set_pairing_open(false);
    ui.set_pairing_qr("".into());
    ui.set_pairing_code("".into());
    ui.set_pairing_meta("".into());
    ui.set_devices(ModelRc::new(VecModel::from(Vec::<DeviceItem>::new())));
    ui.set_activity(ModelRc::new(VecModel::from(Vec::<AuditItem>::new())));
    ui.set_audit(ModelRc::new(VecModel::from(Vec::<AuditItem>::new())));
    ui.set_security_audit(ModelRc::new(VecModel::from(Vec::<AuditItem>::new())));
    ui.set_notifications(ModelRc::new(VecModel::from(Vec::<NotificationItem>::new())));
    ui.set_members(ModelRc::new(VecModel::from(Vec::<MemberItem>::new())));
    ui.set_confirmations(ModelRc::new(VecModel::from(Vec::<ConfirmationItem>::new())));
}

// ---------------------------------------------------------------------------
// Background tasks
// ---------------------------------------------------------------------------

fn task_login(
    weak: Weak<AppWindow>,
    st: Arc<AppState>,
    email: String,
    password: String,
    display_name: Option<String>,
) {
    if weak.upgrade().is_none() {
        return;
    }
    on_ui(&weak, |ui| {
        ui.set_auth_busy(true);
        ui.set_auth_error("".into());
    });
    std::thread::spawn(move || {
        let result = if let Some(name) = display_name {
            st.api.register(&email, &password, &name)
        } else {
            st.api.login(&email, &password)
        };
        let outcome: Result<Snapshot, String> = (|| {
            let auth = result.map_err(|e| e.to_string())?;
            let access = sv(&auth, "access_token");
            let refresh = sv(&auth, "refresh_token");
            if access.is_empty() {
                return Err("Respons login tidak berisi access token".to_string());
            }
            st.api
                .set_tokens(Some(access), if refresh.is_empty() { None } else { Some(refresh) });
            let user = auth.get("user").cloned().unwrap_or(Value::Null);
            let name = sv(&user, "display_name");
            let email = sv(&user, "email");
            let (family_id, family_name, role) =
                ensure_family(&st.api).map_err(|e| e.to_string())?;
            st.with_session(|s| {
                *s = Session {
                    signed_in: true,
                    demo: false,
                    name,
                    email,
                    role,
                    family_id,
                    family_name,
                    read_count: 0,
                };
            });
            let snap = fetch_live_snapshot(&st).map_err(|e| e.to_string())?;
            Ok(snap)
        })();
        match outcome {
            Ok(snap) => on_ui(&weak, move |ui| {
                st.with_session(|s| {
                    s.family_name = snap.family_name.clone();
                    s.role = snap.user_role.clone();
                });
                apply_snapshot(ui, snap);
                ui.set_auth_busy(false);
                ui.set_auth_error("".into());
                ui.set_detail_notice("".into());
                ui.set_selected_id("".into());
                ui.set_toast("".into());
                ui.set_screen(3);
            }),
            Err(msg) => {
                st.api.set_tokens(None, None);
                on_ui(&weak, move |ui| {
                    ui.set_auth_busy(false);
                    ui.set_auth_error(msg.into());
                });
            }
        }
    });
}

fn task_enter_demo(weak: Weak<AppWindow>, st: Arc<AppState>) {
    if weak.upgrade().is_none() {
        return;
    }
    st.api.set_tokens(None, None);
    st.with_session(|s| {
        *s = Session {
            signed_in: true,
            demo: true,
            name: "Ibu Sari".into(),
            email: "sari@keluargacontoh.id".into(),
            role: "OWNER".into(),
            family_id: "demo-family".into(),
            family_name: "Keluarga Sari".into(),
            read_count: 0,
        };
    });
    let snap = demo_snapshot(0);
    on_ui(&weak, move |ui| {
        apply_snapshot(ui, snap);
        ui.set_auth_error("".into());
        ui.set_auth_busy(false);
        ui.set_selected_id("".into());
        ui.set_detail_notice("".into());
        ui.set_toast("".into());
        ui.set_screen(3);
    });
}

fn task_refresh(weak: Weak<AppWindow>, st: Arc<AppState>) {
    let sess = st.session();
    if !sess.signed_in {
        return;
    }
    if sess.demo {
        let snap = demo_snapshot(sess.read_count);
        on_ui(&weak, move |ui| {
            apply_snapshot(ui, snap);
            ui.set_toast("Data DEMO dimuat ulang (data contoh lokal).".into());
        });
        return;
    }
    if weak.upgrade().is_none() {
        return;
    }
    std::thread::spawn(move || match fetch_live_snapshot(&st) {
        Ok(snap) => on_ui(&weak, move |ui| {
            st.with_session(|s| {
                s.family_name = snap.family_name.clone();
                s.role = snap.user_role.clone();
            });
            apply_snapshot(ui, snap);
            ui.set_detail_notice("".into());
            ui.set_toast("Data LIVE diperbarui dari fcp-api.".into());
        }),
        Err(e) => on_ui(&weak, move |ui| {
            ui.set_mode(MODE_OFFLINE.into());
            ui.set_toast(format!("Gagal memuat data: {e}").into());
        }),
    });
}

fn task_device_action(
    weak: Weak<AppWindow>,
    st: Arc<AppState>,
    device_id: String,
    action: DeviceAction,
) {
    let sess = st.session();
    if !sess.signed_in {
        return;
    }
    if sess.demo {
        toast(
            &weak,
            "Mode DEMO: tindakan perangkat hanya tersedia saat terhubung LIVE ke fcp-api.".into(),
        );
        return;
    }
    if weak.upgrade().is_none() {
        return;
    }
    std::thread::spawn(move || {
        let res = match action {
            DeviceAction::Approve => st.api.approve_device(&sess.family_id, &device_id),
            DeviceAction::Suspend => {
                st.api
                    .suspend_device(&sess.family_id, &device_id, "Ditangguhkan dari aplikasi")
            }
            DeviceAction::Resume => st.api.unsuspend_device(&sess.family_id, &device_id),
            DeviceAction::Revoke => {
                st.api
                    .revoke_device(&sess.family_id, &device_id, "Dicabut dari aplikasi")
            }
        };
        match res {
            Ok(_) => match fetch_live_snapshot(&st) {
                Ok(snap) => on_ui(&weak, move |ui| {
                    apply_snapshot(ui, snap);
                    ui.set_detail_notice("".into());
                    ui.set_toast("Tindakan berhasil dan tercatat di audit log.".into());
                }),
                Err(e) => on_ui(&weak, move |ui| {
                    ui.set_toast(format!("Tindakan berhasil, tetapi data gagal dimuat ulang: {e}").into());
                }),
            },
            Err(e) => on_ui(&weak, move |ui| {
                let msg = format!("Tindakan ditolak backend: {e}");
                ui.set_toast(msg.clone().into());
                if ui.get_screen() == 10 {
                    ui.set_detail_notice(msg.into());
                }
            }),
        }
    });
}

fn task_create_pairing(weak: Weak<AppWindow>, st: Arc<AppState>) {
    let sess = st.session();
    if !sess.signed_in {
        return;
    }
    if sess.demo {
        toast(
            &weak,
            "Mode DEMO: sesi pairing butuh server. Jalankan fcp-api lalu masuk mode LIVE.".into(),
        );
        return;
    }
    if weak.upgrade().is_none() {
        return;
    }
    std::thread::spawn(move || match st.api.create_pairing(&sess.family_id) {
        Ok(v) => {
            let qr = sv(&v, "qr_payload");
            let code = sv(&v, "fallback_code");
            let expires = v
                .pointer("/session/expires_at")
                .and_then(|x| x.as_str())
                .map(short_time)
                .unwrap_or_default();
            let pairing_id = v
                .pointer("/session/pairing_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            on_ui(&weak, move |ui| {
                ui.set_pairing_qr(qr.into());
                ui.set_pairing_code(code.into());
                ui.set_pairing_meta(
                    format!(
                        "Berlaku sampai {expires} · sekali pakai · pairing {pairing_id}.\nMasukkan QR/fallback code di agent perangkat (POST /api/v1/bootstrap/enroll), lalu setujui enrollment dari layar detail perangkat.",
                        expires = if expires.is_empty() { "—" } else { &expires }
                    )
                    .into(),
                );
                ui.set_pairing_open(true);
                ui.set_toast("Sesi pairing dibuat. Menunggu perangkat melakukan redeem.".into());
            });
        }
        Err(e) => toast(&weak, format!("Gagal membuat sesi pairing: {e}")),
    });
}

fn task_confirmation_action(weak: Weak<AppWindow>, st: Arc<AppState>, confirmation_id: String, approved: bool) {
    let sess = st.session();
    if !sess.signed_in { return; }
    if sess.demo {
        toast(&weak, "Mode DEMO: persetujuan tidak dikirim ke server. Masuk mode LIVE untuk tindakan nyata.".into());
        return;
    }
    std::thread::spawn(move || {
        match st.api.approve_confirmation(&sess.family_id, &confirmation_id, approved) {
            Ok(_) => match fetch_live_snapshot(&st) {
                Ok(snap) => on_ui(&weak, move |ui| {
                    apply_snapshot(ui, snap);
                    ui.set_toast(if approved { "Konfirmasi disetujui (audit tercatat).".into() } else { "Konfirmasi ditolak (audit tercatat).".into() });
                }),
                Err(e) => on_ui(&weak, move |ui| ui.set_toast(format!("Tindakan tercatat, tetapi refresh gagal: {e}").into())),
            },
            Err(e) => on_ui(&weak, move |ui| ui.set_toast(format!("Gagal memproses konfirmasi: {e}").into())),
        }
    });
}

fn task_save_prefs(
    weak: Weak<AppWindow>,
    st: Arc<AppState>,
    safe_browsing: bool,
    ai_assistant: bool,
    screen_time: bool,
    notifications: bool,
) {
    let sess = st.session();
    if !sess.signed_in {
        return;
    }
    if sess.demo {
        toast(
            &weak,
            "Mode DEMO: preferensi tidak disimpan ke server. Masuk mode LIVE untuk menyimpan.".into(),
        );
        return;
    }
    std::thread::spawn(move || {
        let prefs = serde_json::json!({
            "safe_browsing": safe_browsing,
            "ai_family_assistant": ai_assistant,
            "screen_time_reminders": screen_time,
            "activity_notifications": notifications,
        });
        match st.api.update_settings(&sess.family_id, prefs) {
            Ok(_) => toast(&weak, "Preferensi disimpan ke server (family settings).".into()),
            Err(e) => toast(&weak, format!("Gagal menyimpan preferensi: {e}")),
        }
    });
}

fn task_logout(weak: Weak<AppWindow>, st: Arc<AppState>) {
    let sess = st.session();
    if !sess.signed_in {
        return;
    }
    let was_demo = sess.demo;
    if weak.upgrade().is_none() {
        return;
    }
    std::thread::spawn(move || {
        if !was_demo {
            // Revoke the session server-side; local state is cleared regardless.
            let _ = st.api.logout();
        }
        st.api.set_tokens(None, None);
        let reachable = st.api.health();
        st.with_session(|s| *s = Session::default());
        on_ui(&weak, move |ui| {
            clear_data(ui);
            ui.set_signed_in(false);
            ui.set_mode(if reachable { MODE_LIVE } else { MODE_OFFLINE }.into());
            ui.set_auth_error("".into());
            ui.set_auth_busy(false);
            ui.set_screen(2);
        });
    });
}

// ---------------------------------------------------------------------------
// Window wiring
// ---------------------------------------------------------------------------

pub fn build_window() -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let base = resolve_base();
    let st = Arc::new(AppState {
        api: ApiClient::new(base.clone()),
        session: Mutex::new(Session::default()),
    });

    let weak: Weak<AppWindow> = ui.as_weak();
    ui.set_api_base(base.clone().into());
    ui.set_screen(0);
    ui.set_mode(MODE_OFFLINE.into());

    // --- auth -------------------------------------------------------------
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_login_requested(move |email, password| {
            let e = email.trim().to_string();
            let p = password.to_string();
            if e.is_empty() || p.is_empty() {
                let _ = weak.upgrade_in_event_loop(|ui| {
                    ui.set_auth_error("Email dan kata sandi wajib diisi.".into());
                });
                return;
            }
            task_login(weak.clone(), st.clone(), e, p, None);
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_register_requested(move |email, password, display_name| {
            let e = email.trim().to_string();
            let p = password.to_string();
            let n = display_name.trim().to_string();
            let local_err = if n.is_empty() {
                Some("Nama tampilan wajib diisi.")
            } else if !e.contains('@') || e.len() < 5 {
                Some("Format email tidak valid.")
            } else if p.chars().count() < 10 {
                Some("Kata sandi minimal 10 karakter.")
            } else if p.chars().count() > 128 {
                Some("Kata sandi maksimal 128 karakter.")
            } else {
                None
            };
            if let Some(err) = local_err {
                let weak_err = weak.clone();
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    let _ = &weak_err;
                    ui.set_auth_error(err.into());
                });
                return;
            }
            task_login(weak.clone(), st.clone(), e, p, Some(n));
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_demo_login_requested(move || {
            task_enter_demo(weak.clone(), st.clone());
        });
    }
    {
        let weak = weak.clone();
        ui.on_onboarding_finished(move || {
            on_ui(&weak, |ui| {
                ui.set_wizard_page(0);
                ui.set_screen(2);
                ui.set_auth_error("".into());
            });
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_logout_requested(move || {
            task_logout(weak.clone(), st.clone());
        });
    }

    // --- data -------------------------------------------------------------
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_refresh_requested(move || {
            task_refresh(weak.clone(), st.clone());
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_add_device_requested(move || {
            task_create_pairing(weak.clone(), st.clone());
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_mark_read_requested(move || {
            let count = match weak.upgrade() {
                Some(ui) => {
                    let items: Vec<NotificationItem> = ui
                        .get_notifications()
                        .iter()
                        .map(|mut n| {
                            n.unread = false;
                            n
                        })
                        .collect();
                    let count = items.len();
                    ui.set_notifications(ModelRc::new(VecModel::from(items)));
                    ui.set_empty_notif_hint("Semua notifikasi sudah dibaca.".into());
                    count
                }
                None => 0,
            };
            st.with_session(|s| s.read_count = count);
        });
    }
    {
        let weak = weak.clone();
        ui.on_device_open_requested(move |id| {
            let target = id.to_string();
            let weak = weak.clone();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let devices = ui.get_devices();
                if let Some(found) = devices.iter().find(|d| d.device_id == target) {
                    ui.set_selected_device(found.clone());
                    ui.set_selected_id(target.clone().into());
                    ui.set_detail_notice("".into());
                    ui.set_screen(10);
                }
            });
        });
    }
    {
        let weak = weak.clone();
        ui.on_device_action_requested(move |id| {
            let target = id.to_string();
            let weak = weak.clone();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let devices = ui.get_devices();
                if let Some(found) = devices.iter().find(|d| d.device_id == target) {
                    ui.set_selected_device(found.clone());
                    ui.set_selected_id(target.clone().into());
                    ui.set_detail_notice("".into());
                    ui.set_screen(10);
                }
            });
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_device_approve_requested(move |id| {
            task_device_action(
                weak.clone(),
                st.clone(),
                id.to_string(),
                DeviceAction::Approve,
            );
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_device_suspend_requested(move |id| {
            task_device_action(
                weak.clone(),
                st.clone(),
                id.to_string(),
                DeviceAction::Suspend,
            );
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_device_resume_requested(move |id| {
            task_device_action(
                weak.clone(),
                st.clone(),
                id.to_string(),
                DeviceAction::Resume,
            );
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_device_revoke_requested(move |id| {
            task_device_action(
                weak.clone(),
                st.clone(),
                id.to_string(),
                DeviceAction::Revoke,
            );
        });
    }
    {
        let weak = weak.clone();
        ui.on_pairing_close(move || {
            on_ui(&weak, |ui| ui.set_pairing_open(false));
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_save_prefs_requested(move |safe, ai, screen_time, notif| {
            task_save_prefs(weak.clone(), st.clone(), safe, ai, screen_time, notif);
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_confirmation_approve_requested(move |id| {
            task_confirmation_action(weak.clone(), st.clone(), id.to_string(), true);
        });
    }
    {
        let weak = weak.clone();
        let st = st.clone();
        ui.on_confirmation_reject_requested(move |id| {
            task_confirmation_action(weak.clone(), st.clone(), id.to_string(), false);
        });
    }

    // --- startup probe + splash timer --------------------------------------
    {
        let weak = weak.clone();
        let st = st.clone();
        std::thread::spawn(move || {
            let reachable = st.api.health();
            let mode = if reachable { MODE_LIVE } else { MODE_OFFLINE };
            on_ui(&weak, move |ui| {
                // Only update the badge while we are still pre-login; an active
                // DEMO/LIVE session owns the mode property afterwards.
                if !ui.get_signed_in() {
                    ui.set_mode(mode.into());
                }
            });
        });
    }
    {
        let weak = weak.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1600));
            on_ui(&weak, |ui| {
                if ui.get_screen() == 0 {
                    ui.set_screen(1);
                }
            });
        });
    }

    Ok(ui)
}

#[cfg(not(target_os = "android"))]
pub fn run_desktop() -> Result<(), slint::PlatformError> {
    let window = build_window()?;
    window.run()
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub fn android_main(app: slint::android::AndroidApp) {
    let _ = slint::android::init(app);
    if let Ok(window) = build_window() {
        let _ = window.run();
    }
}
