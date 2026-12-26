# API Boundary

Status: **Phase 0 drafter v0.1**. Dua plane + satu bootstrap. Referensi: `architecture.md` (#4), `security.md`.

## 1. Plane

| Plane | Transport | Otentikasi | Konsumen | Konten |
|---|---|---|---|---|
| **Web/Admin API** | HTTPS REST (JSON) | Bearer access token (user) | Web, mobile non-agent | CRUD family/member/device/policy/alert/audit |
| **Device Gateway** | WSS over TLS | Device credential | Agents | Instruksi, telemetry, ack, presence |
| **Bootstrap (enroll)** | HTTPS REST | Pairing token | Agent saat pertama kali | Enroll device → credential |

## 2. Versioning & discovery

- Web: `/api/v1/...`, OpenAPI spec dalam repo (`packages/proto` atau `openapi/*.yaml`), klien web dibangkitkan (generated client) agar kontrak sinkron.
- Gateway: versioning via protobuf package name + handshake frame `{proto_version, agent_version}`; server wajib *min compatibility* check.
- Breaking change = major version; deprecation window didokumentasikan.

## 3. Konvensi umum (Web API)

- Response sukses: data langsung (`{...}` atau `{items, page, page_size, total}` untuk list).
- Error: **RFC 9457 problem+json** dengan `code` enum stabil:

```json
{
  "type": "about:blank",
  "title": "Forbidden",
  "status": 403,
  "code": "FORBIDDEN_SCOPE",
  "details": { "required": "device:revoke", "resource": "device:abc-123" }
}
```

- `code` stabil dipakai frontend untuk memetakan ke bahasa manusiawi ("Kamu tidak memiliki izin untuk ini"). Teknis detail ada di `details` hanya untuk Advanced mode / debug.
- Pagination: `page`/`page_size` (default 20, max 100), `Link` header opsional.
- Idempotency: header `Idempotency-Key` untuk POST mutating yang rentan duplikat (apply policy, assistance actions).
- Rate-limit: header `X-RateLimit-*`; 429 dengan `Retry-After`.
- Field tambahan `request_id` di header response untuk tracing & audit correlation.

## 4. Autentikasi

- `Authorization: Bearer <access>`. Token singkat; refresh rotation di `security.md`.
- Scope: token membawa `fam` (family context) bila diperlukan; endpoint memvalidasi akses via permission engine — **token tidak membawa claim authority** untuk resource.
- Cookie mode untuk web bila diperlukan — access di cookie httpOnly.

## 5. Pesan Device Gateway (protobuf — konseptual)

```proto
message GatewayEnvelope {
  string device_id = 1;          // validated against credential
  uint64 seq = 2;                 // idempotency per device
  oneof payload {
    Hello hello = 3;             // agent_version, capabilities
    Telemetry telemetry = 4;     // per privacy-contract field only
    InstructionAck ack = 5;
    InstructionRequest req = 6;  // device-initiated
  }
}
message Instruction {             // server->device
  string instruction_id = 1;
  PolicyEnvelope policy = 2;      // versioned
  AssistCommand assist = 3;
  ConfigUpdate config = 4;
}
```

Aturan: `device_id` pada envelope === identity credential; seq untuk replay/dedupe; semua pesan device-initiated wajib rate-limited & dicek scope policy (mis. agent restricted member tidak boleh minta data keluarga).

## 6. Endpoint awal (bucket — detail per phase saat implementasi)

### Family Core (Phase 1)
- Auth: `POST /api/v1/auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout` dan `GET /api/v1/me` (mengembalikan `{user, families}` di mana tiap family memuat `role` aktor).
- Family: `GET /api/v1/families`, `POST /api/v1/families`, `GET /api/v1/family/{family_id}`
- Members: `GET /api/v1/family/{family_id}/members`, `GET/POST /api/v1/family/{family_id}/invitations`, `POST /api/v1/invitations/accept`
- `PATCH /api/v1/family/{family_id}/members/{member_id}` body `{role}` (role change → dual-confirmation B4; 202 + objek `Confirmation` PENDING)
- Confirmations: `GET /api/v1/family/{family_id}/confirmations?status=` (listing, khusus member dengan `member:manage`) dan `POST /api/v1/family/{family_id}/confirmations/{confirmation_id}` body `{approved: bool}`
- Roles: `GET /api/v1/family/{family_id}/roles` (role + effective permissions)
- Settings: `GET/PATCH /api/v1/family/{family_id}/settings`
- Audit: `GET /api/v1/family/{family_id}/audit?category=&limit=&offset` (permission `audit:read`; kategori per `database.md`) — `{items, total}`; **hash chain TIDAK diekspos** (verifikasi terjadi di service).

Retensi audit dibedakan per kategori (`privacy.md` §4); endpoint audit menerima filter `category`.

### Device Registry (Phase 2)
- `POST /api/v1/family/devices` (manual add metadata)
- `GET /api/v1/family/devices`, `GET/PATCH/DELETE /api/v1/devices/{id}`
- `POST /api/v1/family/pairing-sessions`, `POST /api/v1/bootstrap/enroll`, `POST /agent/hello` (gateway)
- `POST /api/v1/family/groups`, `.../groups/{id}/devices`, `DELETE /api/v1/devices/{id}`
- Device event query: `GET /api/v1/devices/{id}/events`

### Device Credential (Phase 2, Step 4)
- `POST /api/v1/family/{family_id}/devices/{device_id}/credentials/rotate` — butuh `device:rotate`
- `POST /api/v1/family/{family_id}/devices/{device_id}/credentials/revoke` — butuh `device:revoke`

Batas yang disengaja:

- Tidak ada endpoint yang mengembalikan secret apa pun. Tidak ada endpoint list/get credential: public key adalah data publik, tapi tidak ada kebutuhan untuk mengeksposnya lewat web API.
- **Tidak ada endpoint autentikasi device.** `Authenticate` tersedia sebagai service untuk Gateway, yang belum di-approve.
- Tidak ada endpoint delete credential: credential dicabut, tidak dihapus, karena riwayat pencabutan adalah bukti.
- Rotasi dan revoke tidak mengubah `trust_status` device; itu operasi terpisah (`.../suspend`, `.../revoke`).
- Enrollment (`POST /api/v1/bootstrap/enroll`) **tidak** mengembalikan `credential_id`: pada saat itu credential belum terbit.
### Policy (Phase 3): `.../policies`, `.../policies/{id}/versions`, `.../policies/{id}/activate`, `.../policies/evaluate`
### Alert/Assist (Phase 4): `.../alerts`, `.../alerts/{id}/ack`, `.../assistance/requests`, `.../assistance/requests/{id}/accept`, `.../assistance/{id}/actions`

## 7. Audit integration

- Setiap endpoint yang mengubah state sensitif → menulis `AuditLog` (domain, action, actor, target, result, request_id).
- Penolakan authorization (403) juga masuk audit sebagai `DENIED` (penting untuk abuse detection), tanpa menyimpan payload PII.
- Batch/bulk operation → satu audit-entry dengan detail per-item.

## 8. Konsistensi & limits

- Semua input divalidasi terhadap schema (409/422 dengan code + field error).
- Body size limit, JSON depth limit, compression batas.
- Endpoint publik (auth, bootstrap): rate-limit ketat, captcha opsional (open decision).
- CORS hanya origin yang diizinkan; CSP untuk UI.