# Domain Model

Status: **Phase 0 drafter v0.1**. Nama kelas/field memakai `snake_case` (mengikuti Postgres); kode final boleh memakai konvensi bahasa masing-masing. Ini adalah batas *konseptual*, bukan skema SQL final (lihat `database.md`).

## 1. Peta entitas & relasi

```text
Family 1--N FamilyMember
FamilyMember *--1 User            (user dapat menjadi anggota >1 family)
FamilyMember *--1 Role
Role *--N Permission              (atau granular grants, lihat permissions.md)

Family 1--N Device
Device *--1 User                  (owner / responsibility)
Family 1--N DeviceGroup
DeviceGroup N--M Device

Family 1--N Policy
Policy 1--N PolicyVersion
PolicyVersion 1--N PolicyTarget   (family|group|device|user)
PolicyVersion 1--N PolicyCondition

Family 1--N PairingSession        (ephemeral)
Device 1--N DeviceCredential      (certificate/pinned key)
Device 1--N DeviceSession         (event koneksi)
Family 1--N DeviceEvent

Family 1--N Alert
Alert *--1 Device?                (nullable untuk alert family-level)
Alert 1--N AlertAck

Family 1--N Notification
Notification *--1 User

Device 1--N AssistanceRequest
AssistanceRequest 1--N AssistanceAction (audit per tindakan)

Family 1--N AuditLog
User 1--N AuditLog                (sebagai actor bila berupa user)
Device 1--N AuditLog              (sebagai actor bila berupa device/agent)

Family 1--N Invitation
Family 1--N FamilySettings
Family 1--N TrustAnchor?          (dipertimbangkan untuk kepercayaan lintas device)
```

## 2. Entitas penting

### User
- `user_id (UUID)`, `external_subject` (untuk interoperabilitas OIDC nanti), `display_name`, `locale`, `email`/`phone` (auth handle), `status` (`ACTIVE | SUSPENDED | DELETED`), `password_material` (hash argon2id), `totp_enabled`, `created_at`, `updated_at`, `deleted_at` (soft delete untuk retensi `privacy.md`).
- Satu `User` dapat menjadi anggota banyak `Family`.
- **Bukan** entitas "device". Device adalah entitas terpisah (`Device`, bukan user).

### Family
- `family_id`, `name`, `photo?`, `tier?`, `owner_user_id`, `status`, `created_at`, `updated_at`.

### FamilyMember
- Menghubungkan `User` + `Family` + `Role`.
- `family_member_id`, `family_id`, `user_id`, `role_id`, `status` (`ACTIVE | PENDING | REMOVED`), `age_band` (`ADULT | MINOR | UNSPECIFIED`, boundary consent C2), `joined_at`, `invited_by`, `updated_by`.
- **Unique**: `(family_id, user_id)`.

### Role
- `role_id`, `family_id` (null = system-defined), `name`, `description`, `is_system`.
- System roles: `OWNER`, `GUARDIAN`, `ADULT_MEMBER`, `RESTRICTED_MEMBER` (detail: `permissions.md`).

### Permission
- `permission_id`, `key`, `description`, `category`. Daftar kunci di `permissions.md`.
- Pemberian lewat role (RBAC) dengan scope (family / device-group / device granular di masa depan).

### Device
- `device_id (UUID)`, `family_id`, `owner_user_id?`, `name`, `platform` (`ANDROID | IOS | WINDOWS | MACOS | LINUX | OTHER`), `os_version`, `agent_version`, `model?`, `trust_status` (`UNKNOWN | PENDING | TRUSTED | SUSPENDED | REVOKED`), `enrolled_at`, `last_seen_at`, `last_ip?`, `created_at`, `updated_at`, `revoked_at`, `revoke_reason`.
- `device_id` **bukan** `user_id`; `owner_user_id` boleh nullable saat belum diassign.
- `last_seen_at` terpisah dari `trust_status` — online/offline adalah state koneksi, bukan trust.
### DeviceCredential (Step 4)
- `credential_id (UUID)`, `device_id`, `credential_type` (`KEY_PIN`), `public_key_pem` (Ed25519 SubjectPublicKeyInfo; **tidak pernah** di response API), `fingerprint` (SHA-256 atas DER hasil parsing), `key_id`, `issued_at`, `not_before`, `not_after`.
- `status` (`ACTIVE | ROTATED | REVOKED | EXPIRED`) disimpan eksplisit dan **terpisah** dari `devices.trust_status`. Keduanya tidak saling meng-imply: device `TRUSTED` boleh punya credential `REVOKED`.
- Jendela validity adalah `[not_before, not_after]`, keduanya dihitung dari jam server UTC. `not_before` default `= issued_at`.
- `not_after` = `issued_at` + 90 hari dari jam server (UTC). Tidak ada renewal hanya karena device online; renewal sah hanya lewat rotasi.
- Lineage: `rotated_from_credential_id?` menunjuk credential yang digantikan. `NULL` untuk credential pertama. Terminal (`ROTATED`/`REVOKED`) tidak dapat kembali aktif dan tidak boleh ditulis ulang.
- Baris di tabel ini berarti credential **sudah terbit**, yang hanya terjadi setelah authorized approval. Sebelum itu, public key ada di `device_enrollment_keys` (staging, TTL 24 jam).

### DeviceGroup
- `group_id`, `family_id`, `name`, `color?`, `created_at`, `updated_at`. Relasi N–M ke `Device` lewat `device_group_members`.

### Policy / PolicyVersion / PolicyTarget / PolicyCondition
- `policy_id`, `family_id`, `name`, `description`, `status` (`DRAFT | ACTIVE | DISABLED | ARCHIVED`), `priority`.
- `policy_version_id`, `policy_id`, `version`, `payload` (JSONB — definisi actions), `enabled_rules`, `created_by`, `created_at`, `supersedes`.
- `PolicyTarget`: `target_type` (`FAMILY | GROUP | DEVICE | USER`), `target_id`.
- `PolicyCondition`: `field`, `operator`, `value` (contoh: `time > 22:00`, `platform == android`, `battery <= 15`).
- Evaluasi menghasilkan keputusan `APPLY | IGNORE | CONFLICT` (konflik direncanakan via priority). Detail: `roadmap.md` Phase 3.
- Policy **versioned**: perubahan membuat versi baru, evaluasi selalu memakai versi terakhir yang disetujui.

### PairingSession
- `pairing_id`, `family_id`, `created_by`, `code_hash`, `expires_at`, `max_uses` (= 1), `used_at`, `revoked_at`, `status` (`PENDING | USED | EXPIRED | REVOKED`), `enrolled_device_id?`.
- Hanya hash kode yang disimpan (bukan plaintext). Detail: `pairing.md`.

### DeviceCredential
- `credential_id`, `device_id`, `type` (`X509 | KEY_PIN`), `public_key_pem`, `fingerprint`, `issued_at`, `not_before`, `not_after`, `revoked_at`, `revoke_reason`, `key_id` untuk rotation.

### DeviceEvent
- `event_id`, `device_id`, `type` (`REGISTERED | CONNECTED | DISCONNECTED | POLICY_APPLIED | POLICY_ACK | TAMPER | ...`), `payload` (JSONB), `occurred_at`.

### Alert / AlertAck
- `alert_id`, `family_id`, `device_id?`, `severity` (`INFO | NOTICE | WARNING | HIGH | CRITICAL`), `title_locale_key`, `body_locale_key`, `details` (JSONB), `status` (`OPEN | ACKNOWLEDGED | RESOLVED`), `created_at`, `resolved_at`.
- Bahasa alert tidak boleh menakutkan: aturan copy di `vision.md` & `alerts` module.

### AssistanceRequest / AssistanceAction
- `request_id`, `device_id`, `requested_by_user_id?`, `kind` (`HELP | GUIDED | APPROVED_ACTION`), `status` (`PENDING | ACTIVE | COMPLETED | REJECTED | CANCELLED | EXPIRED`), `created_at`, `expires_at`.
- `AssistanceAction`: rekam setiap tindakan ber-level sensistif selama sesi: `action_id`, `request_id`, `actor_user_id`, `permission_key`, `target`, `request_payload` (hash), `result`, `occurred_at`. Ini adalah audit trail bantuan.

### Invitation
- `invitation_id`, `family_id`, `token_hash`, `email?`, `role_id`, `expires_at`, `status` (`PENDING | ACCEPTED | REVOKED | EXPIRED`), `created_by`.

### AuditLog
- `audit_id`, `family_id`, `actor_type` (`USER | DEVICE | SYSTEM`), `actor_id`, `action`, `target_type`, `target_id`, `result` (`SUCCESS | DENIED | FAILED`), `category` (`ACTIVITY | SECURITY | MEMBER | DEVICE | POLICY | ASSIST`), `request_id` (correlation), `ip?`, `user_agent?`, `details` (JSONB), `prev_hash` (hash chain), `created_at`.
- Wajib **append-only**; integritas via hash chain (`security.md`).
- Retention per kategori: `privacy.md` §4.
- Dapat di-querry terbatas: hanya yang punya permission `audit:read`.

### Confirmation
- Untuk **dual confirmation** (B4) pada aksi sensitif: `confirmation_id`, `family_id`, `actor_user_id`, `kind`, `payload_hash`, `status` (`PENDING | APPROVED | REJECTED | EXPIRED`), `expires_at`, `created_at`, `completed_at`, `completed_by`.
- Tindakan dieksekusi **hanya** setelah confirmation disetujui; payload diverifikasi ulang sebelum eksekusi.

### Idempotency
- `key` + `actor_user_id` + `request_hash` → menyimpan hash request & respons untuk replay-safe mutating endpoint (opt-in via header `Idempotency-Key`).

### FamilySettings
- `settings_id`, `family_id`, `default_policy_id?`, `alert_preferences`, `flags` (contoh: `require_consent_for_location`), `updated_at`.

## 3. State machine — ringkas

### Device trust (`device-lifecycle.md`)
`UNKNOWN -> PENDING -> TRUSTED -> (SUSPENDED | REVOKED)`.
`UNKNOWN` = terdeteksi tapi belum terdaftar penuh; `PENDING` = menunggu approval guard berizin (attestation belum aktif di Phase 2); `TRUSTED` = aktif; `SUSPENDED` = sementara nonaktif (dapat kembali TRUSTED); `REVOKED` = final, wajib re-pairing dengan credential baru.

### Member status
`PENDING -> ACTIVE` (setelah invitation diterima); `ACTIVE -> REMOVED` (final hingga diundang ulang).

### Policy status
`DRAFT -> ACTIVE -> (DISABLED | ARCHIVED)`.

### Alert status
`OPEN -> ACKNOWLEDGED -> RESOLVED`; `OPEN -> RESOLVED` (auto).

### AssistanceRequest
`PENDING -> ACTIVE -> (COMPLETED | REJECTED | CANCELLED | EXPIRED)`.

Transisi yang tidak diizinkan tidak memiliki rute di kode; setiap transisi memicu `AuditLog` bila sensitif.

## 4. Prinsip domain

1. **Device bukan user.** Semua kontrol ke device memakai `device_id` + permission, bukan peran user.
2. **Setiap entitas sensitif punya `created_by`/`updated_by`.** Siapa melakukan apa selalu tersedia.
3. **Policy versioned & idempotent.** Tidak ada perubahan policy tanpa versi.
4. **Trust terpisah dari koneksi.** `trust_status` dan `last_seen` tidak dicampur.
5. **Tidak ada entitas "hacker dashboard".** Domain hanya merekam fakta; bahasa untuk pengguna ada di `UX` layer.