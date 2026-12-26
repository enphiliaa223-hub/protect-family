# Database Proposal

Status: **Phase 0 drafter v0.1**. Referensi: `domain-model.md`, `privacy.md`. Skema final dibuat saat implementasi; dokumen ini adalah kontrak konseptual.

## 1. Pilihan

- **PostgreSQL** sebagai sistem utama. Alasan: relasional sesuai domain (family/device/policy/audit), JSONB untuk payload flexibel (policy, telemetry), transaksi & constraint untuk integritas, mature.
- **Redis** untuk ephemeral: pairing sessions, rate limits, presence/cache sesi.
- Tidak membuat 100 tabel "agar terlihat kompleks" (RULE/§30). Tabel ditambah saat modul benar-benar dibutuhkan.

## 2. Tabel inti (Phase 1–2)

```text
users                     user_id PK, external_subject?, display_name, locale,
                          email/phone, password_material, totp_enabled,
                          status, created_at, updated_at, deleted_at
families                  family_id PK, name, owner_user_id FK, photo?, tier?,
                          status, created_at, updated_at
family_members            family_member_id PK, family_id FK, user_id FK,
                          role_id FK, status, age_band           -- ADULT|MINOR|UNSPECIFIED
                          (consent boundary untuk C2), joined_at,
                          invited_by, updated_by, UNIQUE(family_id, user_id)
roles                     role_id PK, family_id FK null, name, description,
                          is_system, UNIQUE(family_id, name)
role_permissions          role_id FK, permission_key, scope_type, scope_id?
invitations               invitation_id PK, family_id FK, token_hash, email?,
                          role_id FK, expires_at, status, created_by
family_settings           settings_id PK, family_id FK, default_policy_id?,
                          prefs JSONB, updated_at
devices                   device_id PK, family_id FK, owner_user_id FK null,
                          name, platform, os_version, agent_version, model?,
                          trust_status, enrolled_at, last_seen_at, created_at,
                          updated_at, revoked_at, revoke_reason
device_groups             group_id PK, family_id FK, name, color?, created_at
device_group_members      group_id FK, device_id FK, PK(group_id, device_id)
device_credentials        credential_id PK, device_id FK, type, public_key_pem,
                          fingerprint, issued_at, not_before, not_after, status,
                          rotated_from_credential_id FK?,
                          rotated_by FK?, rotated_at?,
                          revoked_by FK?, revoked_at?, revoke_reason, key_id
                          -- UNIQUE(device_id) WHERE status = 'ACTIVE'
                          -- UNIQUE(rotated_from_credential_id) WHERE not null
                          -- UNIQUE(fingerprint)

device_enrollment_keys     device_id PK FK, public_key_pem, fingerprint,
                          key_id, created_at, expires_at
                          -- Public key yang sudah dikirim saat pairing code ditebus,
                          --  tapi BELUM jadi credential. Terbit jadi credential
                          --  hanya setelah authorized approval.
                          -- UNIQUE(fingerprint), TTL 24 jam
pairing_sessions          pairing_id PK, family_id FK, created_by FK,
                          code_hash, expires_at, max_uses, used_at,
                          revoked_at, status, enrolled_device_id?
device_events             event_id PK, device_id FK, type, payload JSONB,
                          occurred_at  (INDEX device_id, occurred_at)
device_sessions           session_id PK, device_id FK, connected_at,
                          disconnected_at, reason?, peer_info?
```

## 3. Tabel domain (Phase 3+)

```text
policies                  policy_id PK, family_id FK, name, description,
                          status, priority, created_by, created_at
policy_versions           version_id PK, policy_id FK, version, payload JSONB,
                          enabled_rules?, created_by, created_at, supersedes
policy_targets            policy_id FK, target_type, target_id
policy_conditions         policy_id FK, field, operator, value
alerts                    alert_id PK, family_id FK, device_id FK null,
                          severity, title_key, body_key, details JSONB,
                          status, created_at, resolved_at
alert_acks                alert_id FK, acked_by FK, acked_at
notifications             notification_id PK, family_id FK, user_id FK,
                          channel, title, body, read_at, created_at
assistance_requests       request_id PK, device_id FK, requested_by FK null,
                          kind, status, created_at, expires_at
assistance_actions        action_id PK, request_id FK, actor_user_id FK,
                          permission_key, target, payload_hash, result,
                          occurred_at
audit_logs                audit_id PK, family_id FK, actor_type, actor_id,
                          action, category,                       -- activity|security|member|device|policy|assist
                          target_type, target_id, result, request_id,
                          ip?, user_agent?, details JSONB, prev_hash,
                          entry_hash?, created_at

confirmations             confirmation_id PK, family_id FK, actor_user_id FK,
                          kind, payload_hash, status, expires_at, created_at,
                          completed_at, completed_by

idempotency_keys          key, actor_user_id, request_hash, response_status,
                          response_body, created_at, expires_at  (PK key+actor)
```

Retensi audit per kategori: `privacy.md` §4. Partisi audit adalah per bulan; kategori tidak memengaruhi partisi (partisi by `created_at`).

## 4. Desain & constraint penting

- **Audit append-only**: aplikasi `audit` satu-satunya writer; gunakan tabel terpisah, tidak ada UPDATE/DELETE path (atau trigger menolak). Hash chain via kolom `prev_hash` dihitung service (lihat `security.md`).
- **JSONB membatasi flex** telemetry/policy tanpa menyalahgunakan tipe. Protobuf field di gateway juga direfleksikan ke kolom ketika dibutuhkan query (bukan semua data JSON).
- **Naming**: `snake_case`; ID char(36) UUID v4; timestamps `timestamptz` UTC.
- **Soft delete** hanya untuk akun (`deleted_at`) agar deletion pipeline tergaransi; device REVOKED = hard state permanen ditandai `revoked_at` (bukan delete) demi audit history.
- **Unique/Index**: `UNIQUE(family_id, user_id)`; `devices(family_id)`; `device_events(device_id, occurred_at)`; `audit_logs(family_id, created_at)`; `pairing_sessions(status)`.
- **Partitioning**: `audit_logs` & `device_events` di-partisi bulanan sejak awal (retensi & performance).
- **Env**: connectivity via ketat (parameterized), user DB terpisah per service dengan least privilege (`security.md`).

## 5. Migrasi

- SQL versioned forward-only; setiap perubahan skema = file migrasi baru + test migrasi (rollback test via pg_dump snapshot di staging).
- Bootstrap: `database/migrations/0001_...`.
- Tidak ada "ALTER schema by code" langsung di production tanpa migrasi.
- `0006_credential_lifecycle.sql` (Step 4): menambah `device_credentials.status` dan `rotated_from_credential_id` + `rotated_by`/`rotated_at`/`revoked_by`, mengubah UniqueConstraint "satu credential aktif per device" dari `revoked_at IS NULL` menjadi `status = 'ACTIVE'`, dan menambah permission `device:rotate`.
  - **Urutan kolom `status` di 0006 disengaja**: kolom ditambah tanpa DEFAULT, di-backfill dari `revoked_at`, baru DEFAULT/NOT NULL dipasang. Kalau DEFAULT dipasang pada `ADD COLUMN`, PostgreSQL mengisi semua baris lama dengan `ACTIVE` dan credential lama yang sudah dicabut akan terbaca `ACTIVE`.
  - **Tidak ada constraint "rotated_from harus ACTIVE"**: constraint itu akan menolak rotasi kedua pada device yang sama, karena credential hasil rotasi lalu berubah statusnya ke `ROTATED` sementara `rotated_from_credential_id` masih terisi. Lineage adalah riwayat immutable, bukan state.
- `0007_enrollment_key_staging.sql` (Step 4): menambah `device_enrollment_keys` untuk public key yang sudah dikirim saat pairing code ditebus tetapi belum jadi credential. TTL 24 jam; key dibuang saat approval (berubah jadi credential) atau saat enrollment ditolak.
- `0008_credential_not_before.sql` (Step 4): menambah `device_credentials.not_before` (timestamptz, NOT NULL) sebagai awal masa berlaku. Backfill `= issued_at`, jadi credential yang sudah ada tidak berubah kelayakan. Menutup sisi bawah jendela validity: sebelum ini hanya `not_after` yang dicek.

## 6. Redundansi & backup

- Postgres: WAL + point-in-time recovery; backup harian terenkripsi; restore diuji berkala (lihat `deployment.md`).
- Redis: ephemeral, tidak perlu durable penuh; RDB backup opsional untuk debuggability.