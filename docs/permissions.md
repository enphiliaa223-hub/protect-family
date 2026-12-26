# Permission Model

Status: **Phase 0 drafter v0.1**. RBAC + scope, enforcement server-side. Referensi: `domain-model.md` (Role, FamilyMember, Permission), `security.md` (#7).

## 1. Model

- **RBAC dasar**: Role → Permission (grant). Ditambah **scope**: permission berlaku dalam konteks family dan dapat dibatasi device/group.
- Enforcement: **server-side only** (RULE 6 & 7). Klaim dari klien (user_id, role, device_id) tidak pernah dipercaya; resolver mengambil peran di DB berdasarkan sesi.
- Deny by default.
- Arsitektur menyediakan jalur peningkatan ke **ABAC/RBAC granular** bila dibutuhkan (permission per device/group) — didesain dari awal sebagai kolom scope, bukan retrofit.

## 2. System roles (minimal)

| Role | Ringkasan |
|---|---|
| `OWNER` | Kontrol tertinggi family; tidak dapat dihapus/atau vakum |
| `GUARDIAN` | Mengelola device/policy sesuai permission yang diberikan |
| `ADULT_MEMBER` | Kontrol perangkat sendiri + permission dasar family |
| `RESTRICTED_MEMBER` | Akses minimal; hanya bantuan & lihat status sendiri |

Setiap permintaan diresolusi sebagai **effective permission** = peran anggota di family + scope.

## 3. Katalog permission (awal)

Prefix domain: `family`, `member`, `role`, `device`, `group`, `policy`, `pairing`, `alert`, `assist`, `audit`, `settings`, `acct` (self), `ai`.

| Kunci | Deskripsi | Default untuk |
|---|---|---|
| `family:read` | Lihat detail & anggota family | all roles |
| `family:manage` | Ubah nama/phot/tier | OWNER |
| `member:invite` | Mengundang anggota | OWNER, GUARDIAN |
| `member:manage` | Ubah peran/status anggota | OWNER |
| `role:manage` | Kelola custom roles/grants | OWNER |
| `device:read` | Lihat device family | OWNER, GUARDIAN, ADULT_MEMBER(own) |
| `device:pair` | Buat pairing session | OWNER, GUARDIAN |
| `device:control` | Instruksi/kontrol device | OWNER, GUARDIAN, ADULT_MEMBER(own) |
| `device:suspend` / `device:unsuspend` | Suspensi/restore device | OWNER, GUARDIAN |
| `device:revoke` | Revoke device **dan** revoke credential device-nya | OWNER, GUARDIAN |
| `device:rotate` | Rotasi credential device (ganti key material) | OWNER, GUARDIAN |
| `device:history` | Lihat riwayat device | OWNER, GUARDIAN |
| `device:transfer` | Transfer device antar family | OWNER (kedua sisi) |
| `group:manage` | Kelola device groups | OWNER, GUARDIAN |
| `policy:read` / `policy:write` | Baca/tulis & aktifkan policy | OWNER, GUARDIAN (`policy:write` approve) |
| `policy:apply` | Terapkan policy ke satu device | OWNER, GUARDIAN; ADULT_MEMBER(own) bila diizinkan |
| `alert:read` / `alert:ack` | Lihat/recognize alert | OWNER, GUARDIAN, ADULT_MEMBER(own) |
| `assist:request` | Minta bantuan | all MEMBER roles |
| `assist:accept` | Terima permintaan bantuan | OWNER, GUARDIAN |
| `assist:perform` | Menjalankan aksi dalam sesi bantuan (view/guided/approved) | GUARDIAN; tiap aksi butuh level match |
| `audit:read` | Lihat audit log | OWNER, GUARDIAN |
| `settings:manage` | Pengaturan family | OWNER |
| `acct:self` | Kelola profile/consent sendiri | all |

Katalog ini dikelola di satu tempat (kode), dilengkapi test matriks role × permission.

## 4. Scope rule penting

- **Ownership**: `ADULT_MEMBER` hanya efektif pada `device.owner_user_id == self` (atau pada group yang diberikan).
- **Guardian scope**: guardian dapat diberi scope family-wide (default) atau **scope terbatas** (grup device / device tertentu). Keputusan: `open-decisions.md` (default awal: family-wide, karena state awal kecil; granular disiapkan di schema `grant_scope`).
- **Policy target** harus berada dalam scope pembuat (RULE 7).
- Akses **anak** (RESTRICTED_MEMBER) tidak dapat mengubah policy/device; hanya `assist:request` + lihat status sendiri + `acct:self`.

## 5. Enforcement flow (server)

```text
request → authn (sesi/token) → [family resolver: family_id dari path/JWT opsional]
       → load role & effective permissions (repository, cache singkat)
       → authorize(permission_key, resource)
         ├─ has permission?  ── tidak ──► 403 {code: FORBIDDEN}
         └─ scope cocok?     ── tidak ──► 403
       → eksekusi → audit (action, actor, target, result)
```

Test security wajib: user lintas family ditolak; member tidak bisa `device:revoke`; restricted tidak bisa menyentuh policy; klien memalsukan role di body → tetap diabaikan (assert di test).

## 6. Invitation & pemberian peran

- Invitation membawa `role_id`. Diterima → FamilyMember ACTIVE dengan role tsb.
- Owner dapat mengubah role anggota; perubahan peran (terutama → GUARDIAN/OWNER) wajib `audit:read` visible + optional dual-confirmation (open decision).
- Owner tidak dapat menurunkan dirinya menjadi non-owner tanpa transfer kepemilikan yang valid.

## 7. Matriks efektif (referensi implementasi)

| Permission | OWNER | GUARDIAN | ADULT | RESTRICTED | Sys/Device |
|---|---|---|---|---|---|
| family:read | ✓ | ✓ | ✓ | ✓ | – |
| family:manage | ✓ | – | – | – | – |
| member:invite | ✓ | ✓ | – | – | – |
| member:manage | ✓ | – | – | – | – |
| role:manage | ✓ | – | – | – | – |
| device:read | ✓ | ✓ | own | own | – |
| device:pair | ✓ | ✓ | – | – | – |
| device:control | ✓ | ✓ | own | – | – |
| device:suspend/unsuspend | ✓ | ✓ | – | – | – |
| device:revoke | ✓ | ✓ | – | – | – |
| device:rotate | ✓ | ✓ | – | – | – |
| device:history | ✓ | ✓ | own | – | – |
| group:manage | ✓ | ✓ | – | – | – |
| policy:read | ✓ | ✓ | own(policy berlaku padanya) | – | – |
| policy:write | ✓ | ✓ | – | – | – |
| alert:read/ack | ✓ | ✓ | own | own | – |
| assist:request | ✓ | ✓ | ✓ | ✓ | ✓ (agent) |
| assist:accept/perform | ✓ | ✓ | – | – | – |
| audit:read | ✓ | ✓ | – | – | – |
| settings:manage | ✓ | – | – | – | – |

## 8. Sensitive-action gating (anti-abuse)

- Tindakan dengan wipe/revoke/mass → memerlukan **confirmation** + di-log (`Device Control`, `Bulk` di `roadmap.md` Phase 9).
- Tindakan yang mengubah **scope/role** → double-confirm (open decision).
- Review: daftar permission `*:sensitive` dievaluasi saat release Phase 2.