# docs/security-verification-rust-migration.md

## Ruang lingkup
Verifikasi read-only + perbaikan terarah pada implementasi Rust (`rust/crates/fcp-*`) terhadap temuan audit Go. Tanggal: 2026-12-24.

## Metode
- Review kode sumber Rust.
- Eksekusi test otomatis (`cargo test -p fcp-core`, `cargo test -p fcp-api --test api_flow`).
- Tidak ada perubahan schema destruktif.

## Temuan P1

### P1-A Audit gap (state berubah tanpa audit atomik)
- **Status Go (referensi):** terkonfirmasi. Audit best-effort setelah commit.
- **Status Rust sebelum fix:** sama (best-effort setelah commit) pada banyak handler.
- **Fix Rust:** tambah `audit::write_in_tx` dan pindahkan audit state-changing penting ke dalam transaksi bisnis sebelum commit (`transition`, approve, rotate, revoke credential, create device/pairing, revoke pairing, bootstrap enroll, update device). Kegagalan audit => error + rollback.
- **Bukti test:** `audit_failure_rolls_back_state_change` (integration) — PASS (aksi gagal, row device tidak tersisa).
- **Sisa risiko:** beberapa handler family masih best-effort (invite/accept/role-change/confirmation/settings) — perlu tahap lanjutan yang sama (tidak diubah di pass ini selain yang disentuh).

### P1-B ADULT_MEMBER ownership scope tidak ditegakkan / `owner_user_id` tidak pernah diisi
- **Status Go:** terkonfirmasi (diketahui di docs).
- **Status Rust sebelum fix:** `owner_user_id` selalu `None`; tidak ada scope check.
- **Fix Rust:** isi `owner_user_id` pada `create_device` (actor) dan `bootstrap_enroll` (creator pairing session). Tambah `authz::enforce_device_scope` (ADULT_MEMBER fail-closed; OWNER/GUARDIAN family-wide). Diterapkan pada list/get/update/transition/approve/rotate/revoke credential.
- **Bukti test:** `adult_member_scope_is_owner_user_id_are_enforced` (integration) — PASS; unit `authz::tests` — PASS.
- **Sisa risiko:** data lama dengan `owner_user_id NULL` tidak bisa diakses ADULT_MEMBER (fail-closed). Perlu rencana backfill manual/skrip berdasarkan bukti kepemilikan; tidak dilakukan otomatis.

## Temuan P2

### P2-A `not_after` nullable / credential expired masih bisa dipakai
- **Schema:** `0006` membiarkan `not_after` nullable; `0008` menambah `not_before` NOT NULL.
- **Issuance Rust:** approve/rotate selalu mengisi `issued_at/not_before/not_after`.
- **Fix Rust:** rotate sekarang menolak credential ACTIVE yang sudah kedaluwarsa / belum berlaku (window 60s selaras freshness model).
- **Bukti:** unit `device::tests::credential_lifetime_is_90_days` dan logic expiry check di code path rotate. (Belum ada integration test expiry clock-skew penuh.)
- **Rencana backfill:** identifikasi row `device_credentials` dengan `not_after IS NULL AND status='ACTIVE'`; set `not_after = issued_at + interval '90 days'` hanya setelah review manual; tandai EXPIRED bila sudah lewat. **Tidak dijalankan.**

### P2-B Race revoke pairing
- **Status Rust:** sudah diperbaiki sebelumnya (conditional update + rows_affected check) dan sekarang dibuat atomik dengan audit-in-tx.

### P2-C `recordFailedAttempt` commits `Redeem` tx
- **Status Rust:** attempt counter ditulis dalam transaksi kecil terpisah (`record_failed_attempt`) — tidak commit tx redeem utama. Perlu review lanjutan untuk kesesuaian penuh.

## Temuan P3

### P3-A `X-Forwarded-For` trusted proxy validation
- **Status Rust:** ada (`resolve_client_ip` hanya percaya XFF dari `trusted_proxies` CIDR; default kosong). Test ada.

### P3-B Test seams tanpa build tag
- **Status Rust:** tidak relevan sama persis; test memakai schema terisolasi.

### P3-C Staging purge unbounded
- **Status Rust:** masih ada (purge expired staging keys saat bootstrap enroll) — dipertahankan seperti Go, risiko operasional.

## False positive (tetap)
- Ed25519 fingerprint bypass: tidak terbukti.
- Rotate vs expiry sweep race: tidak terbukti sebagai bypass.
- Expiry skew 60s: batas desain.

## Temuan baru dari pass ini
- Test `auth::tests::argon2id_phc_format_and_verification` salah assert (`verify_password("not-a-hash", ...)` diharapkan true) — diperbaiki menjadi `assert!(!...)`; implementasi sudah benar.
