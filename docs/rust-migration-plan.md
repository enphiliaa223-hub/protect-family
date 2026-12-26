# docs/rust-migration-plan.md (ringkas, ADR)

## Status
- Tanggal: 2026-12-24
- Status: DRAFT implementasi bertahap (Rust sudah dipakai untuk pengembangan baru)
- Keputusan ini **melengkapi** A1/A4 di `docs/open-decisions.md` (tidak menghapus Go reference).

## Tujuan
Memigrasikan pengembangan baru ke Rust (utama) dengan parity kontrak terhadap Go, tanpa big-bang rewrite.

## Peta Komponen
| Lama (tetap dipertahankan) | Baru (Rust) | Status |
|---|---|---|
| Go backend (`cmd/api`, `internal/*`) | `rust/crates/fcp-api` (Axum/Tokio/SQLx/Tracing) | Inti auth/family/device/pairing/credential/audit sudah jalan; belum parity penuh |
| React web (`apps/web`) | `rust/crates/fcp-app` (Slint + Rust) untuk client Android/desktop | GUI Slint aktif; web React tetap ada (tidak dihapus) |
| SQL migrations `database/migrations/0001..0008` | Dipakai ulang oleh `fcp-api` via `include_str!` (tanpa ubah file) | Dipertahankan |
| Go tests | Tetap ada | Dipertahankan |
| Rust tests | `fcp-core` unit + `fcp-api` integration + authz scope/audit-atomicity | Aktif |

## Kontrak yang dipertahankan
- Endpoint/shape JSON mengikuti Go (`/healthz`, `/api/v1/auth/*`, families/members/invitations/confirmations/settings, devices/pairing/bootstrap/credentials/audit).
- Problem+JSON (`application/problem+json; charset=utf-8`) dengan `code/status/title/details`.
- Audit hash chain (SHA-256, canonical JSON details, seq per family chain, advisory lock).
- Device credential Ed25519, fingerprint SHA-256 DER SPKI, key_id 16 hex, rotation proof freshness window.
- DB schema 0001..0008 tidak diubah.

## Dependensi utama (justifikasi)
- `axum`/`tokio`/`tower-http`: HTTP server async, ekosistem matang.
- `sqlx` (postgres, runtime-tokio-rustls): query typed/async, compile-time friendly runtime checks off.
- `serde`/`serde_json`: kontrak JSON.
- `argon2`/`rand`: password hashing PHC (Argon2id) + random token/salt.
- `ed25519-dalek`/`sha2`/`base64`: kripto device credential.
- `slint`: GUI native ringan untuk desktop+Android.

## Risiko & mitigasi
- Audit gap (P1): mitigasi diterapkan — audit wajib ditulis dalam transaksi bisnis (`write_in_tx`); kegagalan audit => rollback. (Lihat security-verification doc.)
- ADULT_MEMBER scope/owner_user_id (P1): `owner_user_id` diisi saat create/enroll; scope ADULT_MEMBER fail-closed (hanya device milik sendiri). Perlu backfill data lama.
- Credential not_after nullable di schema lama (P2): issuance baru selalu set not_after; cek expiry ditambah di rotasi; backfill diperlukan untuk row lama NULL.
- `usesCleartextTraffic=false` vs client HTTP lokal (P2): aman by default; dev lokal butuh endpoint HTTPS/tunnel/adb reverse. Tidak dilemahkan.
- Token storage Android Keystore (P4): implementasi saat ini in-memory only (tidak plaintext disk); Keystore JNI perlu hardening lanjutan.

## Strategi test
- `cargo check/test/clippy` workspace.
- Integration test `fcp-api` terhadap Postgres nyata (schema per test, migrasi 0001..0008).
- Test baru: ADULT_MEMBER scope/owner_user_id; audit failure rollback.
- Manual/CI: APK build + `aapt2 dump badging` + install emulator/device bila tersedia.

## Kriteria penghapusan komponen lama
Go boleh dihapus hanya setelah: parity endpoint kritikal terbukti oleh test, migrasi data diverifikasi, operasi produksi Rust lolos smoke/load/security review, dan tidak ada dependensi build/runtime aktif ke Go.
