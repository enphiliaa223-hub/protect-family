-- 0005_pairing_enroll.sql — Pairing + enrollment foundation (Phase 2 Step 3).
-- Additive, forward-only. Tidak mengubah tabel/kolom 0001-0004; hanya menambah
-- kolom & index yang dibutuhkan alur pairing (pairing.md §2-§4).
--
-- Catatan desain:
--  - code_hash & fallback_code_hash adalah HMAC-SHA256(pepper_server, kode).
--    Secret TIDAK pernah disimpan; pepper hidup di env (security.md §6).
--  - redeem_attempts dipakai untuk deteksi penyalahgunaan kode fallback
--    8-digit (entropi ~26 bit) dan untuk auto-revoke saat ambang terlampaui.

-- ============================================================================
-- 1) Kode fallback 8-digit (untuk input manual) sebagai hash terpisah.
--    Domain pemisahan: hash token QR dan hash kode fallback tidak boleh sama,
--    sehingga kebocoran satu tidak humiliated yang lain.
-- ============================================================================
ALTER TABLE pairing_sessions
    ADD COLUMN IF NOT EXISTS fallback_code_hash text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS redeem_attempts  int  NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_redeem_at  timestamptz;

-- ============================================================================
-- 2) Lookup sesi saat enrol.
--    Jalur QR: pencarian dilakukan lewat pairing_id (UUID, bukan rahasia) lalu
--    perbandingan HMAC dilakukan di aplikasi dalam waktu konstan.
--    Jalur fallback: kandidat diambil per family, lalu dibandingkan per-sesi
--    di aplikasi (constant-time) — tidak ada pembedaan waktu antar-kandidat.
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_pairing_sessions_fallback
    ON pairing_sessions (family_id, status, expires_at)
    WHERE fallback_code_hash <> '';

CREATE INDEX IF NOT EXISTS idx_pairing_sessions_token
    ON pairing_sessions (code_hash, status);

-- Dashboard guardian: daftar sesi pairing milik family, terbaru dulu.
CREATE INDEX IF NOT EXISTS idx_pairing_sessions_family_created
    ON pairing_sessions (family_id, created_at DESC);

-- ============================================================================
-- 3) Anti duplikasi enrollment.
--    device_credentials.fingerprint sudah UNIQUE (0003) sehingga kunci publik
--    yang sama tidak dapat dipakai device lain. Index ini membuat deteksi
--    "kredensial aktif untuk device" pada approve/reject/revoke O(1).
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_device_credentials_device_revoked
    ON device_credentials (device_id, revoked_at);

-- ============================================================================
-- 4) Riwayat transisi trust (device-lifecycle.md §4 "transisi = event").
--    Urutan waktu per device untuk audit informally; sumber kebenaran tetap
--    AuditLog (hash chain).
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_device_events_device_type_time
    ON device_events (device_id, event_type, occurred_at DESC);
