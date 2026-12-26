-- 0004_device_registry.sql — Registry support (Phase 2 Step 2).
-- Additive, forward-only. Semua item di bawah HANYA menambah indeks/key constraint
-- untuk operasi registry yang dipakai service; tidak mengubah tabel/kolom 0001-0003.

-- ============================================================================
-- 1) Satu active credential per device.
--    (0003 comment "satu active credential per device"; enforce via partial
--     unique index, bukan CHECK, karena beberapa perangkat boleh punya credential
--     riwayat yang direvoke.)
-- ============================================================================
CREATE UNIQUE INDEX idx_device_credentials_active
    ON device_credentials (device_id)
    WHERE (revoked_at IS NULL);

-- ============================================================================
-- 2) Lookup pairing saat redeem: mencari session PENDING via code_hash.
--    code_hash disimpan hash-only; filter status mencegah enumerasi session lawas.
-- ============================================================================
CREATE INDEX idx_pairing_sessions_code
    ON pairing_sessions (code_hash, status);

-- ============================================================================
-- 3) History device: filter per family + event_type lalu urut waktu.
-- ============================================================================
CREATE INDEX idx_device_events_family_type_time
    ON device_events (family_id, event_type, occurred_at DESC);

-- ============================================================================
-- 4) Sesi terkoneksi per family (koneksi ≠ trust; dipakai untuk heartbeat dll).
-- ============================================================================
CREATE INDEX idx_device_sessions_family_open
    ON device_sessions (family_id, disconnected_at) WHERE (disconnected_at IS NULL);

-- ============================================================================
-- 5) Perangkat dalam satu grup: menghapus grup lebih efisien lewat index tsb.
--    (device_group_members PK sudah (group_id, device_id); index device arahnya
--     sudah ada di 0003 — tidak perlu tambahan.)
-- ============================================================================
