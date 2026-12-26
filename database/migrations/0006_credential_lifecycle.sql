-- 0006_credential_lifecycle.sql — Device Credential Lifecycle (Phase 2 Step 4).
-- Additive, forward-only. Tidak mengubah tabel/kolom 0001-0005; hanya menambah
-- kolom, batasan, dan index yang dibutuhkan lifecycle credential
-- (security.md §3, domain-model.md `DeviceCredential`).
--
-- Keputusan cryptographic (disetujui developer, lihat open-decisions.md §F):
--  - Device key = Ed25519. Public key disimpan PEM SubjectPublicKeyInfo.
--  - Server TIDAK PERNAH menyimpan private key device (tidak ada kolomnya).
--  - Fingerprint = SHA-256 hex dari DER SubjectPublicKeyInfo, yaitu hasil
--    x509.ParsePKIXPublicKey dari public key PEM. Hashing atas bytes PEM
--    mentah (dipakai 0003) tidak aman karena whitespace/line-wrapping berbeda
--    menghasilkan fingerprint berbeda untuk key yang sama, sehingga anti-clone
--    bisa dilewati dengan Encoding/Decoding ulang. Lihat security.md §3.
--
-- Prinsip lifecycle (penting, jangan dicampur dengan device trust):
--  - Credential status  != device trust_status. Satu device TRUSTED bisa
--    punya credential REVOKED, dan sebaliknya. Keduanya dicek terpisah.
--  - Status tersimpan `status` adalah state lifecycle yang eksplisit, karena
--    diturunkan dari revoked_at saja kita TIDAK bisa membedakan ROTATED
--    (kunci diganti sesuai prosedur) dari REVOKED (dicabut karena penyalahgunaan).
--  - EXPIRED tetap dicek server-side dari `not_after` memakai jam server (UTC),
--    sehingga lifecycle tidak bergantung pada job terjadwal dan tidak
--    bergantung pada waktu client.

-- ============================================================================
-- 1) Status lifecycle credential.
--    NOT_ISSUED tidak disimpan sebagai baris: sebuah credential selalu sudah
--    terbit saat enrollment (status awal = ACTIVE). "NOT_ISSUED" adalah kondisi
--    sebelum baris ada, konsisten dengan device yang belum punya credential.
--
--    PENTING (urutan): kolom ditambah TANPA DEFAULT dulu, baru di-backfill,
--    baru DEFAULT + NOT NULL dipasang. Kalau DEFAULT 'ACTIVE' dipasang pada
--    ADD COLUMN, PostgreSQL langsung mengisi SEMUA baris lama dengan 'ACTIVE'
--    dan backfill di bawah tidak akan pernah cocok — credential lama yang
--    sebenarnya sudah dicabut (revoked_at terisi) akan terbaca ACTIVE dan
--   /device-nya tetap bisa authenticate.
-- ============================================================================
ALTER TABLE device_credentials
    ADD COLUMN IF NOT EXISTS status text;

-- Backfill baris lama sebelum memasang CHECK, agar tidak ada baris yang
-- ditolak. revoked_at sudah jadi sumber kebenaran untuk state lama.
UPDATE device_credentials
   SET status = CASE WHEN revoked_at IS NULL THEN 'ACTIVE' ELSE 'REVOKED' END
 WHERE status IS NULL OR status = '';

-- Default hanya berlaku untuk baris BARU yang belum menyebut status.
ALTER TABLE device_credentials
    ALTER COLUMN status SET DEFAULT 'ACTIVE';
ALTER TABLE device_credentials
    ALTER COLUMN status SET NOT NULL;

ALTER TABLE device_credentials
    DROP CONSTRAINT IF EXISTS device_credentials_status_check;
ALTER TABLE device_credentials
    ADD CONSTRAINT device_credentials_status_check
    CHECK (status IN ('ACTIVE','ROTATED','REVOKED','EXPIRED'));

-- ============================================================================
-- 2) Lineage rotasi.
--    rotated_from_credential_id memungkinkan rantai rotasi ditelusuri:
--    key baru -> key lama yang digantikan. Self-reference dicegah.
--    NULL untuk credential pertama (dari enrollment) dan untuk revoke biasa.
-- ============================================================================
ALTER TABLE device_credentials
    ADD COLUMN IF NOT EXISTS rotated_from_credential_id uuid
        REFERENCES device_credentials(credential_id) ON DELETE SET NULL;

ALTER TABLE device_credentials
    DROP CONSTRAINT IF EXISTS device_credentials_no_self_rotation;
ALTER TABLE device_credentials
    ADD CONSTRAINT device_credentials_no_self_rotation
    CHECK (rotated_from_credential_id IS NULL
           OR rotated_from_credential_id <> credential_id);

-- CATATAN: TIDAK ada constraint "rotated_from => harus ACTIVE".
-- Constraint seperti itu salah secara semantik: credential hasil rotasi yang
-- suatu hari ikut dirotasi lagi akan mengubah status-nya menjadi 'ROTATED'
-- sementara rotated_from_credential_id tetap terisi, sehingga constraint
-- tersebut akan MENOLAK rotasi kedua pada device yang sama. Lineage tidak
-- Lineage bukan "state aktif", melainkan riwayat yang immutable.
-- Yang dijamin di sini hanya: referential integrity (FK) dan tidak self-reference.

-- Satu sumber rotasi hanya boleh punya SATU suksesor. Rotasi bersifat linear:
-- credential yang sudah ROTATED terminal dan tidak akan dirotasi lagi. Index
-- unik ini adalah defense-in-depth terhadap fork lineage bila nanti ada
-- penambahan kode yang mengabaikan row lock.
CREATE UNIQUE INDEX IF NOT EXISTS idx_device_credentials_rotated_from
    ON device_credentials (rotated_from_credential_id)
    WHERE rotated_from_credential_id IS NOT NULL;

-- ============================================================================
-- 3) Default masa berlaku credential: 90 hari (keputusan developer).
--    Diterapkan hanya ke credential BARU lewat DEFAULT di level aplikasi;
--    kolom sengaja dibiarkan nullable untuk row lama (sudah terbit) dan
--    kompatibilitas. Kode aplikasi selalu menulis not_after eksplisit.
-- ============================================================================
ALTER TABLE device_credentials
    ADD COLUMN IF NOT EXISTS revoked_by uuid REFERENCES users(user_id);
ALTER TABLE device_credentials
    ADD COLUMN IF NOT EXISTS rotated_by  uuid REFERENCES users(user_id);
ALTER TABLE device_credentials
    ADD COLUMN IF NOT EXISTS rotated_at  timestamptz;

-- ============================================================================
-- 4) Satu credential ACTIVE per device.
--    PERUBAHAN INDEX (dari 0004) — disengaja dan wajib.
--    0004 memakai UNIQUE(device_id) WHERE revoked_at IS NULL. Definisi itu
--    salah setelah status eksplisit ada: credential EXPIRED tidak punya
--    revoked_at, sehingga tetap menempati "satu-satunya slot" dan memblokir
--    penerbitan credential ACTIVE berikutnya untuk device yang sama.
--    Definisi yang benar mengikuti state lifecycle, bukan kolom turunan:
--        UNIQUE(device_id) WHERE status = 'ACTIVE'
--    Credential ROTATED / REVOKED / EXPIRED tetap tersimpan sebagai riwayat
--    (riwayat rotasi tidak boleh hilang) tetapi tidak memblokir slot.
-- ============================================================================
DROP INDEX IF EXISTS idx_device_credentials_active;
CREATE UNIQUE INDEX idx_device_credentials_active
    ON device_credentials (device_id)
    WHERE status = 'ACTIVE';

-- ============================================================================
-- 5) Lookup cepat untuk autentikasi device: Ambil credential ACTIVE milik
--    device, atau cari berdasarkan credential_id untuk verifikasi signature.
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_device_credentials_status
    ON device_credentials (status);

CREATE INDEX IF NOT EXISTS idx_device_credentials_expires
    ON device_credentials (not_after)
    WHERE status = 'ACTIVE' AND not_after IS NOT NULL;

-- ============================================================================
-- 6) Permission rotasi credential.
--    `device:revoke` sudah ada (0003) dan dipakai untuk mencabut credential.
--    `device:rotate` baru karena rotasi bukan operasi device-lifecycle yang
--    sama dengan suspend/revoke: ia mengubah material kunci.
-- ============================================================================
INSERT INTO permissions (permission_key, description, category) VALUES
    ('device:rotate', 'Rotasi device credential (ganti key material)', 'device')
ON CONFLICT (permission_key) DO NOTHING;

INSERT INTO role_permissions (role_key, permission_key) VALUES
    ('OWNER',    'device:rotate'),
    ('GUARDIAN', 'device:rotate')
ON CONFLICT (role_key, permission_key) DO NOTHING;
