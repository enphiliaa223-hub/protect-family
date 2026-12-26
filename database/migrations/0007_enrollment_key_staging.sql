-- 0007_enrollment_key_staging.sql — Public key saat enrollment (Phase 2 Step 4).
-- Additive, forward-only.
--
-- MASALAH YANG DISOLUSIKAN MIGRASI INI
-- -------------------------------------
-- Aturan Step 4: credential DITERBITKAN setelah authorized approval, bukan
-- saat pairing code ditebus. Langkah sebelumnya (0003 + redeem) menyimpan public
-- key device langsung ke `device_credentials` dengan status ACTIVE pada saat
-- device masih PENDING. Itu melanggar aturan tersebut, dan menghasilkan dua
-- masalah nyata:
--
--   1) Device PENDING sudah memegang credential ACTIVE. Bila approval
--      ditolak (REJECTED), credential sempat aktif tanpa pernah ada keputusan
--      Percaya. Namun device PENDING tidak bisa AUTHENTICATE karena
--      Authenticate() mensyaratkan device TRUSTED — jadi risikonya "dibajak
--      sebelum disetujui" secara teknis tertutup, tetapi state di database
--      tetap menyesatkan: `credential.activate` baru dicatat saat approval,
--      padahal credential-nya sudah ACTIVE sejak redeem.
--   2) Approval dan issuance tidak atomik. ApproveEnrollment() melakukan
--      transisi device ke TRUSTED di satu transaksi, baru mengecek credential
--      di transaksi lain. Bila pengecekan gagal, device sudah TRUSTED tanpa
--      credential dan tidak ada yang memperbaikinya.
--
-- SOLUSI
-- ------
-- Public key yang dikirim saat redeem disimpan sebagai DATA STAGING di tabel
-- baru ini, tidak di `device_credentials`. `device_credentials` kini hanya
-- berisi credential yang benar-benar sudah terbit, dan setiap baris di sana
-- berarti ada keputusan Percaya di belakangnya.
--
-- Mengapa tabel terpisah, bukan menambah kolom ke `devices`:
--   - Status `NOT_ISSUED` sengaja TIDAK menjadi status di `device_credentials`.
--     Empat status yang disimpan hanya ACTIVE/ROTATED/REVOKED/EXPIRED; setiap
--     baris di tabel itu adalah credential yang sudah terbit. Menambah status
--     kelima akan membuat index unik "satu credential ACTIVE per device" dan
--     semua query lifecycle harus menyaring status tambahan, tanpa memberi
--     keuntungan apa pun.
--   - Staging punya daur hidup sendiri: dibuang saat approval, saat device
--     REJECTED, atau saat kadaluarsa. Credential tidak punya TTL seperti itu.
--
-- Keamanan
-- --------
-- Public key BUKAH rahasia (tidak bisa dipakai untuk menandatangani), tapi
-- tetap tidak pernah dicatat di audit atau log; tabel ini tidak masuk response
-- API mana pun. TTL mencegah public key yatim menumpuk untuk device PENDING
-- yang tidak pernah disetujui.
-- ============================================================================

CREATE TABLE IF NOT EXISTS device_enrollment_keys (
    device_id     uuid PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE,
    public_key_pem text   NOT NULL,
    fingerprint   text    NOT NULL,
    key_id        text    NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    -- Batas hidup key yang belum disetujui. Diisi server memakai konstanta
    -- deviceEnrollmentKeyTTL supaya tidak ada angka ajaib di dua tempat.
    expires_at    timestamptz NOT NULL
);

COMMENT ON TABLE device_enrollment_keys IS
  'Public key device yang sedang enrollment PENDING dan belum jadi credential. Diterbitkan ke device_credentials hanya setelah authorized approval.';

-- Satu public key tidak boleh nempel ke dua device pending sekaligus.
-- UNIQUE global (bukan per family), konsisten dengan UNIQUE fingerprint di
-- device_credentials: satu private key = satu device, lintas family included.
CREATE UNIQUE INDEX IF NOT EXISTS idx_device_enrollment_keys_fingerprint
    ON device_enrollment_keys (fingerprint);

-- Pembersihan key yang tidak pernah disetujui perlu memindai berdasarkan waktu.
CREATE INDEX IF NOT EXISTS idx_device_enrollment_keys_expires
    ON device_enrollment_keys (expires_at);
