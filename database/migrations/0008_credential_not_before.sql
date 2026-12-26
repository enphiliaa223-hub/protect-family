-- 0008_credential_not_before.sql — Batas AWAL berlaku credential (Phase 2 Step 4).
-- Additive, forward-only. Tidak mengubah kolom yang sudah ada; hanya menambah
-- satu kolom yang diminta domain model (`not_before`) beserta isinya.
--
-- MASALAH YANG DISOLUSIKAN MIGRASI INI
-- ------------------------------------
-- Credentials sebelumnya hanya punya `not_after`, sehingga jendelanya
-- setengah terbuka: apa pun sebelum not_after dianggap sah. Itu cukup untuk
-- kasus "key dicabut", tetapi tidak menutup kasus "key belum boleh dipakai".
--
-- Kenapa itu penting dan bukan sekadar formalitas:
--   - Rotasi menerbitkan key baru. Bila key baru bisa langsung dipakai
--     SEBELUM rotasi selesai sungguhan, atau sebelum server menyatakan key itu
--     sah, ada celah di mana private key baru sudah aktif di luar kendali.
--   - Issuance di ApproveEnrollment menulis issued_at = jam server, jadi pada
--     alur normal not_before == issued_at dan tidak mengubah perilaku sama
--     sekali. Kolom ini menambah ekspresi, bukan menambah beban.
--   - Credential yang di-"clock skew"-kan atau di-backdate karena kesalahan
--     issuance bisa punya not_before di masa depan; tanpa kolom ini tidak ada
--     cara menolak pemakaiannya.
--
-- NILAI DEFAULT
-- -------------
-- Backfill = issued_at, jadi setiap credential yang sudah ada berlaku sejak
-- saat ia diterbitkan, persis seperti perilaku sebelum migrasi ini. Tidak ada
-- credential lama yang berubah status kelayakan karena migrasi ini.
--
-- Setelah backfill, kolom di-SET NOT NULL supaya setiap credential punya
-- jendela [not_before, not_after] yang utuh, bukan setengah terisi. Ini
-- konsisten dengan keputusan F7 (credential selalu punya masa berlaku penuh).
--
-- Catatan tipe waktu: `not_before` bertipe timestamptz, sama seperti
-- not_after. Perbandingan SELALU memakai `now()` dan TIDAK PERNAH
-- `now() AT TIME ZONE 'UTC'`, karena AT TIME ZONE menghasilkan timestamp
-- tanpa zona yang dibaca ulang memakai TimeZone sesi sehingga batasnya bergeser
-- beberapa jam di server non-UTC. Lihat security.md §3.4.
-- ============================================================================

ALTER TABLE device_credentials
    ADD COLUMN IF NOT EXISTS not_before timestamptz;

-- Backfill: credential lama berlaku sejak saat terbit.
UPDATE device_credentials
   SET not_before = issued_at
 WHERE not_before IS NULL;

-- Men-kolom-jadikan NOT NULL setelah semua baris terisi, supaya tidak ada
-- credential dengan jendela berlaku yang tidak utuh.
ALTER TABLE device_credentials
    ALTER COLUMN not_before SET NOT NULL;

COMMENT ON COLUMN device_credentials.not_before IS
  'Awal masa berlaku credential. Credential belum boleh dipakai sebelum waktu ini (dengan toleransi skew). Default = issued_at. Perbandingan memakai now() terhadap timestamptz.';

-- Index pendukung: mencari credential yang belum berlaku pada jam tertentu
-- (mis. audit/laporan credential aktif) dan memeriksa lagi siapa yang masuk
-- jendela setelah masa aktifnya bergeser. Sepadan dengan index not_after di 0006.
CREATE INDEX IF NOT EXISTS idx_device_credentials_not_before
    ON device_credentials (not_before);
