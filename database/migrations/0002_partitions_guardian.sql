-- 0002_partitions_guardian.sql — Perbaikan audit partitioning + permis GUARDIAN.
-- Forward-only.

-- PostgreSQL tidak mengizinkan CREATE TABLE ... PARTITION OF dalam trigger
-- pada parent yang sedang ditulis ("active queries in this session").
-- Solusi: hapus trigger + fungsi; partisi bulanan dibuat lebih dulu
-- (DEFAULT partition tetap jadi jaring pengaman). Operasional harus
-- memperpanjang rentang partisi secara berkala (lihat docs/database.md).
DROP TRIGGER IF EXISTS audit_logs_insert ON audit_logs;
DROP FUNCTION IF EXISTS audit_logs_auto_partition();

DO $$
DECLARE
    d date := date_trunc('month', now())::date;
BEGIN
    FOR i IN 0..18 LOOP
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF audit_logs FOR VALUES FROM (%L) TO (%L)',
            'audit_logs_' || to_char(d, 'YYYY_MM'),
            d, d + interval '1 month');
        d := d + interval '1 month';
    END LOOP;
END $$;

-- GUARDIAN divalidasi menerima member:manage agar alur dual-confirmation
-- (B4) dapat disetujui oleh anggota terpercaya kedua, bukan pemrakarsa.
-- OWNER tetap satu-satunya yang tidak dapat di-assign sebagai role.
DELETE FROM role_permissions WHERE role_key = 'GUARDIAN' AND permission_key = 'member:manage';
INSERT INTO role_permissions (role_key, permission_key) VALUES ('GUARDIAN', 'member:manage');