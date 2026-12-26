# Development Environment

Status: **Phase 2 (Device Registry / Pairing)**. Dokumen ini mencatat requirement
environment lokal. Semua yang ada di sini adalah catatan operasional untuk
developer lokal; **tidak ada perubahan arsitektur aplikasi** untuk kebutuhan ini.

## 1. Prasyarat

| Kebutuhan | Catatan |
|---|---|
| Go SDK | Dipakai lewat path absolut pada Windows; lihat `testing.md` untuk perintah |
| PostgreSQL lokal | Database untuk migrasi + integration test |
| Redis (opsional) | Untuk rate limiter; bila tidak ada, limiter fail-open (lihat catatan di §3) |

## 2. PostgreSQL lokal: dijalankan manual, port 5433

**Requirement:** PostgreSQL lokal **tidak** berjalan sebagai Windows service pada
mesin ini, dan tidak boleh dijadikan service Windows. Karena itu DB lokal
dijalankan **manual per sesi kerja**.

Berkas dan lokasi pada mesin ini:

| Item | Path |
|---|---|
| Binary `postgres.exe` | `C:\Users\Lenovo\devtools\pgsql\pgsql\bin\postgres.exe` |
| Data directory | `C:\Users\Lenovo\devtools\pgdata` |
| Port | `5433` |

### Prosedur startup yang terbukti berhasil

`pg_ctl` **tidak** dipakai: pada binary ini `pg_ctl` gagal start dengan
`0xC0000142` (DLL initialization failure). Menjalankan `postgres.exe` langsung
dengan working directory di `bin` berhasil:

```powershell
$pgBin  = 'C:\Users\Lenovo\devtools\pgsql\pgsql\bin'
$pgData = 'C:\Users\Lenovo\devtools\pgdata'
Start-Process -FilePath (Join-Path $pgBin 'postgres.exe') `
              -WorkingDirectory $pgBin `
              -ArgumentList '-D', $pgData, '-p', '5433'
```

WAJIB menyertakan `-WorkingDirectory $pgBin`: tanpa itu proses gagal start.

### Verifikasi koneksi

```powershell
& (Join-Path $pgBin 'psql.exe') -h 127.0.0.1 -p 5433 -U fcp -d familycontrol -c 'select 1'
```

DSN yang dipakai test integrasi:

```text
postgres://fcp:fcp_dev_password@127.0.0.1:5433/familycontrol
```

Kredensial di atas adalah kredensial **development lokal** yang sudah ada di
repo untuk keperluan test; tidak berlaku untuk environment lain.

### Menghentikan

```powershell
& (Join-Path $pgBin 'psql.exe') -h 127.0.0.1 -p 5433 -U fcp -d familycontrol -c 'select pg_terminate_backend(pid) from pg_stat_activity where datname = current_database()'
```

Bila proses masih hidup, hentikan proses `postgres.exe` yang berjalan. **Jangan**
mencoba memperbaiki dengan mengubah service Windows atau dengan hak administrator.

## 3. Redis (opsional)

`POST /api/v1/bootstrap/enroll` dan pembuatan pairing memakai rate limiter
berbasis counter. Bila Redis tidak tersedia, limiter **fail-open**: request
tetap dilayani. Proteksi lain tetap berlaku dan tidak bergantung pada Redis:

- TTL pairing pendek (default 10 menit, maksimum 30 menit)
- `max_uses=1` plus invalidasi segera setelah redeem berhasil
- penolakan pairing `EXPIRED` / `REVOKED`
- authorization server-side pada setiap endpoint yang butuh hak

## 4. Yang bukan bagian dari Phase 2

- **Docker tidak ditambahkan** untuk menyelesaikan kebutuhan PostgreSQL lokal.
- Tidak ada service Windows yang dibuat atau diubah.
- Tidak ada seeding user/family otomatis untuk development; buat lewat API.
