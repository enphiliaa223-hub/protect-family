<div align="center">

**Bahasa Indonesia** | [English](README.en.md)

![Protect Family banner](assets/banner.svg)

![Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white) ![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white) ![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white) ![React](https://img.shields.io/badge/React-61DAFB?style=for-the-badge&logo=react&logoColor=white) ![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white) ![SQL](https://img.shields.io/badge/SQL-4479A1?style=for-the-badge&logo=postgresql&logoColor=white)

</div>

## Tentang Proyek

Protect Family (Family Control Platform) adalah monorepo untuk mengelola perangkat dalam lingkaran keluarga dengan prinsip privacy-first, security-by-design, dan offline-first safety. Backend Go menyediakan Family Core API (autentikasi, otorisasi, keluarga, undangan, perangkat, audit hash-chain, rate limit, idempotency), dashboard web React/Vite mendukung dua bahasa (Indonesia/Inggris), dan workspace Rust berisi `fcp-core`, `fcp-api`, serta aplikasi Slint/Android `fcp-app`.

## Fitur Utama

- Family Core API Go: registrasi, login, refresh/logout, token, role & permission, undangan, dan pengaturan keluarga.
- Pairing perangkat dan lifecycle credential yang aman (hash-chain audit log append-only).
- Rate limiter (memory/Redis/no-op) serta penyimpanan idempotency key.
- Dashboard web React + Vite dengan i18n Indonesia/Inggris.
- Workspace Rust untuk core, API, dan aplikasi Android/Slint.
- Dokumentasi arsitektur, threat model, privasi, keamanan, dan roadmap lengkap di `docs/`.

## Teknologi & Bahasa yang Digunakan

| Bahasa / Teknologi | Peran |
|---|---|
| Go 1.27 | Family Core API (`cmd/api`, `internal/`) |
| Rust | Workspace `rust/` — `fcp-core`, `fcp-api`, `fcp-app` (Slint/Android) |
| TypeScript, React, Vite | Dashboard web `apps/web` |
| PostgreSQL + Redis | Database & rate limit opsional |
| Docker | Referensi infrastructure & Dockerfile |

## Pratinjau

![Pratinjau Protect Family](assets/preview.svg)

![Pratinjau Family Space Dashboard](foto/Family-Space-Dashboard.png)

## Struktur Proyek

```text
cmd/api/               Entry point HTTP API Go
internal/              authn, authz, family, audit, ratelimit, httpapi, device
database/migrations/   Migrasi PostgreSQL 0001–0008+
apps/web/              Dashboard React + Vite + i18n
rust/                  Workspace Rust (core, api, app Slint/Android)
infrastructure/        Compose & Dockerfile referensi
docs/                  Arsitektur, keamanan, privasi, roadmap, dan laporan fase
foto/                  Pratinjau desain Family Space
```

## Menjalankan Secara Lokal

```bash
cd apps/web && npm install && npm run dev     # dashboard web
go test ./...                                # test backend Go
cd rust && cargo test                        # test workspace Rust
# PostgreSQL lokal: lihat docs/development.md (port 5433)
```

## Keamanan & Konfigurasi

Tidak ada file `.env` atau kredensial nyata di repo. Konfigurasi lokal mengikuti `docs/development.md`; database produksi dan artefak build (`target/`, `build/`, `dist/`) tidak disertakan.

## Download

- **Source code (zip / tar.gz):** buka tab [Releases](../../releases) → pilih rilis terbaru → unduh **Source code (zip)** atau **Source code (tar.gz)**.
- **Clone repositori:**
  ```bash
  git clone https://github.com/enphiliaa223-hub/protect-family.git
  ```
- **Arsip rilis:** setiap rilis menyediakan berkas zip siap unduh sebagai lampiran.

## Metadata

| Keterangan | Detail |
|---|---|
| Dibuat | 22 September 2026 (perkiraan dari metadata file) |
| Snapshot backup | 26 Desember 2026 |
| Pembuat | Muhammad Reinaldi ([@enphiliaa223-hub](https://github.com/enphiliaa223-hub)) |
| Status | Dalam pengembangan (Phase 1+) |
| Visibilitas | Private |
| Lisensi | Belum ditentukan — hubungi pembuat sebelum menggunakan |

---

<div align="center"><sub>Dibuat oleh Muhammad Reinaldi · 26 Desember 2026</sub></div>
