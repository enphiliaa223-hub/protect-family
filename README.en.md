<div align="center">

**English** | [Bahasa Indonesia](README.md)

![Protect Family banner](assets/banner.svg)

![Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white) ![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white) ![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white) ![React](https://img.shields.io/badge/React-61DAFB?style=for-the-badge&logo=react&logoColor=white) ![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white) ![SQL](https://img.shields.io/badge/SQL-4479A1?style=for-the-badge&logo=postgresql&logoColor=white)

</div>

## About

Protect Family (Family Control Platform) is a monorepo for managing devices in a family circle with privacy-first, security-by-design, and offline-first safety principles. The Go backend provides the Family Core API (auth, authorization, family, invitations, devices, hash-chained audit log, rate limiting, idempotency), the React/Vite web dashboard is bilingual (Indonesian/English), and the Rust workspace contains `fcp-core`, `fcp-api`, and the Slint/Android `fcp-app`.

## Key Features

- Go Family Core API: registration, login, refresh/logout, tokens, roles & permissions, invitations, and family settings.
- Device pairing and secure credential lifecycle (append-only hash-chained audit log).
- Rate limiter (memory/Redis/no-op) and idempotency-key storage.
- React + Vite web dashboard with Indonesian/English i18n.
- Rust workspace for core, API, and the Android/Slint application.
- Complete architecture, threat model, privacy, security, and roadmap docs under `docs/`.

## Languages & Tech Stack

| Language / Technology | Role |
|---|---|
| Go 1.27 | Family Core API (`cmd/api`, `internal/`) |
| Rust | Workspace `rust/` — `fcp-core`, `fcp-api`, `fcp-app` (Slint/Android) |
| TypeScript, React, Vite | Web dashboard `apps/web` |
| PostgreSQL + Redis | Database & optional rate limiting |
| Docker | Reference infrastructure & Dockerfiles |

## Preview

![Protect Family preview](assets/preview.svg)

![Pratinjau Family Space Dashboard](foto/Family-Space-Dashboard.png)

## Project Structure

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

## Run Locally

```bash
cd apps/web && npm install && npm run dev     # web dashboard
go test ./...                                # Go backend tests
cd rust && cargo test                        # Rust workspace tests
# Local PostgreSQL: see docs/development.md (port 5433)
```

## Security & Configuration

No `.env` files or real credentials are included. Local setup follows `docs/development.md`; production databases and build artifacts (`target/`, `build/`, `dist/`) are excluded.

## Download

- **Source code (zip / tar.gz):** open the [Releases](../../releases) tab → latest release → download **Source code (zip)** or **Source code (tar.gz)**.
- **Clone the repository:**
  ```bash
  git clone https://github.com/enphiliaa223-hub/protect-family.git
  ```
- **Release asset:** each release includes a ready-to-download zip asset.

## Metadata

| Detail | Information |
|---|---|
| Created | 22 September 2026 (estimated from file metadata) |
| Backup snapshot | 26 December 2026 |
| Author | Muhammad Reinaldi ([@enphiliaa223-hub](https://github.com/enphiliaa223-hub)) |
| Status | In development (Phase 1+) |
| Visibility | Private |
| License | Not specified — contact the author before use |

---

<div align="center"><sub>Built by Muhammad Reinaldi · 26 December 2026</sub></div>
