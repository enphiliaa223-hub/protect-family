# Family Control Platform — Dokumentasi

Dokumentasi ini adalah hasil **Phase 0 — Architecture Discovery**, diperbarui berdasarkan implementasi yang berjalan. Backend **Phase 1 (Family Core)** sudah dikodekan di monorepo (`cmd/`, `internal/`, `database/`); frontend **`apps/web`** (Vite + React + TS + i18n) menyala di dev terhadap API di `:8081`.

## Daftar dokumen

| Dokumen | Isi |
|---|---|
| [vision.md](./vision.md) | Visi produk, filosofi, dan batasan etis |
| [architecture.md](./architecture.md) | Arsitektur sistem, batas sistem, komponen, keputusan teknologi |
| [domain-model.md](./domain-model.md) | Entitas domain dan relasinya, state machine |
| [threat-model.md](./threat-model.md) | Aset, trust zone, attacker, dan mitigasi |
| [security.md](./security.md) | Arsitektur keamanan, identitas, kriptografi, secret |
| [privacy.md](./privacy.md) | Privacy by design, klasifikasi data, retensi, consent |
| [device-lifecycle.md](./device-lifecycle.md) | Siklus hidup perangkat dan transisinya |
| [pairing.md](./pairing.md) | Mekanisme pairing device yang aman |
| [permissions.md](./permissions.md) | Model peran, permission, dan enforcement |
| [api.md](./api.md) | Batas API, konvensi, format error, rate limiting |
| [database.md](./database.md) | Proposal skema database dan strategi migrasi |
| [deployment.md](./deployment.md) | Strategi deployment, environment, observability |
| [testing.md](./testing.md) | Strategi pengujian per phase + perintah saat ini |
| [development.md](./development.md) | Environment lokal + prosedur startup PostgreSQL manual (port 5433) |
| [roadmap.md](./roadmap.md) | Fase pengembangan, keputusan platform pertama, non-goals |
| [open-decisions.md](./open-decisions.md) | Keputusan yang membutuhkan persetujuan developer |

## Struktur repo

```text
cmd/api/           HTTP API entry point (migrasi + graceful shutdown)
internal/
  authn/           registrasi, login, refresh/logout, token
  authz/           role & permission resolver
  family/          family, members, invitations, confirmations, settings
  audit/           hash-chain append-only audit log
  ratelimit/       memory/redis/noop limiter
  idempotency/     idempotency-key store
  httpapi/         router, middleware, handler + test integrasi
  config/ db/ domain/
database/migrations/  0001-0004 init/phase1, 0005 pairing enroll
apps/web/          dashboard user (Vite + React + TS + i18n id/en)
infrastructure/    compose + Dockerfile referensi
build/             artefak binary API (di-gitignore)
```

## Cara membaca

Urutan yang disarankan untuk memahami keseluruhan:

1. `vision.md` — konteks produk
2. `architecture.md` — gambaran sistem
3. `domain-model.md` — kosakata domain
4. `permissions.md` + `device-lifecycle.md` + `pairing.md` — model akses dan device
5. `threat-model.md` + `security.md` — mengapa desain dibuat demikian
6. Sisanya — detail teknis per area

## Status

- **Phase 1 (Family Core)**: backend implemented, seluruh `go test ./...` + `go vet` hijau; smoke E2E terverifikasi.
- **Phase 2 (Device Registry / Pairing)**: pairing + enrollment + device lifecycle diimplementasikan; lihat `pairing.md` §6 untuk status keamanan aktual (attestation ditunda, bukan security control).
- Dokumen arsitektur tetap drafter; keputusan di `open-decisions.md` (B4 **dual-confirmation ya**) sudah diimplementasikan. Setiap perubahan arsitektur WAJIB diperbarui di dokumen terkait (Development Rule 11).