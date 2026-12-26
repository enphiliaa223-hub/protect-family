# Protection Family — Project Handoff Report

**Product (working name):** Family Control Platform ("Protection Family")
**Repository directory:** `C:\Users\Lenovo\Documents\protection famly`
**Report date:** 2026-12-24
**Report type:** Read-only handoff snapshot. No source code, configuration, migration, or Git state was modified. The only file created is this report.
**Prepared for:** the next AI development assistant / developer review.

> **Evidence basis and limitations**
> - No prior conversation transcripts were available to this investigation. Development history below is reconstructed from the repository's own documentation (`docs/`), source code, SQL migrations, and file modification timestamps.
> - **The directory is not a Git repository.** There is no `.git`, no commit history, no branches, and no remote. Commit-level history cannot be reconstructed.
> - Where a fact could not be verified from files or commands, it is explicitly labelled **UNKNOWN** or **NOT VERIFIED**.
> - Documentation is primarily written in Indonesian; this report is in English and quotes Indonesian names/terms where they are the literal identifiers.
> - Runtime verification was performed on 2026-12-24: build, vet, tests (including `-race`) and frontend TypeScript check. The local PostgreSQL development instance on port 5433 was started for the tests and stopped again afterwards.

---

## 1. Project Identity

### What Protection Family is
Protection Family is a **Family Control Platform**: a cloud control plane that lets one family manage many devices and help less tech-savvy family members safely, using structured assistance, policy and audit instead of ad-hoc screen-sharing or verbal instructions. It is explicitly **not** antivirus, **not** monitoring/spyware, **not** a parental-control product by definition, and **not** a device manager. The docs describe it as a "Family Control Layer" or "Family Digital Control Platform".

### Original vision
From `docs/vision.md` (earliest repository document, timestamp 2026-09-22 07:05):

- One Family Space manages dozens of devices.
- Replace manual remote help ("send a screenshot", "click Settings", "try remote access") with an integrated system: structured assistance, policies, alerts and audit.
- Grow from a *Family Device Manager* into a *Family Digital Control Platform* (automation, digital-safety education, AI assistance, fleet management, smart-home integrations) — but only phase by phase.
- Success is measured by a safe, maintainable foundation that can evolve for years, not by feature count.

### Core philosophy and hard commitments
Tagline concepts recorded in the docs:

- **ONE FAMILY. MANY DEVICES. ONE CONTROL CENTER.**
- **PROTECT, DON'T SPY.**
- **Collect less. Explain more. Control safely.**

Product commitments that must not be violated (`docs/vision.md`, `docs/privacy.md`):

- No secretly reading private chats.
- No taking passwords or OTPs.
- No secretly recording microphone or camera.
- No taking private photos/data without permission.
- No location tracking without clear consent.
- No keylogging.
- No hidden surveillance.
- Any future sensitive feature requires explicit permission, disclosure, audit, security boundary and per-feature decision by developer + legal — never assumption.

### Primary objectives
1. Secure-by-design family identity, roles and permissions (server-side enforcement only).
2. Cryptographic device identity (device is a separate entity from user), safe pairing/enrollment, explicit human trust approval.
3. Credential lifecycle: issuance after approval, 90-day validity, rotation, revocation, expiry — with audit.
4. Eventually: policy engine, notifications, assistance flows, device agents per platform, security modules, AI assistance, automation, hardening — each in its own phase.
5. Stay provider-agnostic (C1) and privacy-first (data not collected needs no protecting).

### Intended users
- **OWNER** — highest control of the Family Space.
- **GUARDIAN** — trusted family member who helps manage devices according to permissions.
- **ADULT_MEMBER** — adult family member with control over their own devices.
- **RESTRICTED_MEMBER** — restricted member (e.g. child) with minimal access: request help, see own status, manage own account.
- Devices are first-class entities with a `DEVICE` actor identity, not users.
- **Households** with multiple devices (laptop, phones, tablets) and at least one tech-savvy helper are the target scenario.

### Long-term direction (documented roadmap, `docs/roadmap.md`)
Phases: **0 Architecture** → **1 Family Core** → **2 Device Registry** → **3 Policy Engine** → **4 Notification + Assistance** → **5 First Agent** → **6 Multi-platform** → **7 Security Modules** → **8 AI Assistant** → **9 Automation** → **10 Hardening**.
Decision B1 (approved 2026-09-22): first agent platform **Windows**; strategic note that Android remains a business priority but is deferred to Phase 6 because of Play policy/review friction. A4 (approved): desktop agent core in **Rust** for Phase 5+.

### New direction introduced by the handoff request (not yet in docs/code)
Transition toward **Rust as the project's primary programming language**. Status: **PLANNED ONLY, NOT STARTED, NOT AUTHORIZED BY EXISTING DECISIONS**. See §8.

---

## 2. Development History

> **Note:** The repository has no Git history. The chronology below is reconstructed from document timestamps, migration file timestamps, source timestamps, and explicit statements in `docs/progress.md` and `docs/open-decisions.md`. Only facts supported by those artefacts are stated. Exact dates of individual commits/conversations are **UNKNOWN**.

### 2.1 Initial architecture and technology stack
- **Architecture:** modular monolith / single Go binary (decision D2), one Go module `familycontrol`, `cmd/api` entry point + clearly separated `internal/` packages, SQL migrations embedded into the binary (`database/migrations/embed.go`).
- **Backend language:** Go (decision A1, approved 2026-09-22). Currently `go 1.27.0` in `go.mod`.
- **Database:** PostgreSQL (relational + JSONB; forward-only additive SQL migrations). Local dev instance runs **manually** on port **5433** from `C:\Users\Lenovo\devtools\pgsql\pgsql\bin\postgres.exe` with data directory `C:\Users\Lenovo\devtools\pgdata` (PostgreSQL 17.11 per `PG_VERSION`/query). It is deliberately not a Windows service and `pg_ctl` start fails on this machine (`0xC0000002`/DLL init issue documented in `docs/development.md`); `pg_ctl stop` works.
- **Cache/rate-limit:** Redis optional (`go-redis/v9`); in-memory limiter is default; Redis mode is configured by `FCP_RATE_LIMIT_REDIS`/`FCP_REDIS_URL`.
- **Frontend:** React 18 + TypeScript 5.6 + Vite 6 SPA, `react-router-dom` 6, `i18next`/`react-i18next` with `id` + `en` locales (decision A2, C4).
- **Auth model:** built-in minimal auth (decision A5) — opaque random access/refresh tokens stored hashed, argon2id passwords, refresh rotation with reuse detection. It is not OIDC in practice yet.
- **Planned device protocol (not implemented):** WSS + TLS + Protocol Buffers (A3), device-to-gateway; transport, protobuf files and gateway do **not** exist in the repo.
- **Planned agent languages:** desktop shared core Rust (A4), Android Kotlin / iOS Swift in later phases; no agent code exists.

### 2.2 Development phases and documented milestones

| Date (file evidence) | Phase / milestone | Evidence |
|---|---|---|
| 2026-09-22 07:05–21:18 | **Phase 0 — Architecture Discovery**: vision, roadmap, deployment, architecture, privacy, threat model, security, permissions, domain model, pairing, database, API, testing docs drafted | timestamps of `docs/vision.md` (07:05), `roadmap.md`/`deployment.md` (07:09), `privacy.md` (21:17), `architecture.md` (21:18) |
| 2026-09-22 | Developer approves Phase 0 decisions A1–D4 (`docs/open-decisions.md`: "Disetujui oleh developer pada 2026-09-22") | `docs/open-decisions.md` |
| 2026-09-22 22:46–23:36 | **Phase 1 — Family Core**: migrations `0001_init.sql` (22:52) and `0002_partitions_guardian.sql` (23:15); Go API modules; web SPA source and production bundle (23:35–23:36); API smoke run on `127.0.0.1:8081` at 23:12 (`build/api.log`); `build/api.exe` built 23:35 | migrations, `build/api.log`, `build/api.exe`, `apps/web/dist` timestamps, `docs/README.md` |
| 2026-09-22 | **Phase 1 milestones**: register/login/refresh/logout/me, Families, members, invitations, role change with dual-confirmation, settings, audit with hash chain, idempotency, rate limiting, RBAC resolver, i18n web dashboard | code in `internal/authn`, `family`, `authz`, `audit`, `httpapi`; integration tests in `api_test.go`; decisions B4, B6 |
| 2026-09-23 09:19–09:49 | **Phase 2 — Device Foundation (Steps 1–2)**: migrations `0003_device_core.sql` (09:19) and `0004_device_registry.sql` (09:49); device domain, trust status enum, device permissions/grants, device registry service and HTTP handlers | migrations `0003`, `0004`; `internal/domain/device.go`, `internal/device/service.go` |
| 2026-09-23 10:51 | `builde.txt` captures an **intermediate compile failure** in `handlers_device.go` (`s.deviceSvc undefined`, `undefined: domain`). This is stale: current code builds cleanly (verified 2026-12-24) | `builde.txt` (leftover artifact) |
| 2026-09-27 08:35–09:14 | **Phase 2 — Step 3 (Device Registry / Pairing & Enrollment)**: migration `0005_pairing_enroll.sql` (08:35), `cmd/api/main.go` and `internal/config/config.go` (08:44), handlers (08:43), pair-code crypto tests (08:54), `docs/pairing.md`/`development.md`/`README.md`/`threat-model.md` updated 09:12–09:14; decisions E1–E5 approved 2026-09-27 | files and `docs/open-decisions.md` |
| 2026-09-27 11:15–13:14 | **Phase 2 — Step 4 (Device Identity & Credential Lifecycle)**: migration `0007_enrollment_key_staging.sql` (11:15), `0006_credential_lifecycle.sql` (11:43), `0008_credential_not_before.sql` (13:13); security/api/permissions/device-lifecycle docs (11:31–11:47); `internal/device/credential.go`, `pairing.go`, `rotateRevoke.go`, `internal/domain/device.go`, `errors.go` (13:14); `credentialtest_seams.go` and `credential_test.go` (13:17); `authn/service.go` (13:22); `api_test.go` (13:23); decisions F1–F9 approved 2026-09-27 | files; `docs/open-decisions.md`; `docs/progress.md` |
| 2026-09-27 13:44–13:45 | Step 4 checkpoint docs finalized: `database.md`, `domain-model.md`, `open-decisions.md` (13:44), `progress.md` (13:45). Progress states Step 4 **COMPLETE / AWAITING REVIEW** and Step 5 **must not start** before developer review | `docs/progress.md` |
| 2026-10-12 | Three design-image files added to `foto/` (`Family-Space-Dashboard.png`, `Family-Space-Desktop.png`, `Gemini_Generated_Image_g8hbqug8hbqug8hb.jpe`). Not referenced by code or docs; origin/purpose not documented, presumably UI/design material | `foto/` timestamps |
| 2026-12-24 | This read-only handoff investigation. No code changes | this report |

### 2.3 Key implementation decisions (approved and recorded)
From `docs/open-decisions.md`:
- **A1 Go backend**, **A2 React+Vite SPA**, **A3 Protobuf+WSS**, **A4 Rust desktop agent core (Phase 5+)**, **A5 built-in minimal auth with OIDC-compatible interchange**.
- **B1 Windows first agent**, **B2 QR primary + 8-digit fallback code**, **B3 guardian scope family-wide first**, **B4 dual-confirmation for sensitive actions (role changes etc.)**, **B5 pairing requires connectivity**, **B6 categorized audit retention**.
- **C1–C5**: hosting open, age-band/consent schema from start, rate-limit before captcha, `id-ID` + English, product name open.
- **D1–D4**: soft cap 50 devices metadata, modular monolith, threat-model review per phase, linear roadmap + backlog.
- **E1–E5 (Step 3)**: attestation deferred (not accepted on enroll endpoint, not a security control); fallback-code brute-force protection = per-IP rate limit + TTL + one-time (session-specific lockout deliberately not used for fallback); owner may approve own pairing (no `creator != approver` config); no architecture change for local Postgres problem (manual port 5433); minimal diff.
- **F1–F9 (Step 4)**: Ed25519 device keys via Go stdlib; `Authenticate` is a service with **no HTTP endpoint**; credential issued only at authorized approval (staging table, 24h TTL); rotation service/state machine, real triggers deferred to Gateway; new permission `device:rotate`, revoke uses `device:revoke`, credential revoke does not change device trust; migration 0006 additive; 90-day lifetime UTC, no online renewal; mandatory security tests; validity window `[not_before, not_after]`, `not_before` defaults to `issued_at`, separate `CREDENTIAL_NOT_YET_VALID` vs `CREDENTIAL_EXPIRED`.

### 2.4 Important architectural changes during development
1. **Credential issuance moved from redeem-time to approval-time** (F3, migration `0007`): `POST /api/v1/bootstrap/enroll` now stores the public key only in `device_enrollment_keys` (staging, 24h TTL); real `device_credentials` rows are inserted atomically inside `ApproveEnrollment` together with `PENDING → TRUSTED`.
2. **Credential lifecycle made explicit** (migration `0006`): added `status` (`ACTIVE`, `ROTATED`, `REVOKED`, `EXPIRED`), `rotated_from_credential_id`, `rotated_by/at`, `revoked_by`, `revoke_reason`; replaced unique index "active credential per device" from `revoked_at IS NULL` to `status = 'ACTIVE'`; added `device:rotate` permission for OWNER/GUARDIAN.
3. **Lower validity bound added** (migration `0008`): `not_before` column backfilled from `issued_at`, set NOT NULL.
4. **Timezone correctness fix:** switched expiry comparisons from `now() AT TIME ZONE 'UTC'` to `now()` because `timestamptz` compared against a zone-less timestamp shifted expiry by the session timezone (dev machine `Asia/Bangkok`, UTC+7). Regression test `TestExpiryTidakBergeserSaatSessionTimeZoneBerubah` exists.
5. **Fingerprint normalized to DER:** `credentialFingerprint` parses PEM to PKIX and hashes the re-marshalled DER; PEM whitespace/format changes cannot bypass the global UNIQUE fingerprint constraint (fallback to hashing raw PEM only if parse fails).
6. **Staging-key TTL purge:** bounded purge inside enroll transaction prevents expired `PENDING` keys from permanently occupying the global unique fingerprint (DoS fix).
7. **Concurrency error classification fix:** unique violation from "one ACTIVE credential per device" is checked before generic unique violation, so concurrent rotation is not misreported as key cloning.
8. **Kernel trust and connectivity separated:** `devices.trust_status` (`UNKNOWN|PENDING|TRUSTED|SUSPENDED|REJECTED|REVOKED`) is separate from `connection_status` (`ONLINE|OFFLINE`).

### 2.5 Features added (exists in code)
- Family/user core: registration, login, logout, refresh rotation + reuse detection, `/me`.
- Families, members listing, invitations create/list/accept, settings get/patch, roles overview, member role change via dual-confirmation, confirmations list/approve/reject.
- Audit log append-only with SHA-256 hash chain per family (system chain for family-less events), list endpoint with category filter; no hash exposed via API.
- Rate limiting (IP and per-user; memory and Redis implementations; noop limiter).
- Idempotency keys for mutating endpoints via `Idempotency-Key` header.
- Device registry: create metadata device, list/get/update device, trust transitions (approve, reject, suspend, unsuspend, revoke, and manual register).
- Pairing: create pairing session (QR payload + 8-digit fallback code), list, revoke before use; public redeem endpoint (`bootstrap/enroll`); QR path with pairing_id + 160-bit token; fallback path with family + 8-digit code; HMAC-SHA256 with server pepper and domain separation; one-time (`max_uses=1`), TTL default 10 min (hard cap 30 min) enforced in config; QR token attempt lockout (`FCP_PAIRING_MAX_ATTEMPTS` default 5); per-IP redeem rate limit; per-user pairing create rate limit.
- Enrollment approval/rejection with permission `pairing:approve`; approve issues credential atomically; reject deletes staging key and revokes any active credential.
- Credential lifecycle: `Authenticate` service (Ed25519 signature verification, device binding, credential status + validity window, device trust check, audit on success/failure), `Rotate` (atomic with row locks, proof-of-possession over canonical message with nonce/issued_at, 5-minute freshness, 90-day new credential, lineage chain), `RevokeCredential` (single or all active, requires reason, never changes trust), `MarkExpiredToday` function.
- Web SPA: login, register, families list/create, family detail tabs (members/invite/role change, roles, confirmation requests, audit with category filter, settings), id/en i18n.
- Local infrastructure: `Dockerfile.api`, `Dockerfile.web`, `infrastructure/compose.yaml`, `apps/web/nginx.conf` (reference only, not verified).

### 2.6 Features postponed / explicitly not built
- Attestation (Android Key Attestation / Play Integrity) — deferred to Device Gateway / Device Identity (E1).
- Device authentication HTTP endpoint / transport — deferred to Gateway (F2).
- Real rotation triggers (scheduled rotation, anomaly detection) — deferred to Gateway (F4).
- Scheduled job calling `MarkExpiredToday` — function exists, no scheduler/caller.
- MFA/TOTP/WebAuthn — described in `docs/security.md` as intended/available but **no implementation found**.
- OIDC provider interchange — not implemented.
- Device gateway, protobuf schemas, device agents, update signing — not implemented.
- Policy engine, alerts, notifications, assistance, AI assistant, automation, security modules, hardening (Phases 3–10) — not implemented.
- Device transfer, device history endpoints, device events/session persistence, group HTTP endpoints — not implemented (see §3, §5).
- Rust migration — not started.

### 2.7 Known problems / limitations recorded during development
From `docs/progress.md` ("Known Limitations"), `docs/pairing.md` §6, `docs/open-decisions.md`:
- **No Gateway yet:** `Authenticate` has no transport; no WSS, protobuf or agent.
- **No real rotation trigger:** rotation is only reachable through service/HTTP endpoint.
- **No attestation verification:** `attestation` is not even a field in `RedeemRequest`; endpoint rejects/ignores unknown fields (strict JSON) — no security claim based on attestation.
- **No scheduled `MarkExpiredToday`:** eligibility is computed from `not_after`/`not_before` at verification time, so lifecycle does not depend on a job; only explicit `EXPIRED` state for dashboards/reports is missing.
- **In-flight auth vs concurrent rotation:** a request authenticating exactly while a rotation commits may finish with the old key; normal key-based behavior, to be handled at Gateway.
- **Single-node assumptions:** no plan yet for multi-node scheduled jobs; in-memory rate limiter is per-process.
- **Fallback-code brute-force limit:** 8-digit code (~26 bit) protected only by per-IP rate limit, short TTL, one-time nature; session-specific lockout deliberately omitted for fallback because it enables attacker-triggered cancellation of a victim's pairing session (QR path does have attempts lockout).
- **Approval independence:** creator may approve own pairing; separation is permission-based (`device:pair` vs `pairing:approve`), not identity-based; no config for `creator != approver`.
- **Formatting incident (documented in `docs/progress.md`):** running `go fmt ./internal/...` reformatted 17 files unrelated to Step 4 (semantically inert; no Git/backup to revert). Future rule: only format explicitly edited files (`gofmt -w <files>`), never `go fmt ./...`.
- **No Git / no backup at the time of development** (confirmed still true today).

---

## 3. Current Development Status

**Current phase:** Phase 2 — Device Foundation (Device Registry / Pairing).
**Current step:** Step 4 — Device Identity & Credential Lifecycle.
**Documented status:** **COMPLETE / AWAITING DEVELOPER REVIEW** (`docs/progress.md`). Next step (Step 5 — Gateway Foundation) is gated on developer review.

Status labels used: `COMPLETE`, `PARTIALLY COMPLETE`, `IN PROGRESS`, `NOT STARTED`, `BLOCKED`, `UNKNOWN`.
"Complete" below means complete **for the approved Phase 1–2 / Step 4 scope**, verified from code and tests; it does not mean the whole product vision is complete.

| Component | Status | Implementation Details | Remaining Work |
|---|---|---|---|
| Backend | PARTIALLY COMPLETE | Go 1.27 modular monolith (`cmd/api`, `internal/*`); 34 HTTP routes wired; all Phase 1 + Phase 2 Step 4 backend features build and tests pass | Phases 3–10 backend (policy engine, notifications, assistance, AI, automation); Gateway; Rust migration direction not started |
| Device Management | PARTIALLY COMPLETE | Create/list/get/update device metadata; list/get are family-scoped; update supports name/model/os_version/agent_version via `device:control`; groups service methods exist in `service.go` but are **not wired to HTTP and untested** | Group HTTP endpoints/tests; transfer; delete; device event/history query; device UI; device_events/device_sessions writers; owner-scope enforcement for ADULT_MEMBER is only role/permission-level, not per-device ownership in queries |
| Device Identity | PARTIALLY COMPLETE | Ed25519 key parsing (PKIX PEM), DER-normalized SHA-256 fingerprint, key_id derived from fingerprint, credential model, `Authenticate` service verification | No transport/Gateway endpoint; no attestation; no X.509/MTLS; agent key generation/storage not built |
| Device Pairing | COMPLETE (Phase 2 scope) | `POST/GET pairings`, revoke; QR payload (pairing_id + 160-bit base32 token) and 8-digit fallback; HMAC-SHA256 pepper with domain separation; stored only as hashes; TTL 10 min default / 30 min max enforced in config; `max_uses=1` forced; QR attempt lockout; per-IP/per-user rate limits; tests cover expiry, replay, invalid code, cross-family, revoke, concurrency, rate limit | No UI; no agent to consume QR/code; fallback path residual brute-force risk documented; no OpenAPI schema |
| Device Enrollment | COMPLETE (Phase 2 scope) | Public `POST /api/v1/bootstrap/enroll`; staged public key in `device_enrollment_keys` (24h TTL, global unique fingerprint); device created `PENDING`; `POST .../approve` (needs `pairing:approve`) atomically issues credential and sets `TRUSTED`; `POST .../reject` (requires reason) deletes staging key and sets `REJECTED`; expired staging key rejected | Attestation; Gateway first-contact flow; agent implementation; UI for approval |
| Device Trust | COMPLETE (Phase 2 scope) | State machine: `UNKNOWN→PENDING/REVOKED`; `PENDING→TRUSTED/REJECTED/REVOKED`; `TRUSTED↔SUSPENDED`; `TRUSTED/SUSPENDED→REVOKED`; `REJECTED` and `REVOKED` terminal; compare-and-set transitions in transaction; revoke/reject revoke active credentials and delete staging keys; reason required for reject/revoke; tests cover invalid transitions, finality, permission bypass | Trust change is recorded only in `audit_logs`; `device_events` table exists but nothing writes it. Online/offline (`connection_status`) has no writer/heartbeat yet |
| Credential Lifecycle | COMPLETE (Phase 2 scope) | Four stored statuses `ACTIVE/ROTATED/REVOKED/EXPIRED`; `not_before`/`not_after` window with 60 s skew; 90-day lifetime; `Rotate` with `device:rotate`, proof-of-possession (Ed25519 over `fcp-rotate-v1` canonical payload binding device_id, fingerprint, previous credential, issued_at, nonce; 5-min freshness; nonce 8–128 chars), row-locked atomic transaction, lineage, new full 90-day window; `RevokeCredential` with `device:revoke`, reason required, single or all active, never modifies `trust_status`; `MarkExpiredToday` sweep function; 31 HTTP-level tests + crypto unit tests | No scheduler calls `MarkExpiredToday`; no list/get credential API by design; credential rotate/revoke have no frontend UI; Gateway transport not built |
| Authentication (user) | COMPLETE (Phase 1 scope) | argon2id (3 iterations, 64 MiB, 4 threads, 16-byte salt); opaque 32-byte random access/refresh tokens, SHA-256 hashed at rest; access TTL 15 min default, refresh 30 days default; refresh rotation with reuse detection revoking the token chain/session; logout revokes session and refresh chain; login failures audited; rate limit | MFA/TOTP/WebAuthn absent; OIDC interchange absent; no password-reset/email verification; tokens held in `localStorage` in SPA |
| Authentication (device) | PARTIALLY COMPLETE | `Service.Authenticate(ctx, AuthRequest, now, meta)` implemented and tested: credential resolve, device binding, credential status + `[not_before, not_after]`, device `TRUSTED` check, Ed25519 signature verify, audit success/failure without secrets | No HTTP endpoint by design; transport, challenge/nonce protocol, session/presence handling all NOT STARTED (Gateway, Step 5) |
| Authorization | COMPLETE (Phase 1–2 scope) | RBAC: roles `OWNER`, `GUARDIAN`, `ADULT_MEMBER`, `RESTRICTED_MEMBER`; permissions seeded in migrations; `authz.Resolver` loads membership/permissions from DB (with cache invalidation helper); every service method calls `mustMember`/`mustPerm`; non-members get 404 (anti-enumeration); actor user status and family status checked; `device:rotate` added in 0006; role change requires confirmation flow; cross-family isolation tests | Per-device/per-group scope not enforced beyond role matrix (docs describe future granular scope); `member:manage` grants only OWNER (with confirmations); no custom-role management endpoints |
| Database | COMPLETE (Phase 1–2 scope) | PostgreSQL; 8 embedded forward-only migrations (`0001`–`0008`); tables include `users`, `families`, `family_members`, `roles`, `permissions`, `role_permissions`, `family_settings`, `invitations`, `confirmations`, `auth_sessions`, `refresh_tokens`, `idempotency_keys`, `audit_logs` (monthly partitions), `devices`, `device_credentials`, `pairing_sessions`, `device_groups`, `device_group_members`, `device_events` (monthly partitions), `device_sessions`, `device_enrollment_keys`, `schema_migrations` | Phase 3+ tables (policies, alerts, notifications, assistance, AI, etc.) not created; some Phase 2 tables unused in code (`device_events`, `device_sessions`, group tables); no scheduled partition maintenance found |
| API | PARTIALLY COMPLETE | 34 routes registered in `internal/httpapi/server.go`: auth (5), family/members/invitations/confirmations/roles/settings/audit (15), devices (9 incl. suspend/unsuspend/revoke/approve/reject), credentials (2: rotate/revoke), pairing (3) + `/healthz`. RFC 9457-style problem responses with stable `code`; strict JSON decoding; request ID; idempotency middleware; CORS/security headers not evident | No OpenAPI/Swagger file in repo despite docs referencing one; no gateway/agent API; no policy/alert/assist APIs; no group/transfer/history endpoints; docs/api.md is partly aspirational |
| Security | PARTIALLY COMPLETE | Server-side authz; parameterized SQL; argon2id; hashed opaque tokens + refresh reuse detection; audit hash chain; pairing HMAC/pepper, one-time TTL, rate limits; Ed25519 credentials, DER fingerprint, proof-of-possession rotation; no secrets returned by credential endpoints; audit excludes secrets/signatures/messages; strict body size limits; no private key storage | No MFA; no TLS termination config in repo (nginx serves plain HTTP on 80 behind assumed proxy); no CSP/security headers found; Redis rate limiter fail-open when unavailable; no CI security scans/dependency audit in repo; fallback code residual risk; attestation absent; SPA stores tokens in localStorage; no secret manager integration (env only) |
| Testing | PARTIALLY COMPLETE | Verified 2026-12-24: `go build ./...` PASS, `go vet ./...` PASS, `go test ./... -count=1` PASS (5 test packages; 100 top-level test functions + 24 subtests = 124 PASS markers; 0 fail, 0 skip), `go test ./... -race -count=1` PASS, frontend `npx tsc --noEmit` PASS | No tests in `cmd/api`, `database/migrations`, `internal/audit`, `config`, `db`, `domain`, `family`, `idempotency`, `device/credentialtest`; family covered only indirectly via HTTP tests; no frontend tests; no E2E/browser tests; no CI; no fuzzing/property tests; no coverage measurement |
| Documentation | PARTIALLY COMPLETE | 18 docs in `docs/` incl. detailed `progress.md` checkpoint, `open-decisions.md`, `vision.md`, `architecture.md`, `database.md`, `domain-model.md`, `pairing.md`, `device-lifecycle.md`, `security.md`, `permissions.md`, `api.md`, `threat-model.md`, `privacy.md`, `testing.md`, `development.md`, `deployment.md`, `roadmap.md`, `README.md` | No root `README.md`, `AGENTS.md`, `ARCHITECTURE.md`, `DEVELOPMENT.md`, `SECURITY.md`, `CHANGELOG.md`; some docs retain stale "Phase 0 drafter v0.1" status lines; `architecture.md`/`api.md` mention OpenAPI/protobuf artefacts that do not exist; source comment in `credential.go` header still says fingerprint is SHA-256 of PEM text while implementation hashes DER; docs are Indonesian-only |
| Frontend | PARTIALLY COMPLETE | React 18 + TS + Vite SPA in `apps/web`: Login, Register, Families list/create, FamilyDetail tabs (members + invite + role change, roles, confirmation requests, audit with category filter, settings), id/en i18n, token refresh in API client; `tsc --noEmit` passes; production build present in `apps/web/dist` (timestamp 2026-09-22 23:36) | **No device, pairing, enrollment, credential or gateway UI at all**; confirmed code mismatch: `FamilyDetail.tsx:303` calls `api.patch` on `/family/{id}/confirmations/{id}` while the API route is `POST` (docs/api.md also says POST) → confirmation approve/reject from UI would fail with 405; dist predates all Phase 2 work; no tests, no ESLint config; tokens in localStorage |
| Device Agent | NOT STARTED | No `agents/` directory, no Rust/Kotlin/Swift code, no protobuf files, no updater | Entire Phase 5+ agent work; Rust shared core only decided conceptually |
| Device Gateway | NOT STARTED | No code, no WSS server, no protobuf definitions, no frame/ack/idempotency implementation | Step 5 — Gateway Foundation, gated on developer review of Step 4 |
| Policy Engine (Phase 3) | NOT STARTED | Only docs/roadmap and planned tables | Entire phase |
| Notifications & Assistance (Phase 4) | NOT STARTED | Only docs/roadmap | Entire phase |
| AI Assistant (Phase 8) / Automation (Phase 9) / Security Modules (Phase 7) | NOT STARTED | Only docs/roadmap | Entire phases |
| Deployment / Infrastructure | PARTIALLY COMPLETE / NOT VERIFIED | `Dockerfile.api`, `Dockerfile.web`, `infrastructure/compose.yaml`, `apps/web/nginx.conf` present; nginx proxies `/api/` to `api:8080` and serves SPA; local dev workflow documented and used (manual Postgres 5433, Go binary) | Docker builds **not verified** (no `docker` in PATH). Likely issue: `Dockerfile.api` uses `golang:1.24-alpine` while `go.mod` declares `go 1.27.0`. Compose uses `postgres:16-alpine` while local data dir is PostgreSQL 17. `build/api.exe` is stale (2026-09-22, before Steps 3–4). `build/` and `apps/web/dist` are gitignored but present. No CI, no health checks for API/web, no secret provisioning, no observability |
| CI/CD | NOT STARTED | No `.github/`, no pipeline files, no lint/security-scan configuration, no LICENSE | Entire CI/CD, dependency/security scanning, reproducible builds |

---

## 4. Exact Development Position

1. **Last completed development phase**
   **Phase 2 — Device Foundation, Step 4: Device Identity & Credential Lifecycle.** `docs/progress.md` labels Phase 2 current and Step 4 `COMPLETE / AWAITING REVIEW`. Phase 2 also included Step 2 (Device Registry) and Step 3 (Pairing & Enrollment). The next planned phase-step is **Step 5 — Gateway Foundation**, explicitly blocked by the "STOP. Do not implement Step 5." condition in `docs/progress.md`.

2. **Last completed task (as documented)**
   Closing work of Step 4 on 2026-09-27: adding the `not_before` lower validity bound + migration `0008`, timezone-safe expiry comparison (`now()` instead of `now() AT TIME ZONE 'UTC'`), bounded purge of expired staging keys, fixing the SQLSTATE 23505 classification order for concurrent rotation, and updating the checkpoint/documentation (`docs/progress.md` finalized 2026-09-27 13:45).

3. **Last modified component**
   - Last modified runtime source file: `internal/authn/service.go` (2026-09-27 13:22).
   - Last modified code/test file: `internal/httpapi/api_test.go` (2026-09-27 13:23).
   - Last modified source/docs artifact overall: `docs/progress.md` (2026-09-27 13:45); the only later files are three unreferenced design images in `foto/` (2026-10-12).
   - Last touched functional area: credential lifecycle (`internal/device` files 13:14, `credentialtest_seams.go` and `credential_test.go` 13:17) and authn service adjust (13:22).

4. **Last successful test**
   - Historically documented in `docs/progress.md` (2026-09-27): `go build ./...` PASS, `go vet ./...` PASS, `go test ./... -count=1` 124 pass / 0 fail / 0 skipped, `go test ./... -race` PASS.
   - **Independently re-verified in this session (2026-12-24):** all of the above still pass (124 test-case PASS markers incl. 24 subtests over 100 top-level test functions; 0 fail/skip; race detector clean), plus frontend `npx tsc --noEmit` exit 0.

5. **Last unresolved issue**
   Documented unresolved items at the checkpoint: no Gateway/transport (by design), no real rotation trigger, no attestation verifier, no scheduler for `MarkExpiredToday`, in-flight authentication vs concurrent rotation edge, and single-node assumptions for jobs/rate limiter. Additionally, issues verified by this investigation but **not recorded in `docs/progress.md`**:
   - The project is still not under version control (no `.git`).
   - Frontend confirmation approve/reject uses `PATCH` while the API exposes `POST`.
   - `Dockerfile.api` declares Go 1.24 while `go.mod` requires Go 1.27 (not build-verified).
   - Stale artifacts `builde.txt` (compile errors from an earlier state) and `build/api.exe` (pre-Step-3/4) are misleading if trusted.
   - No device/pairing UI exists, so Phase 2 features are API-only.

6. **What was supposed to be implemented next**
   Per `docs/progress.md`: **Step 5 — Gateway Foundation**, scope for context (not started):
   - device-to-server transport and its trust model;
   - device authentication endpoint that builds on the existing `Authenticate` service (F2);
   - protocol-level challenge/nonce mechanism;
   - real rotation triggers (scheduled / anomaly detection) deferred from F4;
   - device agent;
   - scheduled job calling `MarkExpiredToday`.
   **Gate:** "Gateway belum diimplementasikan dan tidak boleh dimulai sebelum developer meninjau checkpoint ini." Step 5 requires developer review/approval first.

7. **Unfinished work**
   Step 5 (Gateway + agent), all later phases (policy engine, notifications/assistance, multi-platform agents, security modules, AI, automation, hardening), plus Phase 2 follow-ups: device UI, group endpoints, device events/history, transfer, attestation, scheduler, MFA, OpenAPI spec, CI, Docker verification, Git initialization, and the new Rust migration planning. See §3 and §10.

### Exact next development task
**First (blocking): developer review and sign-off of the Step 4 checkpoint (`docs/progress.md`), alongside restoring Git/version control so review diffs are possible. Only after approval, begin Step 5 — Gateway Foundation.** The Rust direction is a separate, not-yet-authorized initiative and must not begin implementation until a migration decision is recorded and approved.

---

## 5. Technical Architecture

### 5.1 Programming languages and stack

| Layer | Current implementation |
|---|---|
| Backend | Go 1.27.0 (`module familycontrol`); dependencies: `github.com/jackc/pgx/v5 v5.11.0`, `github.com/redis/go-redis/v9 v9.22.0`, `golang.org/x/crypto v0.57.0` (argon2), indirect pgx deps |
| Database | PostgreSQL (local dev 17.11; compose references postgres:16-alpine); SQL migrations embedded with `embed.FS`, forward-only, versioned via `schema_migrations` |
| Cache/limiter | Optional Redis (`go-redis/v9`); default in-memory limiter; `Noop` limiter type available |
| Web frontend | TypeScript 5.6, React 18.3.1, `react-router-dom` 6.30, `i18next` 23, `react-i18next` 14, Vite 6; built with `tsc -b && vite build` |
| Gateway / agent / protocol | **None**. Planned: WSS + TLS + Protocol Buffers (A3), Rust shared desktop agent core (A4, Phase 5+), Kotlin/Swift mobile later |
| Containerization | Dockerfiles + compose + nginx reference config (not runtime-verified) |
| Toolchain available on this machine | Go 1.27.0 at `C:\Users\Lenovo\devtools\go-sdk\go\bin\go.exe` (not on PATH by default); Node 24.19.0 / npm 11.17.0; Rust/Cargo 1.100.1 (unused by the project); psql from `C:\Program Files\PostgreSQL\16\bin`; no `docker` in PATH; no Redis process |

### 5.2 Backend module structure and responsibilities

```text
cmd/api/main.go                  entry point: config, pgx pool, advisory-locked migrations,
                                 service wiring, rate limiter choice (memory or Redis), HTTP server,
                                 graceful shutdown
internal/config/                 env-driven configuration (FCP_*), validates pairing pepper/TTL/max uses
internal/db/                     connection pool (search_path) + embedded forward-only migrator
internal/domain/                 entities (user, family, device, credential, pairing, audit, errors/codes)
internal/authn/                  register/login/logout/refresh/validate access; argon2id + opaque tokens;
                                 TokenGenerator; tests
internal/authz/                  RBAC resolver: membership + effective permissions; role overview; tests
internal/family/                 families, members, invitations, confirmations (dual confirmation),
                                 settings, roles listing; couples with audit
internal/device/                 device registry + trust transitions (service.go), pairing/enrollment
                                 (pairing.go, paircode.go), credential lifecycle + Authenticate (credential.go),
                                 rotate/revoke/expiry sweep (rotateRevoke.go), test seams
internal/audit/                  append-only audit writer with per-family SHA-256 hash chain (advisory lock)
                                 + list query; no update/delete paths
internal/ratelimit/              Limiter interface: Memory (fixed-window counter), Redis, Noop; tests
internal/idempotency/            Idempotency-Key store in PostgreSQL (actor + key + request hash + response)
internal/httpapi/                net/http ServeMux router (Go 1.22+ patterns), middleware chain
                                 (recovery → access log → request ID → meta → auth → rate limit →
                                 idempotency), handlers, RFC 9457 problem responses, tests
database/migrations/             embedded SQL 0001–0008
apps/web/                        React/Vite SPA
docs/                            18 markdown documents
infrastructure/, Dockerfile.*    deployment reference
build/                           stale local api binary/logs (gitignored)
foto/                            design images (unreferenced)
```

### 5.3 Runtime flow and component interaction
1. **User web/API request:** client → HTTP `ServeMux` → `recovery` → `accessLog` → `requestID` → `meta` (IP/UA/request ID) → for protected routes `auth` (Bearer opaque token → `authn.ValidateAccess`, which looks up the SHA-256 hash in `auth_sessions` and checks user status) → per-user rate limit → handler → service method. Service calls `authz.Resolver` (`mustMember` + `mustPerm`), runs SQL in `pgx` transaction(s), writes audit entries after state changes, and returns domain JSON or a problem response. Mutating routes optionally pass through idempotency middleware first.
2. **Enrollment/pairing flow:** guardian calls `POST /family/{id}/pairing-sessions` (permission `device:pair`). Service creates QR token + 8-digit fallback code, stores only HMAC-SHA256 values with server pepper, returns raw codes once. Device (currently a test client, no real agent) calls public `POST /bootstrap/enroll` with QR payload or family + fallback code plus device metadata and a **public** Ed25519 key (PEM SPKI). Service validates format/rate-limit, locks pairing, verifies HMAC constant-time, creates `devices` row in `PENDING`, stores public key in `device_enrollment_keys` with `expires_at = now + 24h`, marks pairing `USED`, purges expired staging keys, audits. No credential exists yet.
3. **Approval:** guardian calls `POST .../devices/{id}/approve` (permission `pairing:approve`). In one transaction: lock device; require `PENDING`; require non-expired staging key; insert `device_credentials` (`KEY_PIN`, `ACTIVE`, `issued_at = now UTC`, `not_before = issued_at`, `not_after = issued_at + 90 days`); delete staging key; update device `PENDING → TRUSTED`; commit; audit device approval + credential issuance (no key material). Reject path: `PENDING → REJECTED`, delete staging key, revoke any active credential, audit.
4. **Device authentication (service only):** `Service.Authenticate(ctx, {CredentialID, DeviceID?, Message, SignatureB64}, now, meta)` loads credential + device in one query, checks optional device binding, checks status `ACTIVE` and `[not_before, not_after]` with 60 s skew, checks device `TRUSTED`, parses Ed25519 public key from stored PEM, verifies signature, audits success/failure with coded reasons only. No HTTP route exists.
5. **Rotation:** guardian calls `POST .../credentials/rotate` (permission `device:rotate`) with new Ed25519 public key PEM, signature (`proof_of_possession`) over canonical message, nonce, and device-chosen `issued_at`. Service locks device and active credential, requires `TRUSTED`, rejects same key, validates proof freshness against server time (±5 min/backwards, 60 s forward skew), verifies Ed25519 signature with the new key over `fcp-rotate-v1\n1\ndevice_id\nfingerprint\nprevious_credential_id\nissued_at_UTC_truncated_to_second\nnonce`, marks old credential `ROTATED` with `rotated_by/at`, inserts new `ACTIVE` credential with `rotated_from_credential_id = old`, full 90-day lifetime, commits, audits. 23505 active-slot violation is classified before unique fingerprint violation.
6. **Revocation:** `POST .../credentials/revoke` (permission `device:revoke`) with reason, optional `credential_id`; only `ACTIVE` credentials are updated to `REVOKED` with `revoked_by/at/reason`; device `trust_status` untouched. Device revoke/suspend etc. remain separate trust operations; device revoke/reject also revokes active credentials.
7. **Expiry:** `MarkExpiredToday` exists to persist `EXPIRED` state for reporting (`UPDATE ... WHERE status='ACTIVE' AND not_after <= now()`), but **nothing schedules or calls it**. Correctness of authentication relies on verifying the validity window at each `Authenticate` call.
8. **Audit:** `audit.Service.Write` takes a per-family (or system) PostgreSQL advisory transaction lock, reads previous `seq`/`entry_hash`, computes `SHA-256(prev_hash ‖ created_at.UnixNano ‖ family_id ‖ actor_type ‖ actor_id ‖ action ‖ category ‖ target_type ‖ target_id ‖ result ‖ request_id ‖ details_json ‖ seq)` and inserts. There is no update/delete API; `GET /family/{id}/audit` requires `audit:read` and exposes no hashes.
9. **Family role change (dual confirmation):** `PATCH /family/{id}/members/{member_id}` with a role change creates a `confirmation` (`PENDING`) rather than applying immediately; `POST /family/{id}/confirmations/{id}` approves/rejects and applies the role change on approval (OWNER authority with confirmation; `authz.Resolver.InvalidateMembershipCache` used). Frontend currently calls the wrong verb (see §3 Frontend).

### 5.4 Database schema (implemented)
- **Migrations:** `0001_init.sql` (roles, permissions, role_permissions, users, families, family_members, family_settings, invitations, auth_sessions, refresh_tokens, confirmations, idempotency_keys, audit_logs partitioned monthly + default, indexes/grants), `0002_partitions_guardian.sql` (extra partitions + guardian `member:manage`), `0003_device_core.sql` (device permissions + grants, `devices`, `device_credentials`, `pairing_sessions`, `device_groups`, `device_group_members`, `device_events` partitioned, `device_sessions`), `0004_device_registry.sql` (unique active credential index, indexes), `0005_pairing_enroll.sql` (fallback hash, redeem attempts, indexes), `0006_credential_lifecycle.sql` (credential status + lineage/audit columns, active-slot index on `status='ACTIVE'`, `device:rotate` permission and grants), `0007_enrollment_key_staging.sql` (`device_enrollment_keys` + unique fingerprint/index), `0008_credential_not_before.sql` (`not_before` backfill + NOT NULL + index).
- **Important invariants:** only hashes/HMACs for pairing codes and user tokens; no private key columns; global unique fingerprint on `device_credentials` and staging table; one `ACTIVE` credential per device; one successor per rotated credential; terminal credential statuses never rewritten; audit append-only; `timestamptz` comparisons use `now()` only.
- **Unused-in-code schema parts:** `device_events`, `device_sessions`, `device_groups`, `device_group_members` have no runtime writers except group service methods (which are not exposed via HTTP and have no tests); `device_events` is not populated by trust transitions.

### 5.5 Communication protocols and security architecture
- **Implemented:** HTTPS-ready REST/JSON on `/api/v1/...` (TLS termination not present in repo; nginx reference config listens on HTTP port 80 and proxies `/api/` to `api:8080`), Bearer opaque access tokens, refresh rotation, idempotency via header, rate limits, RFC 9457-style problem+json error body with stable `code`.
- **Planned but absent:** WSS + TLS 1.2+/1.3 + Protocol Buffers for device gateway, device certificate/credential authentication per frame, challenge/nonce, presence, ack, signed agent update bundles, certificate pinning.
- **Security model:** deny-by-default server-side RBAC; device and user identities separate; device trust and credential lifecycle independent; "possession of pairing code" is only the proof of possession in Phase 2 and never grants trust without authorized approval; secrets never returned by credential APIs; audit hash chain tamper-evident (no verifier API yet); argon2id and standard-library Ed25519/X.509 only.

### 5.6 Repository structure
```text
C:\Users\Lenovo\Documents\protection famly\
├── .gitignore                 (build/, dist/, node_modules/, .env*, *.log, apps/web/dist/)
├── builde.txt                 (STALE compile-error log from 2026-09-23)
├── Dockerfile.api, Dockerfile.web
├── go.mod, go.sum
├── apps/web/                  React+Vite SPA (node_modules present locally, gitignored)
├── build/                     api.exe + logs (gitignored; stale 2026-09-22)
├── cmd/api/main.go
├── database/migrations/       0001–0008 + embed.go
├── docs/                      architecture & checkpoint docs (18 files, Indonesian)
├── foto/                      3 design images (2026-10-12)
├── infrastructure/compose.yaml
└── internal/                  audit, authn, authz, config, db, device (+credentialtest), domain,
                               family, httpapi, idempotency, ratelimit
```
There is **no** root README, AGENTS.md, CHANGELOG, LICENSE, `.git`, `tests/`, `packages/`, `agents/`, `.github/`, or OpenAPI/protobuf file.

---

## 6. Testing and Code Quality

### 6.1 Commands actually run on 2026-12-24 (this investigation)

| Command | Result |
|---|---|
| `go build ./...` (Go 1.27.0) | **PASS** (exit 0) |
| `go vet ./...` | **PASS** (exit 0) |
| `go test ./... -count=1` (with local Postgres 5433 on `familycontrol` DB, temp schema `fcp_t*` created and dropped by `TestMain`) | **PASS** — `authn`, `authz`, `device`, `httpapi`, `ratelimit` all `ok` |
| `go test ./... -count=1 -v` (counting PASS markers) | **124 PASS markers**: 100 top-level test functions + 24 subtests; **0 FAIL, 0 SKIP** |
| `go test ./... -race -count=1` | **PASS** (exit 0; no data races reported) |
| `npx tsc --noEmit -p tsconfig.json` in `apps/web` | **PASS** (exit 0) |
| `gofmt -l cmd internal database` | 2 files listed as unformatted: `internal/domain/device.go`, `database/migrations/embed.go` (cosmetic) |
| Docker build / compose | **NOT VERIFIED** — `docker` not found in PATH |
| Redis-backed limiter | **NOT VERIFIED** — no Redis process present; tests exercise memory/noop and fail-open paths |

Notes:
- Test database URL default in `internal/httpapi/api_test.go`: `postgres://fcp:fcp_dev_password@127.0.0.1:5433/familycontrol` (development-only credential already documented in `docs/development.md`). Override with `FCP_TEST_DATABASE_URL`.
- The local Postgres 17.11 instance was started with the documented `Start-Process postgres.exe -D pgdata -p 5433` procedure, used for tests, and stopped with `pg_ctl stop -m fast` afterwards. No test schema was left behind (`TestMain` drops it).
- The frontend production build was **not** re-run to avoid rewriting `apps/web/dist`; the existing dist is from 2026-09-22 and predates Phase 2.

### 6.2 Test inventory (top-level test functions)

| Package | Top-level tests | Coverage focus |
|---|---|---|
| `internal/authn` | 6 | argon2id hash/verify/salt, token generator/non-derivability |
| `internal/authz` | 2 | assignable roles exclude OWNER, all permissions known |
| `internal/device` | 26 | Ed25519 parsing/verify, fingerprint DER normalization, 90-day lifetime, validity window/skew, proof message binding/normalization, nonce bounds, pepper strength, QR/fallback code formats, HMAC domain separation, QR payload roundtrip, public key PEM validation |
| `internal/httpapi` | 62 | `api_test.go` (11): auth register/login/me, dual confirmation, cross-family isolation, restricted member forbidden, refresh rotation & reuse, idempotent family create, auth rate limit, strict JSON, healthz; `pairing_test.go` (23): pairing valid → PENDING, expired/replay/invalid/cross-family, permission checks, concurrent redeem, redeem rate limit, QR lockout, reject no credential, invalid transitions, revoke finality, manual UNKNOWN device cannot approve, pairing revoke, list hash non-leak, non-active actor denied, trust cannot be elevated via PATCH, audit secret non-leak, duplicate fingerprint rejected, expired staging key does not freeze fingerprint, attestation rejected on enroll, permission separation; `credential_test.go` (31): rotation success, lifetime not extended, permission, cross-family, proof missing/replay/freshness/time binding/credential binding, duplicate key on other device, non-TRUSTED device, lineage chain, concurrent rotation, credential revoke not changing trust, revoke reason/cross-family/wrong device/rotated credential, revoke-all after rotation, authenticate failures/success, credential vs trust separation, expired & not-yet-valid credential, timezone invariance of expiry sweep, authenticate after rotate/revoke, rotated status rejected, no secret in rotate response or audit, mutations audited |
| `internal/ratelimit` | 4 | memory allow/block, bucket independence, window expiry, noop allow |

### 6.3 Packages without test files
`cmd/api`, `database/migrations`, `internal/audit`, `internal/config`, `internal/db`, `internal/device/credentialtest`, `internal/domain`, `internal/family`, `internal/idempotency` (11 top-level? none). Family functionality is exercised indirectly through `httpapi` integration tests; audit hash chain is only indirectly asserted.

### 6.4 Missing test categories
- No frontend unit/component tests and no frontend test framework configured.
- No true end-to-end browser tests (Playwright/Cypress) despite `docs/testing.md` describing them as future.
- No contract tests / OpenAPI validation (no OpenAPI file).
- No migration unit tests (migrations are exercised by `TestMain` applying all 0001–0008 to a fresh schema; idempotency-on-rerun is claimed in `docs/progress.md` but not a dedicated automated test).
- No gateway/protobuf/agent tests (no implementation).
- No CI pipelines running any of the above; all results here are manual local runs.
- No coverage tooling configured; no fuzzing/property tests.

### 6.5 Known failing tests
**None observed** in this investigation. `docs/progress.md` also reports 124 passing, 0 failing, 0 skipped.

### 6.6 Technical debt / quality findings
- Repository not under version control; no review diffs; prior formatting incident left 17 files reformatted with no backup.
- `internal/domain/device.go` comments are partly stale: they say credentials are issued at enrollment and describe `EXPIRED` as recoverable via rotation, which conflicts with later decisions/progress (issuance at approval; `EXPIRED` credential is terminal for that key and renewal happens via a new key through rotation). The code behaviour follows the newer rules.
- `internal/device/credential.go` header says fingerprint is SHA-256 of the PEM while `credentialFingerprint` hashes DER when parseable (tests enforce the DER behaviour).
- `credentialtest_seams.go` lives in the production `device` package and exports test-only methods (`MarkExpiredTodayInZone`, `TestFingerprint`, etc.) in normal builds; documented as removed/absent from production callers but adds surface.
- `device_groups` service code is not routed or tested; `device_events`/`device_sessions` tables are unused by code.
- Stale artefacts: `builde.txt` (old compile errors), `build/api.exe` (old binary), `apps/web/dist` (pre-Phase-2 build); docs status lines still say "Phase 0 drafter v0.1" for several files.
- Config uses `DatabaseURL` via env; no `.env` files present; no secret manager.
- Rate limiter fail-open when Redis unavailable is documented, but means abuse protection depends on other layers in that failure mode.
- No structured logging redaction tests; access log logs IP; audit stores IP/UA (privacy documentation says no unnecessary PII — worth revisiting).
- Frontend bugs noted in §3 (confirmation verb mismatch, no device UI, no CSP, tokens in localStorage).

---

## 7. Git and Repository Status

- **Current branch:** N/A — **not a Git repository**.
- **Git detection:** `git status`, `git branch -a`, `git log --oneline -20` all returned `fatal: not a git repository (or any of the parent directories): .git`; recursive search for a `.git` directory found none.
- **Recent commits:** **UNKNOWN / none** (no history exists). No commit was created by this investigation.
- **Git status / uncommitted modifications / untracked files:** N/A; in effect every file is outside version control.
- **Existing branches / remote configuration:** none.
- **Staged changes:** none.
- **`.gitignore` present** with: `build/`, `dist/`, `node_modules/`, `.env`, `.env.*`, `*.log`, `apps/web/dist/`.
- **Present but ignored/generated artefacts on disk:** `build/` (stale `api.exe`, `api.log`, `api.err.log`), `apps/web/node_modules/`, `apps/web/dist/`, `apps/web/tsconfig.tsbuildinfo`.
- **No files were committed, pushed, reset, or modified** during this investigation. The only new file is `PROTECTION_FAMILY_HANDOFF.md` at the repo root.
- **Risk:** without Git there is no rollback path, no review diff, and no history; the project docs themselves record this caused an unrecoverable formatting-only change set on 2026-09-27.

---

## 8. Future Direction: Rust Migration

**Status: PLANNED ONLY — NOT STARTED. NOT AUTHORIZED BY EXISTING PROJECT DECISIONS.**
Verified facts:
- Repository contains **zero** `.rs`, `Cargo.toml`, `Cargo.lock`, or `.proto` files; no `agents/` or Rust workspace.
- Existing approved decisions: **A1 chose Go as backend language** (Rust explicitly considered and not chosen for initial backend productivity reasons); **A4 chose Rust only for the Phase 5+ desktop agent core**. A move to "Rust as primary language" therefore requires a new recorded decision that supersedes/revises A1 (and should be dated/approved, per the decision procedure in `docs/open-decisions.md`).
- Rust toolchain is installed locally (`rustc 1.100.1`, `cargo 1.100.1`) but unused by the project.
- The handoff request itself says this migration has not been authorized or started merely by the request.

### 8.1 Which components currently use Go
All server-side code is Go: `cmd/api` (composition root/server), `internal/config`, `internal/db` (pool + embedded migrator + SQL migrations package), `internal/httpapi` (router/handlers/middleware), `internal/authn` (argon2id, opaque tokens, sessions), `internal/authz` (RBAC resolver), `internal/family` (families/members/invitations/confirmations/settings), `internal/device` (registry, trust machine, pairing/enrollment, credential lifecycle, Authenticate, rotate/revoke, expiry sweep), `internal/audit` (hash-chain writer/query), `internal/idempotency`, `internal/ratelimit`, `internal/domain`. SQL migrations are plain SQL embedded via Go. The web frontend is TypeScript/React (not Go and not a Rust candidate).

### 8.2 Which components would benefit from Rust (and which would not)
| Candidate | Benefit | Recommendation |
|---|---|---|
| **Device Gateway** (new, Step 5) | Greenfield; long-lived concurrent connections, framing, low latency, memory safety for parser surface handling untrusted input; no legacy rewrite cost | **Best first Rust component** — but only after Step 5 is approved; keeps Go API as web control plane |
| **Device Agent desktop core** (new, Phase 5+) | Already decided as Rust (A4); cross-platform shared core, FFI to UI, signing/update verification, local policy cache | **Do in Rust when Phase 5 starts**; design a shared Rust crate for credential proof messages/hashing so agent and server agree byte-for-byte |
| **Credential/crypto primitives** (currently Go, ~Ed25519, DER fingerprint, canonical proofs, pairing HMAC) | Rust equivalents (`ed25519-dalek`, `sha2`, `x509-parser`/`der`, `hmac`) are mature; sharing one Rust crate between agent and gateway avoids duplicated canonicalization rules | Good candidate for a **new shared Rust crate** consumed by agent/gateway; do not rewrite Go service first |
| **Policy engine** (Phase 3, not built) | Pure evaluation logic, deterministic, safety-critical, easy to fuzz/property-test; Rust strong fit | Build in Rust if migration is approved before Phase 3 starts; otherwise keep in Go and revisit |
| **Existing Go API services** (`authn`, `authz`, `family`, `device`, `audit`, `idempotency`, `ratelimit`, `httpapi`) | Works and is tested; migration gives memory-safety benefits for input parsing but costs a full rewrite and test-port risk | **Low priority / do last**, service by service, only if a concrete driver appears (e.g. team expertise, performance, security review findings) |
| **Frontend (TS/React)** | Not a Rust target; unaffected by backend language choice | No change |

Do **not** recommend rebuilding the project from scratch. The Go system is the working reference implementation and the data/API contract source of truth.

### 8.3 Migration risks
- **Contract drift:** device proof-of-possession canonical format (`fcp-rotate-v1`, version `1`, exact newline layout, UTC RFC3339 truncated to second), fingerprint rule (SHA-256 of DER re-marshalled from parsed PKIX, fallback raw PEM), QR payload/token/fallback code formats, HMAC domains (`pair-token-v1`, `pair-fallback-v1`), error codes/HTTP statuses, RFC 9457 problem shape, and JSON field names must be byte-compatible across Go and Rust implementations. Any mismatch breaks device authentication/rotation or rejects valid devices.
- **Database compatibility:** migrations and schema (constraints, advisory locks, hash-chain formula, timestamp precision truncation, `now()` vs `AT TIME ZONE`) must remain identical; a Rust service writing rows must satisfy the same unique indexes, check constraints, partition routing and audit chain formula (including JSON details normalization `{}` and microsecond truncation).
- **Security regression risk:** rewriting crypto/auth code can introduce subtle verification bugs; need cross-language test vectors for Ed25519 parse/fingerprint, rotate proof messages, HMAC pairing hashes, token hashing, and audit chain entries before any cutover.
- **Dual-stack operational overhead:** two toolchains, two dependency audit processes, two sets of build/CI pipelines, shared library bindings, observability formatting.
- **Partial migration traps:** a service-by-service rewrite without contract tests can create mixed behaviour (e.g. Go verifies a credential Rust issued differently). Use black-box contract tests against both implementations and keep a single writer for each table/state transition during transition.
- **No Git baseline/CI** currently makes safe incremental migration much harder; establishing version control and automated contract/security tests is a prerequisite regardless of language.

### 8.4 Existing functionality that must be preserved
- All currently tested behaviours in the 124 passing test cases, especially:
  - server-side authorization (cross-family → 404, missing permission → 403, restricted member limits, role-change dual confirmation);
  - user auth: argon2id parameters, opaque token hashing, refresh rotation + reuse detection, session revocation on logout;
  - pairing: QR 160-bit token + 8-digit fallback, HMAC pepper + domain separation, TTL 10/30 min, one-time, QR lockout, per-IP/per-user rate limit, strict rejection of `attestation` field;
  - enrollment: staging key TTL 24 h, global unique fingerprint, device always starts `PENDING`, approval-only credential issuance atomically with `TRUSTED`, reject deletes key;
  - trust state machine transitions/finality and reason requirements;
  - credentials: Ed25519 only, DER fingerprint, `ACTIVE/ROTATED/REVOKED/EXPIRED`, `[not_before, not_after]` with 60 s skew, 90-day UTC lifetime, no renewal-on-online, atomic row-locked rotation with proof freshness (5 min), lineage, revoke semantics without touching trust, no secret exposure in responses/audit;
  - audit append-only hash chain and secret containment;
  - idempotency, strict JSON/body limits, rate-limit headers/429, error code stability.
- Operational property: local dev workflow with manual PostgreSQL on port 5433 and migrations applied by the binary on startup (`FCP_RUN_MIGRATIONS`).

### 8.5 Recommended migration order (if approved)
0. **Preconditions:** developer signs off on revised language decision (superseding A1 scope as appropriate); initialize Git with a baseline commit; add CI running Go build/vet/test/race and frontend typecheck; write contract tests/test vectors and `AGENTS.md`.
1. **Define contracts as language-neutral artifacts:** OpenAPI spec for existing REST API; protobuf schemas for the future gateway; documented canonical test vectors (rotate proof message, fingerprint, HMAC, audit hash, token hash). No behaviour change.
2. **Build the new Device Gateway in Rust** (Step 5, only after approval) as a greenfield service calling or reusing existing Go services for persistence during transition, or owning only session/transport state initially. It consumes the existing `Authenticate` semantics and issues nothing new until parity tests pass.
3. **Extract a shared Rust `device-core`/`crypto` crate** for Ed25519 key parsing, fingerprint, proof message construction/verification, pairing HMAC helpers; use it in Gateway and later in the Rust agent. Verify against Go-generated test vectors in CI.
4. **Build the Phase 5+ desktop agent core in Rust** (already decision A4) around that crate, with signed updates.
5. **New Phase 3+ components (policy engine, notification, etc.) in Rust** where greenfield and safety-critical, instead of starting them in Go.
6. **Only then, if justified, migrate existing Go services one at a time**, starting with the least coupled (e.g. `ratelimit`/`audit` writer or `family` read paths), each behind the same HTTP/DB contract, with differential/contract tests and a rollback plan. Never big-bang; keep the Go implementation as oracle until a service has full parity and soak time. `cmd/api` and data ownership move last.

---

## 9. Multi-AI Agent Development

The project will no longer depend exclusively on OpenCode; other coding agents (e.g. OpenBot) may participate. There is currently **no** agent-oriented root documentation: no `AGENTS.md`, root `README.md`, `ARCHITECTURE.md`, `DEVELOPMENT.md`, `SECURITY.md`, or `CHANGELOG.md`. Existing docs are detailed but Indonesian, inside `docs/`, and some status headers are stale. An independent agent must currently read `docs/progress.md` and `docs/open-decisions.md` first to avoid undoing decisions or starting blocked work.

### Needed documentation (recommended only — do not create in this report task)
| File | Purpose / content to include |
|---|---|
| `AGENTS.md` | Entry point for every AI agent. Read-first order (`docs/progress.md` → `docs/open-decisions.md` → relevant area docs). Hard rules: PROTECT DON'T SPY commitments; never leak secrets/private keys; scope everything server-side; do not start Step 5 / Rust work without explicit developer authorization; do not run `go fmt ./...` (format only edited files); do not invent history/claims; do not skip review gates; additive forward-only migrations only; keep `.env`/secrets out of repo. Environment: Go 1.27 absolute path `C:\Users\Lenovo\devtools\go-sdk\go\bin\go.exe`, manual Postgres 5433 startup/stop procedure, test DB URL, no Git yet, no Docker in PATH, Rust installed but unused. Commands: build/vet/test/race, tsc. Known traps: timezone (`now()`, never `now() AT TIME ZONE 'UTC'`), DER fingerprint, staging keys, proof canonicalization, `device:rotate` vs `device:revoke`, frontend PATCH/POST mismatch, stale `build/` and `builde.txt`. Where docs are stale, code + tests win; record decisions in `docs/open-decisions.md`. |
| `README.md` (root) | Product identity/vision summary, current status (Phase 2 Step 4 complete awaiting review; Step 5 not started; Rust planned not started), repository map, quickstart for backend/frontend, links to docs, explicit "not implemented" list. |
| `ARCHITECTURE.md` (root) | Concise English architecture (or a root index pointing at `docs/architecture.md`), runtime flows for auth/pairing/approval/rotation, trust vs credential state separation, audit chain, data store, module boundaries, planned Gateway/protobuf/Rust. Note which docs are aspirational vs implemented. |
| `DEVELOPMENT.md` (root) | Consolidated dev setup: toolchains/paths, env vars (`FCP_*`), manual Postgres start/stop, migration behaviour, commands, test-database behavior (temp schema), stale artefacts warning, no-Docker note, formatting rules, current environment quirks. Can reference `docs/development.md` but must be discoverable at root. |
| `SECURITY.md` (root) | Security principles, implemented controls vs deferred (attestation, MFA, TLS deployment, Gateway transport), reporting process, secret-handling rules, threat-model links, known residual risks (8-digit fallback code, owner self-approval, fail-open Redis limiter, no scheduler). |
| `CHANGELOG.md` (root) | Reconstructed milestone entries: Phase 0 docs/decisions (2026-09-22), Phase 1 Family Core, Phase 2 Steps 1–4 with migrations 0003–0008 and key fixes; explicit "unreleased / awaiting review" section for Step 4; future entries after Git is initialized. No invented commit hashes. |

Additional recommendations: an OpenAPI file to end docs-vs-routes drift; a short `docs/HANDOFF`/glossary for Indonesian terms; English summaries alongside Indonesian normative docs; a decision log format that agents must update when a developer approves changes.

---

## 10. Immediate Next Steps

| Priority | Task | Reason | Dependencies |
|---|---|---|---|
| P0 | **Developer review and sign-off of the Step 4 checkpoint** (`docs/progress.md`, `docs/open-decisions.md`) | Explicit gate: Step 5 must not start before review; Phase 2 completion is defined as "AWAITING REVIEW" | Developer availability; this report |
| P0 | **Initialize Git** in the project root and create a baseline commit; keep generated `build/`, `node_modules/`, `dist/` ignored; never force-add secrets | No history/rollback/review diff exists; prior formatting incident was unrecoverable without backup; required for safe multi-agent work | Developer approval (do not commit without authorization) |
| P0 | **Write root `AGENTS.md` (plus root README/ARCHITECTURE/DEVELOPMENT/SECURITY/CHANGELOG stubs)** using §9 | Enables consistent multi-AI onboarding and prevents blocked/forbidden actions and repeated environment mistakes | Developer confirmation of current-state facts and rules |
| P1 | **Fix frontend confirmation request method** (`PATCH` → `POST` in `apps/web/src/pages/FamilyDetail.tsx:303`, align with `server.go`/`docs/api.md`) and add a smoke test for role-change confirmation from the UI | Verified client/server mismatch makes a Phase 1 core flow fail from the dashboard | Frontend dev + test decision |
| P1 | **Sync stale docs/artifacts**: update status headers in `docs/architecture.md`, `docs/security.md`, `docs/testing.md`; correct contradictory comments (`credential.go` fingerprint header, `domain/device.go` issuance/expired wording); delete or clearly mark `builde.txt`, rebuild `build/api.exe`; update `docs/e2e` claims to match reality; reset `apps/web/dist` by a real build when appropriate | Agents trusting stale docs/artefacts can regress design or deploy an old binary | Decision on cleanup/commit; rebuild is non-source change |
| P1 | **Docker verification**: align `Dockerfile.api` base image Go version with `go.mod` (1.27.0), verify compose/nginx end-to-end, reconcile Postgres 16 vs 17 dev data | Deployment path is unverified and likely fails at `go build` due to toolchain mismatch | Docker available in a dev/CI environment |
| P1 | **Add root-level security/API documentation and OpenAPI spec** for the 34 existing routes | Docs reference an OpenAPI artifact that does not exist; needed for contract tests and Rust/other-language gateway work | Route inventory (available in this report) |
| P2 | **Add missing automated tests/CI**: CI workflow running `go build`, `go vet`, `go test`, `go test -race`, frontend typecheck/build; unit tests for audit chain, family service, idempotency, config; E2E for core flows; coverage measurement | Testing is strong on security paths but has no CI and gaps in several packages; prevents regressions during Rust transition | Git baseline; CI provider choice |
| P2 | **Device/pairing UI** (device list/detail, pairing create QR + fallback, approve/reject, suspend/restore/revoke) using existing API | Backend Phase 2 features are currently API-only; product requires dashboard | Frontend work + UX/design confirmation; approved Step 4 |
| P2 | **Device events/history and transfer**: write `device_events` on trust transitions, add history endpoint (`device:history`), wire group endpoints/tests, implement transfer or mark deferred | Schema/service stubs exist but are unwired/untested; docs list these as supported Phase 2+ operations | Step 4 review; schema already exists |
| P2 | **Rust migration decision and plan** (record new decision, write RFC with contract vectors and phasing from §8); do not implement yet | New direction conflicts with approved A1 (Go backend); needs explicit authorization and planning before any Rust code | Developer decision; Git + contract docs |
| P3 | **Step 5 — Gateway Foundation** (only after P0 review): WSS+TLS transport, protobuf schemas, device auth endpoint + challenge/nonce, rotation triggers, scheduler for `MarkExpiredToday`, first agent framework | Documented next phase; large new surface | P0 developer approval; ideally contract docs/test vectors and Git baseline first |
| P3 | Later phases (3 Policy, 4 Notifications/Assistance, 5 Agent, 6 Multi-platform, 7 Security Modules, 8 AI, 9 Automation, 10 Hardening) in roadmap order | Only after prior phase exit criteria and review | Phase gates per roadmap |

**Exact next recommended task:** obtain developer sign-off on Step 4 (with this report as input), then initialize Git and add `AGENTS.md`; do not begin Step 5 or Rust implementation until explicitly authorized.

---

## 11. Final Handoff Summary

### 11.1 One-paragraph state of the project
Protection Family is a Go + PostgreSQL + React/Vite family device control platform guided by "PROTECT, DON'T SPY". Phases 0 (architecture) and 1 (Family Core) are implemented, and Phase 2 (Device Registry / Pairing) has reached the end of Step 4 (Device Identity & Credential Lifecycle): devices are registered through one-time QR/8-digit pairing codes, public Ed25519 keys are staged, only an authorized guardian approval mints a credential and marks the device `TRUSTED`, and credentials have a 90-day UTC validity window, atomic proof-of-possession rotation, revocation independent of trust state, and append-only hash-chained audit. On 2026-12-24 the repository builds, vets, and passes all 124 test cases (including race detector) plus the frontend TypeScript check. The checkpoint awaits developer review before Step 5 (Gateway Foundation) may start. There is no Gateway, no device agent, no protobuf, and no Rust code yet; the directory is not under Git; and several housekeeping issues (frontend PATCH/POST bug, stale artifacts, Dockerfile Go version) are open. The new Rust-primary direction is planned only and not authorized.

### 11.2 Final checklist required by the task
1. **Report file location:** `C:\Users\Lenovo\Documents\protection famly\PROTECTION_FAMILY_HANDOFF.md` (repository root).
2. **Current project development stage:** Phase 2 — Device Foundation, **Step 4 (Device Identity & Credential Lifecycle) COMPLETE / AWAITING DEVELOPER REVIEW**; Step 5 not started and gated.
3. **Last completed milestone:** Phase 2 Step 4 checkpoint on 2026-09-27 (credential lifecycle with `not_before` validity window, timezone-safe expiry, staging-key purge, rotation concurrency fix; docs finalized `docs/progress.md` 13:45).
4. **Exact next recommended task:** Developer review/sign-off of the Step 4 checkpoint; then initialize Git and add root `AGENTS.md`; then (if approved) Step 5 — Gateway Foundation. No Rust implementation yet.
5. **Important unresolved issues:** no Git history; no Gateway/agent/transport (so device `Authenticate` is unreachable in production); attestation absent (documented); 8-digit fallback code only per-IP rate limited; no scheduler for `MarkExpiredToday`; Redis limiter single-node/fail-open; no MFA; no device UI; confirmed frontend confirmation `PATCH` vs API `POST` mismatch; stale `build/api.exe`, `builde.txt`, `apps/web/dist`, and stale doc status/comments; `Dockerfile.api` Go 1.24 vs `go.mod` 1.27 unverified; no CI/OpenAPI; group/event tables unwired.
6. **Rust migration status:** **Remains PLANNED ONLY — has NOT started and is not authorized by existing project documents/code.** Zero Rust source files, Cargo files, or protobuf files exist; approved decision A1 currently selects Go for the backend, while A4 selects Rust only for the Phase 5+ desktop agent core. Any move to Rust as primary language requires a new, explicit, recorded decision and a contract-preserving incremental plan (recommended first Rust component: the future Device Gateway, followed by the shared agent core/crypto crate; existing Go services migrate last, module by module).

---

## Appendix A — Quick Reference

**Environment variables (from `internal/config/config.go`):** `FCP_ENV` (default `dev`), `FCP_HTTP_ADDR` (`:8080`), `FCP_DATABASE_URL` (required), `FCP_REDIS_URL` (optional; enables Redis limiter), `FCP_SEARCH_PATH` (`public`), `FCP_ACCESS_TOKEN_TTL` (15m), `FCP_REFRESH_TOKEN_TTL` (720h), `FCP_CONFIRMATION_TTL` (15m), `FCP_INVITATION_TTL` (168h), `FCP_RATE_LIMIT_ENABLED` (true), `FCP_MAX_BODY_BYTES` (1 MiB), `FCP_AUTH_RATE_LIMIT` (10 / 1m), `FCP_GENERAL_RATE_LIMIT` (600 / 1m), `FCP_PAIRING_TTL` (10m, clamped to ≤30m), `FCP_PAIRING_MAX_USES` (forced 1), `FCP_PAIRING_PEPPER` (required non-dev/test; ≥16 bytes), `FCP_PAIRING_MAX_ATTEMPTS` (5), `FCP_PAIRING_REDEEM_RATE_LIMIT` (5 / 1m), `FCP_PAIRING_CREATE_RATE_LIMIT` (10 / 1m), `FCP_RUN_MIGRATIONS` (true unless `0`/`false`).

**HTTP routes (34, from `internal/httpapi/server.go`):**
Public/rate-limited: `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `POST /api/v1/bootstrap/enroll`, `GET /healthz`.
Authenticated: `POST /api/v1/auth/logout`, `GET /api/v1/me`, `GET /api/v1/families`, `POST /api/v1/families`, `GET /api/v1/family/{family_id}`, `GET /api/v1/family/{family_id}/members`, `PATCH /api/v1/family/{family_id}/members/{member_id}`, `POST /api/v1/family/{family_id}/invitations`, `GET /api/v1/family/{family_id}/invitations`, `POST /api/v1/invitations/accept`, `POST /api/v1/family/{family_id}/confirmations/{confirmation_id}`, `GET /api/v1/family/{family_id}/confirmations`, `GET /api/v1/family/{family_id}/roles`, `GET /api/v1/family/{family_id}/settings`, `PATCH /api/v1/family/{family_id}/settings`, `GET /api/v1/family/{family_id}/audit`, `GET /api/v1/family/{family_id}/devices`, `POST /api/v1/family/{family_id}/devices`, `GET /api/v1/family/{family_id}/devices/{device_id}`, `PATCH /api/v1/family/{family_id}/devices/{device_id}`, `POST /api/v1/family/{family_id}/devices/{device_id}/approve`, `POST .../reject`, `POST .../suspend`, `POST .../unsuspend`, `POST .../revoke`, `POST /api/v1/family/{family_id}/devices/{device_id}/credentials/rotate`, `POST .../credentials/revoke`, `POST /api/v1/family/{family_id}/pairing-sessions`, `GET /api/v1/family/{family_id}/pairing-sessions`, `POST /api/v1/family/{family_id}/pairing-sessions/{pairing_id}/revoke`.

**Key files to read first (next assistant):**
1. `docs/progress.md` — authoritative checkpoint and STOP condition.
2. `docs/open-decisions.md` — binding decisions A–F.
3. `internal/device/credential.go`, `rotateRevoke.go`, `pairing.go`, `paircode.go`, `service.go` — core Phase 2 logic.
4. `internal/httpapi/server.go` — full route surface.
5. `database/migrations/0003`–`0008` + `docs/database.md`, `docs/security.md`, `docs/device-lifecycle.md`, `docs/pairing.md`.
6. `internal/httpapi/credential_test.go` and `pairing_test.go` — executable specification of security requirements.

**Indonesian glossary (for docs reading):** "Keputusan" = decision; "disetujui developer" = approved by developer; "kebocoran" = leak; "kredensial" = credential; "pemakaian ulang" = reuse; "kedaluwarsa" = expired; "sesi" = session; "perangkat" = device; "kepercayaan" = trust; "alasan" = reason; "berkas" = file; "wajib" = mandatory; "ditunda" = deferred; "belum" = not yet; "lulus" = passed.

---

*End of report. No application source code, configuration, migration, or Git state was changed during this investigation; only this handoff document was created.*
