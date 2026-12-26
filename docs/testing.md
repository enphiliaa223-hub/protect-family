# Testing Strategy

Status: **Phase 1 implemented** (backend: unit + integrasi + security; web: build/typecheck). Setiap phase WAJIB menyertakan test (RULE 8). Referensi: `threat-model.md`, `security.md`.

## 0a. Perintah saat ini (Phase 1)

```bash
# backend — unit + integrasi + security (butuh Postgres lokal; URL test di env FCP_TEST_DATABASE_URL)
go test ./... -count=1
# static & vet
go vet ./...
# frontend — typecheck + production build
cd apps/web && npm run build
# smoke manual (API berjalan di :8081 saat pembangunan, mode dev)
```

Test integrasi `internal/httpapi/api_test.go` membuat schema sementara unik (`fcp_t*`) per run dan menerapkan migrasi — aman dijalankan berulang tanpa memakai schema `public` dev.

## 1. Piramida test

```text
            E2E  (sedikit, high-value)
        Integrasi    (API + DB + cross-service)
      Unit  (banyak, cepat, murni)
   Static & lint  (gates)
```

## 2. Jenis & tooling (default)

| Jenis | Ruang lingkup | Tooling awal |
|---|---|---|
| Unit | logic murni (policy eval, permission matrix, token, hash chain, pairing) | Go: `go test`; TS: `vitest`; dart/kotlin native lanjut |
| Integrasi | endpoint × DB-nya (testcontainers/Postgres), Redis mock | Go `httptest` + testcontainers |
| Contract | API OpenAPI; protobuf schema consistency | OpenAPI diff di CI; `buf` (protobuf) |
| Security | authn/authz/privilege escalation/injection/rate-limit (daftar di bawah) | test khusus + semgrep + dependency audit |
| E2E | flow utama web + agent (Playwright); gateway frame flow | Playwright |
| Platform | behavior agent per OS | per-platform runner + device farm (lokal/emulator) |

## 3. Seri security test yang wajib ada sejak Phase 1

1. **Unauthorized access**: 401 tanpa token; 403 tanpa permission pada map matriks `permissions.md`.
2. **Privilege escalation**: member mintah `device:revoke` → denied; user klaim peran lain di body → denied; lintas family → denied (404, bukan 403, untuk menghindari enumeration).
3. **Invalid/expired/replayed token**: ditolak; refresh token reuse → seluruh sesi pengguna di-revoke.
4. **Injection**: input SQL/JSON/jadi path traversal → di-sanitasi.
5. **Rate limiting**: endpoint auth/pairing di-limit; 429.
6. **Pairing (dari `pairing.md` §5)**: one-time, expired, revoked, wrong family.
7. **Audit tamper**: MODIFIKASI AuditLog tidak mungkin lewat API; append-only enforced.

## 4. Coverage & gates

- Unit coverage target: core domain ≥ 80%; service handler ≥ 70% (diprioritaskan logic kritis 100% path: auth guard, policy eval, pairing).
- CI gate: `lint + format + test + security scan + audit fail=block`. Coverage menurun = build gagal (threshold).
- `govulncheck`/`npm audit` non-fail pada denda dengan excuse, fail pada high.
- PR blueprint: wajib menyebut test yang ditambahkan; review bot mengecek apakah perubahan memperkenalkan test baru (RULE 8 enforcement by review).

## 5. E2E flow wajib (roadmap milestone)

- Register family → add member (invite/accept) → pair device (QR) → device TRUSTED → dashboard Simple mode.
- Guarding flow: create policy → apply → device ack → status reflected; offline device → reconnect → sync → audit.
- Assistance: member request → guardian accept → guided action → audit trail → close.
- Bulk (Phase 9): multi-select → apply with confirmation.
- Negative: member coba akses device di luar scope.

## 6. Testing praktis agent

- Platform runner: unit logic agent (rust/kotlin/swift) tanpa GUI; integration agent↔gateway dengan test gateway lokal.
- Hardware/emulator smoke: install, signing, update path, rollback.
- **Jangan mengklaim fitur terverifikasi sebelum test platform ada** (RULE 4): capability claim harus punya test mapping.

## 7. Fuzzing & property

- Parser protobuf/JSON & policy evaluator di-fuzz (mis. Go fuzz) setelah Phase 3.
- Invariant: state machine device (semua transisi legal), privacy contract (field yang dikirim hanya allowlist).

## 8. Jadwal review

- Security regression running per PR; full suite nightly; E2E on staging before release.
- Adversarial review (mini-red team) di Phase 7/10.