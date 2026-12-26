# Deployment Strategy

Status: **Phase 0 drafter v0.1**. Referensi: `security.md` (#11, #12), `roadmap.md`.

## 1. Environments

| Env | Tujuan | Isi |
|---|---|---|
| `local` | Dev offline | docker compose (api, db, redis, web) |
| `dev` | Integrasi harian, CI test | AWS/GCP/self-host compose atau single node |
| `staging` | Pre-prod, test E2E, load | clone prod, data dummy, secrets terpisah |
| `prod` | Rilis | high-availability minimal |

Setiap env punya **secret terpisah**; tidak pernah sharing key prod ke env lain (RULE 5).

## 2. Topologi

Tahap awal (bayangkan: 1 node / small VM + DB managed):

```text
[Internet]
    │
Caddy/nginx (TLS termination)
    │
api ── device-gateway( WSS )
    │
Postgres ── Redis
```

- Service dapat dijalankan sebagai **satu binary** (module merge) di awal, pemisahan dilakukan saat skala/team membutuhkan (lihat `architecture.md` §3).
- Deployment container: image dari build CI yang sama di semua env (reproducible); container non-root.

## 3. CI/CD

- Pipeline utama (contoh GitHub Actions):
  1. lint + typecheck + unit test
  2. security scan (semgrep/gitleaks) + dependency audit (govulncheck/OSV, npm audit)
  3. build image + push registry (scan)
  4. integrasi test (testcontainers) + E2E terhadap staging
  5. tagged release → deploy staging → smoke → promo prod (blue/green atau rolling)
- Gate di PR (DevSecOps): wajib lint/test/sans-secret; review threat untuk perubahan berisiko (checklist kecil otomatis + human).
- **Migrations**: dijalankan sebagai step deploy sebelum rollout app (with backup hook).

## 4. Agent distribution & update

- Build agent per platform di CI dengan **signing** sesuai platform (Windows Authenticode, macOS notarization+dmg, Android signing via keystore di secret, Linux per distro).
- Update server: `services` menyimpan manifest versi + hash + signature; agent memverifikasi sebelum apply; **staged rollout** (persentase) dengan kill-switch; **rollback** ke versi stabil; emergency patch path.
- Uji kompatibilitas: `min_agent_version` vs server (handshake protocol).

## 5. Secrets

- Sekarang: env vars + secret manager cloud/Vault saat multi-node; `.env*` di-gitignore.
- Signing keys: layanan terpisah / KMS bila memungkinkan; rotation terjadwal (`security.md`).

## 6. Observability

- Log: structured JSON ke stdout, agent-side forwarded — **tanpa PII/secret** (`privacy.md`).
- Metrics: OpenTelemetry (HTTP latencies, gateway connections, queue depth, audit write latency).
- Tracing: request_id correlation; distributed trace saat service dipisah.
- Alerting: error rate, rate-limit abuse, device offline floods, audit anomaly (mis. banyak 403) → incident dashboard.
- Dashboards: Simple (eksekutif) vs Advanced (debug) — konsisten dengan produk.

## 7. Backup & recovery

- DB: harian + PITR; restore test bulanan; encrypted at rest.
- State agent-side: konfigurasi lokal versioned; recovery dari policy terakhir.
- Incident runbook (fase hardening): contain (revoke device / suspend scope / revoke tokens), investigate (audit), recover (rollback release / restore DB).

## 8. Scaling path (catatan, bukan implementasi sekarang)

- Gateway horizontal bila jumlah device besar (sticky by device hash).
- Read-heavy (audit/events) → replica atau time-series terpisah (ClickHouse) bila diperlukan.
- Rate-limiter & presence memakai Redis cluster.
- Data residency: hosting region = keputusan legal (open decision); discretion untuk compliance.