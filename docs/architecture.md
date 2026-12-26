# Architecture

Status: **Phase 0 drafter v0.1**. Referensi: `vision.md`, `domain-model.md`, `threat-model.md`.

## 1. Tujuan desain

1. **Privacy-first** — Collect less. Explain more. Control safely.
2. **Security-by-design** — keamanan dibangun sejak awal, bukan setelah selesai.
3. **Scalable ke puluhan device** — bukan desain untuk 2–3 perangkat.
4. **Offline-first safety** — cloud bukan single point of failure untuk fungsi lokal penting.
5. **Cross-platform** — shared core/protocol, implementasi agent per-OS.
6. **Modular** — security/AI/policy adalah modul, bukan pemutus arsitektur.
7. **Maintainable & testable** — clean architecture, strong typing, separation of concerns.

## 2. Batas sistem

```text
                  FAMILY CONTROL PLATFORM
                            |
           -------------------------------------
           |                                   |
     FAMILY CLOUD (server)             FAMILY CLIENTS
           |                                   |
   Family Core, Policy Engine,         Web Dashboard (guardian),
   Device Gateway, Notification,       Agent (Android/Windows/macOS/Linux),
   Audit                              iOS Client
           |
   Trusted third parties (optional):
   Threat intel feeds, push provider (FCM/APNs), email
```

Cloud bersifat **control plane**: otoritas untuk family, device, policy, audit. Agent bersifat **client**: mengeksekusi policy, mengirim telemetry, dan menerima instruksi. `Permissions`, `device-lifecycle`, dan `pairing` dijelaskan di dokumen masing-masing.

## 3. Komponen (logical services)

| Service | Tanggung jawab | Phase |
|---|---|---|
| **api** (Family Core API) | Authn/authz user, Family Space, members, roles, invitations, CRUD device/groups, web-facing REST | 1–2 |
| **device-gateway** | Koneksi persisten agent (WSS/MTLS), bootstrap, relay instruksi & telemetry | 2–3 |
| **policy-engine** | Definisi policy, kondisi, target, jadwal, evaluasi & versi policy | 3 |
| **notification** | Alert family, notifikasi device, push provider abstraction | 4 |
| **assistance** | Help request, sesi bantuan guardian, approval flow | 4 |
| **audit** | Immutable audit log, query & ekspor | 1 (foundation), 4 (penuh) |
| **web** | Dashboard guardian/member (Simple + Advanced mode) | 1–2 |

Service di atas adalah batas logika. Pada deployment kecil dapat digabung menjadi satu binary (`api` + `device-gateway` + core) dan dipisah saat skala membutuhkan. Keputusan ini dicatat di `deployment.md`.

## 4. Plane komunikasi

Dua plane + satu plane bootstrap:

1. **Web/Admin API** — HTTPS REST, token user (web dashboard, aplikasi mobile non-agent).
2. **Device Gateway** — WSS dilewatkan TLS, otentikasi device certificate, format pesan Protocol Buffers. Arah koneksi: **device-initiated outbound** (perangkat di balik NAT tidak perlu port terbuka).
3. **Bootstrap** — HTTPS endpoint minimal khusus enrollment (pairing) device.

Alasan device tidak pakai REST murni: instruksi kontrol bersifat dua-arah, frekuensi tinggi, dan wajib reliable (acknowledgement); WSS + protobuf memberi framing, kompresi, dan bidirectional streaming. Detail lengkap di `api.md`.

## 5. Keputusan teknologi (rekomendasi + alternatif)

Kriteria: platform support, security, maintainability, performance, ecosystem, long-term viability — bukan popularitas.

| Area | Rekomendasi | Alternatif & alasan tidak dipilih |
|---|---|---|
| Backend services (api, gateway, policy, notification, audit) | **Go** | *TypeScript/NestJS* — ekosistem kuat & berbagi tipe dengan frontend, tetapi runtime type-safety lebih lemah (perlu zod runtime), runtime lebih berat, dan agent tidak akan berbagi tipe TS setelah protocol dibakukan lewat protobuf. *Rust* — safety terbaik tetapi produktivitas awal lebih lambat untuk service CRUD. *Python* — runtime perf & deployment kurang cocok untuk gateway real-time tinggi |
| Web dashboard | **React + TypeScript + Vite** (SPA) | Next.js tidak wajib karena dashboard perlu SPA + API sendiri; bisa ditambahkan bila butuh SSR/SEO |
| Protocol antar agent & server | **Protocol Buffers (proto3)** | JSON via WSS — lebih lambat, tanpa schema ketat antar-bahasa. gRPC untuk dua-arah streaming dipertimbangkan di `open-decisions.md` |
| Database | **PostgreSQL** | Relasional sesuai domain (family/device/policy), JSONB untuk flexibilitas policy & telemetry. MongoDB: relasi policy-target/audit lebih alami di relasional |
| Cache/state ephemeral | **Redis** | Pairing session, rate limit, presence |
| Auth model | **Built-in OIDC-compatible (Phase 1), swappable ke provider OIDC eksternal** | Keycloak sejak awal — berat untuk fondasi awal; dipisahkan lewat port + interchange untuk tidak menutup opsi |
| Deployment awal | Docker Compose (dev/staging), single-node prod -> kubernetes bila perlu | Mikroservice penuh sejak awal: kompleksitas tanpa kebutuhan |
| Bahasa agent desktop (Windows/macOS/Linux) | **Rust** (shared core) | .NET/C# hanya kuat di Windows, Swift hanya macOS; Rust satu kode inti desktop + FFI ke UI |
| Bahasa agent mobile | **Android: Kotlin; iOS: Swift** | Alami per platform; protobuf dibangkitkan per bahasa |

Trade-offs utama (Development Rule 12):

- **Go vs TypeScript untuk backend**: pilihan ini berdampak jangka panjang pada kecepatan pengembangan web-frontend-integrated teams. Kami pilih Go karena layanan backend di sini bersifat *infrastructure-heavy* (gateway, fleet, audit) dan strength-nya tepat; type sharing dengan web dilakukan lewat OpenAPI + generated API client, sehingga keuntungan TS sebagai satu bahasa berkurang.
- **Protobuf vs gRPC**: protobuf dipilih untuk serialisasi; transport antar agent tetap WebSocket untuk kontrol penuh over proxy/NAT dan kesederhanaan. gRPC dapat menjadi alternatif pada masa depan.

Semua pilihan di atas bersifat **rekomendasi** dan tercantum di `open-decisions.md` untuk persetujuan.

## 6. Struktur repository (target)

Keputusan D2: **modular monolith / single binary** dahulu. Phase 1 memakai one Go module dengan batas internal module yang jelas (`cmd` + `internal`); mekanisme split ke `services/` saat kebutuhan nyata muncul.

```text
family-control/
├── cmd/
│   └── api/main.go            # entrypoint server (modular monolith)
├── internal/
│   ├── httpapi/               # router, middleware, handlers
│   ├── authn/                 # password, token, session, refresh
│   ├── authz/                 # RBAC resolver + permission catalog
│   ├── family/                # family/member/invitation/settings service
│   ├── audit/                 # append-only writer + verifier (hash chain)
│   ├── domain/                # model + domain errors
│   ├── ratelimit/ idempotency/ db/ config/
├── apps/
│   └── web/                   # Dashboard React (i18n id-ID + en, C4)
├── agents/
│   └── (windows, ... Phase 5+)
├── packages/                  # proto/OpenAPI contracts (Phase lanjut)
├── database/migrations/       # SQL forward-only versioned
├── infrastructure/            # compose, CI
├── tests/
└── docs/
```

Struktur ini adalah **starting point**; ia akan diubah bila terbukti lebih baik. Seluruh layanan pada Phase 1 adalah satu Go module dengan batas paket tegas (separation of concerns).

**Provider-agnostic (C1):** DB/API tidak mengunci satu cloud provider atau region. Semua komponen infra yang dipakai (Postgres, Redis) bersifat generik dan dapat di-host di mana saja; tidak ada fitur SaaS khusus provider dalam kode.

## 7. Alur utama (data flow ringkas)

### Onboard anggota + device
Web (guardian) -> api (invite member) -> web. Web (guardian) -> api (buat pairing session) -> QR -> agent (enroll via bootstrap) -> device-gateway (verifikasi + issue device cert) -> agent terhubung. Detail: `pairing.md`, `device-lifecycle.md`.

### Akses dashboard
Browser -> api (login, token) -> API membaca data berbasis permission family/scope -> web merender Simple/Advanced mode. Semua authorisasi diverifikasi server-side.

### Bantuan (assistance)
Agent (member minta bantuan) -> device-gateway -> notification (guardian) -> guardian buka sesi terbatas -> relai view/guided actions via gateway -> audit setiap tindakan. Detail: `roadmap.md` Phase 4.

### Terapkan policy
Guardian buat/ubah policy -> policy-engine (validasi & versioning) -> device-gateway (kirim instruksi ke device target) -> agent terapkan dan **ack** -> status dikembalikan -> audit. Offline: agent menyimpan policy lokal dengan expiry/version, sinkron saat koneksi kembali.

## 8. Ambiguities & asumsi (yang harus diklarifikasi)

| No | Ambiguity | Asumsi tetap hingga diklarifikasi |
|---|---|---|
| 1 | Definisi level bantuan ("view/help", "guided assistance", "approved action", "privileged action") | Didefinisikan rigor di Phase 4 dengan capability matrix per OS; Level tinggi butuh approval guardian + audit |
| 2 | Tindakan policy yang *benar-benar* enforceable per OS | Tidak ada klaim; capability matrix per OS menjadi kontrak (bagian dari roadmap) |
| 3 | Apakah member dewasa dapat melihat data device anak | Default: Adult Member melihat device miliknya; akses ke device restricted member hanya dengan permission eksplisit (lihat `permissions.md`) |
| 4 | Retensi & penghapusan data audit | Default: audit retention 1 tahun rolling, delete wajib tersedia (lihat `privacy.md`) |
| 5 | Satu user di banyak family | Didukung dari desain awal; role & scope per family |
| 6 | Transfer device antar family | Didukung via mekanisme transfer dengan validasi kedua sisi |
| 7 | Batas jumlah device per family | Tidak dikunci keras; disarankan soft limit (contoh 50) dengan metadata family tier |
| 8 | Kepatuhan hukum untuk data anak (UU PDP, COPPA, GDPR-K) | Butuh legal review; desain menyediakan age band + consent/guardian linkage sejak awal |
| 9 | Lokasi hosting & data residency | Open decision (`open-decisions.md`) |
| 10 | Bahasa UI utama | Default: id-ID + en fallback |

## 9. OS limitations (ringkasan — detail & impact scoring di `roadmap.md`)

| Platform | Capabilitas kunci | Batasan penting |
|---|---|---|
| Android | Usage Stats, Accessibility (dibatasi Play Store), Device Owner/DPC, AppOps | SDK Admin legacy deprecated; penggunaan UsageStats/Accessibility wajib deklarasi & review manusia di Play; OEM skins berbeda; perangkat "secondary user" perlu hardware hashing; scoped storage |
| iOS/iPadOS | Screen Time ManagedSettings (enterprise/MDM), JK notification, on-device classification | Tanpa MDM hampir tidak bisa kontrol/blocking pihak ketiga; app background sangat dibatasi; pen-scan umum tidak tersedia |
| Windows | Akses penuh dengan admin, WMI/ETW, Defender APIs, Group Policy | Machine yang dikelola domain korporat potensi konflik; UAC; signature driver |
| macOS | EndpointSecurity (ESF), TCC prompts (Screen Recording, Accessibility, App Management), MDM | ESF butuh entitlement Apple khusus bisnis; TCC butuh persetujuan user per fitur; distribusi via Developer ID + notarization |
| Linux | API terbuka, kebebasan penuh, mudah enforce | Fragmentasi distro/init/display server (X11 vs Wayland memengaruhi screen assist); distribusi multi-format |

Konsekuensi desain: **tidak ada fitur yang dijanjikan lintas platform**; setiap kemampuan agent diverifikasi dan didaftarkan dalam capability matrix sebelum dipasarkan.

## 10. Non-functional requirements

- **Availability**: control plane high-availability sesuai deployment; agent tetap berfungsi offline untuk policy yang sudah dikirim (`offline-first safety`).
- **Latency**: instruksi device < 1 detik pada jaringan normal via gateway (target).
- **Auditability**: seluruh tindakan sensitif masuk audit; audit tamper-evident (`security.md`).
- **Observability**: structured logs, metrics, traces; no-PII by default di log.
- **Compliance-ready**: consent, deletion, age band, data classification sejak desain.