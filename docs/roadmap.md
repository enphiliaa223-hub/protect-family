# Roadmap

Status: **Phase 0 drafter v0.1**. Mengikuti fase pada master prompt. Prinsip: jangan melompati fase; setiap fase berakhir commit-ready (RULE 10).

## 1. Fase & scope

| Fase | Scope | Exit criteria |
|---|---|---|
| **0 — Architecture** (ini) | arsitektur, domain, threat, permission, device lifecycle, pairing, db, api, deploy, testing | dokumentasi setuju (open decisions di-approve) |
| **1 — Family Core** | foundation, auth+sesi, Family Space, users, roles, permissions (RBAC engine + enforcement), database, secure API v1, audit foundation (append-only + hash check API), web login/dashboard dasar | user bisa buat family, undang member, hash-login; seri security test hijau |
| **2 — Device Registry** | device CRUD, identity + credential, pairing (QR/code), trust state, suspend/revoke/restore, device groups, device dashboard (Simple), gateway (hello/presence) | satu family daftar banyak device; pairing test magnetis |
| **3 — Policy Engine** | policy/version/target/condition/eval, scheduling, offline-first policy cache + sync & ack, dry-run | evaluasi test e2e; agent (uji) terapkan policy w/ version & rollback |
| **4 — Notification + Assistance** | alert system (INFO..CRITICAL, humane copy), notifikasi per-device/family, help request, guardian session, approval flow, audit trail lengkap | alur bantuan e2e + audit |
| **5 — First Agent** | evaluasi platform pertama (bawah) → bangun agent penuh pertama | agent rilis + update pipeline + platform tests |
| **6 — Multi-platform** | agent lain sesuai feasibility urutan | tiap platform rilis dgn capability matrix jujur |
| **7 — Security Modules** | Link Safety, File Safety, Device Health, Account Safety, Privacy Check — modular | tiap modul TEST + privacy contract dipenuhi |
| **8 — AI Assistant** | explanation/diagnostics/policy draft/guided troubleshooting (tidak mengarang, audited) | AI hanya baca data nyata; action safety flow |
| **9 — Automation** | groups lanjut, scheduled rules, event automation, bulk actions (dengan confirmation), policy templates | bulk action confirmation & audit |
| **10 — Hardening** | pentest prep, security review, dependency audit, permission review, abuse cases, recovery, observability, perf | laporan + runbook; revisit threat model |

## 2. Keputusan: platform pertama (Phase 5)

Evaluasi berbasis kriteria master prompt (API, permissions, complexity, security, maintainability, testing, distribution). Scoring 1–5 (5 terbaik).

| Platform | API/kemampuan | Distribusi & friction | Kompleksitas dev | Keamanan/test | Skor |
|---|---|---|---|---|---|
| **Windows** | 5 (full access, WMI/ETW/Defender, admin) | 5 (self-sign/testing internal, tanpa gatekeeper; store opsional) | 3 (mereka SDK + GUI) | 4 | **17** |
| Android | 4 (bagus; UsageStats/Accessibility dibatasi Play policy + review manusia; variasi OEM) | 2 (Play policy ketat utk kontrol device; internal hanya sideload) | 3 | 3 | 12 |
| macOS | 3 (bagus via ESF/TCC/MDM tapi butuh entitlement Apple + persetujuan user) | 2 (Developer ID + notarization; gatekeeper) | 4 | 3 | 12 |
| iOS/iPadOS | 2 (tanpa MDM hampir tidak bisa control; ScreenTime enterprise) | 2 (App Store policy) | 3 | 3 | 10 |
| Linux | 5 (API terbuka penuh) | 2 (distro fragmentasi, multi-format packaging) | 3 | 4 | 14 |

Ranking: **Windows (17) > Linux (14) > Android = macOS (12) > iOS (10)**.

**Rekomendasi: platform pertama = Windows.**
Alasan: (1) tanpa gatekeeper/store review sehingga siklus belajar agent↔protocol↔gateway paling cepat; (2) akses penuh untuk menguji policy enforcement (device block, screen/policy) tanpa persetujuan OS; (3) device family Windows (laptop anak/ibu) adalah kasus nyata; (4) imposs ppm dengan Rust core sehingga aset dialihkan ke macOS/Linux pada Phase 6.

**Catatan strategis**: Android tetap prioritas bisnis (mayoritas device keluarga & kasus "bantuan HP"), tetapi didepankan ke Phase 6 karena compliance Play Store yang lebih berat dan API sensitif yang membutuhkan proses review eksternal. Keputusan ini open decision — developer dapat memilih Android-first bila prioritas berubah.

**Urutan usulan Phase 6**: Android → Linux (+ macOS) → iOS/iPadOS (setelah verifikasi real capability, RULE 4).

## 3. Awang-awang teknis penting per fase

- Fase 1: jangan bangun security module/agent; tapi bangun **auth guard reusable** + team pola `authorize()` sekali untuk dipakai seluruh API.
- Fase 2: gateway awal cukup hello/presence/event; instruction masih ringan.
- Fase 3: policy **selalu versioned + dry-run**; evaluasi tidak eksekusi arbitrary code.
- Fase 4: alert copy mengikuti aturan human (tidak menakutkan), severity INFO..CRITICAL; "2 hal perlu diperhatikan [Review]" pattern di Simple mode.
- Fase 5: logika agent di shared Rust core (`agents/core`) + binding UI; update signed.
- Fase 8: AI hanya membaca data yang memang ada; tidak mengarang ("Saya sudah periksa..." tanpa pemeriksaan). Tindakan sensitif melalui flow permission+confirm+audit (`vision.md` §20).
- Fase 9: bulk action sensitif memerlukan confirmation + permission (`§12` master prompt) — bukan eksekusi tanpa tanya.

## 4. Non-goals / yang TIDAK dilakukan

- Tidak membaca chat/foto/mic/cam diam-diam; tidak keylog; tidak track lokasi tanpa consent (`privacy.md`).
- Tidak menjanjikan deteksi 100%; `UNKNOWN` = status valid (Link Safety).
- Tidak mengupload file pribadi ke cloud tanpa disclosure; tidak menjalankan update asal-download tanpa signature.
- Tidak menyimpan secret/plaintext; tidak hardcode.
- Tidak mengklaim fitur pada platform sebelum diverifikasi (RULE 4) — capability matrix adalah kontrak, bukan marketing.
- Tidak membangun Android/iOS agent sebelum API diperiksa.
- Tidak membuat sistem "selesai-cuma-di-frontend"; authorisasi selalu server-side.
- Tidak menambahkan tabel/endpoint "ajaib" di luar domain (`database.md`).
- Tidak otomatis lanjut ke Phase berikutnya tanpa instruksi (`§39`).

## 5. Long-term vision mapping

Automation (Phase 9), AI assistance (Phase 8), fleet management (Phase 2–6), account security & smart home & emergency workflows — hanya dieksekusi bila phasenya tiba; tidak sekarang.

## 6. Dependensi & lilestones check

- Phase 5 dimulai setelah Phase 4 stabil (gateway + instruction + audit matang) → agent pertama menggunakan protokol nyata, bukan protokol "nanti".
- Setiap release punya: migrasi versi, changelog, dokumentasi ter-update, test hijau (RULE 10, 11).