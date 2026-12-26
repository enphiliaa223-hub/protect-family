# Open Decisions

Status: **Phase 0 drafter v0.1**. Keputusan di bawah **membutuhkan persetujuan developer** sebelum implementasi Phase 1. Setiap keputusan diberi rekomendasi + dampak, agar keputusan tidak dibuat sembrono (RULE 12).

## A. Teknologi

| # | Keputusan | Opsi | Rekomendasi | Dampak jika berbeda |
|---|---|---|---|---|
| A1 | Bahasa backend | Go / TypeScript(NestJS) / Rust / Python | **Go** | TS: integrasi web lebih mudah tapi runtime&deploy lebih berat; Rust: safety terbaik, produktivitas awal lebih lambat |
| A2 | Web dashboard | React+Vite / Next.js / Vue | **React+Vite (SPA)** | Next.js bila butuh SSR/SEO (dashboard tidak butuh) |
| A3 | Protocol antar agent-server | Protobuf+WSS / gRPC / JSON-WSS | **Protobuf + WSS** | gRPC bila dua-arah streaming sangat dominan; JSON bila timbutuh debuggability tanpa schema (tidak direkomendasikan) |
| A4 | Bahasa agent desktop | Rust / C# / Swift | **Rust** (shared core) | C# hanya cocok Windows; Swift hanya Apple |
| A5 | Auth | Built-in OIDC-compatible p/ interchange / Keycloak / core self-made | **Built-in minimal, interchange untuk OIDC** | Keycloak sejak awal: lebih berat, bonding kuat, tapi standar; self-made: kontrol penuh, risiko bila pengetatan security tidak telaten |

## B. Produk & domain

| # | Keputusan | Opsi | Rekomendasi | Catatan |
|---|---|---|---|---|
| B1 | Platform pertama agent | Windows(17) / Android(12) / Linux(14) / macOS(12) / iOS(10) | **Windows** (lihat `roadmap.md`) | Android strategic tapi Play compliance berat; bila prioritas berubah, re-scoring dipakai |
| B2 | Form factor pairing token | 8 digit + QR / 16+ char QR | **QR utama + kode 8 digit fallback** | Entropi 26 bit cukup dengan TTL 10 mnt + rate limit |
| B3 | Guardian scope default | Family-wide / grup-based | **Family-wide dahulu, schema `grant_scope` disiapkan** | Grup-based dibutuhkan saat family besar (soft cap 50+ device) |
| B4 | Dual-confirmation utk perubahan sensitive (role→GUARDIAN, revoke mass, transfer) | Ya / Tidak | **Ya (wajib audit + confirm)** | Mencegah accidental/abuse |
| B5 | Directional offline pairing | Pairing butuh koneksi / offline-capable | **Pairing butuh koneksi (Phase 2)** | Offline-capable menambah jalur pertukaran kunci yang lebih kompleks |
| B6 | Audit retention | 1 tahun / 90 hari / tak hingga | **Kategorisasi: lihat `privacy.md` §4** — tiap kategori audit punya lifecycle berbeda | Detail skema kategorisasi audit di `database.md` & `domain-model.md` |

## C. Legal & operasional

| # | Keputusan | Opsi | Rekomendasi | Catatan |
|---|---|---|---|---|
| C1 | Hosting region / data residency | Lokal ID / cloud global / on-prem | **Open & perlu legal; default: managed DB regional** | UU PDP berpengaruh; tidak dikunci diarch |
| C2 | Kepatuhan anak (age band + consent) | implement built-in sejak Phase 1 / defer | **Built-in schema age band, proses legal segera** | COPPA/GDPR-K bila target intl |
| C3 | Captcha endpoint publik (auth/enroll) | Ya / Tidak(w/ rate limit saja) | **Rate limit dahulu, captcha bila abuse** | |
| C4 | Bahasa UI default | id-ID saja / id-ID+en | **id-ID + en fallback** | |
| C5 | Nama produk final | (diusulkan di luar) | Open | |

## D. Skala & arah

| # | Keputusan | Opsi | Rekomendasi | Catatan |
|---|---|---|---|---|
| D1 | Soft cap device per family | 25 / 50 / 100+ | **50 metadata; evaluasi saat nyata** | Arsitektur sudah scalable; cap hanya UX/ops |
| D2 | Service monolith-multimodule vs distributed sejak awal | Satu binary dgn modul / pisah segera | **Satu binary (modular internal)** diawal; pisah saat perlu (`architecture.md` #3) | Kemudahan operasi dias pertama |
| D3 | Kapan revisi threat model | awal tiap fase | **Wajib awal tiap fase + saat boundary berubah** | |
| D4 | Feedback loop prioritas fitur | backlog / roadmap linier | **Roadmap linier, backlog untuk ide** | Hindari fitur-keburu |

## Prosedur

1. Setiap keputusan dicatat setelah persetujuan di bagian **Keputusan Final** (bawah dokumen ini) — jangan menghapus opsi yang tidak dipilih (audit trail keputusan).
2. Perubahan keputusan = tulis revisi + tanggal + alasan; update dokumen terkait (RULE 11).

## Keputusan Final

Disetujui oleh developer pada **2026-09-22**. Opsi yang tidak dipilih **tidak dihapus** agar menjadi jejak keputusan. Seluruh dokumen terdampak telah disinkronkan (RULE 11).

### A. Teknologi

| # | Keputusan | Keterangan |
|---|---|---|
| A1 | **Go** (backend) | Dipilih: sejalan alasan Phase 0; batas internal module dibuat jelas (modular monolith) |
| A2 | **React + Vite** (web) | SPA; tidak pakai Next.js untuk dashboard |
| A3 | **Protobuf + WSS** | Berlaku untuk plane agent (Phase 5+); web tetap REST |
| A4 | **Rust** (desktop agent core) | Berlaku Phase 5+ |
| A5 | **Built-in minimal auth, interchange OIDC-compatible** | Komitmen: auth aman bukan asal-cepat; semua authorization server-side; tanpa secret plaintext; hashing sesuai standar; tidak ada klaim "100% secure" |

### B. Produk & Domain

| # | Keputusan | Keterangan |
|---|---|---|
| B1 | **Windows** agent pertama | Skoring `roadmap.md` §2; Android strategis tapi Play compliance berat |
| B2 | **QR utama + kode 8 digit fallback** | TTL pendek + rate limit menutupi entropi kode |
| B3 | **Guardian default scope: family-wide** | Kolom `grant_scope` tetap disiapkan untuk granular nanti |
| B4 | **Dual confirmation wajib** untuk aksi sensitif (ubah role ke GUARDIAN/OWNER, revoke mass, transfer, dst) | Pola `Confirmation` diimplementasikan mulai Phase 1 untuk perubahan role |
| B5 | **Pairing butuh koneksi online** | Berlaku Phase 2 |
| B6 | **Audit retention dikategorikan** — general activity 1 tahun rolling; security events 2 tahun; governance/permission & policy changes + device revoke/suspend + assistance actions ditahan sampai family dihapus | Detail `privacy.md` §4, `database.md`, `domain-model.md` |

### C. Legal & Operasional

| # | Keputusan | Keterangan |
|---|---|---|
| C1 | **Hosting/region open** | Desain DB/API tidak mengunci satu provider/region; infra menggunakan hal generik |
| C2 | **Schema age-band + consent boundary disiapkan sejak awal** | Tidak jadikan Phase 1 proyek compliance penuh; detail legal pada fase lanjut |
| C3 | **Rate limiting dahulu**, CAPTCHA hanya bila abuse terbukti |
| C4 | **id-ID + English fallback** via i18n sejak awal; teks UI tidak hardcoded |
| C5 | **Nama produk OPEN** — tidak dikunci pada Phase 1 |

### D. Scale & Direction

| # | Keputusan | Keterangan |
|---|---|---|
| D1 | **Soft cap 50 device metadata/family** (UX/ops, bukan batas fundamental) | DB/protocol tidak boleh dirancang hanya untuk 50 device |
| D2 | **Modular monolith / single binary** — internal module boundaries jelas; service dipisah hanya atas kebutuhan nyata |
| D3 | **Threat model review wajib** awal tiap phase + saat trust/security boundary berubah |
| D4 | **Roadmap linear + backlog**; tidak memasukkan fitur menarik ke implementasi aktif di luar phase |

### E. Phase 2 — Pairing & Enrollment (revisi 2026-09-27)

Disetujui developer pada **2026-09-27** (Step 3 / Device Registry). Opsi yang tidak
dipilih tetap ditulis sebagai jejak keputusan.

| # | Keputusan | Keterangan |
|---|---|---|
| E1 | **Attestation ditunda ke Device Gateway / Device Identity** | Field `attestation` tidak diterima pada endpoint enrollment Phase 2. Tidak ada verifier, storage/schema, trust model, validation rules, audit, atau security tests untuk attestation. Karena semua itu belum ada, **attestation tidak boleh dijadikan security claim**. Possession kode pairing adalah satu-satunya bukti possession di Phase 2, dan device selalu berhenti di `PENDING` sebelum `TRUSTED`. |
| E2 | **Proteksi brute-force kode fallback = rate limit per-IP** | Yang tersedia di Phase 2: rate limit per-IP pada endpoint enroll, rate limit per-user saat membuat pairing, TTL pendek (default 10 menit, maks 30 menit), `max_uses=1`, invalidasi saat berhasil, dan penolakan expired/revoked. **Session-specific lockout untuk tebakan fallback tidak dipakai** karena attempt tidak dapat diatribusikan ke session yang benar tanpa memberi attacker cara membatalkan pairing session korban (vektor DoS). Batas ini didokumentasikan, bukan disembunyikan: entropi 8 digit (~26 bit) dengan rate limit per-IP bukan protection kuat terhadap online guessing tanpa bounded IP. |
| E3 | **Owner boleh approve pairing miliknya sendiri** | Demi mendukung family single-owner, mencegah deadlock initial setup, dan tidak mewajibkan dua akun. Yang tetap wajib: permission check `pairing:approve`, authorization server-side, approval diaudit, tidak ada alternate/weaker approval path, dan state machine tidak dapat dilewati. Policy `creator != approver` **ditunda** sebagai opsi konfigurasi future untuk dual-person approval; **belum ada konfigurasi tersebut** di Phase 2. |
| E4 | **Tidak ada perubahan arsitektur untuk masalah PostgreSQL lokal** | Requirement development dicatat, bukan diselesaikan lewat arsitektur. PostgreSQL lokal dijalankan manual pada port `5433`; tidak ada perubahan service Windows, tidak perlu administrator, dan tidak menambah dependency Docker untuk Step 3. Prosedur startup ada di `development.md`. |
| E5 | **Diff tetap minimal** | Tidak ada formatting massal dan tidak ada penambahan newline pada file lama yang tidak terkait. |

### F. Phase 2 — Device Identity & Credential Lifecycle (disetujui 2026-09-27)

Disetujui developer pada **2026-09-27** (Step 4 / Device Identity). Opsi yang tidak
dipilih tetap ditulis sebagai jejak keputusan.

| # | Keputusan | Keterangan |
|---|---|---|
| F1 | **Device key = Ed25519** | Dipakai library standar Go (`crypto/ed25519`, `crypto/x509`), tidak ada implementasi homemade. Public key disimpan sebagai PEM SubjectPublicKeyInfo; private key hanya ada di device dan tidak pernah masuk server, database, log, maupun audit. Fingerprint = SHA-256 atas **DER hasil parsing**, bukan atas teks PEM, supaya re-encoding whitespace tidak bisa melewati UniqueConstraint fingerprint. |
| F2 | **Autentikasi: service + primitive, tanpa public endpoint** | Fondasi `Authenticate` (resolve credential, cek device binding, cek status credential, cek trust device, verifikasi signature) dibangun sebagai **service**, bukan route HTTP. Endpoint autentikasi menunda ke Gateway: kemunculannya sekarang hanya menambah permukaan serangan tanpa transport yang melindunginya. |
| F3 | **Credential terbit setelah authorized approval** | Aturan ini diimplementasikan dengan tabel staging `device_enrollment_keys`: redeem hanya menyimpan public key (TTL 24 jam), dan issuance terjadi di `ApproveEnrollment` dalam satu transaksi dengan transisi device ke `TRUSTED`. Konsekuensinya tiap baris `device_credentials` berarti ada keputusan Percaya. |
| F4 | **Rotasi = service/state machine, trigger nyata menunda ke Gateway** | Dipilih opsi service internal plus test, bukan memicu rotasi otomatis dari Gateway. Yang dibangun: `Rotate` atomik dengan row lock, proof-of-possession, dan lineage. Pemicu nyata (mis. rotasi terjadwal) adalah urusan Gateway. |
| F5 | **Permission: `device:rotate` baru, revoke pakai `device:revoke`** | Rotasi mengubah key material sehingga butuh permission terpisah, diberikan ke OWNER dan GUARDIAN (migration 0006). Pencabutan credential memakai `device:revoke` yang sudah ada, dan **tidak** mengubah `trust_status` device. |
| F6 | **Migration 0006 additive: `status` + `rotated_from_credential_id`** | Disetujui developer sebagai perubahan additive pada tabel yang sudah ada, dengan `rotated_by`/`rotated_at`/`revoked_by` untuk jejak. Status `NOT_ISSUED` sengaja tidak disimpan. Unique index "satu credential aktif per device" diubah dari `revoked_at IS NULL` menjadi `status = 'ACTIVE'`, karena definisi lama memblokir penerbitan credential setelah EXPIRED. |
| F7 | **Masa berlaku 90 hari, UTC, tanpa renewal karena online** | `not_after = issued_at + 90 hari` dari jam server. Credential tidak diperpanjang hanya karena device online. Renewal sah hanya lewat rotasi: key baru dapat masa berlaku penuh, key lama tidak diperpanjang. Toleransi 60 detik berlaku untuk boundary `not_after`. |
| F8 | **Test keamanan wajib** | Cakupan: rotasi (sukses, permission, lintas family, proof hilang/salah/replay/kedaluwarsa, key terduplikasi, device non-TRUSTED, rotasi beruntun, rotasi bersamaan), pencabutan (alasan, lintas family, credential milik device lain, credential terminal), autentikasi (signature, device binding, pemisahan status credential vs trust device, expiry, sesudah rotasi/revoke), serta tidak adanya kebocoran secret ke response dan audit. |
| F9 | **Jendela validity credential = `[not_before, not_after]`** | `not_before` (migration 0008) ditambahkan karena hanya `not_after` yang dicek berarti sisi bawah jendela terbuka. Default `= issued_at`, jadi pada alur normal tidak ada perubahan perilaku. Penolakan "belum berlaku" punya kode error sendiri (`CREDENTIAL_NOT_YET_VALID`), terpisah dari `CREDENTIAL_EXPIRED`, karena keduanya berarti hal berbeda: yang satu menunggu, yang lain perlu rotasi. |

### Catatan keputusan

- Semua keputusan di atas (A-F) mengikat Phase 1 dan seterusnya sampai ada revisi terukur dengan tanggal + alasan (prosedur di atas).
- Perubahan arsitektur besar ≥ keputusan fase → STOP, minta persetujuan developer.