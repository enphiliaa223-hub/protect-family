# Privacy Architecture

Status: **Phase 0 drafter v0.1**. Referensi: `vision.md` (filosofiProtect-Don't-Spy), `threat-model.md`.

## 1. Prinsip

**Privacy by Design.** Sebelum menyimpan data, selalu tanyakan: *Apakah data ini benar-benar diperlukan?* Jika tidak, jangan kumpulkan.

-> **Collect less. Explain more. Control safely.**

Komitmen produk (tidak boleh dilanggar):

- Tidak membaca chat pribadi diam-diam.
- Tidak mengambil password / OTP.
- Tidak merekam microphone/camera diam-diam.
- Tidak mengambil foto/data pribadi tanpa izin.
- Tidak tracking lokasi tanpa consent.
- Tidak keylogging.
- Tidak surveillance tersembunyi.

Jika sebuah fitur sensitif diperlukan di masa depan, fitur tersebut wajib: consent eksplisit, disclosure, audit, security boundary, dan batas penggunaan. Keputusan mengaktifkan fitur sensitif dilakukan per-fitur, oleh developer + legal, bukan asumsi.

## 2. Klasifikasi data

| Kategori | Contoh | Volume | Retail & akses |
|---|---|---|---|
| Identity | nama, email, peran | minimal | hanya untuk fungsi identitas |
| Security | device cert, hash pairing, audit | perlu | service authorized saja |
| Device | platform, os version, agent version, last_seen, model | perlu | family scope |
| Diagnostics | telemetry non-pribadi, status policy | perlu | guardian/who has permission |
| Personal Content | chat, foto, FILE, mic/cam, lokasi | **tidak dikumpulkan** kecuali consent | n/a |

Aturan: kategori Personal Content bukan bagian kontrol plane dasar. Fitur lokasi/notifikasi perangkat hanya dengan consent spesifik, default OFF, terlihat selalu di pengaturan.

## 3. Data minimization (kontraktual di code)

- Agent hanya mengirim field yang disetujui `privacy contract` (daftar field eksplisit, bukan "kirim semua lalu filter").
- Telemetry dorongan dibatasi; kontrol frekuensi.
- File: arsitektur mendukung hash+reputasi tanpa upload konten (Phase 7). Tidak pernah upload file pribadi tanpa alasan & disclosure.

## 4. Retensi & penghapusan

Retensi audit **dikategorikan** agar lifecycle sesuai sensitivitas (keputusan B6, `open-decisions.md`):

| Kategori audit | Contoh | Retention default |
|---|---|---|
| `activity` (general) | login, logout, refresh, create family, settings | 1 tahun rolling |
| `security` | failed login, token reuse, rate-limit abuse, revoked | 2 tahun rolling |
| `member` | invite/accept, **role/permission change**, member removed | sampai family dihapus |
| `device` (Phase 2+) | **device revoke/suspend/restore**, rename, transfer | sampai family dihapus |
| `policy` (Phase 3+) | **policy create/activate/disable**, version change | sampai family dihapus |
| `assist` (Phase 4+) | **remote assistance action** | 2 tahun rolling |

Penjelasan: dokumen bukti tata kelola (member/policy/device) dipertahankan selama family aktif; kejadian keamanan dipertahankan lebih lama dari aktivitas umum. Semua tombol *delete duty* tersedia; arsip terenkripsi; keluarga yang dihapus → deletion pipeline menghapus data sesuai kategori (kategori *governance* ikut dihapus saat family dihapus).

- Telemetry/diagnostics: default 30–90 hari.
- Pairing session: dihapus setelah dipakai/expired.
- Account/keluarga dihapus: **deletion pipeline** menghapus data pribadi; grace period 30 hari dengan opsi batalkan penghapusan.
- Ekspor data (portability): mekanisme `export` tersedia.

## 5. Consent & disclosure

- Consent diperlukan untuk: lokasi, notifikasi berbasis sensor, upload konten, AI yang mengakses data lebih dari ringkasan.
- Model consent: explicit actions (bukan sepaket), revocable, lurang mudah dibatalkan.
- Bahasa disclosure: manusiawi, bukan legalese: "*Perangkat ini akan mengirim sinyal lokasi kira-kira tiap 30 menit agar keluarga dapat memastikan anak sampai tujuan. Kamu dapat mematikan ini kapan saja di Pengaturan.*"

## 6. Batas akses antar-anggota

- OWNER/GUARDIAN: akses kontrol sesuai permission (`permissions.md`).
- ADULT_MEMBER: hanya membuka controller perangkat miliknya; data milik anggota lain tidak tampil tanpa grant eksplisit.
- RESTRICTED_MEMBER: akses minimal (bantuan + lihat status sendiri).
- Audit hanya untuk yang punya `audit:read`.
- Tidak ada fitur "snooping" yang tersembunyi; setiap tindakan sensitif tampil di audit yang dapat dilihat guardian.

## 7. Anak & kepatuhan hukum

- Mengelola device anak = data yang berimplikasi privasi anak. Desain menyediakan:
  - *age band* saat pembuatan member,
  - consent/verification untuk akun di bawah umur (dibuat/di-managed oleh guardian),
  - tidak mengumpulkan data anak melebihi kebutuhan kontrol,
  - hak akses anak atas data miliknya sesuai hukum setempat.
- Ini butuh **legal review** (UU PDP Indonesia, COPPA/GDPR-K bila target internasional). Status: open decision namun desain sudah menyediakan tempatnya.

## 8. Arsitektural

- Service memisahkan concern: identity, security, device, diagnostics; tidak dicampur dalam satu tabel monolit saat kategori tersebut beda siklus hidup.
- Enkripsi at rest untuk DB & backup; TLS in transit.
- Log sistem **tanpa PII** (jangan log isi chat, email content, dsb).
- Privacy contract = bagian dari perubahan: PR yang menambah field telemetry wajib menyebut dampak privasi (DevSecOps gate di `testing.md`).

## 9. Checklist implementasi per phase

- Phase 1: tidak ada data pribadi dikumpulkan selain identitas + audit.
- Phase 2: device metadata mengikuti privacy contract (tanpa konten); consent screen untuk pairing.
- Phase 3: policy tidak membaca konten; hanya metadata/status.
- Phase 4: assistance hanya view/aksi yang disetujui; mic/cam tidak pernah default.
- Phase 7: modul file/link hanya hash/metadata; upload hanya dengan consent.
- Phase 8: AI hanya membaca data yang memang tersedia (tidak mengarang "Saya sudah memeriksa..." — lihat `vision.md` #19).