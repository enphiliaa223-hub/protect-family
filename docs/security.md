# Security Architecture

Status: **Phase 0 drafter v0.1**. Dokumen ini menetapkan kontrol keamanan lintas phase. Referensi: `threat-model.md`.

## 1. Prinsip

- **Secure by default** — konfigurasi aman adalah default; membuka izin adalah pengecualian.
- **Least privilege** — service & role hanya punya akses minimal.
- **Defense in depth** — authn, authz, transport, input validation, audit berlapis.
- Target keamanan: *minimize attack surface + prevent + detect + contain + recover*.
- Tidak pernah mengklaim "100% unhackable".

## 2. Identitas & autentikasi user

- Password: **argon2id** (memory-hard), di-hash dengan per-user salt; tidak pernah plaintext.
- Token akses **short-lived** (sesuai kebutuhan sesi, rekomendasi 15–30 menit) + **refresh token dengan rotation**; refresh token one-time-use, revocable, device-bound (browser fingerprint opsional).
- **MFA (TOTP/WebAuthn)** tersedia; direkomendasikan wajib untuk OWNER/GUARDIAN saat tindakan sensitif (permission `*:sensitive`). WebAuthn lebih disukai bila didukung browser.
- Sesi disimpan server-side (revocation cepat); cookie diberi `HttpOnly`, `Secure`, `SameSite`; token bearer tidak bocor ke log.
- Endpoint auth: rate limiting + lockout terukur + event audit `AUTH_LOGIN`.

### Auth flow Phase 1 (minimal namun aman)
`register -> login -> short-lived access + refresh` dengan hook untuk migrasi ke OIDC provider (interchange). Design tidak mengunci pada JWT semata — token bisa opaque bila diperlukan.

## 3. Identitas device

### 3.1 Prinsip

- Device identity berbasis **kriptografis**: pasangan kunci Ed25519 dibuat di agent; public key didaftarkan saat enrollment (pairing). Private key tidak pernah meninggalkan perangkat dan tidak pernah masuk ke server, database, log, maupun audit.
- Server **tidak pernah menerbitkan** private key. Yang disimpan hanya public key (PEM SubjectPublicKeyInfo), `fingerprint`, `key_id`, dan masa berlaku.
- Setiap frame ke gateway menandatangani dengan private key device; agent **tidak dapat menyamar device lain** karena credential terikat ke `device_id`.
- Tidak ada trust berbasis IP/hostname/username (Development Rule).

### 3.2 Credential diterbitkan setelah approval

Credential **tidak** terbit saat pairing code ditebus. Saat redeem, public key hanya disimpan sebagai *staging* di `device_enrollment_keys` dengan masa berlaku 24 jam. Credential sebenarnya baru terbit di `device_credentials` pada saat authorized approval, dalam satu transaksi yang sama dengan transisi device ke `TRUSTED`.

Konsekuensinya:

- Setiap baris di `device_credentials` berarti ada keputusan Percaya di belakangnya.
- Menolak approval berarti tidak pernah ada credential aktif, sehingga tidak ada key yang sempat "aktif tanpa persetujuan".
- Approval bersifat atomik: gagal berarti device tetap `PENDING` dan key staging utuh, sehingga approval bisa diulang.

### 3.3 Lifecycle credential

Status credential disimpan eksplisit di kolom `status`, dan **terpisah dari** `devices.trust_status`. Keduanya tidak saling meng-imply: device `TRUSTED` boleh punya credential `REVOKED`, dan device `REVOKED` adalah keputusan trust, bukan keputusan credential.

| Status | Arti | Bisa dipakai |
|---|---|---|
| `ACTIVE` | Credential berlaku | Ya |
| `ROTATED` | Digantikan key baru lewat rotasi berizin | Tidak |
| `REVOKED` | Dicabut karena penyalahgunaan atau kehilangan perangkat | Tidak |
| `EXPIRED` | Sudah melewati `not_after` | Tidak |

`NOT_ISSUED` bukan status yang disimpan. Kondisi itu diwujudkan dengan tidak adanya baris di `device_credentials` sama sekali.

**Terminal adalah terminal.** `ROTATED` dan `REVOKED` tidak dapat kembali menjadi `ACTIVE`, dan tidak boleh ditulis ulang menjadi status lain: penulisan ulang akan menghapus bukti bahwa suatu key pernah tidak berlaku. Karena itu, mencabut credential yang sudah `ROTATED` ditolak.

### 3.4 Masa berlaku

- `not_after` = `issued_at` + **90 hari**, dihitung dari jam server dalam UTC.
- Credential **tidak pernah diperpanjang** hanya karena device masih online atau masih sering connect. Device yang online bukan bukti bahwa key material masih aman.
- Renewal yang sah hanya lewat rotasi: credential baru mendapat masa berlaku penuh 90 hari dari saat rotasi, sementara credential lama tidak mendapat perpanjangan sama sekali.
- Kelayakan tetap dihitung dari `not_after` memakai jam server setiap kali verifikasi, sehingga lifecycle tidak bergantung pada job terjadwal. Fungsi sweep yang menandai `EXPIRED` hanya untuk menyimpan state lifecycle yang eksplisit, bukan untuk menentukan kelayakan.

> **Perbandingan waktu di SQL: pakai `now()`, jangan `now() AT TIME ZONE 'UTC'`.**
> Kolom `not_after` dan `expires_at` bertipe `timestamptz`. `now() AT TIME ZONE 'UTC'` mengembalikan `timestamp` *tanpa* zona, lalu PostgreSQL membacanya kembali memakai `TimeZone` sesi. Di server dengan zona non-UTC (mis. `Asia/Bangkok`), batasnya bergeser beberapa jam sehingga credential terlihat belum kedaluwarsa terlalu lama. `now()` sudah `timestamptz` dan aman di zona mana pun.

### 3.5 Fingerprint

`fingerprint` = SHA-256 atas **DER SubjectPublicKeyInfo hasil parsing**, bukan atas teks PEM apa adanya. Alasannya: teks PEM punya banyak representasi untuk key yang sama. Kalau fingerprint dihitung atas teks, satu private key bisa di-enroll ke dua device berbeda hanya dengan mengubah whitespace PEM-nya, dan UniqueConstraint fingerprint tidak akan menangkapnya.

### 3.6 Proof-of-possession saat rotasi

Rotasi memverifikasi bahwa pemohon memegang private key baru, sehingga guard tidak bisa mengikat key milik siapa saja ke device. Buktinya adalah signature Ed25519 (base64) atas payload kanonik yang mengikat: domain + versi, `device_id`, fingerprint key baru, `credential_id` lama, waktu, dan nonce.

- Waktu dipilih **device**, bukan server. Server tidak bisa menandatangani proof yang memuat jamnya sendiri karena device tidak tahu nilai itu. Yang dilakukan server adalah memverifikasi signature atas waktu yang diklaim, lalu membandingkannya dengan jam server: diterima bila tidak lebih dari 5 menit ke belakang dan tidak lebih dari toleransi skew ke depan.
- Normalisasi presisi waktu dilakukan di **satu tempat** (`rotateProofMessage`), sehingga perbedaan presisi antara device dan server tidak dapat membuat signature yang sah ditolak.
- Setelah rotasi berhasil, credential lama menjadi `ROTATED` dan tidak lagi punya target, sehingga proof lama otomatis tidak berlaku.

### 3.7 Rotation & revocation

- **Rotasi** mengubah key material dan butuh permission `device:rotate` (OWNER/GUARDIAN). Atomik, dengan row lock pada credential aktif supaya dua rotasi bersamaan tidak dapat menghasilkan dua credential `ACTIVE`.
- **Revoke credential** butuh permission `device:revoke` dan **tidak mengubah** `trust_status` device. Revoke device (`devices.trust_status = REVOKED`) adalah operasi terpisah yang sekaligus mencabut credential aktifnya.
- Rotasi ditolak untuk device yang bukan `TRUSTED`: device `PENDING` harus disetujui lebih dulu, dan device `REVOKED` hanya bisa dipulihkan lewat enrollment ulang.

### 3.8 Batas fase ini

Fondasi autentikasi sudah ada di server sebagai service (`Authenticate`), tetapi **belum ada endpoint HTTP** untuknya. Transport-nya dibangun bersama Gateway, yang belum di-approve. Menghadirkan endpoint autentikasi sekarang hanya akan membuka permukaan serangan tanpa transport yang melindunginya.

## 4. Transport

- **TLS 1.2+ wajib** (target 1.3) untuk semua plane: web (HTTPS), gateway (WSS/TLS), bootstrap.
- **Certificate pinning** di agent untuk endpoint gateway (dengan break-glass & update path agar tidak deadlock saat rotation server).
- Tidak ada fallback plaintext untuk kontrol plane.

## 5. Pairing (ringkas — detail `pairing.md`)

- One-time token, TTL pendek, `fallback_code_hash` = HMAC-SHA256 dengan pepper
  server (bukan plaintext; pepper tidak pernah disimpan di DB).
- Transfer kunci publik device; private key tetap di device.
- Server issue device credential pada redeem, lalu `PairingSession` menjadi USED
  (kode tidak dapat dipakai ulang).
- Device **tidak** otomatis `TRUSTED`: redeem hanya menghasilkan `PENDING`, dan
  `TRUSTED` butuh approval guard berizin (`pairing:approve`) plus audit.
- Revocation pairing sebelum dipakai; `max_uses=1`; expired/revoked ditolak.
- **Attestation belum menjadi security control di Phase 2.** Field `attestation`
  tidak diterima pada endpoint enrollment; tidak ada verifier, penyimpanan,
  trust model, maupun pengujian untuk itu. Tidak ada security claim yang
  bertumpu pada attestation. Ditunda ke fase Device Gateway / Device Identity.
- **Batas proteksi brute-force:** untuk kode fallback, yang tersedia hanya rate
  limit per-IP, TTL, dan sifat one-time. Session-specific lockout sengaja tidak
  dipakai karena dapat dipakai attacker untuk membatalkan pairing session korban.
  Detail dan alasannya di `pairing.md` §6.2.

## 6. Secret management

- Secret (DB password, signing key, service keys) **tidak pernah** di source code, env di CI, atau bundle client.
- Penyimpanan: environment + secret manager (mis. Docker Secrets / cloud Secret Manager / Vault saat skala). File `.env` hanya untuk dev local & di-gitignore.
- **Signing key** untuk update agent & jwks terpisah, disimpan di KMS/HSM bila memungkinkan.
- Rotation: key material rutin dirotasi, mekanisme multi-key (old/new valid) agar seamless.

## 7. Authorization

- RBAC + scope (`permissions.md`), enforcement **server-side** selalu.
- Middleware/guard di service: (1) authn → (2) resolve actor + scope → (3) authorize(permission, resource) → (4) eksekusi → (5) audit.
- Deny by default. Endpoint baru tanpa guard = bug, dicegah via review + security tests.
- Otorisasi granular (device-level grant) dipertimbangkan untuk guardian — lihat `permissions.md`.

## 8. Input & output validation

- Semua input: schema validation (protobuf untuk gateway; OpenAPI + validator untuk REST).
- Output: tidak pernah return secret/field tak diperlukan; serialisasi strict.
- Anti-injection: parameterized queries (ORM/query builder), tidak menyusun SQL string.
- Upload (bila ada): type + size + content-hash + no-exec.

## 9. Rate limiting & abuse prevention

- Rate limit per: IP, account, device, endpoint-class (auth: ketat; pairing: ketat; read: sedang).
- Redis sebagai counter; back-off eksponensial; cap log untuk anti-DoS abuse.
- Idempotency key untuk operasi yang dapat dobel-eksekusi (policy apply, assistance action).
- **Pairing (Phase 2):** `POST /bootstrap/enroll` dilimit per-IP; pembuatan pairing
  session dilimit per-user. Bila Redis tidak tersedia, limiter fail-open dan
  proteksi penting seperti TTL, `max_uses=1`, dan one-time invalidasi tetap
  berlaku. Counter attempt per-pairing hanya dipakai pada jalur QR, ketika
  `pairing_id` dan token sudah diketahui, sehingga tidak dapat dipakai untuk
  membatalkan session korban. Lihat `pairing.md` §6.2.

## 10. Audit & integritas

- `AuditLog` **append-only**; hanya service `audit` yang menulis.
- **Hash chain** per family (link hash) → tamper-evident; hash tercatat dan dapat diverifikasi (verifikator terpisah, dibangun Phase 4).
- Rotation file audit offline / export terenkripsi untuk compliance.

## 11. Update system (agents & server)

- Update agent: **signed bundles**, signature diverifikasi sebelum eksekusi; staged rollout; compatibility check (min agent version terhadap server); rollback support; emergency patch path tanpa menghancurkan audit log.
- Update server: tagged release + migrasi DB forward-only dengan backup; blue/green atau rolling.
- **Tidak ada** download-eksekusi asal tanpa signature.

## 12. Supply chain & dependency security

- Lockfiles + renovate/dependabot + audit otomatis (mis. govulncheck, OSV) di CI.
- Base image minimal non-root; container non-root user.
- Build reproducible bila memungkinkan; build/run separation.
- Agent binary: signing + optional notarization (macOS/Windows) sesuai platform.

## 13. Operating notes

- CI menjalankan `tests` + `security scan` + `dependency audit` sebelum merge (DevSecOps gate).
- Backup: DB encrypted at rest + encrypted snapshot offsite; restore diperiksa berkala.
- Incident response runbook disusun Phase 10; kontak keamanan; blast-radius containment (revoke credential, suspend device, revoke tokens) tersedia dari awal.

## 14. Yang tidak dilakukan

- Tidak ada plaintext secrets, tidak ada hardcoded token, tidak ada backdoor/admin-dump.
- Tidak ada header/flag "MODE DEBUG=ON" di production.
- Tidak ada upload konten pribadi ke cloud tanpa disclosure & purpose (`privacy.md`).
- Tidak ada "remote full control" tanpa consent, scope, dan audit.