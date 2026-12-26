# Pairing Device

Status: **Phase 2 diimplementasikan** (§1-§5 desain, §6-§7 status aktual). Referensi: `device-lifecycle.md`, `security.md`, `domain-model.md` (`PairingSession`, `DeviceCredential`).

## 1. Tujuan keamanan

- Hanya family legit yang dapat mendaftarkan device.
- Tidak ada kode statis; token **one-time + expired**.
- Tidak ada device identity terbentuk tanpa bukti kepemilikan token.
- Attacker yang mencuri QR/code tidak dapat memakainya dua kali atau setelah kedaluwarsa.
- Hasilnya: device mendapat **credential kriptografis unik**, bukan "device baru yang ngaku-ngaku".

## 2. Alur

```text
Guardian Dashboard [ADD DEVICE]
        │  POST /pairing-sessions   (permission: device:pair)
        ▼
Server  → buat PairingSession
        → code acak (mis. 8 digit / QR payload)
        → simpan hanya HMAC-SHA256(pepper, kode) — bukan plaintext
        → TTL pendek (mis. 10 menit), max_uses = 1
        │
        ▼
Guardian  → tampilkan QR / kode
        │
        ▼
New Device (agent install) → user masukkan kode / scan QR
        → agent buat pasangan kunci device (di secure storage)
        → POST /api/v1/bootstrap/enroll  {pairing_id, code, device_pubkey,
                                     platform, os_version, agent_version}
        │   (field attestation TIDAK diterima di Phase 2 — lihat §6)
        ▼
Server:
        1) validasi pairing: ada, belum used, belum expired, belum revoked
        2) validasi format/rate-limit (per-IP, ketat)
        3) issue DeviceCredential (X.509 / pinned) utk device_id baru
        4) status device: UNKNOWN → PENDING (BUKAN otomatis TRUSTED)
        5) PairingSession → USED (kode hangus, tidak dapat dipakai ulang)
        6) guardian approve (pairing:approve) → PENDING → TRUSTED
        │
        ▼
Agent → simpan credential, konek ke Device Gateway (MTLS/WSS)
        → kirim first contact (registered event) → audit
        ▼
TRUSTED device masuk daftar Device Dashboard
```

## 3. Detail keamanan pairing

| Aspek | Keputusan default |
|---|---|
| Token | QR = 160-bit random, base32 (32 char); fallback = 8 digit. Entropi 8 digit ~26 bit, ditutup oleh TTL pendek + rate limit ketat (lihat §6) |
| Penyimpanan server | `fallback_code_hash` = HMAC-SHA256 dengan pepper server (bukan plaintext; pepper tidak pernah disimpan di DB) |
| TTL | pendek, default 10 menit, maksimum 30 menit (server menolak konfigurasi di atas batas) |
| max_uses | 1 (one-time) |
| Rate limit | per IP + per pembuat pairing |
| Device key | dibuat di device, private key di Keystore/Keychain; server tidak pernah tahu private key |
| Attestation | **Belum security control di Phase 2.** Field `attestation` tidak diterima pada endpoint enrollment; tidak ada verifier, schema, atau audit attestation. Ditunda ke fase Device Gateway / Device Identity (lihat §6) |
| Replay | Token dicabut saat used; frame pertama terikat credential device |
| Revokasi | `PairingSession.REVOKED` oleh guardian sebelum digunakan; `DeviceCredential` revocable |

## 4. Edge cases

- **QR re-scan / kode dibagikan 2×**: aman — token satu-pakai, use kedua ditolak dengan `PAIRING_ALREADY_USED`.
- **Kode expired**: ditolak; guardian buat sesi baru. UX: "Kode sudah tidak berlaku. Buat kode baru."
- **Device enroll di keluarga salah**: token terikat family; tidak mungkin tanpa token yang valid.
- **Attestation**: tidak diproses sama sekali di Phase 2 (field tidak diterima, lihat §6). Tidak ada klaim security dari attestation, dan tidak ada jalur `PENDING → REJECTED` berbasis attestation.
- **Offline guardian saat enroll**: pairing tetap dibuat server-side; enrollment agent membutuhkan koneksi (control plane). Bila ingin offline-first untuk device pairing, perlu pertimbangan `open-decisions.md` (default: pairing butuh koneksi).
- **Device identity untuk dua device tersangka sama** (mis. cloning): fingerprint credential berbeda → device kedua ditolak bila credential first masih aktif (per family).

## 5. Test wajib (dari `testing.md`)

- Token sekali pakai tidak dapat dipakai ulang.
- Token expired ditolak.
- Enroll dengan key yang sudah dipakai ditolak.
- Enroll tanpa token valid ditolak + rate limited.
- Revoked pairing/session tidak dapat dipakai.
- Device credential tidak dapat dipakai lintas family.
- Private key tidak pernah keluar dari device (unit test + review dependency).

## 6. Status keamanan Phase 2 (implementasi aktual)

Bagian ini memuat **hanya apa yang benar-benar diimplementasikan**. Semua hal di
luar daftar ini **bukan** security control di Phase 2.

### 6.1 Attestation — ditunda, bukan control

- Endpoint `POST /api/v1/bootstrap/enroll` **tidak menerima** field `attestation`.
  Field tidak diproses, tidak disimpan, tidak diverifikasi, tidak diaudit.
- Tidak ada verifier, tidak ada schema penyimpanan, tidak ada trust model,
  dan tidak ada pengujian untuk hal itu di Phase 2. **Tidak ada security claim yang dibuat dari attestation.**
- Ditunda ke fase **Device Gateway / Device Identity**, yang harus menyediakan
  verifier, storage/schema, trust model, validation rules, audit, dan security
  tests terlebih dahulu.
- Konsekuensi yang jujur: di Phase 2, **memiliki kode pairing adalah satu-satunya
  bukti possession**. Device selalu berhenti di `PENDING` dan membutuhkan approval
  guard berizin sebelum `TRUSTED`, sehingga kebocoran kode tidak langsung
  menghasilkan device dipercaya.

### 6.2 Proteksi brute-force kode fallback

- **Yang diimplementasikan:** rate limiting per-IP pada endpoint enrollment publik
  (`FCP_PAIRING_REDEEM_RATE_LIMIT` / `..._RATE_WINDOW`), plus rate limit per-user
  saat pembuatan pairing.
- Kode fallback dibatasi berlapis: TTL pendek (default 10 menit, maksimum 30
  menit), `max_uses=1`, invalidasi segera setelah berhasil dipakai, dan penolakan
  bila pairing sudah expired atau revoked. Tekanan berulang tidak dapat melewati
  rate limit.
- **Yang tidak diimplementasikan:** session-specific lockout untuk tebakan
  fallback code. Attempt tebakan tidak dapat diatribusikan ke satu pairing
  session dengan aman. Menaikkan counter pada session yang belum tentu merupakan
  session korban membuat attacker dapat membatalkan pairing session korban hanya
  dengan menebak. Mekanisme itu ditolak karena menjadi vektor DoS.
- **Batas yang harus diketahui:** untuk fallback code, proteksi yang tersedia
  hanya rate limit per-IP, TTL, dan sifat one-time. Kode 8 digit memiliki entropi
  sekitar 26 bit, jadi ini bukan protection kuat terhadap online guessing tanpa
  bounded IP. Ini trade-off yang disadari dan akan dievaluasi ulang bila abuse
  terlihat.
- Session lockout hanya berlaku pada jalur QR, ketika `pairing_id` dan token
  160-bit sudah diketahui. Jalur itu sudah membuktikan possession sehingga tidak
  dapat dipakai untuk membatalkan session korban. Token QR yang salah dihitung,
  dan pairing di-revoke setelah melebihi `FCP_PAIRING_MAX_ATTEMPTS`.

### 6.3 Creator vs approver

- **Phase 2: owner boleh approve pairing yang ia buat sendiri.** Pertimbangan:
  mendukung family single-owner, mencegah deadlock initial setup, tidak
  memerlukan dua akun.
- Yang **tetap wajib**: permission check (`pairing:approve`), authorization
  server-side, approval **diaudit**, dan **tidak ada** alternate/weaker approval
  path. `device:pair` (buat pairing) tetap bukan izin menyetujui.
- State machine tidak dapat dilewati: hanya `PENDING → TRUSTED` yang sah, dan
  `REJECTED`/`REVOKED` terminal.
- **Policy `creator != approver` ditunda** sebagai opsi konfigurasi future untuk
  family yang membutuhkan dual-person approval. **Belum ada konfigurasi ini**
  di Phase 2; saat ini separation bersifat permission-based, bukan identity-based.

## 7. Verifikasi

- Unit: `internal/device/paircode_test.go` (format token, HMAC, TTL, compare).
- Integration/security: `internal/httpapi/pairing_test.go` (replay, expired,
  cross-family, concurrent race, rate limit, lockout, permission, transisi).
- Perintah: `go build ./...`, `go vet ./...`, `go test ./... -count=1`,
  `go test ./... -race`.