# Progress Checkpoint

Dokumen ini adalah checkpoint resmi progression proyek. **Baca ini duluan kalau
percakapan terputus** — isinya cukup untuk melanjutkan tanpa_konteks obrolan.

---

## Current Phase

**Phase 2 — Device Foundation**

## Current Step

**Step 4 — Device Identity & Credential Lifecycle**

## Status

**COMPLETE / AWAITING REVIEW**

Step 4 selesai diimplementasikan dan diverifikasi. Tidak ada pekerjaan Step 4
yang tersisa. Berikutnya adalah Step 5 (Gateway Foundation) yang **belum boleh
dimulai** sebelum developer meninjau checkpoint ini.

---

## Completed Work

| Item | Status | Catatan |
|---|---|---|
| device identity | Selesai | Device = entitas terpisah dari user; punya `DEVICE` role dalam permission engine |
| Ed25519 | Selesai | `crypto/ed25519` + `crypto/x509`; parser menolak key non-Ed25519 (EC, RSA) |
| credential issuance | Selesai | Terbit saat **authorized approval**, bukan saat pairing code ditebus |
| validation | Selesai | `Authenticate` service-level: resolve, device binding, status, trust, signature |
| rotation state machine | Selesai | Atomik dengan row lock, proof-of-possession, lineage |
| revoke | Selesai | Credential-level; **tidak** mengubah `trust_status` device |
| expiry | Selesai | Jendela `[not_before, not_after]`, dicek server-side tiap verifikasi |
| 90-day lifetime | Selesai | `not_after = issued_at + 90 hari` dari jam server UTC |
| migration 0006 | Selesai | Additive: `status` + `rotated_from_credential_id` + audit columns + permission |
| timezone fix | Selesai | `now() AT TIME ZONE 'UTC'` dihapus dari perbandingan `timestamptz` |
| staging-key expiry purge | Selesai | Bounded purge saat enroll; TTL benar-benar membuang baris |
| concurrency classification fix | Selesai | Active-slot violation dicek sebelum unique violation |
| security tests | Selesai | 124 test lulus, 0 gagal, 0 skipped |

---

## Decisions

Semua ini sudah disetujui developer dan tercatat permanen di
`docs/open-decisions.md`. Ringkasan di sini supaya checkpoint berdiri sendiri.

| ID | Keputusan |
|---|---|
| F1 | **Device key = Ed25519.** Public key disimpan PEM SubjectPublicKeyInfo. Private key hanya ada di device, tidak pernah masuk server/database/log/audit. Fingerprint = SHA-256 atas **DER hasil parsing**, bukan atas teks PEM, supaya re-encoding whitespace tidak bisa melewati UniqueConstraint fingerprint. |
| F2 | **Autentikasi = service + primitive, tanpa public endpoint.** `Authenticate` adalah service, bukan route HTTP. Endpoint autentikasi ditunda ke Gateway karena sekarang hanya menambah permukaan serangan tanpa transport yang melindunginya. |
| F3 | **Credential terbit setelah authorized approval.** Redeem hanya menyimpan public key (TTL 24 jam); issuance terjadi di `ApproveEnrollment` dalam satu transaksi dengan transisi device ke `TRUSTED`. Tiap baris `device_credentials` berarti ada keputusan Percaya. |
| F4 | **Rotasi = service/state machine, trigger nyata ditunda ke Gateway.** Yang dibangun: `Rotate` atomik dengan row lock, proof-of-possession, lineage. Pemicu nyata (rotasi terjadwal, deteksi anomali) adalah urusan Gateway. |
| F5 | **Permission: `device:rotate` baru, revoke pakai `device:revoke`.** Rotasi mengubah key material sehingga butuh permission terpisah (OWNER + GUARDIAN). Revoke credential memakai `device:revoke` dan **tidak** mengubah `trust_status` device. |
| F6 | **Migration 0006 additive: `status` + `rotated_from_credential_id`.** Disetujui sebagai perubahan additive, dengan `rotated_by`/`rotated_at`/`revoked_by` untuk jejak. Status `NOT_ISSUED` sengaja tidak disimpan. Unique index "satu credential aktif per device" diubah dari `revoked_at IS NULL` menjadi `status = 'ACTIVE'`. |
| F7 | **Masa berlaku 90 hari, UTC, tanpa renewal karena online.** `not_after = issued_at + 90 hari`. Renewal sah hanya lewat rotasi: key baru dapat masa berlaku penuh, key lama tidak diperpanjang. Toleransi 60 detik untuk boundary. |
| F8 | **Test keamanan wajib.** Cakupan rotasi, pencabutan, autentikasi, dan tidak adanya kebocoran secret. |
| F9 | **Jendela validity = `[not_before, not_after]`.** Ditambahkan di Step 4 penutup karena hanya `not_after` yang dicek berarti sisi bawah jendela terbuka. Default `= issued_at`. Penolakan "belum berlaku" punya kode error sendiri, terpisah dari `EXPIRED`. |

---

## Database Changes

Semua migrasi **additive, forward-only**, dan sudah diverifikasi idempotent
(dijalankan dua kali tanpa error) serta diuji pada skema kosong dari `0001`
sampai migration terbaru.

### `0006_credential_lifecycle.sql`

Tabel `device_credentials`:

| Perubahan | Detail |
|---|---|
| `ADD COLUMN status text` | Nullable dulu → backfill dari `revoked_at` → baru DEFAULT `'ACTIVE'` + NOT NULL |
| `ADD CONSTRAINT device_credentials_status_check` | `status IN ('ACTIVE','ROTATED','REVOKED','EXPIRED')` |
| `ADD COLUMN rotated_from_credential_id uuid` | FK self-referential |
| `ADD CONSTRAINT device_credentials_no_self_rotation` | Mencegah credential jadiROTASI dari dirinya sendiri |
| `ADD COLUMN revoked_by uuid` | FK ke `users(user_id)` |
| `ADD COLUMN rotated_by uuid` | FK ke `users(user_id)` |
| `ADD COLUMN rotated_at timestamptz` | Waktu rotasi terekam eksplisit |
| `CREATE UNIQUE INDEX idx_device_credentials_active` | UNIQUE(device_id) WHERE status='ACTIVE' — menggantikan definisi lama `revoked_at IS NULL` |
| `CREATE UNIQUE INDEX idx_device_credentials_rotated_from` | UNIQUE(rotated_from_credential_id) WHERE not null — satu suksesor per rotasi |
| `CREATE INDEX idx_device_credentials_status` | Lookup lifecycle |
| `CREATE INDEX idx_device_credentials_expires` | Partial index, untuk sweep expiry |

Permission:

| Perubahan | Detail |
|---|---|
| INSERT `device:rotate` | Permission baru, kategori `device` |
| Grant ke `OWNER` | Credential rotation butuh izin eksplisit, bukan implisit dari `device:manage` |
| Grant ke `GUARDIAN` | Sama |

### `0007_enrollment_key_staging.sql`

Tabel baru `device_enrollment_keys` — public key yang sudah dikirim saat pairing
code ditebus tetapi **belum** jadi credential.

| Kolom | Tipe | Constraint |
|---|---|---|
| `device_id` | uuid | PK, FK ke `devices` ON DELETE CASCADE |
| `public_key_pem` | text | NOT NULL |
| `fingerprint` | text | NOT NULL, UNIQUE global (satu private key = satu device, lintas family) |
| `key_id` | text | NOT NULL |
| `created_at` | timestamptz | NOT NULL, DEFAULT now() |
| `expires_at` | timestamptz | NOT NULL, diisi server dari konstanta `deviceEnrollmentKeyTTL` |

Index: `idx_device_enrollment_keys_fingerprint` (UNIQUE), `idx_device_enrollment_keys_expires`.

### `0008_credential_not_before.sql`

Tabel `device_credentials`:

| Perubahan | Detail |
|---|---|
| `ADD COLUMN not_before timestamptz` | Awal masa berlaku; sisi bawah jendela validity |
| `UPDATE ... SET not_before = issued_at WHERE not_before IS NULL` | Backfill — credential lama berlaku sejak terbit, kelayakan tidak berubah |
| `ALTER COLUMN not_before SET NOT NULL` | Jendela validity utuh, tidak setengah terisi |
| `CREATE INDEX idx_device_credentials_not_before` | Pendukung query jendela |

### Verifikasi migrasi

- Dijalankan dua kali berurutan pada `public` (idempotent, exit 0).
- Dijalankan pada skema bersih `0001` → `0008` (semua ok).
- Diuji pada baris legacy yang sudah `revoked_at` sebelum 0006: backfill
  menghasilkan `REVOKED`, bukan `ACTIVE`.

---

## Security Changes

### 1. Expiry validation

- Jendela validityutuh `[not_before, not_after]`, keduanya dicek **server-side**
  pada tiap verifikasi.
- `not_before` baru ditambahkan di Step 4 penutup: sebelumnya hanya `not_after`
  yang dicek, sehingga ada key yang belum boleh dipakai tapi tetap lolos.
- Toleransi skew 60 detik berlaku di kedua batas, dan hanya mem-shortcircuit
  penolakan — tidak pernah memperpanjang credential yang sudah lewat.
- Kelayakan **tidak** bergantung pada scheduled job. `MarkExpiredToday` hanya
  menyimpan state lifecycle eksplisit untuk laporan.

### 2. Timezone correctness

Bug nyata yang ditemukan dan diperbaiki: `now() AT TIME ZONE 'UTC'` dipakai
terhadap kolom `timestamptz`. Ekspresi itu menghasilkan `timestamp` tanpa zona,
yang lalu dibaca PostgreSQL memakai `TimeZone` sesi. Di server non-UTC batasnya
bergeser beberapa jam (mesin dev ini `Asia/Bangkok` = UTC+7, jadi credential
terlihat hidup 7 jam terlalu lama). Diganti `now()` saja, di dua tempat:
`internal/device/pairing.go` dan `internal/device/rotateRevoke.go`.

Ada test khusus (`TestExpiryTidakBergeserSaatSessionTimeZoneBerubah`) yang
menjalankan sweep expiry dua kali dengan session TimeZone berbeda
(`SET LOCAL TIME ZONE`) dan membandingkan hasilnya. Test ini diverifikasi
benar-benar menangkap bug: ketika pola `AT TIME ZONE` sengaja dikembalikan,
test gagal dengan `sweep Asia/Bangkok menghasilkan status "ACTIVE"`.

### 3. Credential lifecycle

- Empat status: `ACTIVE`, `ROTATED`, `REVOKED`, `EXPIRED`.
- Status **terpisah** dari `devices.trust_status`. Device `TRUSTED` + credential
  `REVOKED` adalah kondisi valid.
- Terminal tidak dapat kembali `ACTIVE` dan tidak boleh ditulis ulang.
- Issuance hanya setelah authorized approval, atomik dengan transisi device.
- Rotasi memberi key baru masa berlaku penuh 90 hari; key lama tidak diperpanjang.

### 4. Revocation

- `RevokeCredential` mengakhiri satu credential; `RevokeAllActive` mengakhiri
  semua credential aktif device.
- Tidak mengubah `trust_status` device — itu operasi terpisah (`device:revoke`
  pada level device).
- Credential dicabut, tidak dihapus: riwayat pencabutan adalah bukti.

### 5. Rotation

- Atomik dengan row lock pada credential aktif: dua rotasi bersamaan tidak bisa
  menghasilkan dua credential `ACTIVE`.
- Proof-of-possession mengikat device, fingerprint key baru, credential lama,
  nonce, dan waktu. Server memverifikasi signature atas waktu yang diklaim device
  (bukan jam server) lalu membandingkannya dengan jam server dalam jendela
  5 menit.
- Normalisasi presisi waktu di satu tempat (`rotateProofMessage`), supaya
  perbedaan presisi device/server tidak membuat signature sah ditolak.

### 6. Staging-key cleanup

`device_enrollment_keys` punya UNIQUE index fingerprint, tapi device `PENDING`
yang tidak pernah disetujui tidak punya jalur DELETE lain. Akibatnya TTL 24 jam
hanya membuat baris tidak terbaca, dan fingerprint **terkunci permanen** —
bentuk DoS yang bisa dipicu siapa saja yang bisa membuat pairing session.

Diperbaiki dengan bounded purge di dalam transaksi enroll, memakai
`idx_device_enrollment_keys_expires`. Tidak bergantung pada scheduled job.
Diuji oleh `TestStagingKeyKadaluarsaTidakMembekukanFingerprint`.

### 7. Concurrency handling

`isActiveSlotViolation` (unique index "satu credential ACTIVE per device")
dan `isUniqueViolation` (anti-cloning fingerprint) **satu sama lain SQLSTATE
23505**. Urutan pemeriksaan semula salah: `isUniqueViolation` dicek lebih dulu,
sehingga `isActiveSlotViolation` menjadi dead code dan rotasi bersamaan salah
dilaporkan sebagai key cloning (`DEVICE_ALREADY_ENROLLED`). Diperbaiki dengan
membalik urutan.

### 8. Secret containment

- Tidak ada kolom private key di database.
- Tidak ada endpoint yang mengembalikan secret apa pun.
- Tidak ada endpoint list/get credential.
- Audit tidak memuat private key, signature, maupun message yang ditandatangani.
- Fingerprint dihitung atas DER hasil parsing, bukan atas teks PEM.

---

## Tests

### Commands (sama dengan yang didokumentasikan di `docs/pairing.md` §dan `docs/testing.md`)

```
go build ./...
go vet ./...
go test ./... -count=1
go test ./... -race
```

### Results

| Command | Hasil |
|---|---|
| `go build ./...` | **PASS** (exit 0) |
| `go vet ./...` | **PASS** (exit 0) |
| `go test ./... -count=1` | **PASS** — 124 lulus, 0 gagal, 0 skipped |
| `go test ./... -race` | **PASS** — tidak ada data race terdeteksi |

### Per package

| Package | Test lulus |
|---|---|
| `internal/authn` | 6 |
| `internal/authz` | 2 |
| `internal/device` | 31 |
| `internal/httpapi` | 81 |
| `internal/ratelimit` | 4 |
| **Total** | **124** |

### Cakupan security regression yang diwajibkan

| # | Requirement | Test |
|---|---|---|
| 1 | Credential expired ditolak | `TestAuthenticateMenolakCredentialKedaluwarsa` |
| 2 | Credential belum berlaku ditolak | `TestAuthenticateMenolakCredentialBelumBerlaku` *(baru)* |
| 3 | Credential revoked ditolak | `TestAuthenticateSetelahCredentialDicabutDitolak` |
| 4 | Credential aktif diterima | `TestAuthenticateBerhasilUntukSignatureYangSah` |
| 5 | Rotation menghasilkan credential baru | `TestRotateCredentialSuksesMenggantiKeyMaterial` |
| 6 | Credential lama tak berlaku setelah rotation | `TestAuthenticateSetelahRotasi` |
| 7 | Revoke membuat credential tidak valid | `TestAuthenticateSetelahCredentialDicabutDitolak` |
| 8 | Lifetime 90 hari benar | `TestRotasiTidakMemperpanjangCredentialLama` |
| 9 | Timezone tidak menggeser expiry | `TestExpiryTidakBergeserSaatSessionTimeZoneBerubah` *(baru)* |
| 10 | Staging key tak membekukan fingerprint | `TestStagingKeyKadaluarsaTidakMembekukanFingerprint` |
| 11 | Rotasi konkuren tak dianggap key cloning | `TestRotasiBersamaanHanyaSatuYangBerhasil` |
| 12 | Secret tak bocor | `TestTidakAdaSecretDiResponseRotasi`, `TestTidakAdaSecretDiAudit`, `TestAuditPairingTidakBocorkanSecret`, `TestPairingListTidakBocorkanHash` |

Semua 12 requirement tercakup. Test #2 dan #9 dibuat pada sesi penutup karena
belum ada coverage-nya; test yang sudah ada tidak diduplikasi.

---

## Known Limitations

- **No Gateway yet.** `Authenticate` belum punya transport. Tidak ada WSS,
  protobuf, atau device agent. Semua itu Step 5.
- **No real rotation trigger yet.** Rotasi hanya bisa dipanggil lewat service
  dan endpoint HTTP. Tidak ada rotasi terjadwal, deteksi anomali, atau trigger
  otomatis — sengaja ditunda sesuai keputusan F4.
- **No attestation verification.** Field `attestation` sengaja **tidak ada** di
  request struct enrollment. Endpoint menolaknya secara eksplisit, bukan
  diam-diam mengabaikannya lalu memberi rasa aman semu. Android Key
  Attestation / Play Integrity belum diimplementasikan.
- **No scheduled `MarkExpiredToday` job.** Fungsinya ada dan sudah diuji, tetapi
  tidak ada scheduler yang memanggilnya. Ini **tidak** jarang menjadi lubang
  keamanan: kelayakan selalu dihitung dari `not_after`/`not_before` saat
  verifikasi, jadi lifecycle tidak bergantung pada job. Yang hilang hanya state
  `EXPIRED` yang eksplisit untuk dashboard dan laporan.
- **In-flight auth vs concurrent rotation.** Rotasi mengunci baris credential
  dan atomisitasnya sudah diuji, tetapi request autentikasi yang sedang berjalan
  persis saat rotasi commit bisa menyelesaikan dengan key lama. Ini perilaku
  normal sistem apa pun yang memakai key-based auth, dan akan ditangani di
  level Gateway.
- **Single-node deployment assumptions.** Belum ada yang settling soal multi-node
  untuk job terjadwal dan rate limit in-memory. Tersisa untuk fase berikutnya.

---

## Formatting Incident

**Formatting incident: yes**

| Aspek | Detail |
|---|---|
| **Scope** | 17 file |
| **Nature** | gofmt-only / semantically inert |
| **Recovery** | Tidak dilakukan karena tidak ada Git/backup |
| **Future rule** | Format only explicitly edited files |

**Kronologi.** Perintah `go fmt ./internal/...` dijalankan untuk memeriksa
formatting, dan ternyata ikut menulis ulang 17 file yang **tidak** disentuh dalam
pekerjaan Step 4 — termasuk `internal/audit/service.go`,
`internal/authn/password.go`, `internal/authz/resolver.go`, `internal/db/pool.go`,
`internal/family/service.go`, dan lainnya. Repository ini tidak punya Git dan
tidak punya backup, sehingga file asli tidak dapat dipulihkan. Perubahan
semuanya kosmetik (whitespace/alignment/import grouping) dan tidak mengubah
perilaku apa pun; `build`, `vet`, `test`, dan `race` semuanya tetap hijau
setelah kejadian itu. Diff repo lebih lebar dari yang seharusnya, dan itu
konsekuensi yang perlu diketahui developer saat review.

**Aturan untuk sesi berikutnya.** Jangan pernah menjalankan `go fmt ./...` atau
`go fmt ./<paket>/...` di repository ini. Gunakan `gofmt -w` pada daftar file
yang benar-benar diedit saja, atau `gofmt -l` untuk checking tanpa menulis.

---

## Next Step

**Step 5 — Gateway Foundation**

Yang sudah jelas masuk lingkup Step 5 (untuk konteks, belum dikerjakan):

- Transport device-to-server dan model trust-nya.
- Endpoint autentikasi device yang polymorph dari `Authenticate` service F2.
- Mekanisme challenge/nonce level protocol.
- Pemicu rotasi nyata (terjadwal / deteksi anomali) yang ditunda di F4.
- Device agent.
- Job terjadwal yang memanggil `MarkExpiredToday`.

**Gateway belum diimplementasikan dan tidak boleh dimulai sebelum developer
meninjau checkpoint ini.**

---

## Stop Condition

**STOP. Do not implement Step 5.**

Implementasi dihentikan pada akhir Step 4. Tidak ada Gateway, tidak ada Rust
agent, tidak ada attestation. Menunggu review developer.
