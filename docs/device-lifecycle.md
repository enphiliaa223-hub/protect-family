# Device Lifecycle

Status: **Phase 0 drafter v0.1**. Menetapkan state dan transisi perangkat. Referensi: `domain-model.md`, `pairing.md`, `permissions.md`.

## 1. Prinsip

- `trust_status` adalah **derajat kepercayaan** device; terpisah dari online/offline (state koneksi).
- `UNKNOWN` adalah state valid — device yang *belum dikenali* dianggap tidak lebih berbahaya daripada dikenal; ia tidak mendapatkan akses kontrol.
- Transisi state adalah **event**; event sensitif selalu masuk `AuditLog`.

## 2. State

```text
UNKNOWN
   │   detected (belum enroll)
   ▼
PENDING ────────────────┐
   │   pairing verified │  approval / attestation gagal
   ▼                    ▼
TRUSTED ───────────► REJECTED (tidak tersimpan, credential dibuang)
   │  suspend              (final: tidak dapat jadi TRUSTED tanpa re-pairing baru)
   ▼
SUSPENDED ── (restore) ──► TRUSTED
   │  revoke
   ▼
REVOKED  (final)
```

- `UNKNOWN`: perangkat belum punya credential pada family. Belum bisa dikontrol.
- `PENDING`: enrollment dimulai; public key sudah diterima sebagai staging, menunggu approval guardian. **Belum ada credential** pada state ini.
- `TRUSTED`: aktif, terkoneksi, menerima policy/instruksi.
- `SUSPENDED`: tidak menerima instruksi aktif, data history dipertahankan; guardian dapat *restore* atau *revoke*.
- `REJECTED`: enrollment ditolak. Public key staging dibuang; karena credential baru terbit hanya saat approval, device ini tidak pernah punya credential.
- `REVOKED`: final; device harus menjalani enrollment ulang dengan credential baru; event `REVOKED` + alasan terekam.

## 3. Field yang menyertai

`device_id`, `name`, `platform`, `os_version`, `agent_version`, `model?`, `owner_user_id`, `family_id`, `trust_status`, `enrolled_at`, `last_seen_at`, `created_at`, `updated_at`, `revoked_at`, `revoke_reason`, `credential` → link ke `DeviceCredential`.

## 4. Transisi & pemilik aksi

| Dari | Ke | Pemicu | Actor | Syarat |
|---|---|---|---|---|
| UNKNOWN | PENDING | Agent menukar kode pairing (QR / 8 digit) | Device, setelah guardian membuat pairing | Pairing valid, belum terpakai, belum expired, belum revoked |
| PENDING | TRUSTED | Approval enrollment | Guardian/owner (`pairing:approve`) | Public key staging ada dan belum kedaluwarsa; **credential terbit saat approval**, atomik dengan transisi ini |
| PENDING | REJECTED | Guardian menolak, atau pairing bermasalah | Guardian/owner (`pairing:approve`) / server | Reason wajib; public key staging dibuang |
| TRUSTED | SUSPENDED | Guardian suspend | Guardian (`device:suspend`) | -- |
| SUSPENDED | TRUSTED | Guardian restore | Guardian (`device:unsuspend`) | -- |
| TRUSTED/SUSPENDED | REVOKED | Guardian revoke / abuse detection / user request | Guardian (`device:revoke`) / system | `revoke_reason` wajib |
| UNKNOWN | REVOKED | Device tidak pernah dipercaya | Guardian (`device:revoke`) | `revoke_reason` wajib |
| any | (soft-delete?) | Device dihapus dari family | Guardian/owner | history diarsipkan sesuai `privacy.md` |

Catatan Phase 2 (implementasi aktual):

- **Tidak ada transisi otomatis `PENDING → TRUSTED`.** Redeem kode pairing yang
  valid hanya menghasilkan `PENDING`. Naik ke `TRUSTED` selalu butuh aksi
  guard berizin. Ini adalah mitigasi utama terhadap "attacker pairing
  (QR/code dicuri)" di `threat-model.md` §4 (Device gateway & agent): memiliki kode hanya memberi hak
  mendaftar, bukan hak dipercaya.
- `REJECTED` dan `REVOKED` bersifat **final**: keduanya tidak punya outgoing
  transition, sehingga tidak dapat kembali `TRUSTED` tanpa pairing baru.
- Permission `device:pair` (membuat sesi pairing) **tidak** sama dengan izin
  menyetujui. Pemisahan ditegakkan server-side pada dua permission terpisah tersebut.
- Attestation **belum** menjadi security control di Phase 2; lihat
  `pairing.md` §6. Transisi `PENDING → REJECTED` akibat kegagalan attestation
  belum ada sampai verifier-nya tersedia.

Online/offline (koneksi) **tidak mengubah trust state**: `last_seen_at` diperbarui per heartbeat; device mati lama tidak otomatis REVOKED — alarm `HIGH` "device tidak terhubung" ditujukan ke guardian (`Roadmap Phase 4`).

## 4a. Credential lifecycle (terpisah dari trust)

Credential punya state sendiri yang **tidak** mengikuti `trust_status`:

```text
(belum ada baris)  --  approval  -->  ACTIVE  --  rotasi  -->  ROTATED   (terminal)
                                                -->  revoke   -->  REVOKED   (terminal)
                                                -->  lewat not_after --> EXPIRED (terminal)
```

- Setiap baris `device_credentials` berarti credential **sudah terbit**, yang hanya terjadi setelah authorized approval.
- `ROTATED` dan `REVOKED` tidak dapat kembali `ACTIVE` dan tidak boleh ditulis ulang menjadi status lain, karena itu menghapus bukti bahwa suatu key pernah tidak berlaku.
- `EXPIRED` dihitung dari `not_after` (jam server, UTC) saat verifikasi. Penandaan `EXPIRED` yang tersimpan hanya untuk laporan; kelayakan tidak bergantung padanya.
- **Mencabut credential tidak mengubah `trust_status` device.** Device `TRUSTED` + credential `REVOKED` adalah kondisi yang valid: device masih terdaftar dan punya DEVICE identity, tetapi tidak bisa lagi diautentikasi.
- Rotasi hanya untuk device `TRUSTED`, butuh `device:rotate`, dan berjalan atomik dengan row lock sehingga dua rotasi bersamaan tidak menghasilkan dua credential `ACTIVE`.
- Rotasi memberi credential baru masa berlaku penuh 90 hari; credential lama **tidak** diperpanjang.
## 5. Operasi guardian yang didukung (Phase 2+)

- Revoke device (dengan reason + audit).
- Rename device (dengan `updated_by`).
- Suspend / restore.
- Transfer device antar family (dikonfirmasi kedua sisi; credential lama dicabut, re-enroll).
- Lihat riwayat device (`DeviceEvent`) — dengan permission `device:history`.

## 6. Offline-first

- Device offline tetap memegang konfigurasi policy terakhir dengan **expiry & version**.
- Saat konfigurasi mendekati expiry dan device offline, agent bertahan pada `SAFE_DEFAULT` (tidak menjadi "tidak aman" otomatis), lihat `roadmap.md` Phase 3 / `open-decisions.md`.
- Re-sync saat koneksi kembali; konflik diselesaikan dengan versi tertinggi + ack.

## 7. Enroll ulang

- REVOKED → enrollment baru = sesi pairing baru (one-time token baru). Tidak ada "reuse kredensial lama".
- Device yang sudah punya credential aktif tidak dapat pair ulang pada family yang sama sampai credential dicabut (mencegah replikasi identity).