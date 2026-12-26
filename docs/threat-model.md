# Threat Model (Awal)

Status: **Phase 0 drafter v0.1**. Disusun dengan pendekatan STRIDE + trust zones. Akan diperluas setiap phase sesuai fitur.

## 1. Aset yang dilindungi

| Aset | Sensitivitas | Lokasi |
|---|---|---|
| Akun user, credential, refresh token | Tinggi | DB auth, secrets |
| Identitas & data device (family, groups) | Sedang | DB |
| Policy (konfigurasi kontrol family) | Tinggi (bila diubah = berdampak banyak device) | DB + device |
| Audit log | Tinggi (integritas) | DB audit |
| Data telemetry/non-pribadi device | Rendah–sedang | DB |
| Data pribadi *publik* (nama, peran) | Sedang | DB |
| Data pribadi *privasi* (lihat `privacy.md`) | Tinggi — dihindari agar tidak tersimpan | n/a |

Prinsip `privacy.md`: data yang tidak dikumpulkan tidak perlu diamankan.

## 2. Trust zones

```text
Zone CLOUD        — server, DB, secrets, CI        → trust tertinggi, akses fisika/logika dijaga
Zone TRUSTED_DEV  — agent TRUSTED (device cert)    → semi-trusted
Zone ADMIN_USER   — owner/guardian (sesi user)      → semi-trusted, MFA
Zone MEMBER_USER  — adult/restricted member         → least privilege
Zone EXTERNAL     — internet, feed intel, push svc  → untrusted
Zone USER_DEVICE  — browser/HP user (tidak di-manage) → untrusted
```

Trust boundaries utama:
- **B1**: Internet ↔ api/gateway (TLS, authn, rate limit).
- **B2**: Agent ↔ device-gateway (device cert, protobuf, ack; agent tidak boleh menyamar device lain).
- **B3**: Service ↔ DB (credential terbatas, peer auth).
- **B4**: User web ↔ api (token short-lived, scope family; server-side authorization wajib).
- **B5**: Feed intel/eksternal (input tidak dipercaya, sanitasi).

## 3. Attacker & motivasi

| Attacker | Motivasi | Akses |
|---|---|---|
| Eksternal / internet | Mencoba akses API, abuse endpoint, phish member | Remote |
| Anggota family yang disusupi (credential/device dicuri) | Mencuri akses ke device anak / data | User token |
| Anggota yang menyalahgunakan peran (escalation) | Guardanging device di luar scope, baca audit | User token |
| Penyerang terhadap device agent (malware di perangkat) | Mengambil policy/telemetry, ikut gateway | Physical/device |
| Insider cloud (operator/dev) | Mengekspos data, memanipulasi audit | Kredensial internal |
| Supply chain (dependensi/agent binary) | Injeksi backdoor | CI/build/update channel |
| Attacker pairing (QR/code dicuri) | Mendaftarkan device palsu ke family | Physical/social |

## 4. Analisis STRIDE per area utama

Legend: M=mitigasi yang dirancang sekarang, R=risiko sisa.

### Auth & sesi web
- **Spoofing** — password theft → M: argon2id, MFA opsional-awal/wajib-bila-sensitif, refresh token rotation.
- **Tampering** — token dimodifikasi → M: JWT/Opaque signed, signature & exp validated server-side.
- **Repudiation** — tindakan disangkal → M: audit log append-only + hash chain.
- **Information disclosure** — token di log/history → M: cookie flags httpOnly/secure, no secrets di log.
- **DoS** — brute force login/enroll → M: rate limiting + throttling per account/IP. R: distributed bot tanpa MFA tetap mungkin → backlog phase hardening.
- **Elevation** — user client kirim `role_id`/`permission` → M: SEMUA permission diverifikasi server-side; field klaim dari client diabaikan.

### Device gateway & agent
- **Spoofing** — device palsu enroll → M: pairing one-time + expires + approval guard berizin sebelum `TRUSTED`, device cert unik, fingerprint. **Attestation bukan kontrol di Phase 2** (belum ada verifier); possession kode adalah satu-satunya bukti possession → lihat `pairing.md` §6.1.
- **Tampering** — instruksi diubah di transit → M: TLS 1.3, cert pinned; pesan protobuf punya idempotency/seq.
- **Repudiation** — device menyangkal menerima policy → M: policy state sync + **ack required** + audit `POLICY_ACK`.
- **Information disclosure** — agent bocor telemetry berlebih → M: hanya field yang disetujui (data minimization kontraktual, `privacy.md`).
- **DoS** — banyak agent koneksi → M: connection budget per family/device, backoff.
- **Elevation** — agent kirim pesan seolah device target lain → M: identitas agent vs target instruction diverifikasi per-frame; device tidak bisa kirim instruksi atas nama device lain.

### Policy engine
- **Tampering** — policy dimodifikasi tanpa approval → M: versioning, `created_by` audit, DRY-RUN di env uji sebelum ACTIVE.
- **Elevation** — policy target device di luar permission pembuat → M: target tervalidasi di scope pembuat (guardian hanya untuk device milik grup yang diberikan).
- **DoS** — policy evaluasi tak terbatas → M: evaluasi duduk di constraint (compile ke rules, bukan exec arbitrary di runtime). **Rule: policy tidak berupa arbitrary code.**

### Audit
- **Tampering** — menghapus jejak → M: append-only + hash chain (Merkle) per family; write-only untuk service selain audit.
- **Information disclosure** — audit bocor → M: query terbatas permission `audit:read`, log tidak berisi secret/PII tak perlu.

### Komunikasi eksternal (intel, push)
- **Spoofing/Inject** — feed berbahaya → M: sumber allowlist, schema validation ketat, rate limit, tidak ada eksekusi.
- Supply-chain of feed: R — dimitigasi dengan minimalisasi modul di Phase 7.

## 5. Kontrol wajib yang disepakati (binding)

1. Server-side authorization untuk semua operasi sensitif (Development Rule 6 & 7).
2. `user_id`, `role`, `device_id`, `permission`, `price` (bila ada) dari klien selalu dianggap *claims*, bukan fakt; tervalidasi ulang.
3. Tidak ada secret di source code atau client bundle.
4. Semua koneksi device memakai device identity kriptografis, bukan IP/hostname (Development Rule & `device-lifecycle.md`).
5. Retrofit: setiap endpoint baru wajib masuk threat review singkat sebelum merge (DevSecOps gate di PR).
6. Rate limiting wajib pada: login, pairing, assistance, endpoint publik.
7. Log tidak berisi credential/token/OTP.
8. Secret management terpusat (`security.md`).

## 6. Risiko sisa yang diterima (tercatat)

- Smartphone user tanpa hardware keamanan (biometric weak) → dimitigasi MFA bila diaktifkan.
- Phishing terhadap member (akun & OTP) tidak sepenuhnya dapat dicegah platform; dikurangi lewat edukasi + alert (bukan janji deteksi 100%).
- Proprietary/closed OS (iOS tanpa MDM) tidak dapat enforce penuh → capability matrix membatasi ekspektasi (RULE 4).
- Insider dengan akses database tetap dapat membaca data yang ada; mitigasi via least privilege + jurusan "data tidak dikumpulkan".
- **Attestation device belum tersedia di Phase 2** (revisi 2026-09-27). Tidak ada verifier, penyimpanan, atau pengujian untuk attestation, sehingga platform tidak membalas atas integritas hardware device dan **tidak membuat security claim dari attestation**. Yang aktif: kode pairing one-time + TTL, approval guard berizin sebelum `TRUSTED`, dan device credential kriptografis unik. Risiko tersisa: device yang dikompromikan pada level OS tetap dapat berpura-pura sebagai device sah setelah pairing berhasil. Mitigasi sengaja ditunda ke fase Device Gateway / Device Identity; lihat `pairing.md` §6.1.
- **Kode fallback 8 digit dilindungi rate limit per-IP saja** (revisi 2026-09-27). Session-specific lockout ditolak karena dapat dipakai attacker untuk membatalkan pairing session korban. Untuk tebakan online tanpa bounded IP, ini bukan protection kuat; lihat `pairing.md` §6.2.
- **Owner boleh approve pairing miliknya sendiri** (revisi 2026-09-27). Dipilih agar family single-owner tidak deadlock dan initial setup tidak butuh dua akun. Yang dikunci adalah permission `pairing:approve` yang dicek server-side, approval yang diaudit, dan tidak adanya jalur approval alternatif yang lebih lemah. Policy `creator != approver` ditunda sebagai opsi konfigurasi future.

## 7. Review berkala

Threat model diperbarui di awal tiap phase baru dan wajib re-review saat: menambah plane komunikasi baru, menambah jenis data pribadi, menambah eksekusi kode, atau mengubah trust boundary.