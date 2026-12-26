# Stage 2B — HTTPS Transport Security

Tanggal: 2026-03-25
Status: **PARTIALLY COMPLETE** (implementasi HTTPS client + tests PASS; verifikasi Android APK/device dan integrasi end-to-end TLS nyata belum dilakukan)

## 1. Kondisi sebelum implementasi
- `rust/crates/fcp-app/src/http.rs` adalah HTTP/1.1 blocking client custom yang **hanya mendukung `http://`** dan menolak `https://` secara eksplisit.
- `rust/crates/fcp-app/src/api.rs` memakai `crate::http::request` untuk semua call API (health, auth, family, devices, audit, pairing). Tidak ada HTTP client lain di app.
- `rust/crates/fcp-app/src/lib.rs` default base: Android `http://10.0.2.2:8080`, desktop `http://127.0.0.1:8080`, override via `FCP_API_BASE` / env.
- `rust/crates/fcp-app/Cargo.toml` tidak punya dependency TLS.
- Android manifest metadata: `uses_cleartext_traffic = false`, `allow_backup = false`, permission INTERNET.
- Tidak ada hardcoded production URL (base berasal dari env/default lokal).

## 2. Masalah yang ditemukan
- HTTPS belum didukung sama sekali di client app (blocker untuk endpoint TLS).
- Tidak ada certificate chain validation / hostname verification karena tidak ada TLS stack.
- Konfigurasi default Android (`http://10.0.2.2:8080`) bertentangan dengan kebijakan cleartext-off manifest (akan diblokir OS Android). Ini bukan bug baru dari perubahan ini, tapi risiko konfigurasi dev.
- Tidak ada pemisahan policy dev/production untuk skema endpoint.

## 3. File yang diubah
- `rust/crates/fcp-app/Cargo.toml` (tambah dependency TLS + dev-dependency test)
- `rust/crates/fcp-app/src/http.rs` (implementasi HTTPS/TLS, parsing/policy, error mapping, tests)

Tidak diubah: `api.rs` (kontrak call tetap), `lib.rs`, GUI, migrations, fcp-api/fcp-core, backend Go, manifest (tetap `usesCleartextTraffic=false`).

## 4. Dependency yang ditambahkan / diubah
Ditambahkan (fcp-app):
- `rustls = { version = "0.23", default-features = false, features = ["ring", "logging", "std", "tls12"] }`
- `rustls-pki-types = "1"`
- `webpki-roots = "0.26"`

Dev-dependency (test only):
- `rcgen = "0.12"`

Alasan: Rustls untuk TLS; ring crypto provider (fitur eksplisit); webpki-roots sebagai trust store bawaan; rcgen untuk membuat CA/server cert lokal pada test.

## 5. Arsitektur HTTPS setelah implementasi
- `parse_base_inner()` menerima `https://` dan `http://`.
- `https://`: TCP connect + TLS handshake via `rustls` (`ClientConnection`/`StreamOwned`) + HTTP/1.1 request yang sama.
- `http://`: hanya diizinkan untuk host dev lokal (`localhost`, `127.0.0.1`, `::1`, `10.0.2.2`). Host non-lokal via HTTP ditolak dengan error yang mengarahkan ke HTTPS.
- Timeout tetap: connect 4s, read/write 12s. `Connection: close`.
- Error mapping: timeout, connection refused/reset, DNS resolve, TLS/certificate/handshake, invalid response.
- API client (`api.rs`) tidak diubah; tetap memakai `http::request()`.

## 6. Certificate validation
- TLS config memakai `rustls::ClientConfig` dengan `RootCertStore` dari `webpki_roots::TLS_SERVER_ROOTS`.
- Certificate chain validation: aktif (default verifier rustls + root store).
- Hostname verification/SNI: aktif (`ServerName::try_from(host)` + rustls verification).
- Tidak ada opsi untuk menonaktifkan verifikasi, menerima cert invalid, atau insecure TLS.
- Test membuktikan: cert tidak dipercaya ditolak; hostname mismatch ditolak.

## 7. Android compatibility
- Manifest tetap `usesCleartextTraffic=false` (tidak diubah).
- Kode client sekarang mendukung `https://` sehingga endpoint production HTTPS bisa dipakai.
- Default Android masih `http://10.0.2.2:8080` (dev emulator) — ini akan diblokir oleh cleartext policy OS Android kecuali environment dev menggunakan tunnel/konfigurasi khusus. Untuk LIVE Android, base URL harus HTTPS yang valid.
- Build APK / runtime Android tidak diuji pada pass ini (tidak ada device/emulator yang diverifikasi). Kompatibilitas Android dianggap **belum terverifikasi runtime**.

## 8. Windows/Linux compatibility
- Kode menggunakan std TCP + rustls (cross-platform). Tidak ada API khusus Windows/Linux.
- Tes host Windows (cargo test -p fcp-app --lib) PASS.
- Linux/macOS runtime tidak dieksekusi di environment ini (belum terverifikasi).

## 9. Daftar test
`fcp-app` (`src/http.rs` tests):
1. `parse_https_base`
2. `parse_https_base_with_port_and_prefix`
3. `parse_http_localhost_allowed`
4. `parse_http_emulator_allowed`
5. `parse_http_non_local_rejected`
6. `parse_rejects_unknown_scheme`
7. `https_valid_cert_works` (local TLS server + CA dipercaya test-only)
8. `https_invalid_cert_is_rejected` (default trust store tidak percaya CA test)
9. `https_hostname_mismatch_is_rejected`
10. `https_connection_failure_is_reported`

Regresi:
- `cargo test -p fcp-core` 
- `cargo test -p fcp-api --lib`
- `cargo test -p fcp-api --test api_flow` (butuh DB lokal)

## 10. Hasil test aktual
- `cargo test -p fcp-app --lib` — **PASS** (10 passed, 0 failed).
- `cargo test -p fcp-core` — **PASS** (17 passed, 0 failed).
- `cargo test -p fcp-api --lib` — **PASS** (16 passed, 0 failed).
- `cargo test -p fcp-api --test api_flow` — **BLOCKED/ENV FAIL** (8 failed, semua `PoolTimedOut` koneksi ke Postgres 127.0.0.1:5433; proses postgres terlihat ada tapi port 5433 tidak menerima koneksi TCP di environment saat ini. Bukan akibat perubahan Stage 2B; tidak ada file fcp-api disentuh).
- `cargo clippy -p fcp-app --all-targets` — **PASS** (no warnings from fcp-app). `cargo clippy --workspace --all-targets` masih memunculkan warning lama fcp-core/fcp-api yang sudah ada sebelumnya.

## 11. Risiko yang masih tersisa
- Android runtime/APK belum diverifikasi dengan endpoint HTTPS nyata.
- Trust store memakai webpki-roots bundle (bukan OS trust store). Ini aman untuk public CA umum, tapi perlu keputusan jika deployment memakai private CA enterprise.
- Tidak ada pinning cert (tidak diminta; pinning butuh proses rotasi).
- Default Android base masih HTTP lokal (ditolak OS oleh cleartext policy) — bisa membingungkan saat dev device tanpa tunnel/HTTPS lokal.
- Belum ada mekanisme konfigurasi build-time untuk production URL resmi (hanya env/build-time string existing).
- fcp-api integration tests tidak bisa dikonfirmasi ulang di pass ini karena DB lokal tidak reachable.

## 12. Fitur yang belum selesai
- Verifikasi build APK + koneksi HTTPS di emulator/device nyata.
- Dukungan private CA/internal PKI (jika dibutuhkan) dengan mekanisme aman yang disetujui.
- Observability/telemetry TLS error lebih terstruktur (saat ini string error manusiawi).
- Keputusan endpoint dev Android yang kompatibel dengan cleartext-off (HTTPS lokal atau tunnel terdokumentasi).

## 13. Status akhir
**PARTIALLY COMPLETE**

Alasan: HTTPS + cert/hostname validation + tests lulus untuk jalur client yang diubah; tetapi verifikasi Android runtime/real TLS endpoint dan rerun integration fcp-api terblokir environment.
