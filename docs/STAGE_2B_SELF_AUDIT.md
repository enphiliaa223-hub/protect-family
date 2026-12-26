# Stage 2B — Self-Audit (HTTPS Transport Security)

Tanggal: 2026-03-25
Mode: self-audit (bukan audit independen). Audit dilakukan sebelum perubahan; satu perbaikan minimal diterapkan setelah temuan.

## 1. Ruang lingkup audit
File diperiksa:
- `rust/crates/fcp-app/src/http.rs`
- `rust/crates/fcp-app/src/api.rs`
- `rust/crates/fcp-app/src/lib.rs`
- `rust/crates/fcp-app/Cargo.toml`
- `rust/crates/fcp-app/android/resources/values/styles.xml` (manifest-related resources; manifest dihasilkan dari Cargo metadata)

Tidak diubah: Stage 2A, migration lama, backend Go, GUI, fcp-api/fcp-core.

## 2. Temuan audit

### T1 — TLS certificate/hostname/SNI (positif)
- Bukti: `http.rs` `tls_config()` membangun `rustls::ClientConfig` dengan `webpki_roots::TLS_SERVER_ROOTS` (no trust override di production path). `request_with_tls_config()` membuat `ServerName::try_from(parsed.host.clone())` dan `ClientConnection::new(config, server_name)`.
- Validasi chain + hostname dilakukan oleh rustls verifier default. Tidak ada opsi disable verify/accept invalid cert.
- SNI: hostname diberikan ke `ServerName`/`ClientConnection`.
- TLS downgrade: dibatasi oleh `with_safe_default_protocol_versions()` (rustls safe defaults; TLS 1.2/1.3 sesuai dukungan rustls 0.23). Tidak ada fallback plaintext.
- Expired/unknown issuer/untrusted: tertutup oleh verifier; error dipetakan (`map_tls_err`).

Risiko sisa: trust store adalah webpki-roots bundle (bukan OS trust store). Cocok untuk public CA; private CA butuh keputusan desain aman.

### T2 — HTTP non-local rejection / dev-prod separation (positif dengan catatan)
- Bukti: `parse_base_inner()` menolak scheme selain http/https; menolak `http://` non-lokal (`is_local_dev_host` hanya localhost/127.0.0.1/::1/10.0.2.2).
- Manifest Android tetap `uses_cleartext_traffic=false`.
- Catatan: default Android base masih `http://10.0.2.2:8080` (`lib.rs resolve_base`). Ini host lokal emulator, diizinkan client-side, tetapi akan diblokir oleh cleartext policy OS Android. Bukan bypass keamanan; namun konfigurasi dev Android butuh HTTPS lokal/tunnel.

### T3 — Timeout / hang (sebagian)
- Positif: `TcpStream::connect_timeout` (4s), `set_read_timeout`/`set_write_timeout` (12s) dipasang sebelum TLS. Handshake/read/write TLS lewat `StreamOwned` memakai timeout socket per operasi.
- Keterbatasan: DNS resolve (`to_socket_addrs`) tidak punya timeout eksplisit (keterbatasan std). Risiko hang tergantung resolver OS.
- Keterbatasan: timeout adalah per operasi, bukan batas total wall-clock untuk seluruh request/handshake+body.

### T4 — Response parsing / memory safety (diperbaiki)
- Temuan sebelum perbaikan: HTTP dan HTTPS membaca respons tanpa batas ukuran (`read_to_end` / loop append tanpa limit). Chunked decoder juga tanpa limit akumulasi. Server jahat/bug bisa menyebabkan pemakaian memori besar (DoS lokal proses client).
- Bukti: `http.rs` sebelum perbaikan: `read_to_end(&mut raw)` dan loop `raw.extend_from_slice(&buf[..n])` tanpa cap; `decode_chunked` menambah `out` tanpa cap.
- Perbaikan minimal: tambah `MAX_RESPONSE_BYTES = 2 MiB` dan `read_to_end_limited()`; HTTPS loop menolak saat melebihi limit; chunked decoder menolak saat akumulasi melebihi limit.
- Regression test: `oversized_response_is_rejected`.
- Risiko sisa: batas 2 MiB adalah batas konservatif untuk API JSON saat ini; jika ada endpoint sah yang lebih besar perlu penyesuaian eksplisit.

### T5 — Response framing / parsing (catatan)
- Parser mencari `\r\n\r\n`, membaca status line, mendeteksi `Transfer-Encoding: chunked` sederhana (substring), decode chunked dasar.
- Tidak mendukung trailer chunked penuh, tidak memvalidasi Content-Length terhadap body, tidak mendukung compressed encoding (tidak diminta; Accept tidak menawarkan compression).
- Karena request memakai `Connection: close`, pembacaan sampai EOF/timeout dapat diterima untuk kasus normal. Cap ukuran membatasi dampak.

### T6 — Error handling / resource cleanup
- Error TLS/io dipetakan ke pesan manusiawi. Token tidak dicetak.
- `TcpStream`/`StreamOwned` drop saat keluar scope (RAII). Tidak ada resource leak jelas.
- `api.rs` memetakan network error ke `ApiErr` status 0 code `NETWORK` (aman untuk UI).

### T7 — Input/header safety
- Token Authorization hanya dikirim jika tidak mengandung CR/LF.
- Method/path berasal dari kode internal (bukan input user bebas). Base URL diparse/validasi terbatas.

## 3. Perbaikan yang dilakukan
- `rust/crates/fcp-app/src/http.rs`:
  - tambah `MAX_RESPONSE_BYTES` (2 MiB)
  - tambah `read_to_end_limited()`
  - batasi pembacaan HTTP/HTTPS dan chunked decode
  - tambah test `oversized_response_is_rejected`
- Tidak ada perubahan keamanan yang melemahkan TLS/verifikasi.

## 4. Test sebelum/sesudah
Sebelum perbaikan T4 (sesi ini, setelah implementasi awal Stage 2B): test http/app yang ada lulus (10 tests) tetapi belum ada cap ukuran respons.
Sesudah perbaikan T4: test fcp-app lulus (11 tests).

## 5. Hasil test aktual (berurutan)
1. `cargo test -p fcp-app --lib` — PASS (11 passed, 0 failed)
2. `cargo test -p fcp-core` — PASS (17 passed, 0 failed)
3. `cargo test -p fcp-api --lib` — PASS (16 passed, 0 failed)
4. `cargo test -p fcp-api --test api_flow` — BLOCKED/ENV FAIL (8 failed; semua `PoolTimedOut` ke `127.0.0.1:5433`; `Test-NetConnection 127.0.0.1 -Port 5433` = False; proses postgres terlihat ada tapi port tidak menerima koneksi. Tidak ada perubahan DB/kode fcp-api.)
5. `cargo clippy -p fcp-app --all-targets` — PASS (tanpa warning dari fcp-app)

## 6. Platform yang benar-benar diuji
- Host Windows (compile + unit tests fcp-app/fcp-core/fcp-api lib).
- Tidak diuji: Android emulator/device runtime, Linux runtime, macOS runtime, endpoint HTTPS production nyata, DB integration (terblokir env).

## 7. Android compatibility (audit statis)
- `usesCleartextTraffic=false` tetap ada (Cargo metadata Android). 
- Rustls/webpki-roots/ring adalah dependency yang umumnya bisa dibangun untuk Android, tetapi build APK/runtime Android **belum diverifikasi** pada sesi ini.
- Default endpoint Android `http://10.0.2.2:8080` tidak kompatibel dengan cleartext-off pada OS Android; perlu endpoint HTTPS/tunnel untuk uji LIVE.

## 8. Risiko yang belum diselesaikan
- DB integration test belum rerun karena Postgres 127.0.0.1:5433 tidak reachable.
- Tidak ada verifikasi runtime Android/emulator/device.
- DNS resolve std blocking (tanpa timeout khusus).
- Trust store webpki-roots saja (tidak ada OS trust/private CA strategy).
- Parser HTTP custom minimal (bukan full HTTP client); aman untuk API JSON sederhana tetapi bukan general-purpose.
- Belum ada uji terhadap server HTTPS production/real cert chain di jaringan nyata.

## 9. Verdict
**PARTIALLY VERIFIED**

Alasan: verifikasi lokal host PASS untuk target yang bisa dijalankan; ada perbaikan nyata (response size cap) + regression test; tetapi verifikasi Android runtime, DB integration, dan HTTPS endpoint nyata masih belum bisa dibuktikan.
