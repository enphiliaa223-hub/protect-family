# Stage 2B — Final Review (HTTPS + Response Limit)

Tanggal: 2026-12-26
Reviewer: OpenCode (self-review, bukan audit independen)

## 1. File yang diperiksa
- `rust/crates/fcp-app/src/http.rs` (fokus utama)
- Konteks terkait (tidak diubah): `rust/crates/fcp-app/src/api.rs`, `rust/crates/fcp-app/src/lib.rs`, `rust/crates/fcp-app/Cargo.toml`

## 2. Temuan dan tingkat risiko

### F1 — Batas ukuran respons 2 MiB (VERIFIED dengan perbaikan kecil)
- Bukti: `MAX_RESPONSE_BYTES = 2 * 1024 * 1024` (`http.rs`).
- Jalur HTTP: `read_to_end_limited(..., MAX_RESPONSE_BYTES)` dipakai (tidak ada `read_to_end` tanpa batas).
- Jalur HTTPS: loop baca TLS menolak saat `raw.len() + n > MAX_RESPONSE_BYTES`.
- Chunked decode: akumulasi decoded body ditolak saat `out.len() + size > MAX_RESPONSE_BYTES`.
- Respons tepat 2 MiB: diterima (`>` bukan `>=`) — dibuktikan test `exact_limit_response_is_accepted`.
- Respons > 2 MiB: ditolak — dibuktikan test `oversized_response_is_rejected`.
- Content-Length invalid/terlalu besar: **tidak dipercaya** (client tidak memakai Content-Length untuk alokasi/keputusan). Pembacaan tetap dibatasi MAX_RESPONSE_BYTES; respons dengan Content-Length invalid tetap bisa diproses aman bila body aktual valid — dibuktikan test `invalid_content_length_is_ignored_safely`.
- Risiko sisa (rendah): header tidak punya limit terpisah; header+body total dibatasi oleh MAX_RESPONSE_BYTES.

### F2 — Integer overflow pada pengecekan ukuran (DIPERBAIKI, risiko rendah)
- Bukti sebelum: perbandingan `raw.len() + n > ...` / `out.len() + size > ...` dan `rest.len() < size + 2`.
- Dampak teoritis: overflow usize pada release bisa melewati guard (praktis sangat kecil karena cap 2MiB, tapi tidak aman secara defensif).
- Perbaikan minimal: gunakan `checked_add(...).unwrap_or(usize::MAX)` untuk guard ukuran, dan `checked_add` untuk `size + 2` chunk.

### F3 — Robustness read EOF/reset setelah data diterima (DIPERBAIKI kecil)
- Bukti saat pengujian: server lokal menutup koneksi setelah kirim respons menyebabkan `ConnectionReset/Aborted` pada Windows; client sebelumnya mengembalikan error meski data sudah diterima.
- Perbaikan minimal: `read_to_end_limited` memperlakukan `ConnectionReset/ConnectionAborted/UnexpectedEof` sebagai EOF bila sudah ada data (`!out.is_empty()`), konsisten dengan toleransi TLS path. Jika respons terpotong/tidak lengkap, parsing tetap gagal (mis. header/body tidak lengkap).
- Risiko: menerima partial response hanya sampai layer parsing; tidak ada bypass size limit.

### F4 — TLS/HTTPS (tidak diubah, terverifikasi oleh test existing)
- Cert chain + hostname/SNI verification aktif (rustls + webpki roots). Invalid cert ditolak; hostname mismatch ditolak.
- HTTP non-lokal ditolak; localhost/127.0.0.1/::1/10.0.2.2 diizinkan.

## 3. Perbaikan yang dilakukan
- `rust/crates/fcp-app/src/http.rs`
  - harden overflow guard (`checked_add`) pada HTTP/TLS/chunked path.
  - `read_to_end_limited`: toleransi reset/abort/unexpected EOF hanya jika data sudah ada.
  - tambah tests: exact-limit, chunked oversized decode, invalid Content-Length safe, normal HTTP response.

Tidak ada perubahan ke Stage 2A, migration, DB, backend Go, GUI, manifest policy.

## 4. Test yang benar-benar dijalankan
1. `cargo test -p fcp-app --lib`
2. `cargo test -p fcp-core`
3. `cargo test -p fcp-api --lib`
4. `Test-NetConnection 127.0.0.1 -Port 5433 -InformationLevel Quiet` (cek DB)
5. `cargo clippy -p fcp-app --all-targets`

Tidak dijalankan: `cargo test -p fcp-api --test api_flow` (DB 5433 tidak reachable).

## 5. Hasil test
- `cargo test -p fcp-app --lib` — PASS (15 passed, 0 failed). Termasuk: normal HTTPS, invalid cert rejected, hostname mismatch rejected, connection failure, HTTP normal, invalid Content-Length ignored safely, exact 2MiB accepted, over-limit rejected, chunked oversized decode rejected.
- `cargo test -p fcp-core` — PASS (17 passed, 0 failed).
- `cargo test -p fcp-api --lib` — PASS (16 passed, 0 failed).
- DB check port 5433 — False (tidak reachable).
- `cargo clippy -p fcp-app --all-targets` — PASS (Finished; warning yang muncul adalah duplicate warning pre-existing workspace/fcp-app lama, bukan error).

## 6. Risiko yang masih tersisa
- `api_flow` integration test belum bisa dijalankan karena Postgres 127.0.0.1:5433 down/unreachable di environment.
- Android runtime/emulator/device belum diverifikasi.
- DNS resolve std blocking (tanpa timeout khusus).
- Trust store webpki-roots only (bukan OS/private CA).
- Parser HTTP custom minimal; header tidak punya limit terpisah selain total raw cap 2MiB.

## 7. Status akhir
**PARTIALLY VERIFIED**

Alasan: perbaikan+regresi lokal untuk batas respons/TLS path lolos; verifikasi DB integration dan Android runtime masih belum bisa dibuktikan.
