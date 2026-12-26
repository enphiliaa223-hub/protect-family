# docs/android-testing.md

## Status
- Tanggal: 2026-12-24
- Build diuji: debug + release APK berhasil dibangun dan diverifikasi (`aapt2 dump badging`).
- Install device nyata: **BELUM DIVERIFIKASI** (`adb devices` tidak menunjukkan device/emulator).

## Artefak APK
- Debug: `rust/target/debug/apk/ProtectionFamily.apk` (signed debug keystore).
- Release: `rust/target/release/apk/ProtectionFamily.apk` (signed debug keystore lokal untuk verifikasi; **bukan** production signing).

## Verifikasi yang sudah dilakukan
- `cargo apk2 build --target aarch64-linux-android --lib` (debug) — sukses.
- `cargo apk2 build --target aarch64-linux-android --lib --release` — sukses.
- `aapt2 dump badging` — package `com.familycontrol.protection`, minSdk 26, targetSdk 36, native-code `arm64-v8a`, launchable `android.app.NativeActivity`.
- Manifest (hasil build sebelumnya diverifikasi): `usesCleartextTraffic=false`, `allowBackup=false`, INTERNET permission.

## Lingkungan build
- SDK: `C:\Users\Lenovo\devtools\android-sdk` (platform 36, build-tools 36.0.0, NDK 30.0.16248370).
- JDK: `C:\Users\Lenovo\devtools\jdk17\jdk-17.0.21.1+2` (wajib; JDK 26 memicu d8 error).
- Rust: `rustc 1.100.1`, `cargo-apk2 1.7.0`.

## Keamanan / konfigurasi endpoint
- App client saat ini mendukung `http://` saja (tanpa TLS stack di klien). Manifest menolak cleartext (`usesCleartextTraffic=false`) — ini aman secara default tetapi berarti endpoint HTTP lokal **akan diblokir** oleh policy Android kecuali melalui channel aman.
- Untuk pengujian lokal aman:
  - Emulator: gunakan `adb reverse tcp:8080 tcp:8080` lalu set `FCP_API_BASE=http://127.0.0.1:8080` saat build; pertimbangkan network security config khusus debug bila diperlukan (tidak diaktifkan default).
  - Device fisik: gunakan endpoint HTTPS tepercaya (reverse proxy/TLS terminator) — direkomendasikan.
- Token saat ini disimpan in-memory saja (tidak plaintext file). Persistensi aman Android Keystore/JNI masih TODO.

## Langkah uji manual (device/emulator)
1. Nyalakan emulator/device, pastikan `adb devices` menampilkan device.
2. Install: `adb install -r rust\target\debug\apk\ProtectionFamily.apk`
3. Jalankan API: `cargo run -p fcp-api` (env FCP_DATABASE_URL, FCP_PAIRING_PEPPER).
4. Buka app, lewati onboarding, pilih "Jelajahi dengan data demo" (harus menampilkan banner DEMO) atau login ke server LIVE.
5. Verifikasi: tidak crash, navigasi Home/Devices/Security/Activity/Settings/Profile, logout, error message saat backend unreachable.
6. Ambil log: `adb logcat | findstr fcp_app`.

## Risiko tersisa
- Belum ada verifikasi runtime di device nyata.
- HTTP-only client + cleartext disabled = perlu keputusan konfigurasi endpoint sebelum uji LIVE di Android.
- Token tidak persisten; logout/login ulang setelah restart.
