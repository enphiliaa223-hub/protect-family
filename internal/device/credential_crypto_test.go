// credential_crypto_test.go — test cryptography murni (Step 4).
//
// File ini TIDAK menyentuh database. Yang diuji hanya primitif dan batas
// waktunya, supaya kegagalan di sini jelas berarti algoritmanya salah, bukan
// state database yang salah.
package device

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"familycontrol/internal/domain"
)

// edTestKey membuat public key PEM Ed25519 deterministik dari seed tetap.
// Deterministik dipilih agar failure bisa direproduksi persis.
func edTestKey(t *testing.T, seed byte) string {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytesRepeat(seed, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal pkix: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// ---------------------------------------------------------------------------
// Parse public key: hanya Ed25519 yang diterima.
// ---------------------------------------------------------------------------

func TestParseEd25519PublicKeyMenerimaPKIX(t *testing.T) {
	pemStr := edTestKey(t, 1)
	pub, err := parseEd25519PublicKey(pemStr)
	if err != nil {
		t.Fatalf("parse Ed25519 ditolak: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("panjang public key = %d, ingin %d", len(pub), ed25519.PublicKeySize)
	}
}

func TestParseEd25519PublicKeyMenolakKeyLain(t *testing.T) {
	cases := []struct {
		name string
		pem  string
	}{
		{"bukan PEM", "hello world"},
		{"PEM tanpa key", "-----BEGIN PUBLIC KEY-----\n\n-----END PUBLIC KEY-----\n"},
		{"PEM rusak", "-----BEGIN PUBLIC KEY-----\nZm9v\n-----END PUBLIC KEY-----\n"},
		{"PEM kosong", ""},
		{"EC bukan Ed25519", ecPEM(t)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseEd25519PublicKey(tc.pem); err == nil {
				t.Fatal("harus ditolak, tapi diterima")
			}
		})
	}
}

// ecPEM membuat public key P-256. Dipakai untuk membuktikan parser benar-benar
// memeriksa ALGORITMA, bukan cuma format PEM.
func ecPEM(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal ec: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// ---------------------------------------------------------------------------
// Verifikasi signature.
// ---------------------------------------------------------------------------

func TestVerifyEd25519SignatureRoundTrip(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytesRepeat(2, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	msg := []byte("device-auth-challenge-0001")

	if !verifyEd25519Signature(pub, msg, ed25519.Sign(priv, msg)) {
		t.Fatal("signature yang benar ditolak")
	}
}

func TestVerifyEd25519MenolakSignatureSalah(t *testing.T) {
	privA := ed25519.NewKeyFromSeed(bytesRepeat(3, ed25519.SeedSize))
	privB := ed25519.NewKeyFromSeed(bytesRepeat(4, ed25519.SeedSize))
	pubA := privA.Public().(ed25519.PublicKey)
	msg := []byte("device-auth-challenge-0001")

	// Signature dari key LAIN atas message yang sama: ini adalah serangan
	// paling umum (key milik device lain).
	if verifyEd25519Signature(pubA, msg, ed25519.Sign(privB, msg)) {
		t.Fatal("signature key lain harus ditolak")
	}
	// Signature benar atas message yang diubah: serumangan perutean.
	if verifyEd25519Signature(pubA, []byte("device-auth-challenge-0002"), ed25519.Sign(privA, msg)) {
		t.Fatal("message yang berbeda harus ditolak")
	}
	// Signature benar untuk message kosong, sedangkan yang dicoba message
	// berisi data: harus ditolak.
	if verifyEd25519Signature(pubA, []byte("x"), ed25519.Sign(privA, nil)) {
		t.Fatal("signature atas message kosong tidak boleh berlaku untuk message lain")
	}
	// Panjang signature salah harus ditolak tanpa panic.
	if verifyEd25519Signature(pubA, msg, make([]byte, ed25519.SignatureSize-1)) {
		t.Fatal("signature kepanjangan/kependekan harus ditolak")
	}
	if verifyEd25519Signature(pubA, msg, nil) {
		t.Fatal("signature kosong harus ditolak")
	}
}

func TestDecodeSignatureMenolakBukanBase64(t *testing.T) {
	if _, err := decodeSignature("!!! bukan base64 !!!"); err == nil {
		t.Fatal("base64 rusak harus ditolak")
	}
	// Panjang bukan 64 byte (ukuran signature Ed25519).
	short := base64.StdEncoding.EncodeToString(make([]byte, 10))
	if _, err := decodeSignature(short); err == nil {
		t.Fatal("signature dengan panjang salah harus ditolak")
	}
	ok := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := decodeSignature(ok); err != nil {
		t.Fatalf("signature base64 valid ditolak: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Fingerprint dan key_id.
// ---------------------------------------------------------------------------

func TestFingerprintDeterministikDanBerbedaPerKey(t *testing.T) {
	a, b := edTestKey(t, 5), edTestKey(t, 6)
	if credentialFingerprint(a) != credentialFingerprint(a) {
		t.Fatal("fingerprint harus deterministik untuk key yang sama")
	}
	if credentialFingerprint(a) == credentialFingerprint(b) {
		t.Fatal("key berbeda harus punya fingerprint berbeda")
	}
}

func TestFingerprintSamaUntukKeyYangSamaDlamaDifferentWhitespace(t *testing.T) {
	// Key yang sama ditulis dengan trailing newline berbeda harus tetap satu
	// key, supaya tidak bisa lolos lewat encoding ulang.
	a := edTestKey(t, 7)
	b := a + "\n"
	if credentialFingerprint(a) != credentialFingerprint(b) {
		t.Fatal("key identik dengan whitespace berbeda harus punya fingerprint sama")
	}
}

func TestKeyIDDiturunkanDariFingerprint(t *testing.T) {
	fp := credentialFingerprint(edTestKey(t, 8))
	got := credentialKeyID(fp)
	if got == "" {
		t.Fatal("key_id tidak boleh kosong")
	}
	if !strings.Contains(fp, got) {
		t.Fatalf("key_id %q harus berupa bagian dari fingerprint %q", got, fp)
	}
}

// ---------------------------------------------------------------------------
// Masa berlaku dan batas not_after.
// ---------------------------------------------------------------------------

func TestDefaultCredentialLifetime90Hari(t *testing.T) {
	if want := 90 * 24 * time.Hour; defaultCredentialLifetime != want {
		t.Fatalf("lifetime = %v, ingin %v (90 hari)", defaultCredentialLifetime, want)
	}
}

func TestCredentialNotAfterDihitungDariServerTime(t *testing.T) {
	issued := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	got := credentialNotAfter(issued)
	if want := issued.Add(90 * 24 * time.Hour); !got.Equal(want) {
		t.Fatalf("not_after = %v, ingin %v", got, want)
	}
	// Hasil harus selalu UTC supaya tidak ada perbandingan yang membingungkan
	// karena lokasi waktu.
	if got.Location() != time.UTC {
		t.Fatalf("lokasi not_after = %v, ingin UTC", got.Location())
	}
}

func TestUsableBatasWaktuDanStatus(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expiry := issued.Add(90 * 24 * time.Hour)
	c := &domain.DeviceCredential{Status: domain.CredentialActive, NotAfter: &expiry}

	if !c.Usable(issued) {
		t.Fatal("credential harus usable tepat saat diterbitkan")
	}
	// Tepat sebelum not_after: masih usable menurut Usable (toleransi skew
	// ditangani terpisah oleh signatureNotYetExpired).
	if !c.Usable(expiry.Add(-time.Hour)) {
		t.Fatal("credential harus usable sebelum not_after")
	}
	if c.Usable(expiry) {
		t.Fatal("credential harus tidak usable tepat pada not_after")
	}
	if c.Usable(expiry.Add(time.Second)) {
		t.Fatal("credential harus tidak usable setelah not_after")
	}

	// Status terminal selalu tidak usable, kapan pun waktunya.
	for _, st := range []string{domain.CredentialRotated, domain.CredentialRevoked, domain.CredentialExpired} {
		c.Status = st
		if c.Usable(issued) {
			t.Fatalf("status %s harus tidak usable walau belum kedaluwarsa", st)
		}
	}
}

func TestSkewMembuatCredentialTidakDipakaiLebihAwal(t *testing.T) {
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expiry := issued.Add(90 * 24 * time.Hour)

	// 61 detik sebelum not_after: masih di dalam masa berlaku.
	if !signatureNotYetExpired(expiry.Add(-61*time.Second), &expiry) {
		t.Fatal("61 detik sebelum not_after harus masih dianggap belum expired")
	}
	// 30 detik sebelum not_after: sudah masuk toleransi skew, ditolak lebih
	// awal agar tidak ada device yang ditolak tepat di detik terakhir.
	if signatureNotYetExpired(expiry.Add(-30*time.Second), &expiry) {
		t.Fatal("30 detik sebelum not_after harus sudah ditolak oleh toleransi skew")
	}
	// Sesudah not_after: selalu ditolak, tidak ada toleransi yang MEMPERPANJANG.
	if signatureNotYetExpired(expiry.Add(time.Hour), &expiry) {
		t.Fatal("credential yang sudah lewat not_after tidak boleh ada toleransi")
	}
	// not_after kosong (row lama): tidak boleh diperpanjang diam-diam, tapi juga
	// tidak boleh membuat server crash.
	if !signatureNotYetExpired(time.Now().UTC(), nil) {
		t.Fatal("not_after NULL tidak boleh membuat verifikasi gagal")
	}
}

// ---------------------------------------------------------------------------
// Proof-of-possession rotasi.
// ---------------------------------------------------------------------------

func TestRotateProofMessageTerikatPadaSemuaParameter(t *testing.T) {
	keyA, keyB := edTestKey(t, 9), edTestKey(t, 10)
	issued := time.Date(2026, 5, 5, 5, 5, 5, 0, time.UTC)
	nonce := "nonce-abcd-1234"

	base := rotateProofMessage("device-1", credentialFingerprint(keyA), "cred-old", issued, nonce)

	// Setiap perubahan satu parameter harus mengubah message. Kalau ada yang
	// tidak mengubah, ada parameter yang tidak terikat ke proof.
	variants := map[string][]byte{
		"device lain":   rotateProofMessage("device-2", credentialFingerprint(keyA), "cred-old", issued, nonce),
		"key baru lain": rotateProofMessage("device-1", credentialFingerprint(keyB), "cred-old", issued, nonce),
		"detik berbeda": rotateProofMessage("device-1", credentialFingerprint(keyA), "cred-old", issued.Add(time.Second), nonce),
		"satu menit":    rotateProofMessage("device-1", credentialFingerprint(keyA), "cred-old", issued.Add(time.Minute), nonce),
		"nonce lain":    rotateProofMessage("device-1", credentialFingerprint(keyA), "cred-old", issued, nonce+"x"),
		"tanpa prev":    rotateProofMessage("device-1", credentialFingerprint(keyA), "", issued, nonce),
		"sebelum midnight": rotateProofMessage("device-1", credentialFingerprint(keyA), "cred-old",
			issued.Add(-12*time.Hour), nonce),
	}
	for name, v := range variants {
		if string(v) == string(base) {
			t.Errorf("proof dengan %s menghasilkan message yang sama", name)
		}
	}
	if string(rotateProofMessage("device-1", credentialFingerprint(keyA), "cred-old", issued, nonce)) != string(base) {
		t.Fatal("proof harus deterministik untuk input yang sama")
	}
}

// TestRotateProofMessageNormalisasiPresisiWaktu memastikan presisi di bawah
// detik diabaikan. Ini perilaku yang disengaja: waktu device dan waktu server
// bisa punya presisi berbeda, dan perbedaan itu tidak boleh membuat signature
// yang sah ditolak. Normalisasi dilakukan di dalam rotateProofMessage, bukan di
// pemanggil, supaya hanya ada satu tempat yang menentukan.
func TestRotateProofMessageNormalisasiPresisiWaktu(t *testing.T) {
	key := edTestKey(t, 11)
	fp := credentialFingerprint(key)
	base := time.Date(2026, 7, 7, 7, 7, 7, 0, time.UTC)

	withNanos := base.Add(500 * time.Millisecond)
	// Sub-detik DAN timezone berbeda harus menghasilkan message yang sama.
	inJakarta := base.In(time.FixedZone("WIB", 7*3600))

	a := rotateProofMessage("d", fp, "c", base, "nonce-abcd-1234")
	b := rotateProofMessage("d", fp, "c", withNanos, "nonce-abcd-1234")
	c := rotateProofMessage("d", fp, "c", inJakarta, "nonce-abcd-1234")
	if string(a) != string(b) {
		t.Fatal("presisi sub-detik seharusnya dinormalisasi, message tetap sama")
	}
	if string(a) != string(c) {
		t.Fatal("timezone seharusnya dinormalisasi ke UTC, message tetap sama")
	}
	// Presisi detik yang berbeda HARUS menghasilkan message berbeda.
	d := rotateProofMessage("d", fp, "c", base.Add(time.Second), "nonce-abcd-1234")
	if string(a) == string(d) {
		t.Fatal("waktu yang berbeda 1 detik harus menghasilkan message berbeda")
	}
}

func TestValidateProofNonceBatasPanjang(t *testing.T) {
	ok := strings.Repeat("a", minProofNonceLength)
	if err := validateProofNonce(ok); err != nil {
		t.Fatalf("nonce batas bawah ditolak: %v", err)
	}
	if err := validateProofNonce(strings.Repeat("a", maxProofNonceLength)); err != nil {
		t.Fatalf("nonce batas atas ditolak: %v", err)
	}
	for _, bad := range []string{"", "   ", "pendek", strings.Repeat("a", maxProofNonceLength+1)} {
		if err := validateProofNonce(bad); err == nil {
			t.Errorf("nonce %q harus ditolak", bad)
		}
	}
}

func TestRandomNoncePanjangAman(t *testing.T) {
	seen := map[string]bool{}
	for range 32 {
		n, err := randomNonce()
		if err != nil {
			t.Fatalf("randomNonce: %v", err)
		}
		if err := validateProofNonce(n); err != nil {
			t.Fatalf("nonce yang dihasilkan server tidak valid: %v", err)
		}
		if seen[n] {
			t.Fatal("nonce berulang: akan merusak anti-replay")
		}
		seen[n] = true
	}
}
