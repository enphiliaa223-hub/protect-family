// Package credentialtest adalah test seam untuk credential lifecycle (Step 4).
//
// Helper di sini hanya ada untuk test. Tidak ada kode produksi yang memanggil
// package ini, dan tidak ada secret yang melewati batas package: yang keluar
// hanyalah kunci privat milik test sendiri, hasil fingerprint, dan konstruktor
// pesan proof-of-possession yang harus cocok persis dengan server.
//
// Dipisah dari package `device` karenaGo test tidak dapat mengimpor paket test
// dari luar: dengan package terpisah, test di internal/httpapi tetap bisa
// membuat signature yang sah tanpa mengekspos primitive produksi ke publik.
package credentialtest

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"
	"time"

	"familycontrol/internal/device"
)

// KeyPair membuat pasangan kunci Ed25519 milik test dan public key-nya dalam
// format PEM SubjectPublicKeyInfo, sama seperti yang dikirim agent nyata.
//
// ed25519.GenerateKey memakai crypto/rand; ini standar library, bukan
// implementasi homemade.
func KeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal pkix: %v", err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return pub, priv, pemStr
}

// Sign menandatangani message dengan private key test (Ed25519) dan mengembalikan
// signature base64, sama seperti format yang diterima server.
func Sign(t *testing.T, priv ed25519.PrivateKey, message []byte) string {
	t.Helper()
	if len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("private key test tidak valid")
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, message))
}

// Fingerprint menghitung fingerprint public key dengan helper produksi yang
// sama, sehingga test dan server tidak bisa memakai definisi berbeda.
func Fingerprint(publicKeyPEM string) string {
	return device.TestFingerprint(publicKeyPEM)
}

// RotateProof membangun payload proof yang akan diverifikasi server.
//
// issuedAt dan nonce diteruskan eksplisit supaya test dapat membuat proof yang
// dibuat untuk device/kredensial/waktu lain (untuk menguji replay) maupun yang
// benar-benar sekarang.
func RotateProof(deviceID, publicKeyPEM, previousCredentialID string, issuedAt time.Time, nonce string) []byte {
	return device.TestRotateProofMessage(deviceID, publicKeyPEM, previousCredentialID, issuedAt, nonce)
}

// RandomNonce mengambil nonce dari helper produksi, sehingga test memakai format
// yang sama dengan yang diterima server.
func RandomNonce(t *testing.T) string {
	t.Helper()
	return device.TestRandomNonce()
}

// Lifetime dan Skew mengexpos konstantadurasi agar test dapat memeriksa
// not_after dan batas expiry tanpa menebak angka.
func Lifetime() time.Duration {
	return time.Duration(device.TestCredentialLifetimeSeconds()) * time.Second
}
func Skew() time.Duration { return time.Duration(device.TestCredentialSkewSeconds()) * time.Second }
