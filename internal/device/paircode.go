package device

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ============================================================================
// Kripto & format kode pairing (pairing.md §3, security.md §5).
//
// Prinsip:
//   - Secret TIDAK PERNAH disimpan. Server menyimpan HMAC-SHA256(pepper, kode).
//   - Pepper berasal dari environment (rahasia server, security.md §6); kode
//     tanpa pepper tidak berguna bila database bocor.
//   - Perbandingan selalu constant-time (crypto/hmac.Equal) agar tidak ada
//     pembedaan waktu yang bisa dipakai enumerate/menebak kode.
//   - Domain pemisahan ("pair-token-v1" / "pair-fallback-v1") mencegah hash
//     token QR agar sama dengan hash kode fallback.
// ============================================================================

const (
	// fallbackCodeDigits = 8 (pairing.md §3: 8 digit hanya bila manusia mengetik).
	fallbackCodeDigits = 8
	// qrTokenBytes = 20 byte acak = 160 bit entropi untuk jalur QR.
	qrTokenBytes = 20
	// minPepperBytes: pepper lemah membuat hash kode bisa dihitung ulang offline.
	minPepperBytes = 16
	// maxPublicKeyPEM: public key device tidak boleh raksasa (payload abuse).
	maxPublicKeyPEM = 4096
)

// Domain pemisahan HMAC. Versi ditulis di dalam string agar rotasi tidak bentrok.
const (
	hmacDomainToken    = "pair-token-v1"
	hmacDomainFallback = "pair-fallback-v1"
)

// newPepper memvalidasi pepper server. Pepper kosong/lemah DITOLAK.
func newPepper(pepper []byte) ([]byte, error) {
	if len(pepper) < minPepperBytes {
		return nil, fmt.Errorf("pepper pairing wajib diisi (minimal %d byte)", minPepperBytes)
	}
	return pepper, nil
}

// hmacCode menghitung HMAC-SHA256(pepper, domain || 0x00 || value) sebagai hex.
func hmacCode(pepper []byte, domain, value string) string {
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(domain))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

// hmacEqualString membandingkan dua hex HMAC dalam waktu konstan.
func hmacEqualString(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

// pairTokenHash menghasilkan hash yang disimpan untuk token QR.
func pairTokenHash(pepper []byte, raw string) string {
	return hmacCode(pepper, hmacDomainToken, raw)
}

// fallbackCodeHash menghasilkan hash yang disimpan untuk kode 8 digit.
func fallbackCodeHash(pepper []byte, code string) string {
	return hmacCode(pepper, hmacDomainFallback, code)
}

// newPairToken menghasilkan token QR high-entropy (base32, 32 karakter).
func newPairToken() (string, error) {
	buf := make([]byte, qrTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// newFallbackCode menghasilkan kode 8 digit memakai rejection sampling agar
// setiap digit benar-benar seragam. math/rand sengaja tidak dipakai di sini.
func newFallbackCode() (string, error) {
	var sb strings.Builder
	sb.Grow(fallbackCodeDigits)
	for i := 0; i < fallbackCodeDigits; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", err
		}
		sb.WriteByte(byte('0' + n.Int64()))
	}
	return sb.String(), nil
}

// isValidFallbackCode memeriksa bentuk kode 8 digit.
func isValidFallbackCode(code string) bool {
	if len(code) != fallbackCodeDigits {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// ============================================================================
// QR payload. Hanya memuat pairing_id (UUID, bukan rahasia) + token. Server
// melakukan lookup lewat pairing_id lalu membandingkan HMAC dalam waktu konstan,
// sehingga tidak ada rahasia yang masuk ke query/indeks.
// ============================================================================

const qrPayloadPrefix = "fcp-pair:v1:"

// buildQRPayload menyusun string yang dipindai QR oleh agent.
func buildQRPayload(pairingID, token string) string {
	return qrPayloadPrefix + pairingID + ":" + token
}

// parseQRPayload memecah payload QR. ok=false bila bentuk tidak cocok; pemanggil
// tetap wajib membandingkan token secara constant-time.
func parseQRPayload(raw string) (pairingID, token string, ok bool) {
	if !strings.HasPrefix(raw, qrPayloadPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(raw, qrPayloadPrefix)
	idx := strings.IndexByte(rest, ':')
	if idx <= 0 || idx == len(rest)-1 {
		return "", "", false
	}
	pid, tok := rest[:idx], rest[idx+1:]
	if !isUUIDShape(pid) {
		return "", "", false
	}
	return pid, tok, true
}

// isUUIDShape memvalidasi bentuk UUID (36 char, 8-4-4-4-12 heksadesimal).
// Cukup untuk menolak payload rusak sebelum menyentuh database.
func isUUIDShape(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !isHex {
				return false
			}
		}
	}
	return true
}

// credentialFingerprint menghitung sidik jari public key device (SHA-256 hex).
// Public key bukan rahasia, tetapi fingerprint tetap tidak pernah ditulis
// plaintext ke audit.
//
// Hash dihitung atas DER SubjectPublicKeyInfo hasil PARSING, bukan atas teks PEM
// apa adanya. Alasannya: teks PEM punya banyak representasi untuk key yang sama
// (spasi, line ending, trailing newline). Kalau fingerprint dihitung atas teks,
// satu private key yang sama bisa di-enroll ke dua device berbeda hanya dengan
// mengubah whitespace PEM-nya, dan UNIQUE fingerprint tidak akan menangkapnya.
// Hash atas DER menutup celah itu: hanya ada satu DER kanonik per public key.
//
// Bila PEM tidak bisa di-parse, teks mentahnya tetap di-hash supaya fungsi ini
// total (tidak panic) dan tetap menghasilkan nilai berbeda untuk input berbeda.
// Baris seperti itu tidak akan pernah sampai ke penyimpanan karena parse
// Ed25519 sudah dijalankan sebelum penyimpanan.
func credentialFingerprint(publicKeyPEM string) string {
	if block, _ := pem.Decode([]byte(publicKeyPEM)); block != nil && block.Type == "PUBLIC KEY" {
		if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			if der, err := x509.MarshalPKIXPublicKey(key); err == nil {
				sum := sha256.Sum256(der)
				return hex.EncodeToString(sum[:])
			}
		}
	}
	sum := sha256.Sum256([]byte(publicKeyPEM))
	return hex.EncodeToString(sum[:])
}

// validatePublicKeyPem memvalidasi bentuk minimal. PEM asli divalidasi ulang
// oleh crypto/x509 pada fase gateway; di sini kita menolak payload kosong atau
// bertele-tele agar tidak memboroskan penyimpanan.
func validatePublicKeyPem(pem string) error {
	pem = strings.TrimSpace(pem)
	if pem == "" {
		return errors.New("public key wajib diisi")
	}
	if len(pem) > maxPublicKeyPEM {
		return errors.New("public key terlalu besar")
	}
	if !strings.Contains(pem, "-----BEGIN") || !strings.Contains(pem, "-----END") {
		return errors.New("public key bukan PEM")
	}
	return nil
}
