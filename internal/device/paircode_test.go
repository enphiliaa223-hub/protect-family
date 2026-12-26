package device

import (
	"strings"
	"testing"
)

// TestNewPepperMenolakPepperLemah memastikan pepper kosong/pendek DITOLAK.
// Tanpa pepper, HMAC kode pairing bisa dihitung ulang penyerang yang punya
// dump database, sehingga satu-time code berubah menjadi tebakan tanpa batas.
func TestNewPepperMenolakPepperLemah(t *testing.T) {
	for _, tc := range []struct {
		nama   string
		pepper []byte
	}{
		{"kosong", nil},
		{"empty", []byte("")},
		{"pendek", []byte("pendek")},
		{"tepat_15", []byte(strings.Repeat("a", minPepperBytes-1))},
	} {
		if _, err := newPepper(tc.pepper); err == nil {
			t.Fatalf("%s:Pepper lemah harus ditolak, tapi diterima", tc.nama)
		}
	}
	ok, err := newPepper([]byte(strings.Repeat("a", minPepperBytes)))
	if err != nil || len(ok) != minPepperBytes {
		t.Fatalf("pepper %d byte harus diterima: err=%v", minPepperBytes, err)
	}
}

// TestTokenQREntropy memastikan token QR cukup acak dan tidak dapat ditebak:
// 20 byte = 160 bit, dan 256 sampel harus seluruhnya berbeda.
func TestTokenQREntropy(t *testing.T) {
	seen := make(map[string]bool, 256)
	for i := 0; i < 256; i++ {
		tok, err := newPairToken()
		if err != nil {
			t.Fatalf("newPairToken: %v", err)
		}
		if len(tok) != 32 {
			t.Fatalf("panjang token = %d, ingin 32 (base32 dari 20 byte)", len(tok))
		}
		if seen[tok] {
			t.Fatalf("token duplikat terdeteksi: %q", tok)
		}
		seen[tok] = true
	}
}

// TestFallbackCodeBentuk memastikan kode fallback selalu 8 digit (pairing.md §3).
// Bentuk yang persis penting: dipakai humans, bukan mesin.
func TestFallbackCodeBentuk(t *testing.T) {
	for i := 0; i < 512; i++ {
		code, err := newFallbackCode()
		if err != nil {
			t.Fatalf("newFallbackCode: %v", err)
		}
		if len(code) != fallbackCodeDigits {
			t.Fatalf("panjang kode = %d, ingin %d (%q)", len(code), fallbackCodeDigits, code)
		}
		for j := 0; j < len(code); j++ {
			if code[j] < '0' || code[j] > '9' {
				t.Fatalf("kode fallback bukan angka: %q", code)
			}
		}
		if !isValidFallbackCode(code) {
			t.Fatalf("kode hasil generator ditolak validator: %q", code)
		}
	}
}

// TestIsValidFallbackCode menolak input yang bukan 8 digit.
func TestIsValidFallbackCode(t *testing.T) {
	for _, bad := range []string{"", "1234567", "123456789", "1234567a", "abcd1234", " 1234567", "1234-678"} {
		if isValidFallbackCode(bad) {
			t.Fatalf("%q seharusnya ditolak", bad)
		}
	}
}

// TestQRPayloadRoundTrip memastikan payload QR bisa disusun lalu diurai kembali
// tanpa kehilangan token, dan prefix versi dipakai sebagai pengaman format.
func TestQRPayloadRoundTrip(t *testing.T) {
	const pid = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	tok, err := newPairToken()
	if err != nil {
		t.Fatal(err)
	}
	payload := buildQRPayload(pid, tok)
	if !strings.HasPrefix(payload, qrPayloadPrefix) {
		t.Fatalf("payload tidak memakai prefix versi: %q", payload)
	}
	// Secret hanya ada di payload, tidak pernah di pairing_id.
	if strings.Contains(pid, tok) {
		t.Fatal("token bocor ke pairing_id")
	}
	gotPID, gotTok, ok := parseQRPayload(payload)
	if !ok {
		t.Fatalf("payload valid gagal diurai: %q", payload)
	}
	if gotPID != pid || gotTok != tok {
		t.Fatalf("round-trip tidak sama: pid=%q tok=%q", gotPID, gotTok)
	}
}

// TestParseQRPayloadMenolakBentukRusak menutup jalur yang biasanya jadi celah
// parsing: prefix salah, tanpa separator, token kosong, id bukan UUID.
func TestParseQRPayloadMenolakBentukRusak(t *testing.T) {
	for _, bad := range []string{
		"",
		"fcp-pair:v2:3f2504e0-4f89-41d3-9a0c-0305e82c3301:tok",
		"3f2504e0-4f89-41d3-9a0c-0305e82c3301:tok",
		"fcp-pair:v1::tok",
		"fcp-pair:v1:3f2504e0-4f89-41d3-9a0c-0305e82c3301:",
		"fcp-pair:v1:bukan-uuid:tok",
		"fcp-pair:v1:3f2504e0-4f89-41d3-9a0c-0305e82c3301",
	} {
		if _, _, ok := parseQRPayload(bad); ok {
			t.Fatalf("%q seharusnya ditolak", bad)
		}
	}
}

// TestHMACDomainSeparation memastikan token QR dan kode fallback tidak bisa
// saling bertabrakan: nilai identik pada dua domain harus menghasilkan hash
// berbeda. Tanpa ini, kode fallback bisa dicoba memakai jalur token QR.
func TestHMACDomainSeparation(t *testing.T) {
	pepper := []byte(strings.Repeat("p", 32))
	const nilai = "12345678"
	tokHash := pairTokenHash(pepper, nilai)
	fbHash := fallbackCodeHash(pepper, nilai)
	if tokHash == fbHash {
		t.Fatal("hash token QR dan hash kode fallback harus berbeda untuk nilai sama")
	}
	if tokHash != pairTokenHash(pepper, nilai) {
		t.Fatal("HMAC harus deterministik untuk input sama")
	}
	other := []byte(strings.Repeat("q", 32))
	if pairTokenHash(pepper, nilai) == pairTokenHash(other, nilai) {
		t.Fatal("pepper berbeda harus menghasilkan hash berbeda")
	}
}

// TestHmacEqualString memastikan perbandingan constant-time tetap benar secara
// fungsional: sama = true, beda panjang = false, beda isi = false.
func TestHmacEqualString(t *testing.T) {
	if !hmacEqualString("abc", "abc") {
		t.Fatal("harus true untuk string sama")
	}
	if hmacEqualString("abc", "abd") {
		t.Fatal("harus false untuk string berbeda")
	}
	if hmacEqualString("abc", "abcd") {
		t.Fatal("harus false untuk panjang berbeda")
	}
}

// TestValidatePublicKeyPem menolak input yang tidak mungkin jadi public key.
func TestValidatePublicKeyPem(t *testing.T) {
	if err := validatePublicKeyPem(""); err == nil {
		t.Fatal("public key kosong harus ditolak")
	}
	if err := validatePublicKeyPem("bukan-pem"); err == nil {
		t.Fatal("bukan PEM harus ditolak")
	}
	if err := validatePublicKeyPem(strings.Repeat("x", maxPublicKeyPEM+1)); err == nil {
		t.Fatal("public key raksasa harus ditolak")
	}
	good := "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n"
	if err := validatePublicKeyPem(good); err != nil {
		t.Fatalf("PEM valid ditolak: %v", err)
	}
}

// TestCredentialFingerprint memastikan sidik jari public key stabil, berbeda
// antar kunci, dan tidak sama dengan isi key (tidak ada kebocoran lewat log).
func TestCredentialFingerprint(t *testing.T) {
	a := credentialFingerprint("-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----\n")
	b := credentialFingerprint("-----BEGIN PUBLIC KEY-----\nBBB\n-----END PUBLIC KEY-----\n")
	if len(a) != 64 {
		t.Fatalf("panjang fingerprint = %d, ingin 64 (sha256 hex)", len(a))
	}
	if a != credentialFingerprint("-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----\n") {
		t.Fatal("fingerprint harus deterministik")
	}
	if a == b {
		t.Fatal("public key berbeda harus menghasilkan fingerprint berbeda")
	}
}
