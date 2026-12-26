package authn

import (
	"crypto/subtle"
	"strings"
	"testing"
)

func TestHashVerifyRoundtrip(t *testing.T) {
	const pw = "RahasiaKuat123!"
	h, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	ok, err := VerifyPassword(h, pw)
	if err != nil {
		t.Fatalf("VerifyPassword: %v", err)
	}
	if !ok {
		t.Fatal("password benar ditolak")
	}
	ok, err = VerifyPassword(h, pw+"x")
	if err != nil {
		t.Fatalf("VerifyPassword(wrong): %v", err)
	}
	if ok {
		t.Fatal("password salah diterima")
	}
}

func TestHashPasswordRejectsShortAndLong(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("password pendek harus ditolak")
	}
	if _, err := HashPassword(strings.Repeat("a", 200)); err == nil {
		t.Fatal("password panjang harus ditolak")
	}
}

func TestHashIsSalted(t *testing.T) {
	h1, _ := HashPassword("SamaSama123")
	h2, _ := HashPassword("SamaSama123")
	if h1 == h2 {
		t.Fatal("hash harus berbeda karena salt acak")
	}
}

func TestVerifyRejectsBadFormat(t *testing.T) {
	if _, err := VerifyPassword("bukan-hash", "x"); err == nil {
		t.Fatal("format buruk harus error")
	}
}

func TestTokenGenerator(t *testing.T) {
	var g TokenGenerator
	raw1, hash1, err := g.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	raw2, _, _ := g.Generate()
	if raw1 == raw2 {
		t.Fatal("token harus acak")
	}
	if g.Hash(raw1) != hash1 {
		t.Fatal("Hash(raw) harus konsisten dengan Generate-hash")
	}
	if g.Hash(raw1) == g.Hash(raw2) {
		t.Fatal("hash token berbeda harus berbeda")
	}
	if len(raw1) != 43 {
		t.Fatalf("raw token panjang tak wajar: %d", len(raw1))
	}
}

func TestTokenNotDerivable(t *testing.T) {
	// raw acak 32 byte; hash tidak boleh membocorkan raw.
	var g TokenGenerator
	raw, hash, _ := g.Generate()
	diff := subtle.ConstantTimeCompare([]byte(raw), []byte(hash))
	if diff == 1 {
		t.Fatal("hash tidak boleh sama dengan raw")
	}
	if g.Hash(hash) == hash {
		t.Fatal("hash harus one-way")
	}
}
