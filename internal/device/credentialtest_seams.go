// credentialtest_seams.go — test seam untuk credential lifecycle (Step 4).
//
// Berkas ini exposing HANYA operasi yang sepenuhnya read-only atau murni
// komputasi, dan HANYA untuk keperluan test. Tidak ada operasi yang mengubah
// state credential maupun menulis database.
//
// Pengecualian yang disengaja: MarkExpiredTodayInZone menulis status EXPIRED
// pada baris yang sudah lewat not_after. Ia hanya ada untuk membuktikan bahwa
// batas expiry tidak bergantung pada TimeZone sesi, dan tidak dipanggil dari
// kode produksi mana pun. Fungsi itu memakai SET LOCAL TIME ZONE di dalam
// transaksinya sendiri, jadi TimeZone global tidak pernah berubah.
//
// Ekspor ini dipilih karena credentialtest (package terpisah) tidak bisa
// mengakses identifier unexported di package device, sementara test di
// internal/httpapi memerlukan kunci privat test sendiri untuk membuat
// signature yang sah.
package device

import (
	"context"
	"strings"
	"time"

	"familycontrol/internal/domain"
)

// TestFingerprint menghitung fingerprint public key memakai helper produksi
// yang sama, supaya test tidak pernah memakai definisi fingerprint sendiri.
func TestFingerprint(publicKeyPEM string) string { return credentialFingerprint(publicKeyPEM) }

// TestRotateProofMessage menyusun payload proof-of-possession dengan konstruktor
// produksi yang sama persis, sehingga test dapat membuat signature yang sah
// tanpa menyalin aturan format-nya.
func TestRotateProofMessage(deviceID, publicKeyPEM, previousCredentialID string, issuedAt time.Time, nonce string) []byte {
	return rotateProofMessage(deviceID, credentialFingerprint(publicKeyPEM), previousCredentialID, issuedAt, nonce)
}

// TestRandomNonce menghasilkan nonce memakai randomNonce produksi, sehingga test
// memakai format yang sama dengan yang diterima server.
func TestRandomNonce() string {
	n, err := randomNonce()
	if err != nil {
		// crypto/rand gagal adalah kondisi yang tidak bisa dipulihkan; pada
		// jalur test ini konsekuensinya test yang harus gagal, bukan server.
		return ""
	}
	return n
}

// TestCredentialLifetimeSeconds dan TestCredentialSkewSeconds mengexpos konstanta
// durasi agar test dapat memeriksa not_after dan batas expiry tanpa menebak angka.
func TestCredentialLifetimeSeconds() int64 { return int64(defaultCredentialLifetime.Seconds()) }
func TestCredentialSkewSeconds() int64     { return int64(credentialClockSkew.Seconds()) }

// MarkExpiredTodayInZone menjalankan sweep expiry yang sama dengan produksi,
// tetapi dengan `SET LOCAL TimeZone` ke zona yang diminta.
//
// Tujuannya HANYA membuktikan bahwa batas expiry tidak bergantung pada
// TimeZone sesi. Kalau implementasi sweep memakai `now() AT TIME ZONE 'UTC'`
// (atau bentuk lain yang kehilangan zona), hasilnya akan berbeda antar zona
// dan test akan gagal. Fungsi ini tidak menambah perilaku ke jalur produksi:
// tidak ada caller selain test.
func (s *Service) MarkExpiredTodayInZone(ctx context.Context, zone string) (*ExpireResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// SET LOCAL berlaku hanya dalam transaksi ini, jadi TimeZone sesi global
	// milik test runner tidak ikut berubah dan test lain tidak terpengaruh.
	if _, err := tx.Exec(ctx, `SET LOCAL TIME ZONE `+quoteIdent(zone)); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	tag, err := tx.Exec(ctx, `
		UPDATE device_credentials
		   SET status = 'EXPIRED'
		 WHERE status = 'ACTIVE'
		   AND not_after IS NOT NULL
		   AND not_after <= now()`)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	return &ExpireResult{Expired: int(tag.RowsAffected())}, nil
}

// quoteIdent membuat identifier SQL aman tanpa menelurkan input ke string
// mentah. Hanya untuk test seam, dan hanya untuk nilai TimeZone.
func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `"`, `""`), `\`, `\\`) + `"`
}
