// credential.go — Device Credential Lifecycle (Phase 2 Step 4).
//
// Keputusan cryptographic yang dipakai (disetujui developer; lihat
// open-decisions.md §F):
//
//   - Device key = Ed25519. Public key disimpan sebagai PEM SubjectPublicKeyInfo.
//   - Server TIDAK PERNAH melihat, menyimpan, atau memproses private key device.
//     Tidak ada kolom untuk private key dan tidak ada kode yang memintanya.
//   - Fingerprint = SHA-256 hex dari public key PEM (sama seperti Step 3).
//   - Primitive memakai library standar Go (crypto/ed25519, crypto/x509,
//     crypto/rand). Tidak ada algoritma kriptografi sendiri di file ini.
//
// Primitive yang tersedia di sini (authentication foundation, tanpa endpoint):
//
//	Authenticate() — verifikasi signature device terhadap credential
//	Rotate()       — ganti key material secara atomik
//	Revoke()       — cabut credential tanpa mengubah trust device
//
// Batas penting: transport belum ada. Authenticate() sengaja TIDAK diekspos
// lewat HTTP. Endpoint autentikasi device dibangun di fase Gateway, yang belum
// di-approve. Fungsi ini adalah fondasi yang akan dipanggil Gateway.
package device

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"familycontrol/internal/audit"
	"familycontrol/internal/domain"

	"github.com/jackc/pgx/v5"
)

// defaultCredentialLifetime = 90 hari (keputusan developer Step 4).
//
// Credential SELALU punya not_after: tidak ada credential tanpa masa berlaku.
// Jangan memperpanjang hanya karena device masih online — device yang online
// bukan bukti key material masih aman. Renewal yang sah hanya lewat rotasi.
const defaultCredentialLifetime = 90 * 24 * time.Hour

// credentialClockSkew = toleransi kecil untuk boundary not_after.
//
// Credential dianggap sudah expired 60 detik SEBELUM not_after, bukan tepat
// pada detiknya. Alasannya, tidak ada jam yang perfectly synchronized; dengan
// toleransi 0, device bisa ditolak sedetik sebelum credential-nya benar-benar
// habis, dan itu kondisi yang sulit didiagnosis.
//
// CATATAN KEAMANAN: ini menambah (bukan mengurangi) masa hidup efektif
// credential sebesar max 60 detik. Tidak ada toleransi yang MEMPERPANJANG
// credential yang sudah lewat.
const credentialClockSkew = 60 * time.Second

// deviceEnrollmentKeyTTL = batas hidup public key yang masih staging, yaitu key
// yang sudah dikirim saat pairing code ditebus tetapi belum disetujui.
//
// Berbeda dari credential, key staging memang punya TTL: kalau device PENDING
// tidak pernah disetujui, key-nya tidak boleh menggantung selamanya. Nilainya
// longgar (24 jam) karena persetujuan human bisa saja datang keesokan hari;
// setelah TTL habis, device harus enrollment ulang dengan kode baru.
const deviceEnrollmentKeyTTL = 24 * time.Hour

// Batas panjang nonce untuk proof-of-possession rotasi.
const (
	minProofNonceLength = 8
	maxProofNonceLength = 128
)

// rotateProofDomain = domain separation untuk proof-of-possession saat rotasi.
// Mencegah signature yang dibuat untuk keperluan lain dipakai ulang sebagai
// bukti rotasi.
const rotateProofDomain = "fcp-rotate-v1"

// rotateProofVersion = versi scheme; masuk ke payload yang ditandatangani
// supaya scheme di masa depan tidak bertabrakan dengan yang ini.
const rotateProofVersion = 1

// rotateProofMessage menyusun kanonik payload yang harus ditandatangani
// private key BARU untuk membuktikan kepemilikan key baru.
//
// Payload ini mengikat SEMUA hal yang penting di-rotate:
//   - domain + versi  -> tidak dapat dipakai ulang dari konteks lain
//   - deviceID        -> key baru terikat ke device yang benar
//   - fingerprint     -> key yang didaftarkan = key yang dibuktikan
//   - previousID      -> rotasi terikat credential lama yang digantikan
//   - issuedAt (UTC)  -> proof punya umur
//   - nonce           -> rotasi tidak dapat di-replay oleh pihak ketiga
//
// Actor guard SENGAJA tidak ikut: rotasi yang diotorisasi guard adalah
// keputusan family, bukan identitas device. Bukti yang dibutuhkan cukup
// "pemohon memegang private key baru", sehingga device dapat meng-rotasi
// dirinya sendiri nanti lewat kanal terautentikasi tanpa mengubah format.
// Normalisasi waktu dilakukan DI DALAM fungsi ini, bukan di pemanggil. Alasannya:
// waktu yang ditandatangani device (detik atau presisi milidetik, timezone
// apa pun) harus menghasilkan message yang PERSIS sama dengan yang dihitung
// server. Kalau normalisasi tersebar di beberapa tempat, perbedaan presisi
// sekecil apa pun akan membuat signature yang sah ditolak tanpa alasan yang
// jelas. Truncate ke detik adalah konsekuensi yang cukup: presisi di bawah
// detik tidak menambah keamanan anti-replay, karena yang divalidasi adalah
// IssuedAt yang dibandingkan dengan jam server sendiri.
func rotateProofMessage(deviceID, fingerprint, previousCredentialID string, issuedAt time.Time, nonce string) []byte {
	var b strings.Builder
	b.WriteString(rotateProofDomain)
	b.WriteByte('\n')
	b.WriteString(strconv.Itoa(rotateProofVersion))
	b.WriteByte('\n')
	b.WriteString(deviceID)
	b.WriteByte('\n')
	b.WriteString(fingerprint)
	b.WriteByte('\n')
	b.WriteString(previousCredentialID)
	b.WriteByte('\n')
	b.WriteString(issuedAt.UTC().Truncate(time.Second).Format(time.RFC3339))
	b.WriteByte('\n')
	b.WriteString(nonce)
	return []byte(b.String())
}

// normalizeProofTime menerapkan normalisasi yang sama dengan rotateProofMessage.
// Dipakai juga saat memvalidasi kesegaran proof supaya yang dicek benar-benar
// nilai yang ditandatangani.
func normalizeProofTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Second)
}

// ============================================================================
// Primitive: parse & verifikasi public key Ed25519.
// ============================================================================

// parseEd25519PublicKey mengurai public key PEM dan memastikan tipenya Ed25519.
//
// Memakai crypto/x509 (library standar) untuk parsing PKIX, bukan parser
// buatan sendiri. Key bertipe lain (RSA/ECDSA) DITOLAK secara eksplisit:
// mencampur algoritma dalam satu device membuat verifikasi signature ambigu
// tentang algoritma mana yang dipakai.
func parseEd25519PublicKey(publicKeyPEM string) (ed25519.PublicKey, error) {
	if err := validatePublicKeyPem(publicKeyPEM); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, errors.New("public key tidak dapat diurai")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("public key tidak valid")
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key harus algoritma Ed25519")
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("public key Ed25519 tidak lengkap")
	}
	return pub, nil
}

// verifyEd25519Signature memeriksa signature Ed25519.
//
// ed25519.Verify memakai operasi constant-time yang dijamin library standar;
// kita TIDAK membandingkan signature manual dengan == maupun bytes.Equal.
func verifyEd25519Signature(pub ed25519.PublicKey, message, signature []byte) bool {
	if len(signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, message, signature)
}

// decodeSignature mengurai signature base64 dari wire.
func decodeSignature(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, errors.New("signature bukan base64 yang valid")
	}
	if len(raw) != ed25519.SignatureSize {
		return nil, errors.New("signature Ed25519 harus 64 byte")
	}
	return raw, nil
}

// credentialKeyID menghasilkan key_id dari fingerprint.
//
// key_id adalah label pendek untuk logging dan pengurutan, bukan identifier
// keamanan. Identitas keamanan tetap public key-nya. Tidak di-prefix dengan
// "device" supaya tidak menyamar sebagai ID device.
func credentialKeyID(fingerprint string) string {
	if len(fingerprint) > 16 {
		return fingerprint[:16]
	}
	return fingerprint
}

// credentialNotAfter menghitung waktu kedaluwarsa credential yang baru terbit.
//
// Selalu UTC, selalu tepat defaultCredentialLifetime dari waktu terbit.
// Koneksi yang sedang aktif TIDAK pernah memperpanjang ini (tidak ada renewal-on-connect di Phase 4).
func credentialNotAfter(issuedAt time.Time) time.Time {
	return issuedAt.UTC().Add(defaultCredentialLifetime)
}

// signatureNotYetExpired memeriksa apakah not_after masih di masa depan,
// dengan toleransi skew kecil.
func signatureNotYetExpired(now time.Time, notAfter *time.Time) bool {
	if notAfter == nil {
		return true
	}
	return now.UTC().Add(credentialClockSkew).Before(notAfter.UTC())
}

// signatureNotYetValid memeriksa apakah not_before sudah tercapai, dengan
// toleransi skew kecil. NotBefore nil berarti credential berlaku sejak dulu
// (baris lama sebelum migrasi 0008), jadi dianggap valid.
func signatureNotYetValid(now time.Time, notBefore *time.Time) bool {
	if notBefore == nil {
		return true
	}
	return !now.UTC().Add(credentialClockSkew).Before(notBefore.UTC())
}

// randomNonce menghasilkan nonce acak untuk proof-of-possession.
// crypto/rand hanya; math/rand tidak boleh dipakai untuk material keamanan.
func randomNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// validateProofNonce membatasi bentuk nonce.
func validateProofNonce(nonce string) error {
	n := strings.TrimSpace(nonce)
	if len(n) < minProofNonceLength || len(n) > maxProofNonceLength {
		return domain.ValidationError(fmt.Sprintf(
			"Nonce rotasi harus %d-%d karakter", minProofNonceLength, maxProofNonceLength), nil)
	}
	return nil
}

// ============================================================================
// Authenticate — authentication foundation (tanpa transport).
// ============================================================================

// AuthRequest adalah input verifikasi signature device.
//
// Message dibiarkan opaque bagi server pada fase ini: signature dikirim
// bersama payload yang ditandatangani, dan Gateway yang memutuskan nonce
// protocol. Server di sini hanya membuktikan bahwa private key cocok dengan
// public key yang terdaftar pada credential yang statusnya masih sah.
type AuthRequest struct {
	CredentialID string
	// DeviceID opsional: bila diisi, diverifikasi sebagai device yang BENDAHARA
	// memiliki credential tersebut. Bila device yang diklaim tidak cocok,
	// permintaan ditolak (credential/device mismatch).
	DeviceID string
	Message  []byte
	// SignatureB64 = signature Ed25519 atas Message, base64.
	SignatureB64 string
}

// AuthResult adalah hasil autentikasi sukses. Tidak pernah memuat secret.
type AuthResult struct {
	DeviceID     string
	CredentialID string
	// KeyID untuk logging korelasi; bukan material rahasia.
	KeyID string
}

// errCredentialDead dipakai untuk semua credential yang tidak lagi bisa dipakai
// (terminal, atau lewat masa berlaku). Satu kode error agar fingerprint/penyebab
// tidak bocor ke pemanggil.
var errCredentialDead = domain.ErrCredentialInvalidState("Credential tidak lagi aktif")

// familyIDUnknown dipakai saat credential tidak ditemukan, jadi family-nya
// memang tidak diketahui. Family kosong di sini bukan kebocoran: pemanggil
// sudah tidak memegang credential, jadi tidak ada yang bisa bocor.
const familyIDUnknown = ""

// Authenticate memverifikasi signature device terhadap credential-nya.
//
// Urutan pemeriksaan WAJIB dipertahankan:
//
//  1. resolve credential + device (jika DeviceID diisi, harus cocok)
//  2. credential status harus usable (ACTIVE dan belum lewat not_after)
//  3. device trust harus TRUSTED (credential sah BUKAN berarti dipercaya)
//  4. signature harus cocok dengan public key yang terdaftar
//
// Credential dan device trust dicek TERPISAH pada langkah 2 dan 3; ini
// perbedaan status yang ditegakkan, bukan satu status yang meng-imply yang
// lain. Tidak ada jalur yang melewati salah satu langkah.
//
// WAKTU: `now` adalah seam untuk test, BUKAN parameter yang boleh diisi
// transport. Pemanggil produksi harus mengoper time.Now().UTC() dari server.
// Kalau suatu saat Gateway menerima waktu dari client, waktu itu TIDAK boleh
// dipakai di sini: client yang mengatakkan not_after sendiri bisa memperpanjang
// credential-nya.
//
// CROSS-FAMILY: fungsi ini tidak menerima family sama sekali. Autentikasi
// device tidak lintas family: credential mengikat device, device mengikat
// family, jadi tidak ada pemilihan family yang perlu dipercaya pemanggil.
// Otorisasi lintas family ditangani di operasi management (Rotate/Revoke) yang
// memang menerima actor + family dan mencocokkannya dengan device.
func (s *Service) Authenticate(ctx context.Context, req AuthRequest, now time.Time, m Meta) (*AuthResult, error) {
	credentialID := strings.TrimSpace(req.CredentialID)
	if credentialID == "" {
		return nil, domain.ValidationError("Credential ID wajib diisi", nil)
	}
	if len(req.Message) == 0 {
		return nil, domain.ValidationError("Pesan yang ditandatangani wajib diisi", nil)
	}
	if len(req.Message) > 64<<10 {
		return nil, domain.ValidationError("Pesan terlalu besar", nil)
	}
	signature, err := decodeSignature(req.SignatureB64)
	if err != nil {
		return nil, domain.ValidationError("Signature tidak valid", nil)
	}

	// (1) Resolve credential, dan device-nya dalam satu query supaya binding
	// selalu dicek dari sumber yang sama (tidak adalookup terpisah yang bisa
	// race dengan perubahan device).
	var c domain.DeviceCredential
	var trustStatus, familyID string
	err = s.pool.QueryRow(ctx, `
		SELECT dc.credential_id, dc.device_id, dc.status, dc.public_key_pem, dc.fingerprint,
		       dc.key_id, dc.not_before, dc.not_after, d.trust_status, d.family_id
		FROM device_credentials dc
		JOIN devices d ON d.device_id = dc.device_id
		WHERE dc.credential_id = $1`, credentialID).
		Scan(&c.CredentialID, &c.DeviceID, &c.Status, &c.PublicKeyPEM, &c.Fingerprint,
			&c.KeyID, &c.NotBefore, &c.NotAfter, &trustStatus, &familyID)
	if err == pgx.ErrNoRows {
		s.auditAuthFailure(ctx, familyIDUnknown, credentialID, req.DeviceID, "credential_unknown", m)
		return nil, errCredentialDead
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// (1b) Device binding: credential milik device yang diklaim?
	if want := strings.TrimSpace(req.DeviceID); want != "" && want != c.DeviceID {
		s.auditAuthFailure(ctx, familyID, c.CredentialID, want, "device_mismatch", m)
		return nil, domain.ErrCredentialDeviceMismatch("Credential bukan milik device ini")
	}

	// (2) Credential lifecycle. Status terminal langsung ditolak; ACTIVE yang
	// di luar jendela [not_before, not_after] juga ditolak (dicek dari jam
	// server UTC). Credential yang belum mulai berlaku ditolak sebagai
	// "not yet valid", bukan "expired", supaya audit tidak salah mengelompokkannya.
	if !c.Usable(now) {
		if c.Status == domain.CredentialActive {
			if !signatureNotYetValid(now, c.NotBefore) {
				s.auditAuthFailure(ctx, familyID, c.CredentialID, c.DeviceID, "credential_not_yet_valid", m)
				return nil, domain.ErrCredentialNotYetValid("Credential belum mulai berlaku")
			}
			if !signatureNotYetExpired(now, c.NotAfter) {
				s.auditAuthFailure(ctx, familyID, c.CredentialID, c.DeviceID, "credential_expired", m)
				return nil, domain.ErrCredentialExpired("Credential sudah kedaluwarsa")
			}
		}
		s.auditAuthFailure(ctx, familyID, c.CredentialID, c.DeviceID,
			"credential_"+strings.ToLower(c.Status), m)
		return nil, errCredentialDead
	}

	// (3) Device trust. Credential valid tidak otomatis membuat device dipercaya.
	if trustStatus != domain.DeviceTrustTrusted {
		s.auditAuthFailure(ctx, familyID, c.CredentialID, c.DeviceID,
			"device_"+strings.ToLower(trustStatus), m)
		return nil, domain.Forbidden("Device belum dipercaya")
	}

	// (4) Signature.
	pub, err := parseEd25519PublicKey(c.PublicKeyPEM)
	if err != nil {
		// Public key tersimpan tidak bisa diurai: ini kondisi server-side yang
		// tidak boleh diperlakukan sebagai "signature salah" biasa.
		s.auditAuthFailure(ctx, familyID, c.CredentialID, c.DeviceID, "credential_key_invalid", m)
		return nil, domain.Internal("terjadi kesalahan")
	}
	if !verifyEd25519Signature(pub, req.Message, signature) {
		s.auditAuthFailure(ctx, familyID, c.CredentialID, c.DeviceID, "invalid_signature", m)
		return nil, domain.ErrCredentialSignatureInvalid("Signature tidak valid")
	}

	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorDevice, ActorID: c.DeviceID,
		Action: "credential.authenticate", Category: domain.AuditDevice,
		TargetType: "device_credential", TargetID: c.CredentialID,
		Result:    domain.AuditResultSuccess,
		Details:   map[string]any{"key_id": c.KeyID},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})

	return &AuthResult{DeviceID: c.DeviceID, CredentialID: c.CredentialID, KeyID: c.KeyID}, nil
}

// auditAuthFailure mencatat kegagalan autentikasi TANPA secret.
//
// Detail hanya berisi alasan BERKODE. Message, signature, dan public key
// TIDAK PERNAH masuk audit atau log: message dan signature adalah bahan replay,
func (s *Service) auditAuthFailure(ctx context.Context, familyID, credentialID, deviceID, reason string, m Meta) {
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorDevice, ActorID: deviceID,
		Action: "credential.authenticate", Category: domain.AuditDevice,
		TargetType: "device_credential", TargetID: credentialID,
		Result:    domain.AuditResultFailed,
		Details:   map[string]any{"reason": reason},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
}
