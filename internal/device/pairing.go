package device

import (
	"context"
	"strings"
	"time"

	"familycontrol/internal/audit"
	"familycontrol/internal/domain"

	"github.com/jackc/pgx/v5"
)

// ============================================================================
// Pairing + enrollment (pairing.md §2, device-lifecycle.md §4).
//
// Alur penuh yang diimplementasikan file ini:
//   Guardian  --create pairing-->  PairingSession (PENDING, TTL, one-time)
//   Device    --redeem  code  -->  device PENDING + DeviceCredential terbit
//   Guardian  --approve-------->  device TRUSTED
//   Guardian  --reject--------->  device REJECTED + credential dibuang
//
// Aturan yang dijaga di sini (bukan di handler):
//   - Kode pairing BUKAN credential permanen: satu pakai, TTL pendek, dan
//     dicabut (USED/REVOKED) segera setelah dipakai/dibatalkan.
//   - Approval TIDAK bisa dilewati hanya karena kode diketahui: redeem hanya
//     menghasilkan PENDING; severed ke TRUSTED tetap butuh guard berizin.
//   - Tidak ada peran/permission yang dipercaya dari request body. Guard
//     permission berizin plus CAS pada trust_status adalah satu-satunya jalan
//     ke TRUSTED: pemegang kode pairing yang bukan anggota berizin tidak dapat
//     melewati tahap ini.
// ============================================================================

// Status pairing_sessions (0003 CHECK).
const (
	PairingStatusPending = "PENDING"
	PairingStatusUsed    = "USED"
	PairingStatusRevoked = "REVOKED"
)

// PairingCredential adalah satu-satunya kali raw code tersedia. Setelah ini
// hanya HMAC yang tersimpan di database (pairing.md §3).
type PairingCredential struct {
	Session      *domain.PairingSession `json:"session"`
	QRPayload    string                 `json:"qr_payload"`
	FallbackCode string                 `json:"fallback_code"`
}

// RedeemRequest adalah permintaan enrollment dari agent (belum punya sesi).
// FamilyID dipakai HANYA untuk jalur kode fallback 8 digit; jalur QR menuliskan
// family secara implisit lewat pairing_id sehingga tidak bisa dialihkan ke
// family lain.
//
// Catatan: field attestation sengaja TIDAK ada di struct ini. Verifikasi
// attestation (Android Key Attestation / Play Integrity) belum diimplementasikan
// dan belum ada kolom penyimpanannya, jadi menerima field itu tanpa memverifikasinya
// hanya memberi rasa aman semu. Lebih baik kontrak eksplisit kecil daripada
// diam-diam mengabaikan klaim keamanan dari klien. Attestation menyusul di fase
// gateway.
type RedeemRequest struct {
	FamilyID     string `json:"family_id"`
	Code         string `json:"code"`
	QRPayload    string `json:"qr_payload"`
	DeviceName   string `json:"device_name"`
	Platform     string `json:"platform"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
	Model        string `json:"model"`
	PublicKeyPEM string `json:"public_key_pem"`
}

// RedeemResult adalah respons enrollment. Device selalu PENDING sampai ada approval.
type RedeemResult struct {
	Device *domain.Device `json:"device"`
	// CredentialID sengaja TIDAK ada: pada saat redeem belum ada credential.
	// Credential baru terbit setelah authorized approval (ApproveEnrollment),
	// jadi device yang baru ditebus belum punya credential sama sekali.
	Fingerprint string `json:"fingerprint"`
	KeyID       string `json:"key_id"`
	PairingID   string `json:"pairing_id"`
}

// CreatePairing membuat sesi pairing one-time untuk enrollment device baru.
// Aktor wajib anggota family dengan device:pair (OWNER/GUARDIAN).
func (s *Service) CreatePairing(ctx context.Context, actorUserID, familyID string, m Meta) (*PairingCredential, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDevicePair); err != nil {
		return nil, err
	}
	ttl := s.opt.PairingTTL
	if ttl <= 0 {
		ttl = 600
	}
	// pairing.md §3: max_uses dikunci 1 (one-time) berapa pun konfigurasi.
	uses := 1

	token, err := newPairToken()
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	code, err := newFallbackCode()
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	var p domain.PairingSession
	err = s.pool.QueryRow(ctx, `
		INSERT INTO pairing_sessions
			(family_id, created_by, code_hash, fallback_code_hash, expires_at, max_uses)
		VALUES ($1,$2,$3,$4, now() + make_interval(secs => $5), $6)
		RETURNING pairing_id, family_id, created_by, status, expires_at, max_uses, created_at`,
		familyID, actorUserID, pairTokenHash(s.pepper, token),
		fallbackCodeHash(s.pepper, code), ttl, uses).
		Scan(&p.PairingID, &p.FamilyID, &p.CreatedBy, &p.Status, &p.ExpiresAt, &p.MaxUses, &p.CreatedAt)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "pairing.create", Category: domain.AuditDevice,
		TargetType: "pairing", TargetID: p.PairingID, Result: domain.AuditResultSuccess,
		Details:   map[string]any{"expires_at": p.ExpiresAt, "max_uses": uses},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})

	return &PairingCredential{
		Session:      &p,
		QRPayload:    buildQRPayload(p.PairingID, token),
		FallbackCode: code,
	}, nil
}

// ListPairings menampilkan sesi pairing milik family (tanpa code/hash).
func (s *Service) ListPairings(ctx context.Context, actorUserID, familyID string, m Meta) ([]domain.PairingSession, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDeviceRead); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT pairing_id, family_id, created_by, status, expires_at, max_uses,
		       used_at, revoked_at, COALESCE(enrolled_device_id::text, ''), created_at
		FROM pairing_sessions WHERE family_id = $1
		ORDER BY created_at DESC LIMIT 100`, familyID)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer rows.Close()
	var out []domain.PairingSession
	for rows.Next() {
		var p domain.PairingSession
		if err := rows.Scan(&p.PairingID, &p.FamilyID, &p.CreatedBy, &p.Status,
			&p.ExpiresAt, &p.MaxUses, &p.UsedAt, &p.RevokedAt, &p.EnrolledDeviceID,
			&p.CreatedAt); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RevokePairing membatalkan sesi pairing sebelum dipakai (pairing.md §3).
// Setelah dicabut, kode tidak dapat ditebus.
func (s *Service) RevokePairing(ctx context.Context, actorUserID, familyID, pairingID, reason string, m Meta) error {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDevicePair); err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 200 {
		return domain.ValidationError("Alasan terlalu panjang (maks 200 karakter)", nil)
	}
	var status string
	err := s.pool.QueryRow(ctx,
		`SELECT status FROM pairing_sessions WHERE pairing_id = $1 AND family_id = $2`,
		pairingID, familyID).Scan(&status)
	if err == pgx.ErrNoRows {
		return domain.NotFound("Sesi pairing tidak ditemukan")
	}
	if err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	if status != PairingStatusPending {
		return domain.DeviceInvalidState("Sesi pairing sudah tidak aktif (status " + status + ")")
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE pairing_sessions SET status = 'REVOKED', revoked_at = now()
		WHERE pairing_id = $1 AND status = 'PENDING'`, pairingID); err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "pairing.revoke", Category: domain.AuditDevice,
		TargetType: "pairing", TargetID: pairingID, Result: domain.AuditResultSuccess,
		Details:   map[string]any{"reason": reason},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return nil
}

// Redeem ditebus oleh agent dengan kode pairing. Menghasilkan device PENDING dan
// menerbitkan DeviceCredential. Tidak pernah menghasilkan TRUSTED langsung.
//
// Keamanan (security.md §9, pairing.md §3-§4):
//   - lock baris sesi (SELECT ... FOR UPDATE) => satu kode hanya bisa ditebus
//     sekali walau ada permintaan bersamaan (replay/race protection).
//   - perbandingan HMAC constant-time; kode salah & sesi tak ada berbagi
//     error yang sama (anti-enumeration).
//   - percobaan gagal pada sesi dihitung; ambang terlampaui => sesi dicabut.
//   - key device yang sudah terdaftar pada family yang sama ditolak
//     (anti-cloning / duplicate enrollment).
func (s *Service) Redeem(ctx context.Context, req RedeemRequest, m Meta) (*RedeemResult, error) {
	if err := s.validateRedeem(req); err != nil {
		return nil, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	sess, err := s.lockPairingForRedeem(ctx, tx, req, m)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	switch {
	case sess.Status == PairingStatusUsed || sess.UsedAt != nil:
		s.auditFailedRedeem(ctx, req, m, "ALREADY_USED")
		return nil, domain.PairingAlreadyUsed("Kode pairing sudah pernah dipakai")
	case sess.Status == PairingStatusRevoked || sess.RevokedAt != nil:
		s.auditFailedRedeem(ctx, req, m, "REVOKED")
		return nil, domain.PairingRevoked("Kode pairing sudah dicabut")
	case now.After(sess.ExpiresAt):
		s.recordFailedAttempt(ctx, tx, sess, req, m, "EXPIRED")
		return nil, domain.PairingExpired("Kode pairing sudah kedaluwarsa. Buat kode baru.")
	}

	// Anti duplicate-enrollment: public key yang sama tidak boleh mengikat
	// device berbeda pada family yang sama. Dicek terhadap credential yang SUDAH
	// terbit (device_credentials) DAN key yang masih staging di device pending
	// lain, supaya dua enrollment berbarengan tidak bisa memakai satu key.
	fingerprint := credentialFingerprint(req.PublicKeyPEM)
	// Pembersihan ringan key staging yang sudah kedaluwarsa.
	//
	// TTL staging (24 jam, 0007) harus benar-benar membuang barisnya, bukan
	// hanya membuat tidak terbaca: UNIQUE index pada fingerprint membuat baris
	// yang menggantung memblokir enrollment ulang dengan key yang sama secara
	// permanen, karena device PENDING yang tidak pernah disetujui tidak punya
	// jalur DELETE lain. Pembersihan dilakukan di sini (lokal, memakai index
	// expires_at) supaya koreksinya tidak bergantung pada scheduled job.
	//
	// Catatan: `now()` saja, JANGAN `now() AT TIME ZONE 'UTC'`. Kolomnya
	// timestamptz; `AT TIME ZONE` menghasilkan timestamp tanpa zona, yang
	// PostgreSQL baca ulang memakai TimeZone sesi, sehingga batasnya geser
	// beberapa jam di server non-UTC.
	if _, err := tx.Exec(ctx, `
		DELETE FROM device_enrollment_keys
		 WHERE expires_at <= now()`); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	var existingDevice string
	err = tx.QueryRow(ctx, `
		SELECT d.device_id FROM device_credentials c
		JOIN devices d ON d.device_id = c.device_id
		WHERE d.family_id = $1 AND c.fingerprint = $2 AND c.status = 'ACTIVE'
		LIMIT 1`, sess.FamilyID, fingerprint).Scan(&existingDevice)
	if err == nil {
		return nil, domain.DeviceAlreadyEnrolled("Kunci device sudah terdaftar pada family ini")
	}
	if err != pgx.ErrNoRows {
		return nil, domain.Internal("terjadi kesalahan")
	}
	err = tx.QueryRow(ctx, `
		SELECT k.device_id FROM device_enrollment_keys k
		JOIN devices d ON d.device_id = k.device_id
		WHERE d.family_id = $1 AND k.fingerprint = $2
		LIMIT 1`, sess.FamilyID, fingerprint).Scan(&existingDevice)
	if err == nil {
		return nil, domain.DeviceAlreadyEnrolled("Kunci device sudah terdaftar pada family ini")
	}
	if err != pgx.ErrNoRows {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Device dibuat sebagai PENDING: belum dipercaya, belum boleh kontrol.
	var d domain.Device
	err = tx.QueryRow(ctx, `
		INSERT INTO devices (family_id, name, platform, os_version, agent_version, model, trust_status, enrolled_at)
		VALUES ($1,$2,$3,$4,$5,$6,'PENDING', now())
		RETURNING device_id, family_id, name, platform, os_version, agent_version, model,
		          trust_status, connection_status, enrolled_at, last_seen_at, created_at, updated_at`,
		sess.FamilyID, req.DeviceName, req.Platform, req.OSVersion, req.AgentVersion, req.Model).
		Scan(&d.DeviceID, &d.FamilyID, &d.Name, &d.Platform, &d.OSVersion, &d.AgentVersion,
			&d.Model, &d.TrustStatus, &d.ConnectionStatus, &d.EnrolledAt, &d.LastSeenAt,
			&d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Public key disimpan sebagai STAGING, bukan sebagai credential.
	//
	// Ini adalah inti aturan Step 4: credential baru diterbitkan setelah
	// authorized approval (ApproveEnrollment), bukan di sini. Device PENDING
	// tidak boleh punya baris di device_credentials sama sekali, sehingga
	// "credential aktif" selalu berarti "sudah diputuskan dipercaya".
	//
	// Server hanya menyimpan public key; private key tidak pernah meninggalkan
	// perangkat (security.md §3).
	if _, err := parseEd25519PublicKey(req.PublicKeyPEM); err != nil {
		return nil, domain.ValidationError("Public key device tidak valid", nil)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO device_enrollment_keys
			(device_id, public_key_pem, fingerprint, key_id, expires_at)
		VALUES ($1, $2, $3, $4, now() + ($5::float8 * interval '1 second'))`,
		d.DeviceID, req.PublicKeyPEM, fingerprint, credentialKeyID(fingerprint),
		deviceEnrollmentKeyTTL.Seconds()); err != nil {
		if isUniqueViolation(err) {
			return nil, domain.DeviceAlreadyEnrolled("Kunci device sudah terdaftar")
		}
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Invalidation segera: sesi becomes USED dan tidak dapat ditebus lagi.
	if _, err := tx.Exec(ctx, `
		UPDATE pairing_sessions
		SET status = 'USED', used_at = now(), enrolled_device_id = $1
		WHERE pairing_id = $2`, d.DeviceID, sess.PairingID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Audit: TIDAK memuat kode, token, maupun public key/credential penuh.
	s.audit(ctx, audit.Entry{
		FamilyID: sess.FamilyID, ActorType: domain.ActorDevice, ActorID: d.DeviceID,
		Action: "pairing.redeem", Category: domain.AuditDevice,
		TargetType: "pairing", TargetID: sess.PairingID, Result: domain.AuditResultSuccess,
		Details:   map[string]any{"device_id": d.DeviceID, "platform": req.Platform},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	s.audit(ctx, audit.Entry{
		FamilyID: sess.FamilyID, ActorType: domain.ActorDevice, ActorID: d.DeviceID,
		Action: "device.enroll", Category: domain.AuditDevice,
		TargetType: "device", TargetID: d.DeviceID, Result: domain.AuditResultSuccess,
		Details: map[string]any{
			"pairing_id": sess.PairingID, "status": domain.DeviceTrustPending,
			// Credential belum terbit: key masih staging sampai disetujui.
			"credential_issued": false, "key_id": credentialKeyID(fingerprint),
		},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})

	return &RedeemResult{
		Device:      &d,
		Fingerprint: fingerprint,
		KeyID:       credentialKeyID(fingerprint),
		PairingID:   sess.PairingID,
	}, nil
}

// pairingRow adalah proyeksi baris pairing_sessions yang dipakai saat redeem.
type pairingRow struct {
	PairingID        string
	FamilyID         string
	CreatedBy        string
	CodeHash         string
	FallbackCodeHash string
	ExpiresAt        time.Time
	MaxUses          int
	UsedAt           *time.Time
	RevokedAt        *time.Time
	EnrolledDeviceID *string
	Status           string
	RedeemAttempts   int
}

// lockPairingForRedeem mencari lalu mengunci sesi pairing dengan FOR UPDATE.
// Kunci baris inilah yang membuat kode one-time tetap one-time di bawah
// permintaan bersamaan.
//
// Jalur QR memakai pairing_id sebagai kunci lookup; jalur kode fallback memakai
// keyed hash yang dihitung server dari kode yang dikirim. Karena yang disimpan di
// database adalah HMAC (bukan kode mentah), tidak ada rahasia yang masuk ke query
// maupun indeks, dan pencarian tetap O(1) via index.
func (s *Service) lockPairingForRedeem(ctx context.Context, tx pgx.Tx, req RedeemRequest, m Meta) (*pairingRow, error) {
	var (
		row     pairingRow
		pairing string
		want    string
	)
	if qr := strings.TrimSpace(req.QRPayload); qr != "" {
		var token string
		var ok bool
		pairing, token, ok = parseQRPayload(qr)
		if !ok {
			// Payload rusak ditolak tanpa menyentuh database: tidak ada baris
			// yang bisa dikunci dan perilakunya sama dengan kode salah.
			s.auditFailedRedeem(ctx, req, m, "MALFORMED_QR")
			return nil, domain.PairingNotFound("Kode pairing tidak valid")
		}
		want = pairTokenHash(s.pepper, token)
	} else {
		want = fallbackCodeHash(s.pepper, strings.TrimSpace(req.Code))
	}

	const cols = `pairing_id, family_id, created_by, code_hash, fallback_code_hash,
		expires_at, max_uses, used_at, revoked_at, enrolled_device_id, status, redeem_attempts`
	var (
		err error
		scn = []any{&row.PairingID, &row.FamilyID, &row.CreatedBy, &row.CodeHash,
			&row.FallbackCodeHash, &row.ExpiresAt, &row.MaxUses, &row.UsedAt,
			&row.RevokedAt, &row.EnrolledDeviceID, &row.Status, &row.RedeemAttempts}
	)
	if pairing == "" {
		err = tx.QueryRow(ctx, `SELECT `+cols+`
			FROM pairing_sessions
			WHERE family_id = $1 AND fallback_code_hash = $2
			FOR UPDATE`, req.FamilyID, want).Scan(scn...)
	} else {
		err = tx.QueryRow(ctx, `SELECT `+cols+`
			FROM pairing_sessions WHERE pairing_id = $1 FOR UPDATE`, pairing).Scan(scn...)
	}
	if err == pgx.ErrNoRows {
		// Hash tidak cocok pada sesi mana pun: perlakukan sama dengan sesi yang
		// tidak ada supaya tidak bisa dipakai untuk enumerasi.
		s.auditFailedRedeem(ctx, req, m, "NO_MATCH")
		return nil, domain.PairingNotFound("Kode pairing tidak valid")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Verifikasi constant-time. Untuk jalur QR, pairing_id saja tidak cukup:
	// tanpa perbandingan token, siapa pun yang tahu pairing_id bisa menebus
	// sesi milik orang lain. Untuk jalur fallback, perbandingan menutup
	// kemungkinan hash tabrakan dan menjaga perilaku seragam.
	stored := row.CodeHash
	if pairing == "" {
		stored = row.FallbackCodeHash
	}
	if !hmacEqualString(stored, want) {
		s.recordFailedAttempt(ctx, tx, &row, req, m, "INVALID")
		return nil, domain.PairingNotFound("Kode pairing tidak valid")
	}
	return &row, nil
}

// validateRedeem memvalidasi bentuk input sebelum menyentuh database.
func (s *Service) validateRedeem(req RedeemRequest) error {
	if strings.TrimSpace(req.QRPayload) == "" && strings.TrimSpace(req.Code) == "" {
		return domain.PairingInvalid("Kode pairing atau QR payload wajib diisi")
	}
	// Jalur kode fallback memerlukan family_id; jalur QR membawanya sendiri.
	if strings.TrimSpace(req.QRPayload) == "" {
		if !isUUIDShape(strings.TrimSpace(req.FamilyID)) {
			return domain.PairingInvalid("family_id tidak valid")
		}
		if !isValidFallbackCode(strings.TrimSpace(req.Code)) {
			return domain.PairingInvalid("Kode pairing harus 8 digit angka")
		}
	}
	name := strings.TrimSpace(req.DeviceName)
	if name == "" || len(name) > 120 {
		return domain.ValidationError("Nama device wajib diisi (maks 120 karakter)", nil)
	}
	platform := strings.ToUpper(strings.TrimSpace(req.Platform))
	valid := false
	for _, p := range domain.ValidDevicePlatform {
		if p == platform {
			valid = true
			break
		}
	}
	if !valid {
		return domain.ValidationError("Platform tidak valid", nil)
	}
	if err := validatePublicKeyPem(req.PublicKeyPEM); err != nil {
		return domain.ValidationError("public_key_pem tidak valid: "+err.Error(), nil)
	}
	return nil
}

// recordFailedAttempt menaikkan penghitung percobaan pada sesi pairing. Bila
// ambang terlampaui, sesi otomatis dicabut sehingga kode yang bocor tidak bisa
// terus ditebak (security.md §9: rate limit + lockout).
//
// Transaksi di-commit di sini dengan sengaja: REQUEST akan ditolak, sehingga
// bila tidak di-commit penghitung akan hilang bersama rollback. Yang di-commit
// HANYA kolom penghitung/status/revoked_at yang di-commit, tidak pernah hak akses;
// pemanggil sudah memegang kunci baris sesi, jadi tidak ada TOCTOU.
func (s *Service) recordFailedAttempt(ctx context.Context, tx pgx.Tx, row *pairingRow, req RedeemRequest, m Meta, reason string) {
	if row == nil {
		s.auditFailedRedeem(ctx, req, m, reason)
		return
	}
	attempts := row.RedeemAttempts + 1
	status := row.Status
	if attempts >= s.opt.MaxAttempts && row.Status == PairingStatusPending {
		status = PairingStatusRevoked
	}
	_, _ = tx.Exec(ctx, `
		UPDATE pairing_sessions
		SET redeem_attempts = $1, last_redeem_at = now(),
		    status = $2,
		    revoked_at = CASE WHEN $2 = 'REVOKED' THEN now() ELSE revoked_at END
		WHERE pairing_id = $3`, attempts, status, row.PairingID)
	_ = tx.Commit(ctx)
	s.auditFailedRedeem(ctx, req, m, reason)
}

// auditFailedRedeem mencatat percobaan penebusan gagal sebagai event security.
// Tidak pernah memuat kode, token, maupun public key.
func (s *Service) auditFailedRedeem(ctx context.Context, req RedeemRequest, m Meta, reason string) {
	famID := ""
	if isUUIDShape(strings.TrimSpace(req.FamilyID)) {
		famID = strings.TrimSpace(req.FamilyID)
	}
	s.audit(ctx, audit.Entry{
		FamilyID: famID, ActorType: domain.ActorDevice, ActorID: "",
		Action: "pairing.attempt", Category: domain.AuditSecurity,
		TargetType: "pairing", TargetID: "", Result: domain.AuditResultDenied,
		Details:   map[string]any{"reason": reason, "via": redeemChannel(req)},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
}

// redeemChannel menandai jalur redeem untuk audit (tanpa membocorkan kode).
func redeemChannel(req RedeemRequest) string {
	if strings.TrimSpace(req.QRPayload) != "" {
		return "qr"
	}
	return "fallback_code"
}

// ApproveEnrollment menyetujui device PENDING menjadi TRUSTED dan,
// bersamaan dengan itu, MEMTERBITKAN credential device.
//
// Kenapa issuance ada di sini, bukan di Redeem
// ------------------------------------------
// Aturan Step 4: credential terbit setelah authorized approval. Redeem hanya
// trustworthy sampai sejauh "key ini valid Ed25519 dan belum dipakai device
// lain" — belum ada keputusan Percaya sama sekali. Kalau credential terbit di
// Redeem, maka device yang ditolak approvernya sempat memegang credential ACTIVE
// tanpa pernah ada orang yang menyetujuinya.
//
// ATOMIK
// ------
// issuance dan transisi ke TRUSTED terjadi dalam SATU transaksi dengan row lock
// pada device. Versi sebelumnya memanggil transition() lebih dulu (transaksi
// sendiri, sudah COMMIT) lalu mengecek credential di transaksi berikutnya.
// Bila pengecekan itu gagal, device sudah menjadi TRUSTED tanpa credential dan
// tidak ada yang memperbaikinya. Sekarang tidak ada celah seperti itu:
// transaksi gagal berarti device tetap PENDING dan key staging tetap utuh,
// sehingga approval bisa diulang.
func (s *Service) ApproveEnrollment(ctx context.Context, actorUserID, familyID, deviceID string, m Meta) (*domain.Device, error) {
	// Otorisasi dicek lebih dulu, di luar transaksi: ini pembacaan authz yang
	// tidak berubah status, dan Holding lock device selama query authz hanya
	// memperpanjang durasi lock tanpa manfaat.
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermPairingApprove); err != nil {
		return nil, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	// Kunci device: mencegah dua approval bersamaan membuat dua credential.
	var d domain.Device
	err = tx.QueryRow(ctx, `
		SELECT device_id, family_id, name, platform, os_version, agent_version, model,
		       trust_status, connection_status, enrolled_at, last_seen_at, created_at, updated_at
		  FROM devices
		 WHERE device_id = $1 AND family_id = $2
		 FOR UPDATE`, deviceID, familyID).
		Scan(&d.DeviceID, &d.FamilyID, &d.Name, &d.Platform, &d.OSVersion, &d.AgentVersion,
			&d.Model, &d.TrustStatus, &d.ConnectionStatus, &d.EnrolledAt, &d.LastSeenAt,
			&d.CreatedAt, &d.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Device tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if d.TrustStatus != domain.DeviceTrustPending {
		return nil, domain.DeviceInvalidState("Hanya device PENDING yang dapat disetujui (saat ini " + d.TrustStatus + ")")
	}

	// Key staging harus ada dan belum kedaluwarsa. Key yang hilang berarti tidak
	// ada yang bisa diautentikasi, jadi approval ditolak, bukan diabaikan.
	var publicKeyPEM, fingerprint string
	err = tx.QueryRow(ctx, `
		SELECT public_key_pem, fingerprint FROM device_enrollment_keys
		WHERE device_id = $1 AND expires_at > now()`, deviceID).
		Scan(&publicKeyPEM, &fingerprint)
	if err == pgx.ErrNoRows {
		return nil, domain.DeviceInvalidState("Device tidak memiliki public key enrollment yang valid")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// issuance credential. not_after = 90 hari dari DETEKSI server (UTC), bukan
	// dari jam client. Rotasi tidak memperpanjang masa berlaku ini.
	issuedAt := time.Now().UTC()
	var credentialID string
	err = tx.QueryRow(ctx, `
		INSERT INTO device_credentials
			(device_id, credential_type, public_key_pem, fingerprint, key_id, status,
			 issued_at, not_before, not_after)
		VALUES ($1, 'KEY_PIN', $2, $3, $4, 'ACTIVE', $5, $5, $6)
		RETURNING credential_id`,
		deviceID, publicKeyPEM, fingerprint, credentialKeyID(fingerprint),
		issuedAt, credentialNotAfter(issuedAt)).Scan(&credentialID)
	if err != nil {
		if isUniqueViolation(err) {
			// Key sudah dipakai device lain sejak redeem (mis. key yang sama
			// lolos karena device lain sedang PENDING lalu disetujui duluan).
			return nil, domain.DeviceAlreadyEnrolled("Kunci device sudah terdaftar pada device lain")
		}
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Staging sudah jadi credential; jangan biarkan key yang sama menggantung.
	if _, err := tx.Exec(ctx,
		`DELETE FROM device_enrollment_keys WHERE device_id = $1`, deviceID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Transisi device PENDING -> TRUSTED di transaksi yang sama.
	err = tx.QueryRow(ctx, `
		UPDATE devices SET trust_status = $1, updated_at = now()
		WHERE device_id = $2 AND family_id = $3 AND trust_status = 'PENDING'
		RETURNING trust_status`, domain.DeviceTrustTrusted, deviceID, familyID).Scan(&d.TrustStatus)
	if err == pgx.ErrNoRows {
		return nil, domain.DeviceInvalidState("Transisi status tidak valid")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "device.approve", Category: domain.AuditDevice,
		TargetType: "device", TargetID: deviceID, Result: domain.AuditResultSuccess,
		Details:   map[string]any{"to": domain.DeviceTrustTrusted, "reason": "persetujuan enrollment"},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "device.credential.issue", Category: domain.AuditSecurity,
		TargetType: "credential", TargetID: credentialID, Result: domain.AuditResultSuccess,
		Details: map[string]any{
			"device_id": deviceID, "credential_type": "KEY_PIN",
			"key_id": credentialKeyID(fingerprint),
			// Tanggal berlaku dicatat; public key/credential penuh tidak pernah
			// masuk audit.
			"issued_at": issuedAt.Format(time.RFC3339),
			"not_after": credentialNotAfter(issuedAt).Format(time.RFC3339),
		},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &d, nil
}
