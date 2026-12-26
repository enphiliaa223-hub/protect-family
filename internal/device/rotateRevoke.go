// rotateRevoke.go — Rotasi & pencabutan credential (Phase 2 Step 4).
//
// Pemisahan dari credential.go: file itu primitive + autentikasi (tanpa
// perubahan state), file ini operasi yang MENGUBAH state credential dan
// selalu membutuhkan actor berizin.
//
// Prinsip yang dijaga di sini:
//
//   - Rotasi dan revoke TIDAK PERNAH mengubah device trust_status. Dua state
//     itu terpisah (device-lifecycle.md §2): device TRUSTED boleh punya
//     credential REVOKED, dan device REVOKED adalah keputusan trust, bukan
//     keputusan credential.
//   - Rotasi TIDAK renewing masa berlaku: credential baru dapat masa berlaku
//     penuh 90 hari dari rotasi, karena key barunya baru dipakai. Credential
//     lama yang sudah dirotasi tidak pernah "diperpanjang".
//   - Semua operasi atomik dalam satu transaksi dengan row lock, sehingga
//     rotasi bersamaan tidak dapat menghasilkan dua credential ACTIVE.
package device

import (
	"context"
	"errors"
	"strings"
	"time"

	"familycontrol/internal/audit"
	"familycontrol/internal/domain"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// RotateRequest adalah permintaan rotasi credential.
type RotateRequest struct {
	DeviceID string
	// NewPublicKeyPEM = public key Ed25519 baru dari device.
	NewPublicKeyPEM string
	// ProofOfPossession = signature Ed25519 (base64) atas rotateProofMessage
	// yang dibuat device dengan PRIVATE KEY BARU. Tanpa ini, guard bisa
	// mengikat key milik siapa saja ke device; dengan ini, hanya pihak yang
	// memegang private key baru yang dapat menyelesaikan rotasi.
	ProofOfPossession string
	// Nonce = nilai acak yang terikat pada proof (anti replay).
	Nonce string
	// IssuedAt = waktu yang DIPILIH DEVICE sendiri, bukan jam server.
	//
	// Ini penting: server tidak bisa menandatangani proof yang memuat jamnya
	// sendiri, karena device tidak tahu nilai itu sebelum menerima challenge.
	// Yang dilakukan server adalah memverifikasi signature atas waktu yang
	// diklaim device, lalu membandingkan waktu itu dengan jam server dalam
	// toleransi. Device yang jamnya salah jauh akan ditolak, bukan dipercaya.
	IssuedAt time.Time
}

// RotateResult = hasil rotasi. Private key tidak pernah ada di server,
// sehingga tidak ada yang bisa dikembalikan ke pemanggil.
type RotateResult struct {
	DeviceID     string
	CredentialID string
	RotatedFrom  string
	KeyID        string
	Fingerprint  string
	IssuedAt     time.Time
	NotAfter     time.Time
}

// rotateProofMaxAge = batas kesegaran proof-of-possession.
//
// Device menandatangani IssuedAt miliknya sendiri, jadi server wajib memastikan
// waktu itu masih masuk akal terhadap jam server. Tanpa batas ini, proof lama
// yang berhasil dicuri bisa dipakai ulang allerdings. Batas 5 menit cukup untuk
// satu langkah rotasi dan cukup pendek untuk membatasi jendela pencurian.
//
// Perhatikan arah toleransi: issuedAt boleh sedikit DI MASA DEPAN (device jamnya
// maju, atau ada latency), tapi tidak boleh terlalu lama di masa lalu. Ini
// Kebalikan dari credentialClockSkew yang berlaku untuk not_after: di situ kita
// menolak lebih awal, di sini kita hanya menerima yang masih segar.
const rotateProofMaxAge = 5 * time.Minute

// validateProofFreshness memastikan waktu yang diklaim device masih berada di
// dalam jendela yang diterima server.
func validateProofFreshness(issuedAt, now time.Time) error {
	got := normalizeProofTime(issuedAt)
	if got.IsZero() {
		return domain.ValidationError("Waktu proof rotasi wajib diisi", nil)
	}
	if got.After(now.Add(credentialClockSkew)) {
		return domain.ValidationError("Waktu proof rotasi terlalu jauh di masa depan", nil)
	}
	if got.Before(now.Add(-rotateProofMaxAge)) {
		return domain.ValidationError("Bukti rotasi sudah kedaluwarsa, ulangi permintaan", nil)
	}
	return nil
}

// Rotate mengganti key material device dengan credential baru.
//
// Syarat (semua dicek server-side):
//
//   - actor anggota family ACTIVE dengan permission device:rotate
//   - device milik family tersebut (device family lain ditolak)
//   - device TRUSTED: device REVOKED wajib re-enrollment, device PENDING
//     harus di-approve lebih dulu
//   - ada credential ACTIVE untuk device tersebut
//   - public key baru valid Ed25519 dan berbeda dari key yang sedang aktif
//   - proof-of-possession dari private key baru valid untuk key itu
//
// ATOMIK: penandaan credential lama sebagai ROTATED dan INSERT credential baru
// ACTIVE terjadi dalam satu transaksi dengan SELECT ... FOR UPDATE pada
// credential lama. Dua rotasi bersamaan tidak dapat dua-duanya berhasil:
// yang kalah lock akan membaca credential lama yang sudah ROTATED dan
// ditolak. Row lock inilah yang mencegah dua credential ACTIVE pada device
// yang sama; index unik parsial (0006) adalah jaring pengaman kedua.
func (s *Service) Rotate(ctx context.Context, actorUserID, familyID string, req RotateRequest, m Meta) (*RotateResult, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDeviceRotate); err != nil {
		return nil, err
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		return nil, domain.ValidationError("Device ID wajib diisi", nil)
	}
	if err := validateProofNonce(req.Nonce); err != nil {
		return nil, err
	}
	proof, err := decodeSignature(req.ProofOfPossession)
	if err != nil {
		return nil, domain.ValidationError("Proof of possession tidak valid", nil)
	}

	// Key baru harus benar-benar Ed25519 sebelum apa pun. Credential_type
	// database mengasumsikan KEY_PIN (pinned public key) untuk Phase 4.
	newPub, err := parseEd25519PublicKey(req.NewPublicKeyPEM)
	if err != nil {
		return nil, domain.ValidationError("Public key baru harus Ed25519 yang valid", nil)
	}
	newFingerprint := credentialFingerprint(strings.TrimSpace(req.NewPublicKeyPEM))

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	// Device + trust dicek di dalam transaksi yang sama dengan rotasi, supaya
	// approval/revoke yang berjalan bersamaan tidak bisa "selip" di antaranya.
	var trustStatus string
	err = tx.QueryRow(ctx, `
		SELECT trust_status FROM devices
		WHERE device_id = $1 AND family_id = $2 FOR UPDATE`,
		deviceID, familyID).Scan(&trustStatus)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Device tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if trustStatus != domain.DeviceTrustTrusted {
		// Credential/device dipisah: device yang belum dipercaya tidak boleh
		// mengganti key-nya, dan device REVOKED hanya bisa lewat re-enrollment.
		return nil, domain.ErrCredentialInvalidState(
			"Credential hanya dapat dirotasi untuk device TRUSTED (saat ini " + trustStatus + ")")
	}

	// Kunci credential ACTIVE milik device ini.
	var oldID, oldFingerprint string
	err = tx.QueryRow(ctx, `
		SELECT credential_id, fingerprint FROM device_credentials
		WHERE device_id = $1 AND status = 'ACTIVE'
		FOR UPDATE`, deviceID).Scan(&oldID, &oldFingerprint)
	if err == pgx.ErrNoRows {
		return nil, domain.ErrCredentialInvalidState("Device tidak memiliki credential aktif")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Rotasi ke key yang sama bukan rotasi: itu tidak mengubah keamanan
	// apa pun dan hanya membingungkan riwayat lineage.
	if oldFingerprint == newFingerprint {
		return nil, domain.ValidationError("Public key baru identik dengan credential aktif", nil)
	}

	// Proof-of-possession: hanya private key baru yang bisa membuktikannya.
	// Verifikasi dilakukan terhadap key yang AKAN didaftarkan, bukan key lama,
	// supaya actor yang tidak memegang private key baru tidak bisa mengikat key
	// orang lain ke device ini.
	//
	// issuedAt adalah waktu yang diklaim DEVICE, jadi kesegarannya dicek terhadap
	// jam server lebih dulu. Pesan yang ditandatangani memakai waktu yang sudah
	// dinormalisasi, sama persis dengan yang dihitung device.
	now := time.Now().UTC()
	if err := validateProofFreshness(req.IssuedAt, now); err != nil {
		return nil, err
	}
	proofIssuedAt := normalizeProofTime(req.IssuedAt)

	issuedAt := now
	message := rotateProofMessage(deviceID, newFingerprint, oldID, proofIssuedAt, strings.TrimSpace(req.Nonce))
	if !verifyEd25519Signature(newPub, message, proof) {
		s.audit(ctx, audit.Entry{
			FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
			Action: "credential.rotate", Category: domain.AuditSecurity,
			TargetType: "device_credential", TargetID: oldID,
			Result: domain.AuditResultDenied,
			Details: map[string]any{
				"device_id": deviceID, "reason": "invalid_proof_of_possession",
				"new_key_id": credentialKeyID(newFingerprint),
			},
			RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
		return nil, domain.ErrCredentialSignatureInvalid(
			"Bukti kepemilikan private key baru tidak valid")
	}

	// Credential lama -> ROTATED (terminal). rotated_at dicatat supaya riwayat
	// tidak hanya mengandalkan waktu rotasi pada baris baru.
	if _, err := tx.Exec(ctx, `
		UPDATE device_credentials
		   SET status = 'ROTATED', rotated_at = now(), rotated_by = $2
		 WHERE credential_id = $1 AND status = 'ACTIVE'`, oldID, actorUserID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	notAfter := credentialNotAfter(issuedAt)
	var newCredID string
	err = tx.QueryRow(ctx, `
		INSERT INTO device_credentials
			(device_id, credential_type, public_key_pem, fingerprint, key_id, status,
			 issued_at, not_before, not_after, rotated_from_credential_id)
		VALUES ($1, 'KEY_PIN', $2, $3, $4, 'ACTIVE', $5, $5, $6, $7)
		RETURNING credential_id`,
		deviceID, req.NewPublicKeyPEM, newFingerprint,
		credentialKeyID(newFingerprint), issuedAt, notAfter, oldID).Scan(&newCredID)
	if err != nil {
		// Urutan pemeriksaan penting: keduanya SQLSTATE 23505, jadi benturan
		// "satu credential ACTIVE per device" harus dicek lebih dulu. Kalau
		// dibalik, rotasi konkuren akan salah dilaporkan sebagai key ter-clone.
		if isActiveSlotViolation(err) {
			return nil, domain.ErrCredentialInvalidState(
				"Device sudah memiliki credential aktif (rotasi berjalan bersamaan)")
		}
		// UNIQUE fingerprint (0003) menegakkan anti-cloning: key yang sama tidak
		// boleh dimiliki dua device. Dilaporkan sebagai konflik domain yang jelas.
		if isUniqueViolation(err) {
			return nil, domain.DeviceAlreadyEnrolled(
				"Public key tersebut sudah terdaftar pada device lain")
		}
		return nil, domain.Internal("terjadi kesalahan")
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "credential.rotated", Category: domain.AuditSecurity,
		TargetType: "device_credential", TargetID: newCredID,
		Result: domain.AuditResultSuccess,
		Details: map[string]any{
			"device_id":    deviceID,
			"rotated_from": oldID,
			"new_key_id":   credentialKeyID(newFingerprint),
			"not_after":    notAfter.UTC().Format(time.RFC3339),
		},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})

	return &RotateResult{
		DeviceID: deviceID, CredentialID: newCredID, RotatedFrom: oldID,
		KeyID: credentialKeyID(newFingerprint), Fingerprint: newFingerprint,
		IssuedAt: issuedAt, NotAfter: notAfter,
	}, nil
}

// RevokeRequest adalah permintaan pencabutan credential.
type RevokeRequest struct {
	DeviceID string
	// CredentialID opsional: bila diisi hanya credential itu yang dicabut.
	// Bila kosong, SEMUA credential device dicabut (termasuk riwayat rotasi
	// yang masih ACTIVE) karena pemanggil berniat memutus akses device.
	CredentialID string
	Reason       string
}

// RevokeResult = ringkasan pencabutan.
type RevokeResult struct {
	DeviceID string
	// RevokedCredentials = daftar credential_id yang dicabut dalam operasi ini.
	RevokedCredentials []string
}

// Revoke mencabut credential tanpa mengubah status trust device.
//
// PENTING: device TRUSTED + credential REVOKED adalah kondisi yang valid dan
// disengaja. Device itu masih terdaftar, masih punya DEVICE identity, tetapi
// tidak bisa lagi diautentikasi. Sebaliknya, device REVOKED adalah keputusan
// trust dan dilakukan lewat Service.Revoke (device-lifecycle.md §4), bukan
// lewat fungsi ini.
//
// _Oleh karena itu Revoke HANYA menyentuh device_credentials; kolom trust_status
// tidak pernah disentuh di sini.
//
// Membutuhkan permission device:revoke (katalog permission yang sudah ada).
func (s *Service) RevokeCredential(ctx context.Context, actorUserID, familyID string, req RevokeRequest, m Meta) (*RevokeResult, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDeviceRevoke); err != nil {
		return nil, err
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		return nil, domain.ValidationError("Device ID wajib diisi", nil)
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, domain.ValidationError("Alasan pencabutan wajib diisi", nil)
	}
	if len(reason) > 200 {
		return nil, domain.ValidationError("Alasan terlalu panjang (maks 200 karakter)", nil)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	// Device harus milik family ini. Device family lain tidak boleh bisa
	// dicabut credential-nya oleh anggota family ini (anti cross-family).
	var exists bool
	err = tx.QueryRow(ctx,
		`SELECT true FROM devices WHERE device_id = $1 AND family_id = $2`,
		deviceID, familyID).Scan(&exists)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Device tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Hanya credential yang masih bisa dipakai (ACTIVE) yang dicabut. Credential
	// ROTATED/REVOKED sudah tidak bisa dipakai dan tidak boleh ditulis ulang:
	// menimpanya akan menghapus bukti bahwa key pernah dicabut.
	var rows []string
	if cid := strings.TrimSpace(req.CredentialID); cid != "" {
		err = tx.QueryRow(ctx, `
			UPDATE device_credentials
			   SET status = 'REVOKED', revoked_at = now(), revoked_by = $3, revoke_reason = $4
			 WHERE credential_id = $1 AND device_id = $2 AND status = 'ACTIVE'
			RETURNING credential_id`, cid, deviceID, actorUserID, reason).Scan(&cid)
		if err == pgx.ErrNoRows {
			return nil, domain.ErrCredentialInvalidState(
				"Credential tidak aktif atau bukan milik device ini")
		}
		if err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		rows = append(rows, cid)
	} else {
		res, err := tx.Query(ctx, `
			UPDATE device_credentials
			   SET status = 'REVOKED', revoked_at = now(), revoked_by = $2, revoke_reason = $3
			 WHERE device_id = $1 AND status = 'ACTIVE'
			RETURNING credential_id`, deviceID, actorUserID, reason)
		if err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		for res.Next() {
			var id string
			if err := res.Scan(&id); err != nil {
				res.Close()
				return nil, domain.Internal("terjadi kesalahan")
			}
			rows = append(rows, id)
		}
		res.Close()
		if err := res.Err(); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		if len(rows) == 0 {
			return nil, domain.ErrCredentialInvalidState("Tidak ada credential aktif untuk dicabut")
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Audit per credential yang dicabut, agar riwayat pencabutan tidak hilang
	// walau operation dicabut banyak credential sekaligus.
	for _, id := range rows {
		s.audit(ctx, audit.Entry{
			FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
			Action: "credential.revoked", Category: domain.AuditSecurity,
			TargetType: "device_credential", TargetID: id,
			Result: domain.AuditResultSuccess,
			Details: map[string]any{
				"device_id": deviceID, "reason": reason, "scope": revokeScope(req.CredentialID),
			},
			RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	}

	return &RevokeResult{DeviceID: deviceID, RevokedCredentials: rows}, nil
}

// revokeScope menandai apakah pencabutan menyeluruh atau satu credential.
func revokeScope(credentialID string) string {
	if strings.TrimSpace(credentialID) == "" {
		return "all_active"
	}
	return "single"
}

// ExpireResult = ringkasan credential yang ditandai EXPIRED.
type ExpireResult struct {
	Expired int
}

// MarkExpiredToday menandai credential ACTIVE yang sudah melewati not_after
// menjadi EXPIRED.
//
// Authenticate() TIDAK bergantung pada fungsi ini: kelayakannya tetap dihitung
// dari not_after memakai jam server, sehingga tidak ada credential yang bisa
// "hidup" hanya karena job ini belum jalan. Fungsi ini hanya untuk menyimpan
// state lifecycle yang eksplisit (dashboard, laporan, dan pemisahan
// EXPIRED dari REVOKED).
func (s *Service) MarkExpiredToday(ctx context.Context) (*ExpireResult, error) {
	// `now()` saja, bukan `now() AT TIME ZONE 'UTC'`: not_after bertipe
	// timestamptz, sedangkan `AT TIME ZONE` mengubahnya jadi timestamp tanpa
	// zona yang lalu dibaca ulang memakai TimeZone sesi. Di server non-UTC itu
	// membuat credential terlihat belum expired beberapa jam terlalu lama.
	tag, err := s.pool.Exec(ctx, `
		UPDATE device_credentials
		   SET status = 'EXPIRED'
		 WHERE status = 'ACTIVE'
		   AND not_after IS NOT NULL
		   AND not_after <= now()`)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	n := int(tag.RowsAffected())
	if n > 0 {
		// Dicatat tanpa device/user tertentu: swept job tidak punya actor.
		s.audit(ctx, audit.Entry{
			FamilyID: "", ActorType: "SYSTEM", ActorID: "",
			Action: "credential.expired", Category: domain.AuditSecurity,
			TargetType: "device_credential", TargetID: "",
			Result:  domain.AuditResultSuccess,
			Details: map[string]any{"expired_count": n},
		})
	}
	return &ExpireResult{Expired: n}, nil
}

// pgxErrIs memeriksa kode SQLSTATE dari error pgx tanpa mengekspos driver internals.
func pgxErrIs(err error, code string) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == code
	}
	return false
}

// isUniqueViolation mendeteksi pgx unique violation (SQLSTATE 23505).
func isUniqueViolation(err error) bool {
	return pgxErrIs(err, "23505")
}

// isActiveSlotViolation mendeteksi benturan dengan index unik "satu credential
// ACTIVE per device" (0006). Dipakai untuk pesan yang lebih jelas, dan karena
// berbagi SQLSTATE dengan isUniqueViolation, harus diperiksa lebih dulu.
func isActiveSlotViolation(err error) bool {
	return pgxErrIs(err, "23505") && strings.Contains(err.Error(), "idx_device_credentials_active")
}
