// Package device: Device Registry (Phase 2 Step 2).
package device

import (
	"context"
	"fmt"
	"strings"
	"time"

	"familycontrol/internal/audit"
	"familycontrol/internal/authz"
	"familycontrol/internal/domain"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Meta = konteks request untuk audit.
type Meta struct {
	IP        string
	UserAgent string
	RequestID string
}

// Opts = durasi/perilaku registry.
type Opts struct {
	PairingTTL  int64 // detik; masa berlaku kode pairing
	PairingUses int   // max uses per kode (dipaksa 1; pairing.md §3)
	// Pepper = rahasia server untuk HMAC kode pairing. Wajib di production
	// (divalidasi di config.Load); TIDAK PERNAH ada default hardcoded.
	Pepper []byte
	// MaxAttempts = jumlah kegagalan redeem sebelum sesi pairing dicabut.
	MaxAttempts int
}

// Service = implementasi registry device.
type Service struct {
	pool     *pgxpool.Pool
	resolver *authz.Resolver
	aw       audit.Writer
	opt      Opts
	pepper   []byte
}

// NewService membuat service registry device.
// Pepper divalidasi ketat: konfigurasi lemah/kosong menghasilkan error, BUKAN
// fallback diam-diam (RULE 5: tidak ada secret hardcoded di source).
func NewService(pool *pgxpool.Pool, resolver *authz.Resolver, aw audit.Writer, opt Opts) (*Service, error) {
	pepper, err := newPepper(opt.Pepper)
	if err != nil {
		return nil, err
	}
	if opt.PairingUses != 1 {
		opt.PairingUses = 1
	}
	if opt.MaxAttempts <= 0 {
		opt.MaxAttempts = 5
	}
	return &Service{pool: pool, resolver: resolver, aw: aw, opt: opt, pepper: pepper}, nil
}

// ============================================================================
// Helper akses (server-side enforcement; RULE 6 & 7).
// ============================================================================

// mustMember memastikan actor adalah anggota ACTIVE; non-anggota => NotFound.
// Actor yang akunnya SUSPENDED/DELETED atau family-nya tidak ACTIVE juga
// ditolak: suspended actor tidak boleh melakukan tindakan yang tidak diizinkan.
func (s *Service) mustMember(ctx context.Context, actorUserID, familyID string) (*authz.Membership, error) {
	var userStatus, familyStatus string
	err := s.pool.QueryRow(ctx, `
		SELECT u.status, f.status
		FROM users u, families f
		WHERE u.user_id = $1 AND f.family_id = $2`,
		actorUserID, familyID).Scan(&userStatus, &familyStatus)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Family tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if userStatus != domain.UserStatusActive || familyStatus != domain.FamilyStatusActive {
		return nil, domain.Forbidden("Akun atau family tidak aktif")
	}
	m, err := s.resolver.Membership(ctx, actorUserID, familyID)
	if err == pgx.ErrNoRows {
		// Non-anggota => 404 (anti-enumeration), bukan 403.
		return nil, domain.NotFound("Family tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	return m, nil
}

// requirePerm memastikan actor punya permission; tanpa permission => Forbidden.
func (s *Service) requirePerm(ctx context.Context, actorUserID, familyID, perm string) error {
	perms, err := s.resolver.Permissions(ctx, actorUserID, familyID)
	if err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	if !perms[perm] {
		return domain.ForbiddenScope("Tindakan ini tidak diizinkan untuk peran Anda")
	}
	return nil
}

// mustPerm = membership + permission sekaligus.
func (s *Service) mustPerm(ctx context.Context, actorUserID, familyID, perm string) (*authz.Membership, error) {
	m, err := s.mustMember(ctx, actorUserID, familyID)
	if err != nil {
		return nil, err
	}
	if err := s.requirePerm(ctx, actorUserID, familyID, perm); err != nil {
		return nil, err
	}
	return m, nil
}

// audit menulis entry audit (gagal audit TIDAK menggagalkan operasi utama).
func (s *Service) audit(ctx context.Context, e audit.Entry) {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_ = s.aw.Write(ctx, e)
}

// ============================================================================
// Enroll / registry.
// ============================================================================

// Register mencatat device baru (trust_status PENDING; belum ter-trust).
// Actor harus punya device:pair. Mengembalikan counter trust=0 + kredential placeholder.
func (s *Service) Register(ctx context.Context, actorUserID, familyID string, name, platform string, m Meta) (*domain.Device, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDevicePair); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 120 {
		return nil, domain.ValidationError("Nama device wajib diisi (maks 120 karakter)", nil)
	}
	ok := false
	for _, p := range domain.ValidDevicePlatform {
		if p == platform {
			ok = true
			break
		}
	}
	if !ok {
		return nil, domain.ValidationError("Platform tidak valid", nil)
	}

	var d domain.Device
	err := s.pool.QueryRow(ctx, `
		INSERT INTO devices (family_id, name, platform)
		VALUES ($1,$2,$3)
		RETURNING device_id, family_id, name, platform, os_version, agent_version, model,
		          trust_status, connection_status, enrolled_at, last_seen_at, created_at, updated_at`,
		familyID, name, platform).
		Scan(&d.DeviceID, &d.FamilyID, &d.Name, &d.Platform, &d.OSVersion, &d.AgentVersion,
			&d.Model, &d.TrustStatus, &d.ConnectionStatus, &d.EnrolledAt, &d.LastSeenAt,
			&d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "device.enroll", Category: domain.AuditDevice,
		TargetType: "device", TargetID: d.DeviceID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &d, nil
}

// List menampilkan device milik family (default: semua status).
func (s *Service) List(ctx context.Context, actorUserID, familyID string, m Meta) ([]domain.Device, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDeviceRead); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT device_id, family_id, name, platform, os_version, agent_version, model,
		       trust_status, connection_status, enrolled_at, last_seen_at, created_at, updated_at
		FROM devices WHERE family_id = $1 ORDER BY created_at`, familyID)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer rows.Close()
	var out []domain.Device
	for rows.Next() {
		var d domain.Device
		if err := rows.Scan(&d.DeviceID, &d.FamilyID, &d.Name, &d.Platform, &d.OSVersion,
			&d.AgentVersion, &d.Model, &d.TrustStatus, &d.ConnectionStatus, &d.EnrolledAt,
			&d.LastSeenAt, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Get menampilkan detail satu device.
func (s *Service) Get(ctx context.Context, actorUserID, familyID, deviceID string, m Meta) (*domain.Device, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDeviceRead); err != nil {
		return nil, err
	}
	var d domain.Device
	err := s.pool.QueryRow(ctx, `
		SELECT device_id, family_id, name, platform, os_version, agent_version, model,
		       trust_status, connection_status, enrolled_at, last_seen_at, created_at, updated_at
		FROM devices WHERE device_id = $1 AND family_id = $2`,
		deviceID, familyID).
		Scan(&d.DeviceID, &d.FamilyID, &d.Name, &d.Platform, &d.OSVersion, &d.AgentVersion,
			&d.Model, &d.TrustStatus, &d.ConnectionStatus, &d.EnrolledAt, &d.LastSeenAt,
			&d.CreatedAt, &d.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Device tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "device.read", Category: domain.AuditDevice,
		TargetType: "device", TargetID: deviceID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &d, nil
}

// UpdateInfo memperbarui metadata device (nama/model/os).
func (s *Service) UpdateInfo(ctx context.Context, actorUserID, familyID, deviceID string, patch map[string]any, m Meta) (*domain.Device, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermDeviceControl); err != nil {
		return nil, err
	}
	if len(patch) == 0 {
		return nil, domain.ValidationError("Tidak ada field yang diubah", nil)
	}
	var sets []string
	var args []any
	i := 1
	for _, key := range []string{"name", "model", "os_version", "agent_version"} {
		v, ok := patch[key]
		if !ok {
			continue
		}
		switch key {
		case "name":
			n, ok := v.(string)
			if !ok || strings.TrimSpace(n) == "" {
				return nil, domain.ValidationError("Nama tidak valid", nil)
			}
			sets = append(sets, fmt.Sprintf("name = $%d", i))
			args = append(args, strings.TrimSpace(n))
		default:
			n, ok := v.(string)
			if !ok {
				return nil, domain.ValidationError("Nilai tidak valid", nil)
			}
			sets = append(sets, fmt.Sprintf("%s = $%d", key, i))
			args = append(args, n)
		}
		i++
	}
	if len(sets) == 0 {
		return nil, domain.ValidationError("Tidak ada field yang valid", nil)
	}
	sets = append(sets, "updated_at = now()")
	args = append(args, deviceID, familyID)
	q := fmt.Sprintf(`
		UPDATE devices SET %s
		WHERE device_id = $%d AND family_id = $%d
		RETURNING device_id, family_id, name, platform, os_version, agent_version, model,
		          trust_status, connection_status, enrolled_at, last_seen_at, created_at, updated_at`,
		strings.Join(sets, ", "), i, i+1)
	var d domain.Device
	err := s.pool.QueryRow(ctx, q, args...).
		Scan(&d.DeviceID, &d.FamilyID, &d.Name, &d.Platform, &d.OSVersion, &d.AgentVersion,
			&d.Model, &d.TrustStatus, &d.ConnectionStatus, &d.EnrolledAt, &d.LastSeenAt,
			&d.CreatedAt, &d.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Device tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "device.update", Category: domain.AuditDevice,
		TargetType: "device", TargetID: deviceID, Result: domain.AuditResultSuccess,
		Details:   map[string]any{"fields": strings.Join(sets[:len(sets)-1], ", ")},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &d, nil
}

// ============================================================================
// Trust state machine (device-lifecycle.md §4).
// ============================================================================

// trustTransition = pasangan libat CAN (kiri) → CAN (kanan).
// device-lifecycle.md §4. REJECTED & REVOKED bersifat final: keduanya tidak
// memiliki outgoing transition, sehingga device tidak dapat "dihidupkan" kembali
// tanpa enrollment ulang (menjaga §7).
var trustTransition = map[string][]string{
	domain.DeviceTrustUnknown: {
		domain.DeviceTrustPending, domain.DeviceTrustRevoked,
	},
	domain.DeviceTrustPending: {
		domain.DeviceTrustTrusted, domain.DeviceTrustRejected, domain.DeviceTrustRevoked,
	},
	domain.DeviceTrustTrusted: {
		domain.DeviceTrustSuspended, domain.DeviceTrustRevoked,
	},
	domain.DeviceTrustSuspended: {
		domain.DeviceTrustTrusted, domain.DeviceTrustRevoked,
	},
}

// pairTransition = transisi yang membutuhkan reason/penjelasan wajib.
func requiresReason(target string) bool {
	return target == domain.DeviceTrustRejected || target == domain.DeviceTrustRevoked
}

// RejectEnrollment menolak enrollment PENDING → REJECTED (reason wajib).
// Membutuhkan pairing:approve (OWNER/GUARDIAN) dan membuang credential aktif.
func (s *Service) RejectEnrollment(ctx context.Context, actorUserID, familyID, deviceID, reason string, m Meta) (*domain.Device, error) {
	return s.transition(ctx, actorUserID, familyID, deviceID, domain.DeviceTrustRejected,
		domain.PermPairingApprove, "device.reject", reason, m)
}

// Suspend menangguhkan device (tetap terdaftar, koneksi boleh aktif).
func (s *Service) Suspend(ctx context.Context, actorUserID, familyID, deviceID, reason string, m Meta) (*domain.Device, error) {
	return s.transition(ctx, actorUserID, familyID, deviceID, domain.DeviceTrustSuspended,
		domain.PermDeviceSuspend, "device.suspend", reason, m)
}

// Unsuspend mengaktifkan kembali device yang ditangguhkan.
func (s *Service) Unsuspend(ctx context.Context, actorUserID, familyID, deviceID string, m Meta) (*domain.Device, error) {
	return s.transition(ctx, actorUserID, familyID, deviceID, domain.DeviceTrustTrusted,
		domain.PermDeviceUnsuspend, "device.unsuspend", "restore dari suspensi", m)
}

// Revoke mencabut trust device secara permanen (terminal; tidak bisa dibalik).
func (s *Service) Revoke(ctx context.Context, actorUserID, familyID, deviceID, reason string, m Meta) (*domain.Device, error) {
	return s.transition(ctx, actorUserID, familyID, deviceID, domain.DeviceTrustRevoked,
		domain.PermDeviceRevoke, "device.revoke", reason, m)
}

// transition menerapkan perubahan trust_status dengan validasi state machine.
//
// Anti-TOCTOU: keputusan transisi DAN penulisan status dilakukan dalam satu
// statement UPDATE dengan syarat trust_status = $expected (compare-and-set) di
// dalam transaksi yang mengunci baris. Dua permintaan bersamaan (mis. approve
// racing suspend) tidak dapat dua-duanya menang: hanya satu yang mendapatkan
// affected row, sisanya melihat 0 baris dan menerima conflict.
func (s *Service) transition(ctx context.Context, actorUserID, familyID, deviceID, target, perm, action, reason string, m Meta) (*domain.Device, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, perm); err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 200 {
		return nil, domain.ValidationError("Alasan terlalu panjang (maks 200 karakter)", nil)
	}
	if requiresReason(target) && reason == "" {
		return nil, domain.ValidationError("Alasan wajib diisi", nil)
	}

	// Tentukan daftar status asal yang sah secara terbalik, agar CAS dapat
	// expressing "update HANYA bila status saat ini termasuk {from...}".
	var fromStates []string
	for from, targets := range trustTransition {
		for _, t := range targets {
			if t == target {
				fromStates = append(fromStates, from)
			}
		}
	}
	if len(fromStates) == 0 {
		return nil, domain.DeviceInvalidState("Transisi tidak didukung ke status " + target)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	var d domain.Device
	err = tx.QueryRow(ctx, `
		UPDATE devices SET trust_status = $1, updated_at = now()
		WHERE device_id = $2 AND family_id = $3 AND trust_status = ANY($4::text[])
		RETURNING device_id, family_id, name, platform, os_version, agent_version, model,
		          trust_status, connection_status, enrolled_at, last_seen_at, created_at, updated_at`,
		target, deviceID, familyID, fromStates).
		Scan(&d.DeviceID, &d.FamilyID, &d.Name, &d.Platform, &d.OSVersion, &d.AgentVersion,
			&d.Model, &d.TrustStatus, &d.ConnectionStatus, &d.EnrolledAt, &d.LastSeenAt,
			&d.CreatedAt, &d.UpdatedAt)
	if err == pgx.ErrNoRows {
		// CAS gagal: device tidak ada, atau status tidak lagi memenuhi syarat.
		var current string
		e2 := s.pool.QueryRow(ctx,
			`SELECT trust_status FROM devices WHERE device_id = $1 AND family_id = $2`,
			deviceID, familyID).Scan(&current)
		if e2 == pgx.ErrNoRows {
			return nil, domain.NotFound("Device tidak ditemukan")
		}
		if e2 != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		return nil, domain.DeviceInvalidState("Transisi status tidak valid (saat ini " + current + ")")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	// Credential ikut dicabut saat device REJECTED/REVOKED: device-lifecycle
	// §2/§4 menyatakan credential yang terlanjur terbit dibuang, dan credential
	// tidak boleh tetap dipakai per device-lifecycle §2 REVOKED final.
	//
	// CATATAN Step 4: `status` ikut di-update, bukan hanya revoked_at, supaya
	// state credential tetap eksplisit dan bisa dibedakan dari ROTATED. Query
	// sengaja menyaring `status = 'ACTIVE'` (bukan `revoked_at IS NULL`) supaya
	// credential yang sudah EXPIRED tidak ditulis ulang seolah-olah dicabut.
	if target == domain.DeviceTrustRejected || target == domain.DeviceTrustRevoked {
		if _, err := tx.Exec(ctx, `
			UPDATE device_credentials
			   SET status = 'REVOKED', revoked_at = now(), revoked_by = $3, revoke_reason = $1
			 WHERE device_id = $2 AND status = 'ACTIVE'`,
			action+" -> "+target, deviceID, actorUserID); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		if target == domain.DeviceTrustRevoked {
			if _, err := tx.Exec(ctx,
				`UPDATE devices SET revoked_at = now() WHERE device_id = $1`, deviceID); err != nil {
				return nil, domain.Internal("terjadi kesalahan")
			}
		}
	}

	// Device PENDING yang ditolak tidak pernah punya credential, tapi public
	// key-nya masih menggantung di staging. Buang sekarang juga, bukan nanti:
	// key itu tidak akan pernah jadi credential.
	if target == domain.DeviceTrustRejected {
		if _, err := tx.Exec(ctx,
			`DELETE FROM device_enrollment_keys WHERE device_id = $1`, deviceID); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: action, Category: domain.AuditDevice,
		TargetType: "device", TargetID: deviceID, Result: domain.AuditResultSuccess,
		Details:   map[string]any{"to": target, "reason": reason},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &d, nil
}

// ============================================================================
// Pairing (one-time code; disimpan hanya HMAC — pairing.md §3).
// PLACEHOLDER_DIHAPUS
// ============================================================================

// ============================================================================
// Groups.
// ============================================================================

// CreateGroup membuat grup device dalam family.
func (s *Service) CreateGroup(ctx context.Context, actorUserID, familyID, name, color string, m Meta) (*domain.DeviceGroup, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermGroupManage); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 120 {
		return nil, domain.ValidationError("Nama grup wajib diisi (maks 120 karakter)", nil)
	}
	var g domain.DeviceGroup
	err := s.pool.QueryRow(ctx, `
		INSERT INTO device_groups (family_id, name, color) VALUES ($1,$2,$3)
		RETURNING group_id, family_id, name, color, created_at, updated_at`,
		familyID, name, color).
		Scan(&g.GroupID, &g.FamilyID, &g.Name, &g.Color, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "group.create", Category: domain.AuditDevice,
		TargetType: "device_group", TargetID: g.GroupID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &g, nil
}

// ListGroups menampilkan grup device.
func (s *Service) ListGroups(ctx context.Context, actorUserID, familyID string, m Meta) ([]domain.DeviceGroup, error) {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermGroupManage); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT group_id, family_id, name, color, created_at, updated_at
		FROM device_groups WHERE family_id = $1 ORDER BY name`, familyID)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer rows.Close()
	var out []domain.DeviceGroup
	for rows.Next() {
		var g domain.DeviceGroup
		if err := rows.Scan(&g.GroupID, &g.FamilyID, &g.Name, &g.Color, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// AddToGroup menambah device ke grup.
func (s *Service) AddToGroup(ctx context.Context, actorUserID, familyID, groupID, deviceID string, m Meta) error {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermGroupManage); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO device_group_members (group_id, device_id)
		SELECT g.group_id, dv.device_id
		FROM device_groups g JOIN devices dv ON dv.device_id = $2 AND dv.family_id = g.family_id
		WHERE g.group_id = $1 AND g.family_id = $3
		ON CONFLICT DO NOTHING`, groupID, deviceID, familyID)
	if err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "group.add", Category: domain.AuditDevice,
		TargetType: "device_group", TargetID: groupID, Result: domain.AuditResultSuccess,
		Details:   map[string]any{"device_id": deviceID},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return nil
}

// RemoveFromGroup menghapus device dari grup.
func (s *Service) RemoveFromGroup(ctx context.Context, actorUserID, familyID, groupID, deviceID string, m Meta) error {
	if _, err := s.mustPerm(ctx, actorUserID, familyID, domain.PermGroupManage); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `
		DELETE FROM device_group_members dgm
		USING device_groups g
		WHERE g.group_id = dgm.group_id AND g.family_id = $1
		  AND dgm.group_id = $2 AND dgm.device_id = $3`, familyID, groupID, deviceID)
	if err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	s.audit(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "group.remove", Category: domain.AuditDevice,
		TargetType: "device_group", TargetID: groupID, Result: domain.AuditResultSuccess,
		Details:   map[string]any{"device_id": deviceID},
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return nil
}
