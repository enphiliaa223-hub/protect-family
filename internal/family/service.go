// Package family: Family Space domain service (family, member, invitation,
// roles, settings, confirmations). Authorization diverifikasi server-side.
package family

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"familycontrol/internal/audit"
	"familycontrol/internal/authn"
	"familycontrol/internal/authz"
	"familycontrol/internal/domain"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Meta membawa konteks request untuk audit.
type Meta struct {
	IP        string
	UserAgent string
	RequestID string
}

// Opts berisi durasi (dari config).
type Opts struct {
	InvitationTTL   time.Duration
	ConfirmationTTL time.Duration
}

// Service implementasi domain family.
type Service struct {
	pool     *pgxpool.Pool
	resolver *authz.Resolver
	opt      Opts
	aw       audit.Writer
}

// NewService membuat service family.
func NewService(pool *pgxpool.Pool, resolver *authz.Resolver, opt Opts, aw audit.Writer) *Service {
	return &Service{pool: pool, resolver: resolver, opt: opt, aw: aw}
}

// mustMember memastikan actor adalah anggota ACTIVE; bukan anggota => NOT_FOUND (anti-enumeration).
func (s *Service) mustMember(ctx context.Context, actorUserID, familyID string) (*authz.Membership, error) {
	m, err := s.resolver.Membership(ctx, actorUserID, familyID)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Family tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	return m, nil
}

// requirePerm memastikan actor punya permission; 403 bila tidak.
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

// memberOrPerm = check membership + permission; untuk handler yang butuh keduanya.
func (s *Service) memberOrPerm(ctx context.Context, actorUserID, familyID, perm string) (*authz.Membership, error) {
	m, err := s.mustMember(ctx, actorUserID, familyID)
	if err != nil {
		return nil, err
	}
	if err := s.requirePerm(ctx, actorUserID, familyID, perm); err != nil {
		return nil, err
	}
	return m, nil
}

// CreateFamily membuat Family Space; pembuat menjadi OWNER.
func (s *Service) CreateFamily(ctx context.Context, actorUserID, name string, m Meta) (*domain.Family, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 120 {
		return nil, domain.ValidationError("Nama family wajib diisi (maks 120 karakter)", nil)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	var fam domain.Family
	if err := tx.QueryRow(ctx, `
		INSERT INTO families (name, owner_user_id) VALUES ($1,$2)
		RETURNING family_id, name, owner_user_id, status, created_at, updated_at`,
		name, actorUserID).Scan(&fam.FamilyID, &fam.Name, &fam.OwnerUserID,
		&fam.Status, &fam.CreatedAt, &fam.UpdatedAt); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO family_members (family_id, user_id, role_key)
		VALUES ($1,$2,$3)`, fam.FamilyID, actorUserID, authz.RoleOwner); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO family_settings (family_id) VALUES ($1)`, fam.FamilyID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: fam.FamilyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "family.create", Category: domain.AuditActivity,
		TargetType: "family", TargetID: fam.FamilyID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &fam, nil
}

// FamilySummary = family + peran actor.
type FamilySummary struct {
	domain.Family
	RoleKey string `json:"role"`
}

// ListFamilies menampilkan family milik actor.
func (s *Service) ListFamilies(ctx context.Context, actorUserID string) ([]FamilySummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.family_id, f.name, f.owner_user_id, f.status, f.created_at, f.updated_at, fm.role_key
		FROM families f
		JOIN family_members fm ON fm.family_id = f.family_id AND fm.user_id = $1 AND fm.status = 'ACTIVE'
		ORDER BY f.created_at ASC`, actorUserID)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer rows.Close()
	var out []FamilySummary
	for rows.Next() {
		var fs FamilySummary
		if err := rows.Scan(&fs.FamilyID, &fs.Name, &fs.OwnerUserID, &fs.Status,
			&fs.CreatedAt, &fs.UpdatedAt, &fs.RoleKey); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		out = append(out, fs)
	}
	return out, rows.Err()
}

// GetFamily membaca family (hanya untuk anggota).
func (s *Service) GetFamily(ctx context.Context, actorUserID, familyID string) (*domain.Family, *authz.Membership, error) {
	if _, err := s.mustMember(ctx, actorUserID, familyID); err != nil {
		return nil, nil, err
	}
	var fam domain.Family
	err := s.pool.QueryRow(ctx, `
		SELECT family_id, name, owner_user_id, status, created_at, updated_at
		FROM families WHERE family_id = $1`, familyID).
		Scan(&fam.FamilyID, &fam.Name, &fam.OwnerUserID, &fam.Status, &fam.CreatedAt, &fam.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, nil, domain.NotFound("Family tidak ditemukan")
	}
	if err != nil {
		return nil, nil, domain.Internal("terjadi kesalahan")
	}
	m, _ := s.resolver.Membership(ctx, actorUserID, familyID)
	return &fam, m, nil
}

// Members menampilkan anggota family.
func (s *Service) Members(ctx context.Context, actorUserID, familyID string) ([]domain.FamilyMember, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermFamilyRead); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT fm.family_member_id, fm.family_id, fm.user_id, u.display_name, u.email,
		       fm.role_key, fm.status, fm.age_band, fm.joined_at, fm.updated_at
		FROM family_members fm JOIN users u ON u.user_id = fm.user_id
		WHERE fm.family_id = $1 AND fm.status = 'ACTIVE'
		ORDER BY fm.joined_at ASC`, familyID)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer rows.Close()
	var out []domain.FamilyMember
	for rows.Next() {
		var mm domain.FamilyMember
		if err := rows.Scan(&mm.FamilyMemberID, &mm.FamilyID, &mm.UserID, &mm.DisplayName,
			&mm.Email, &mm.RoleKey, &mm.Status, &mm.AgeBand, &mm.JoinedAt, &mm.UpdatedAt); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		out = append(out, mm)
	}
	return out, rows.Err()
}

// RolesOverview menampilkan seluruh role sistem + permission efektif.
func (s *Service) RolesOverview(ctx context.Context, actorUserID, familyID string) ([]authz.RoleInfo, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermFamilyRead); err != nil {
		return nil, err
	}
	return s.resolver.RolesWithPermissions(ctx)
}

// InviteResult = undangan + token mentah (untuk dibagikan, hanya sekali).
type InviteResult struct {
	domain.Invitation
	Token string `json:"token"`
}

// CreateInvitation membuat undangan anggota (hanya sekali lihat token).
func (s *Service) CreateInvitation(ctx context.Context, actorUserID, familyID, email, roleKey string, m Meta) (*InviteResult, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermMemberInvite); err != nil {
		return nil, err
	}
	email, err := authn.ValidateEmail(email)
	if err != nil {
		return nil, domain.ValidationError("Email tidak valid", nil)
	}
	if !contains(authz.AssignableRoles(), roleKey) {
		return nil, domain.ValidationError("Role undangan tidak valid", nil)
	}

	// sudah menjadi anggota?
	var exists bool
	err = s.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM family_members fm
		JOIN users u ON u.user_id = fm.user_id
		WHERE fm.family_id = $1 AND u.email = $2 AND fm.status = 'ACTIVE')`,
		familyID, email).Scan(&exists)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if exists {
		return nil, domain.NewError(domain.CodeConflict, 409, "Email tersebut sudah menjadi anggota keluarga ini")
	}
	// undangan pending lama?
	var pending bool
	err = s.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM invitations
		WHERE family_id = $1 AND invited_email = $2 AND status = 'PENDING' AND expires_at > now())`,
		familyID, email).Scan(&pending)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if pending {
		return nil, domain.NewError(domain.CodeConflict, 409, "Undangan untuk email ini masih berlaku")
	}

	gen := authn.TokenGenerator{}
	raw, hash, err := gen.Generate()
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	var inv InviteResult
	err = s.pool.QueryRow(ctx, `
		INSERT INTO invitations (family_id, invited_email, role_key, token_hash, created_by, expires_at)
		VALUES ($1,$2,$3,$4,$5, now() + $6)
		RETURNING invitation_id, family_id, invited_email, role_key, status, expires_at, created_at`,
		familyID, email, roleKey, hash, actorUserID, s.opt.InvitationTTL).
		Scan(&inv.InvitationID, &inv.FamilyID, &inv.InvitedEmail, &inv.RoleKey,
			&inv.Status, &inv.ExpiresAt, &inv.CreatedAt)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	inv.Token = raw

	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "member.invite", Category: domain.AuditMember,
		TargetType: "user", TargetID: email, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &inv, nil
}

// ListInvitations menampilkan undangan family.
func (s *Service) ListInvitations(ctx context.Context, actorUserID, familyID string) ([]domain.Invitation, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermMemberInvite); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT invitation_id, family_id, invited_email, role_key, status, expires_at, created_at
		FROM invitations WHERE family_id = $1
		ORDER BY created_at DESC LIMIT 100`, familyID)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer rows.Close()
	var out []domain.Invitation
	for rows.Next() {
		var inv domain.Invitation
		if err := rows.Scan(&inv.InvitationID, &inv.FamilyID, &inv.InvitedEmail,
			&inv.RoleKey, &inv.Status, &inv.ExpiresAt, &inv.CreatedAt); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

// AcceptInvitation menerima undangan (token + email di luar sesi hanya cukup token).
// ageBand bersifat opsional (ADULT/MINOR); default UNSPECIFIED.
func (s *Service) AcceptInvitation(ctx context.Context, actorUserID, rawToken, ageBand string, m Meta) (*domain.Family, *authz.Membership, error) {
	if err := validateAgeBand(ageBand); err != nil {
		return nil, nil, err
	}
	effectiveAgeBand := ageBand
	if effectiveAgeBand == "" {
		effectiveAgeBand = domain.AgeBandUnspecified
	}
	gen := authn.TokenGenerator{}
	hash := gen.Hash(rawToken)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	var (
		invID, familyID, roleKey string
		expires                  time.Time
		status                   string
		invitedBy                *string
	)
	err = tx.QueryRow(ctx, `
		SELECT invitation_id, family_id, role_key, expires_at, status, created_by
		FROM invitations WHERE token_hash = $1 FOR UPDATE`, hash).
		Scan(&invID, &familyID, &roleKey, &expires, &status, &invitedBy)
	if err == pgx.ErrNoRows {
		return nil, nil, domain.NewError(domain.CodeInvitationInvalid, 400, "Undangan tidak valid")
	}
	if err != nil {
		return nil, nil, domain.Internal("terjadi kesalahan")
	}
	if status != "PENDING" {
		return nil, nil, domain.NewError(domain.CodeInvitationUsed, 409, "Undangan sudah digunakan")
	}
	if time.Now().After(expires) {
		return nil, nil, domain.NewError(domain.CodeInvitationExpired, 400, "Undangan sudah kedaluwarsa")
	}

	var memberID string
	err = tx.QueryRow(ctx, `
		INSERT INTO family_members (family_id, user_id, role_key, age_band, invited_by)
		VALUES ($1,$2,$3,$4,$5) RETURNING family_member_id`,
		familyID, actorUserID, roleKey, effectiveAgeBand, invitedBy).Scan(&memberID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, nil, domain.NewError(domain.CodeConflict, 409, "Anda sudah menjadi anggota keluarga ini")
		}
		return nil, nil, domain.Internal("terjadi kesalahan")
	}
	if _, err := tx.Exec(ctx, `
		UPDATE invitations SET status = 'ACCEPTED', used_at = now() WHERE invitation_id = $1`,
		invID); err != nil {
		return nil, nil, domain.Internal("terjadi kesalahan")
	}

	var fam domain.Family
	if err := tx.QueryRow(ctx, `
		SELECT family_id, name, owner_user_id, status, created_at, updated_at
		FROM families WHERE family_id = $1`, familyID).
		Scan(&fam.FamilyID, &fam.Name, &fam.OwnerUserID, &fam.Status, &fam.CreatedAt, &fam.UpdatedAt); err != nil {
		return nil, nil, domain.Internal("terjadi kesalahan")
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, domain.Internal("terjadi kesalahan")
	}
	s.resolver.InvalidateMembershipCache(actorUserID, familyID)

	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "member.accepted", Category: domain.AuditMember,
		TargetType: "invitation", TargetID: invID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent,
		Details: map[string]any{"role": roleKey, "age_band": effectiveAgeBand}})
	return &fam, &authz.Membership{MemberID: memberID, UserID: actorUserID, RoleKey: roleKey}, nil
}

// ListConfirmations menampilkan konfirmasi family (untuk dashboard B4).
func (s *Service) ListConfirmations(ctx context.Context, actorUserID, familyID, statusFilter string) ([]domain.Confirmation, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermMemberManage); err != nil {
		return nil, err
	}
	q := `SELECT confirmation_id, family_id, kind, status, expires_at, created_at, payload
		FROM confirmations WHERE family_id = $1`
	args := []any{familyID}
	if statusFilter != "" {
		args = append(args, statusFilter)
		q += ` AND status = $2`
	}
	q += ` ORDER BY created_at DESC LIMIT 50`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer rows.Close()
	var out []domain.Confirmation
	for rows.Next() {
		var c domain.Confirmation
		var payload []byte
		if err := rows.Scan(&c.ConfirmationID, &c.FamilyID, &c.Kind, &c.Status,
			&c.ExpiresAt, &c.CreatedAt, &payload); err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		c.Payload = map[string]any{}
		if len(payload) > 0 {
			_ = json.Unmarshal(payload, &c.Payload)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Confirmation kind.
const ConfirmKindRoleChange = "member_role_change"

// UpdateMemberRole memulai perubahan role (dual confirmation, B4).
func (s *Service) UpdateMemberRole(ctx context.Context, actorUserID, familyID, memberID, newRoleKey string, m Meta) (*domain.Confirmation, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermMemberManage); err != nil {
		return nil, err
	}
	if !contains(authz.AssignableRoles(), newRoleKey) {
		return nil, domain.ValidationError("Role tujuan tidak valid", nil)
	}
	var targetUserID, fromRole string
	err := s.pool.QueryRow(ctx, `
		SELECT user_id, role_key FROM family_members
		WHERE family_member_id = $1 AND family_id = $2 AND status = 'ACTIVE'`,
		memberID, familyID).Scan(&targetUserID, &fromRole)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Anggota tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if fromRole == authz.RoleOwner {
		return nil, domain.Forbidden("Peran pemilik family tidak dapat diubah")
	}
	if fromRole == newRoleKey {
		return nil, domain.NewError(domain.CodeConflict, 409, "Anggota sudah memiliki peran tersebut")
	}

	var c domain.Confirmation
	err = s.pool.QueryRow(ctx, `
		INSERT INTO confirmations (family_id, kind, payload, actor_user_id, expires_at)
		VALUES ($1,$2,$3,$4, now() + $5)
		RETURNING confirmation_id, family_id, kind, status, expires_at, created_at, payload`,
		familyID, ConfirmKindRoleChange,
		map[string]any{"member_id": memberID, "user_id": targetUserID,
			"family_id": familyID, "from_role": fromRole, "to_role": newRoleKey},
		actorUserID, s.opt.ConfirmationTTL).
		Scan(&c.ConfirmationID, &c.FamilyID, &c.Kind, &c.Status, &c.ExpiresAt, &c.CreatedAt, &c.Payload)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "member.role_change.initiated", Category: domain.AuditMember,
		TargetType: "family_member", TargetID: memberID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent,
		Details: map[string]any{"from_role": fromRole, "to_role": newRoleKey}})
	return &c, nil
}

// ApproveConfirmation menyetujui/menolak confirmation. Approver harus orang lain.
func (s *Service) ApproveConfirmation(ctx context.Context, actorUserID, familyID, confirmationID string, approved bool, m Meta) (*domain.Confirmation, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermMemberManage); err != nil {
		return nil, err
	}
	var c struct {
		domain.Confirmation
		ActorUserID string
	}
	var payload []byte
	err := s.pool.QueryRow(ctx, `
		SELECT confirmation_id, family_id, kind, status, expires_at, created_at, payload, actor_user_id
		FROM confirmations WHERE confirmation_id = $1 AND family_id = $2`,
		confirmationID, familyID).Scan(&c.ConfirmationID, &c.FamilyID, &c.Kind, &c.Status,
		&c.ExpiresAt, &c.CreatedAt, &payload, &c.ActorUserID)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Konfirmasi tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	c.Payload = map[string]any{}
	if len(payload) > 0 {
		_ = json.Unmarshal(payload, &c.Payload)
	}
	if c.Status != "PENDING" {
		return nil, domain.NewError(domain.CodeConfirmationCompleted, 409, "Konfirmasi sudah diproses")
	}
	if time.Now().After(c.ExpiresAt) {
		return nil, domain.NewError(domain.CodeConfirmationExpired, 400, "Konfirmasi sudah kedaluwarsa")
	}
	if c.ActorUserID == actorUserID {
		return nil, domain.Forbidden("Pemrakarsa tidak dapat menyetujui konfirmasi sendiri")
	}

	targetUserID := c.Payload["user_id"].(string)
	if targetUserID == actorUserID {
		return nil, domain.Forbidden("Anda tidak dapat menyetujui perubahan peran Anda sendiri")
	}

	if !approved {
		_, err := s.pool.Exec(ctx, `
			UPDATE confirmations SET status = 'REJECTED', completed_at = now(), completed_by = $1
			WHERE confirmation_id = $2`, actorUserID, confirmationID)
		if err != nil {
			return nil, domain.Internal("terjadi kesalahan")
		}
		_ = s.aw.Write(ctx, audit.Entry{
			FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
			Action: "member.role_change.rejected", Category: domain.AuditMember,
			TargetType: "confirmation", TargetID: confirmationID, Result: domain.AuditResultDenied,
			RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent, Details: c.Payload})
		c.Status = "REJECTED"
		return &c.Confirmation, nil
	}

	// approve: verifikasi ulang target masih ACTIVE & role berbeda.
	var fromRole, toRole = c.Payload["from_role"].(string), c.Payload["to_role"].(string)
	var memberID = c.Payload["member_id"].(string)
	var currentRole string
	err = s.pool.QueryRow(ctx, `
		SELECT role_key FROM family_members
		WHERE family_member_id = $1 AND family_id = $2 AND status = 'ACTIVE'`,
		memberID, familyID).Scan(&currentRole)
	if err == pgx.ErrNoRows {
		return nil, domain.NewError(domain.CodeConflict, 409, "Anggota target tidak lagi aktif")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if currentRole != fromRole {
		return nil, domain.NewError(domain.CodeConflict, 409, "State berubah sejak konfirmasi dibuat")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		UPDATE family_members SET role_key = $1, updated_by = $2, updated_at = now()
		WHERE family_member_id = $3`, toRole, actorUserID, memberID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if _, err := tx.Exec(ctx, `
		UPDATE confirmations SET status = 'APPROVED', completed_at = now(), completed_by = $1
		WHERE confirmation_id = $2`, actorUserID, confirmationID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	s.resolver.InvalidateMembershipCache(targetUserID, familyID)

	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "member.role_change", Category: domain.AuditMember,
		TargetType: "family_member", TargetID: memberID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent,
		Details: map[string]any{"from_role": fromRole, "to_role": toRole}})

	c.Status = "APPROVED"
	return &c.Confirmation, nil
}

// GetSettings membaca pengaturan family.
func (s *Service) GetSettings(ctx context.Context, actorUserID, familyID string) (*domain.FamilySettings, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermFamilyRead); err != nil {
		return nil, err
	}
	var prefs []byte
	var updated time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT prefs, updated_at FROM family_settings WHERE family_id = $1`,
		familyID).Scan(&prefs, &updated)
	if err == pgx.ErrNoRows {
		return nil, domain.NotFound("Family tidak ditemukan")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	out := &domain.FamilySettings{Prefs: map[string]any{}, UpdatedAt: updated}
	if len(prefs) > 0 {
		_ = json.Unmarshal(prefs, &out.Prefs)
	}
	return out, nil
}

// UpdateSettings memperbarui pengaturan family.
func (s *Service) UpdateSettings(ctx context.Context, actorUserID, familyID string, prefs map[string]any, m Meta) (*domain.FamilySettings, error) {
	if _, err := s.memberOrPerm(ctx, actorUserID, familyID, authz.PermSettingsManage); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(prefs)
	if err != nil {
		return nil, domain.ValidationError("Pengaturan tidak valid", nil)
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE family_settings SET prefs = $1, updated_at = now() WHERE family_id = $2`,
		payload, familyID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: familyID, ActorType: domain.ActorUser, ActorID: actorUserID,
		Action: "family.settings.update", Category: domain.AuditActivity,
		TargetType: "family", TargetID: familyID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return &domain.FamilySettings{Prefs: prefs, UpdatedAt: time.Now().UTC()}, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func validateAgeBand(v string) error {
	if v == "" {
		return nil // default UNSPECIFIED
	}
	switch v {
	case domain.AgeBandAdult, domain.AgeBandMinor:
		return nil
	}
	return domain.ValidationError("age_band harus ADULT atau MINOR", nil)
}
