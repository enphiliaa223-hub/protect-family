package authn

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"familycontrol/internal/audit"
	"familycontrol/internal/domain"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

// Opts berisi durasi token (dari config).
type Opts struct {
	AccessTTL  time.Duration
	RefreshTTL time.Duration
}

// Session adalah hasil validasi access token.
type Session struct {
	SessionID string
	UserID    string
}

// Service adalah autentikasi application service.
type Service struct {
	pool *pgxpool.Pool
	opts Opts
	gen  TokenGenerator
	aw   audit.Writer
}

// NewService membuat service autentikasi.
func NewService(pool *pgxpool.Pool, opts Opts, aw audit.Writer) *Service {
	return &Service{pool: pool, opts: opts, aw: aw}
}

type Meta struct {
	IP        string
	UserAgent string
	RequestID string
}

// ValidateEmail memastikan format email dan menormalkan (lowercase+trim).
func ValidateEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if !emailRe.MatchString(email) || len(email) > 320 {
		return "", errors.New("format email tidak valid")
	}
	return email, nil
}

// Register membuat user baru lalu memberi token pair.
func (s *Service) Register(ctx context.Context, email, password, displayName, locale string, m Meta) (*domain.User, *domain.TokenPair, error) {
	var err error
	email, err = ValidateEmail(email)
	if err != nil {
		return nil, nil, domain.ValidationError("Email tidak valid", nil)
	}
	if len(password) < 10 {
		return nil, nil, domain.ValidationError("Password minimal 10 karakter", nil)
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" || len(displayName) > 120 {
		return nil, nil, domain.ValidationError("Nama tampilan wajib diisi (maks 120 karakter)", nil)
	}
	if locale == "" {
		locale = "id"
	}

	hash, err := HashPassword(password)
	if err != nil {
		return nil, nil, domain.Internal("gagal menyimpan kata sandi")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	var userID string
	err = tx.QueryRow(ctx, `
		INSERT INTO users (email, display_name, password_hash, locale)
		VALUES ($1,$2,$3,$4) RETURNING user_id`,
		email, displayName, hash, locale).Scan(&userID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, nil, domain.NewError(domain.CodeEmailAlreadyExists, 409,
				"Email sudah terdaftar")
		}
		return nil, nil, domain.Internal("terjadi kesalahan")
	}

	pair, err := s.createTokensTx(ctx, tx, userID, "", m)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, domain.Internal("terjadi kesalahan")
	}

	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: "", ActorType: domain.ActorSystem, ActorID: userID,
		Action: "auth.register", Category: domain.AuditActivity,
		TargetType: "user", TargetID: userID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent,
	})

	return &domain.User{UserID: userID, Email: email, DisplayName: displayName,
		Locale: locale, Status: domain.UserStatusActive}, pair, nil
}

// Login memverifikasi kredensial dan membuat sesi.
func (s *Service) Login(ctx context.Context, email, password string, m Meta) (*domain.AuthResult, error) {
	email, err := ValidateEmail(email)
	if err != nil {
		return nil, domain.Unauthorized(domain.CodeInvalidCredentials, "Email atau kata sandi salah")
	}

	var (
		userID, displayName, locale, status, hash string
	)
	err = s.pool.QueryRow(ctx, `
		SELECT user_id, display_name, locale, status, password_hash
		FROM users WHERE email = $1`, email).Scan(&userID, &displayName, &locale, &status, &hash)
	if err == pgx.ErrNoRows {
		s.auditDenied(ctx, email, m, "auth.login")
		return nil, domain.Unauthorized(domain.CodeInvalidCredentials, "Email atau kata sandi salah")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if status != domain.UserStatusActive {
		s.auditDenied(ctx, email, m, "auth.login")
		return nil, domain.Unauthorized(domain.CodeTokenRevoked, "Akun tidak aktif")
	}
	ok, err := VerifyPassword(hash, password)
	if err != nil || !ok {
		s.auditDenied(ctx, email, m, "auth.login")
		return nil, domain.Unauthorized(domain.CodeInvalidCredentials, "Email atau kata sandi salah")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	pair, err := s.createTokensTx(ctx, tx, userID, "", m)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: "", ActorType: domain.ActorUser, ActorID: userID,
		Action: "auth.login", Category: domain.AuditActivity,
		TargetType: "user", TargetID: userID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent,
	})

	return &domain.AuthResult{
		TokenPair: *pair,
		User: &domain.User{UserID: userID, Email: email, DisplayName: displayName,
			Locale: locale, Status: status},
	}, nil
}

func (s *Service) auditDenied(ctx context.Context, email string, m Meta, action string) {
	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: "", ActorType: domain.ActorSystem, ActorID: "unknown:" + email,
		Action: action, Category: domain.AuditSecurity,
		TargetType: "user", TargetID: email, Result: domain.AuditResultDenied,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent,
	})
}

// ValidateAccess memvalidasi access token.
func (s *Service) ValidateAccess(ctx context.Context, raw string) (*Session, error) {
	hash := s.gen.Hash(raw)
	var (
		sessID, userID string
		expires        time.Time
		revoked        *time.Time
		status         string
	)
	err := s.pool.QueryRow(ctx, `
		SELECT s.session_id, s.user_id, s.access_expires_at, s.revoked_at, u.status
		FROM auth_sessions s JOIN users u ON u.user_id = s.user_id
		WHERE s.access_hash = $1`, hash).
		Scan(&sessID, &userID, &expires, &revoked, &status)
	if err == pgx.ErrNoRows {
		return nil, domain.Unauthorized(domain.CodeUnauthorized, "Sesi tidak valid")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if revoked != nil {
		return nil, domain.Unauthorized(domain.CodeTokenRevoked, "Sesi tidak lagi valid")
	}
	if time.Now().After(expires) {
		return nil, domain.Unauthorized(domain.CodeTokenExpired, "Sesi kedaluwarsa")
	}
	if status != domain.UserStatusActive {
		return nil, domain.Unauthorized(domain.CodeTokenRevoked, "Akun tidak aktif")
	}
	return &Session{SessionID: sessID, UserID: userID}, nil
}

// Refresh melakukan rotasi refresh token (reuse detection).
func (s *Service) Refresh(ctx context.Context, raw string, m Meta) (*domain.AuthResult, error) {
	hash := s.gen.Hash(raw)

	var (
		tokenID, chainID, sessionID, userID string
		expires                             time.Time
		replaced, revoked                   *time.Time
	)
	err := s.pool.QueryRow(ctx, `
		SELECT token_id, chain_id, session_id, user_id, expires_at, replaced_at, revoked_at
		FROM refresh_tokens WHERE token_hash = $1`, hash).
		Scan(&tokenID, &chainID, &sessionID, &userID, &expires, &replaced, &revoked)
	if err == pgx.ErrNoRows {
		return nil, domain.Unauthorized(domain.CodeUnauthorized, "Token tidak valid")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if revoked != nil {
		return nil, domain.Unauthorized(domain.CodeTokenRevoked, "Token tidak lagi valid")
	}
	if replaced != nil {
		// Deteksi theft: token lama dipakai ulang setelah rotasi.
		_, _ = s.pool.Exec(ctx, `
			UPDATE refresh_tokens SET revoked_at = now()
			WHERE chain_id = $1 AND revoked_at IS NULL`, chainID)
		_ = s.aw.Write(ctx, audit.Entry{
			FamilyID: "", ActorType: domain.ActorUser, ActorID: userID,
			Action: "auth.refresh.reuse", Category: domain.AuditSecurity,
			TargetType: "session", TargetID: sessionID, Result: domain.AuditResultDenied,
			RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
		return nil, domain.Unauthorized(domain.CodeRefreshReused,
			"Token sudah digunakan. Sesi Anda dicabut karena kemungkinan pencurian token.")
	}
	if time.Now().After(expires) {
		return nil, domain.Unauthorized(domain.CodeTokenExpired, "Sesi kedaluwarsa")
	}

	// Rotasi: tandai lama, buat baru, perbarui access token sesi.
	newRaw, newHash, err := s.gen.Generate()
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	accRaw, accHash, err := s.gen.Generate()
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)

	// sesi harus masih valid
	var affected int
	err = tx.QueryRow(ctx, `
		UPDATE auth_sessions
		SET access_hash = $1, access_expires_at = now() + $2, ip = $3, user_agent = $4
		WHERE session_id = $5 AND revoked_at IS NULL
		RETURNING 1`,
		accHash, s.opts.AccessTTL, m.IP, m.UserAgent, sessionID).Scan(&affected)
	if err == pgx.ErrNoRows {
		return nil, domain.Unauthorized(domain.CodeTokenRevoked, "Sesi tidak lagi valid")
	}
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	if _, err := tx.Exec(ctx,
		`UPDATE refresh_tokens SET replaced_at = now() WHERE token_id = $1`, tokenID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO refresh_tokens (user_id, session_id, chain_id, parent_token_id, token_hash, expires_at)
		VALUES ($1,$2,$3,$4,$5, now() + $6)`,
		userID, sessionID, chainID, tokenID, newHash, s.opts.RefreshTTL); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	var user domain.User
	err = s.pool.QueryRow(ctx, `
		SELECT user_id, email, display_name, locale, status FROM users WHERE user_id = $1`,
		userID).Scan(&user.UserID, &user.Email, &user.DisplayName, &user.Locale, &user.Status)
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: "", ActorType: domain.ActorUser, ActorID: userID,
		Action: "auth.refresh", Category: domain.AuditActivity,
		TargetType: "session", TargetID: sessionID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})

	return &domain.AuthResult{
		TokenPair: domain.TokenPair{AccessToken: accRaw, RefreshToken: newRaw},
		User:      &user,
	}, nil
}

// Logout mencabut sesi dan seluruh refresh token sesi tersebut.
func (s *Service) Logout(ctx context.Context, userID, sessionID string, m Meta) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		UPDATE auth_sessions SET revoked_at = now()
		WHERE session_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
		sessionID, userID); err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	if _, err := tx.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = now()
		WHERE session_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
		sessionID, userID); err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.Internal("terjadi kesalahan")
	}
	_ = s.aw.Write(ctx, audit.Entry{
		FamilyID: "", ActorType: domain.ActorUser, ActorID: userID,
		Action: "auth.logout", Category: domain.AuditActivity,
		TargetType: "session", TargetID: sessionID, Result: domain.AuditResultSuccess,
		RequestID: m.RequestID, IP: m.IP, UserAgent: m.UserAgent})
	return nil
}

// createTokensTx membuat sesi baru + rantai refresh token (dalam transaksi $1).
func (s *Service) createTokensTx(ctx context.Context, tx pgx.Tx, userID string, _ string, m Meta) (*domain.TokenPair, error) {
	accRaw, accHash, err := s.gen.Generate()
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}
	refRaw, refHash, err := s.gen.Generate()
	if err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	var sessionID string
	if err := tx.QueryRow(ctx, `
		INSERT INTO auth_sessions (user_id, access_hash, access_expires_at, ip, user_agent)
		VALUES ($1,$2, now() + $3, $4, $5) RETURNING session_id`,
		userID, accHash, s.opts.AccessTTL, m.IP, m.UserAgent).Scan(&sessionID); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO refresh_tokens (user_id, session_id, chain_id, token_hash, expires_at)
		VALUES ($1,$2, gen_random_uuid(), $3, now() + $4)`,
		userID, sessionID, refHash, s.opts.RefreshTTL); err != nil {
		return nil, domain.Internal("terjadi kesalahan")
	}

	return &domain.TokenPair{AccessToken: accRaw, RefreshToken: refRaw}, nil
}
