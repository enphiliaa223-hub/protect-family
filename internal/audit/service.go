// Package audit: audit log append-only dengan integritas hash chain per family.
// Hanya layanan audit yang menulis; tidak ada jalur UPDATE/DELETE.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"familycontrol/internal/domain"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Entry adalah satu peristiwa audit. Tidak boleh berisi password/token/secret.
type Entry struct {
	FamilyID   string
	ActorType  string
	ActorID    string
	Action     string
	Category   string
	TargetType string
	TargetID   string
	Result     string
	RequestID  string
	IP         string
	UserAgent  string
	Details    map[string]any
	CreatedAt  time.Time // kosong => now
}

// Writer adalah antarmuka penulis audit (untuk dependency injection).
type Writer interface {
	Write(ctx context.Context, e Entry) error
}

// Service mengimplementasikan Writer + query.
type Service struct {
	pool *pgxpool.Pool
}

var _ Writer = (*Service)(nil)

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

// Write menambahkan entry dengan hash chain. Serial per-family (advisory lock).
func (s *Service) Write(ctx context.Context, e Entry) error {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	// timestamptz PostgreSQL menyimpan hanya mikrodetik; samakan sebelum hash
	// agar hash chain identik saat dibaca kembali.
	e.CreatedAt = e.CreatedAt.Truncate(time.Microsecond)
	// details wajib "{}" (bukan "null") agar hash chain identik saat dibaca kembali
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	detailsJSON, err := json.Marshal(e.Details)
	if err != nil {
		return fmt.Errorf("audit payload: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	chainKey := "system"
	var familyID any
	if e.FamilyID != "" {
		chainKey = "family:" + e.FamilyID
		familyID = e.FamilyID
	}
	if _, err := tx.Exec(ctx,
		"SELECT pg_advisory_xact_lock(hashtext($1))", chainKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}

	var prevSeq int64
	var prevHash string
	err = tx.QueryRow(ctx, `
		SELECT seq, entry_hash FROM audit_logs
		WHERE family_id IS NOT DISTINCT FROM $1
		ORDER BY seq DESC LIMIT 1`, familyID).Scan(&prevSeq, &prevHash)
	if err != nil && err != pgx.ErrNoRows {
		return fmt.Errorf("read chain head: %w", err)
	}

	seq := prevSeq + 1
	lineParts := []string{prevHash,
		fmt.Sprintf("%d", e.CreatedAt.UnixNano()),
		e.FamilyID, e.ActorType, e.ActorID, e.Action, e.Category,
		e.TargetType, e.TargetID, e.Result, e.RequestID,
		string(detailsJSON), fmt.Sprintf("%d", seq)}
	sum := sha256.Sum256([]byte(strings.Join(lineParts, "\x00")))
	entryHash := hex.EncodeToString(sum[:])

	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs
			(family_id, actor_type, actor_id, action, category, target_type,
			 target_id, result, request_id, ip, user_agent, details,
			 seq, prev_hash, entry_hash, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		familyID, e.ActorType, e.ActorID, e.Action, e.Category,
		e.TargetType, e.TargetID, e.Result, e.RequestID, e.IP, e.UserAgent,
		detailsJSON, seq, prevHash, entryHash, e.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert audit: %w", err)
	}
	return tx.Commit(ctx)
}

// row scans domain.AuditEntry.
type scanable interface{ Scan(...any) error }

func scanEntry(row scanable) (domain.AuditEntry, error) {
	var (
		e      domain.AuditEntry
		famID  sql.NullString
		reqID  sql.NullString
		ip     sql.NullString
		ua     sql.NullString
		detail []byte
	)
	if err := row.Scan(&e.AuditID, &famID, &e.ActorType, &e.ActorID, &e.Action,
		&e.Category, &e.TargetType, &e.TargetID, &e.Result, &reqID, &ip, &ua,
		&detail, &e.Seq, &e.PrevHash, &e.EntryHash, &e.CreatedAt); err != nil {
		return e, err
	}
	e.FamilyID = famID.String
	e.RequestID = reqID.String
	e.IP = ip.String
	e.UserAgent = ua.String
	if len(detail) > 0 {
		_ = json.Unmarshal(detail, &e.Details)
	}
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	return e, nil
}

// List mengambil audit family (desc). category kosong => semua.
func (s *Service) List(ctx context.Context, familyID, category string, limit, offset int) ([]domain.AuditEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `
		SELECT audit_id, family_id, actor_type, actor_id, action, category,
		       target_type, target_id, result, request_id, ip, user_agent,
		       details, seq, prev_hash, entry_hash, created_at
		FROM audit_logs WHERE family_id = $1`
	args := []any{familyID}
	if category != "" {
		args = append(args, category)
		q += ` AND category = $2`
	}
	q += ` ORDER BY seq DESC LIMIT ` + fmt.Sprintf("%d", limit)
	args = append(args, offset)
	q += ` OFFSET $` + fmt.Sprintf("%d", len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AuditEntry
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyChain menilai integritas rangkaian hash (untuk test & verifikasi).
func VerifyChain(entries []domain.AuditEntry) (bool, int64) {
	var prevSeq int64
	prevHash := ""
	for _, e := range entries {
		if e.Seq != prevSeq+1 {
			return false, e.Seq
		}
		if e.PrevHash != prevHash {
			return false, e.Seq
		}
		detailsJSON, _ := json.Marshal(e.Details)
		line := strings.Join([]string{prevHash,
			fmt.Sprintf("%d", e.CreatedAt.UnixNano()),
			e.FamilyID, e.ActorType, e.ActorID, e.Action, e.Category,
			e.TargetType, e.TargetID, e.Result, e.RequestID,
			string(detailsJSON), fmt.Sprintf("%d", e.Seq)}, "\x00")
		sum := sha256.Sum256([]byte(line))
		if hex.EncodeToString(sum[:]) != e.EntryHash {
			return false, e.Seq
		}
		prevSeq = e.Seq
		prevHash = e.EntryHash
	}
	return true, prevSeq
}
