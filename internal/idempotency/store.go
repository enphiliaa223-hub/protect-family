// Package idempotency: registry replay-safe untuk mutating endpoint
// (opt-in via header Idempotency-Key). Postgres sebagai penyimpanan
// — Redis bukan source of truth.
package idempotency

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Stored adalah respons tersimpan.
type Stored struct {
	Status int
	Body   []byte
}

// Store menggunakan tabel idempotency_keys.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Get mengambil respons tersimpan (nil jika belum ada).
func (s *Store) Get(ctx context.Context, key, actor string) (*Stored, bool, error) {
	var status int
	var body []byte
	err := s.pool.QueryRow(ctx, `
		SELECT response_status, response_body FROM idempotency_keys
		WHERE idempotency_key = $1 AND actor_key = $2 AND expires_at > now()`,
		key, actor).Scan(&status, &body)
	if err == pgx.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &Stored{Status: status, Body: body}, true, nil
}

// Save menyimpan respons; return false bila key sudah terisi berbeda (konflik).
func (s *Store) Save(ctx context.Context, key, actor, requestHash string, status int, body []byte) (bool, error) {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO idempotency_keys (idempotency_key, actor_key, request_hash, response_status, response_body)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (idempotency_key, actor_key) DO NOTHING`, key, actor, requestHash, status, body)
	if err != nil {
		return false, err
	}
	// verifikasi request hash konsisten
	var rh string
	err = s.pool.QueryRow(ctx, `
		SELECT request_hash FROM idempotency_keys
		WHERE idempotency_key = $1 AND actor_key = $2`, key, actor).Scan(&rh)
	if err != nil {
		return false, err
	}
	return rh == requestHash, nil
}

// EncodeBody membuat JSON yang dapat disimpan untuk respons.
func EncodeBody(v any) ([]byte, error) { return json.Marshal(v) }
