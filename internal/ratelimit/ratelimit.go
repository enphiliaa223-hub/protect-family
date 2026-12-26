// Package ratelimit: penjatahan laju request. Redis bila tersedia,
// fallback in-memory untuk dev/test. Bukan source of truth data keluarga.
package ratelimit

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Result hasil pengecekan penjatahan.
type Result struct {
	Allowed    bool
	RetryAfter time.Duration
}

// Limiter adalah antarmuka penjatahan.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (Result, error)
}

// Noop adalah limiter yang selalu mengizinkan (test/kontrol konfigurasi).
type Noop struct{}

func (Noop) Allow(context.Context, string, int, time.Duration) (Result, error) {
	return Result{Allowed: true}, nil
}

// memoryEntry menyimpan penghitung jendela tetap.
type memoryEntry struct {
	start time.Time
	count int
}

// Memory menerapkan fixed-window per key.
type Memory struct {
	mu    sync.Mutex
	items map[string]memoryEntry
}

func NewMemory() *Memory { return &Memory{items: map[string]memoryEntry{}} }

func (m *Memory) Allow(_ context.Context, key string, limit int, window time.Duration) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	e, ok := m.items[key]
	if !ok || now.Sub(e.start) >= window {
		m.items[key] = memoryEntry{start: now, count: 1}
		return Result{Allowed: true}, nil
	}
	if e.count >= limit {
		retry := window - now.Sub(e.start)
		return Result{Allowed: false, RetryAfter: retry}, nil
	}
	m.items[key] = memoryEntry{start: e.start, count: e.count + 1}
	return Result{Allowed: true}, nil
}

// ErrRedisUnavailable menandakan Redis tidak dapat dipakai.
var ErrRedisUnavailable = errors.New("redis unavailable")

// Redis menerapkan fixed-window via INCR + PEXPIRE (atomic script).
type Redis struct {
	client *redis.Client
}

func NewRedis(client *redis.Client) *Redis { return &Redis{client: client} }

const incrScript = `
local c = redis.call('INCR', KEYS[1])
if c == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return c
`

func (r *Redis) Allow(ctx context.Context, key string, limit int, window time.Duration) (Result, error) {
	ttlMS := window.Milliseconds()
	n, err := r.client.Eval(ctx, incrScript, []string{key}, ttlMS).Int64()
	if err != nil {
		return Result{}, ErrRedisUnavailable
	}
	if n > int64(limit) {
		ttl, terr := r.client.PTTL(ctx, key).Result()
		if terr != nil {
			ttl = window
		}
		return Result{Allowed: false, RetryAfter: ttl}, nil
	}
	return Result{Allowed: true}, nil
}
