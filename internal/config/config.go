// Package config memuat konfigurasi runtime dari environment variables.
// Semua secret TIDAK pernah disimpan dalam source code (RULE 5).
package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// Config adalah konfigurasi runtime aplikasi.
type Config struct {
	Env              string
	HTTPAddr         string
	DatabaseURL      string
	RedisURL         string // kosong => pakai fallback in-memory (dev/test)
	SearchPath       string
	AccessTokenTTL   time.Duration
	RefreshTokenTTL  time.Duration
	ConfirmationTTL  time.Duration
	InvitationTTL    time.Duration
	RateLimitEnabled bool
	RateLimitRedis   bool
	MaxBodyBytes     int64
	// AuthLimit & AuthWindow: rate limit untuk endpoint authn (per IP).
	AuthLimit  int
	AuthWindow time.Duration
	// GeneralLimit & GeneralWindow: per-user limit endpoint lain (0 = tidak dibatasi).
	GeneralLimit  int
	GeneralWindow time.Duration

	// --- Pairing / enrollment (Phase 2 Step 3; pairing.md §3) ---
	// PairingTTL: masa berlaku kode pairing (default 10 menit, short-lived).
	PairingTTL time.Duration
	// PairingMaxUses: 1 = one-time. Nilai >1 sengaja dikunci di service.
	PairingMaxUses int
	// PairingPepper: rahasia server untuk HMAC kode pairing. WAJIB di luar dev;
	// tidak pernah punya default hardcoded (security.md §6, RULE 5).
	PairingPepper string
	// PairingMaxAttempts: jumlah kegagalan redeem pada satu sesi sebelum sesi
	// otomatis dicabut (mitigasi brute-force kode fallback 8 digit).
	PairingMaxAttempts int
	// PairingRedeemLimit/Window: rate limit ketat per IP untuk bootstrap enroll
	// (endpoint publik; security.md §9).
	PairingRedeemLimit  int
	PairingRedeemWindow time.Duration
	// PairingCreateLimit/Window: rate limit per pembuat sesi pairing.
	PairingCreateLimit  int
	PairingCreateWindow time.Duration
}

func envStr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envDur(key string, def time.Duration) time.Duration {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

// Load membaca konfigurasi dari environment.
func Load() (*Config, error) {
	c := &Config{
		Env:              envStr("FCP_ENV", "dev"),
		HTTPAddr:         envStr("FCP_HTTP_ADDR", ":8080"),
		DatabaseURL:      os.Getenv("FCP_DATABASE_URL"),
		RedisURL:         os.Getenv("FCP_REDIS_URL"),
		SearchPath:       envStr("FCP_SEARCH_PATH", "public"),
		AccessTokenTTL:   envDur("FCP_ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTokenTTL:  envDur("FCP_REFRESH_TOKEN_TTL", 30*24*time.Hour),
		ConfirmationTTL:  envDur("FCP_CONFIRMATION_TTL", 15*time.Minute),
		InvitationTTL:    envDur("FCP_INVITATION_TTL", 7*24*time.Hour),
		RateLimitEnabled: envBool("FCP_RATE_LIMIT_ENABLED", true),
		MaxBodyBytes:     int64(envInt("FCP_MAX_BODY_BYTES", 1<<20)),
		AuthLimit:        envInt("FCP_AUTH_RATE_LIMIT", 10),
		AuthWindow:       envDur("FCP_AUTH_RATE_WINDOW", time.Minute),
		GeneralLimit:     envInt("FCP_GENERAL_RATE_LIMIT", 600),
		GeneralWindow:    envDur("FCP_GENERAL_RATE_WINDOW", time.Minute),

		PairingTTL:          envDur("FCP_PAIRING_TTL", 10*time.Minute),
		PairingMaxUses:      envInt("FCP_PAIRING_MAX_USES", 1),
		PairingPepper:       os.Getenv("FCP_PAIRING_PEPPER"),
		PairingMaxAttempts:  envInt("FCP_PAIRING_MAX_ATTEMPTS", 5),
		PairingRedeemLimit:  envInt("FCP_PAIRING_REDEEM_RATE_LIMIT", 5),
		PairingRedeemWindow: envDur("FCP_PAIRING_REDEEM_RATE_WINDOW", time.Minute),
		PairingCreateLimit:  envInt("FCP_PAIRING_CREATE_RATE_LIMIT", 10),
		PairingCreateWindow: envDur("FCP_PAIRING_CREATE_RATE_WINDOW", time.Minute),
	}
	if c.DatabaseURL == "" {
		return nil, fmt.Errorf("FCP_DATABASE_URL wajib diisi")
	}
	// PairingTTL dibatasi keras: token berumur panjang melemahkan kontrol
	// one-time + rate limit (pairing.md §3 recommending 5-15 menit).
	if c.PairingTTL <= 0 || c.PairingTTL > 30*time.Minute {
		c.PairingTTL = 10 * time.Minute
	}
	if c.PairingMaxUses != 1 {
		// pairing.md §3 menetapkan max_uses = 1 (one-time). Konfigurasi lain
		// diabaikan diam-diam agar tidak ada token multi-pakai.
		c.PairingMaxUses = 1
	}
	if c.PairingMaxAttempts <= 0 {
		c.PairingMaxAttempts = 5
	}
	// Pepper tidak boleh lemah: minimal 16 byte randomness.
	if c.PairingPepper == "" && c.Env != "dev" && c.Env != "test" {
		return nil, fmt.Errorf("FCP_PAIRING_PEPPER wajib diisi di luar dev/test")
	}
	if len(c.PairingPepper) < 16 && c.PairingPepper != "" {
		return nil, fmt.Errorf("FCP_PAIRING_PEPPER minimal 16 karakter")
	}
	c.RateLimitRedis = c.RedisURL != ""
	return c, nil
}
