// Perintah api: entry point HTTP API Family Control.
// Menyambungkan konfigurasi, pool, migrasi, service, dan server.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"familycontrol/internal/audit"
	"familycontrol/internal/authn"
	"familycontrol/internal/authz"
	"familycontrol/internal/config"
	"familycontrol/internal/db"
	"familycontrol/internal/device"
	"familycontrol/internal/family"
	"familycontrol/internal/httpapi"
	"familycontrol/internal/idempotency"
	"familycontrol/internal/ratelimit"

	"github.com/redis/go-redis/v9"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(log)

	cfg, err := config.Load()
	if err != nil {
		log.Error("konfigurasi", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.NewPool(ctx, cfg.DatabaseURL, cfg.SearchPath)
	if err != nil {
		log.Error("database", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if runMigrations() {
		// single-connection lock agar migrasi tidak tabrakan lintas instance
		if _, err := pool.Exec(ctx, `SELECT pg_advisory_lock(hashtext('fcp:migrate'))`); err != nil {
			log.Error("migrasi lock", "err", err)
			os.Exit(1)
		}
		conn, err := pool.Acquire(ctx)
		if err != nil {
			log.Error("acquire untuk migrasi", "err", err)
			os.Exit(1)
		}
		if err := db.Migrate(ctx, conn.Conn(), cfg.SearchPath); err != nil {
			conn.Release()
			log.Error("migrasi", "err", err)
			os.Exit(1)
		}
		conn.Release()
		if _, err := pool.Exec(ctx, `SELECT pg_advisory_unlock(hashtext('fcp:migrate'))`); err != nil {
			log.Warn("migrasi unlock", "err", err)
		}
	}

	auditSvc := audit.NewService(pool)
	resolver := authz.NewResolver(pool)
	authnSvc := authn.NewService(pool, authn.Opts{
		AccessTTL:  cfg.AccessTokenTTL,
		RefreshTTL: cfg.RefreshTokenTTL,
	}, auditSvc)
	famSvc := family.NewService(pool, resolver, family.Opts{
		InvitationTTL:   cfg.InvitationTTL,
		ConfirmationTTL: cfg.ConfirmationTTL,
	}, auditSvc)
	deviceSvc, err := device.NewService(pool, resolver, auditSvc, device.Opts{
		PairingTTL:  int64(cfg.PairingTTL.Seconds()),
		PairingUses: cfg.PairingMaxUses,
		Pepper:      []byte(cfg.PairingPepper),
		MaxAttempts: cfg.PairingMaxAttempts,
	})
	if err != nil {
		log.Error("device service", "err", err)
		os.Exit(1)
	}

	var limiter ratelimit.Limiter = ratelimit.NewMemory()
	if cfg.RateLimitRedis {
		rdb := redis.NewClient(&redis.Options{Addr: cfg.RedisURL})
		limiter = ratelimit.NewRedis(rdb)
	}

	srv := httpapi.New(httpapi.Deps{
		Config:      cfg,
		Logger:      log,
		Pool:        pool,
		Authn:       authnSvc,
		Family:      famSvc,
		Device:      deviceSvc,
		Audit:       auditSvc,
		Resolver:    resolver,
		Limiter:     limiter,
		Idempotency: idempotency.NewStore(pool),
	})

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("api listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		errCh <- httpServer.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("server", "err", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		log.Info("shutdown dimulai")
		shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shCtx); err != nil {
			log.Warn("shutdown", "err", err)
		}
	}
}

func runMigrations() bool {
	v := os.Getenv("FCP_RUN_MIGRATIONS")
	return v == "" || v == "1" || v == "true"
}
