package db

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"familycontrol/database/migrations"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Migrate menjalankan migrasi forward-only yang belum teraplikasi.
// searchPath kosong -> schema default koneksi (mis. public).
func Migrate(ctx context.Context, conn *pgx.Conn, searchPath string) error {
	if _, err := conn.Exec(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version    integer PRIMARY KEY,
			name       text NOT NULL,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	applied := map[int]bool{}
	rows, err := conn.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("read applied migrations: %w", err)
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		applied[v] = true
	}
	rows.Close()

	names := migrations.List()
	sort.Slice(names, func(i, j int) bool {
		return versionOf(names[i]) < versionOf(names[j])
	})

	for _, name := range names {
		v := versionOf(name)
		if v == 0 || applied[v] {
			continue
		}
		body, err := migrations.Files.ReadFile(name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if searchPath != "" {
			if _, err := tx.Exec(ctx, "SET LOCAL search_path TO "+searchPath); err != nil {
				tx.Rollback(ctx)
				return fmt.Errorf("set search_path for %s: %w", name, err)
			}
		}
		if _, err := tx.Exec(ctx, string(body)); err != nil {
			tx.Rollback(ctx)
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, v, name); err != nil {
			tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

func versionOf(name string) int {
	i := strings.IndexByte(name, '_')
	if i <= 0 {
		return 0
	}
	v, err := strconv.Atoi(name[:i])
	if err != nil {
		return 0
	}
	return v
}

// IsDuplicateSchemaVersion mendeteksi versi migrasi yang sudah diterapkan (untuk test convenience).
func IsDuplicateSchemaVersion(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if !errorsAs(err, &pgErr) {
		return false
	}
	return pgErr.Code == "42P07"
}

func errorsAs(err error, target *(*pgconn.PgError)) bool {
	for err != nil {
		if pe, ok := err.(*pgconn.PgError); ok {
			*target = pe
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
