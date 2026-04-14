// Package platform wires up the infrastructure the service runs on. It is the
// only place that knows which concrete database driver and log format are in
// use.
package platform

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Chuks-ked/user-service/internal/config"
)

// pingTimeout bounds the initial connectivity check. Without it a wrong host
// leaves the process hanging at boot instead of failing loudly.
const pingTimeout = 5 * time.Second

// NewPostgresPool opens a connection pool and verifies it can actually reach
// the database before handing it back.
//
// pgxpool connects lazily, so a pool can be created successfully against a
// database that does not exist. Pinging here turns that into a startup
// failure, which is far easier to debug than the first login attempt failing
// in production.
func NewPostgresPool(ctx context.Context, cfg config.Database) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(cfg.DSN())
	if err != nil {
		// Deliberately not wrapping with the DSN: it carries the database
		// password, and this error is going to end up in a log.
		return nil, fmt.Errorf("parse database dsn: %w", err)
	}

	poolCfg.MaxConns = cfg.MaxConns
	poolCfg.MinConns = cfg.MinConns
	poolCfg.MaxConnLifetime = cfg.MaxConnLifetime

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create connection pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()

	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()

		return nil, fmt.Errorf("ping database: %w", err)
	}

	return pool, nil
}
