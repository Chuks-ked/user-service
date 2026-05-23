// Command api is the entrypoint for the user service.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Chuks-ked/user-service/internal/adapter/http/handler"
	"github.com/Chuks-ked/user-service/internal/adapter/http/middleware"
	"github.com/Chuks-ked/user-service/internal/adapter/http/router"
	"github.com/Chuks-ked/user-service/internal/adapter/storage/postgres"
	"github.com/Chuks-ked/user-service/internal/application/user"
	"github.com/Chuks-ked/user-service/internal/config"
	"github.com/Chuks-ked/user-service/internal/platform"
	"github.com/Chuks-ked/user-service/internal/security"
)

func main() {
	if err := run(); err != nil {
		slog.Error("service stopped", "error", err)
		os.Exit(1)
	}
}

// run holds the real body of main.
//
// Splitting it out means every failure path can return an error instead of
// calling os.Exit, which would skip every deferred cleanup on the way out.
func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	logger := slog.New(middleware.NewContextLogHandler(platform.NewLogHandler(cfg)))
	slog.SetDefault(logger)

	// NotifyContext cancels ctx on the first SIGINT or SIGTERM. A second
	// signal is left to the default behaviour, so an impatient operator can
	// still force the process down.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := platform.NewPostgresPool(ctx, cfg.DB)
	if err != nil {
		return fmt.Errorf("connect to database: %w", err)
	}
	defer pool.Close()

	logger.Info("connected to database", "host", cfg.DB.Host, "database", cfg.DB.Name)

	// Both of these validate their configuration and fail here rather than on
	// first use. A service that boots happily and then cannot hash a password
	// or sign a token has already been marked healthy and sent traffic.
	hasher, err := security.NewBcryptHasher(cfg.BcryptCost)
	if err != nil {
		return fmt.Errorf("configure password hasher: %w", err)
	}

	tokens, err := security.NewJWTManager(cfg.JWT)
	if err != nil {
		return fmt.Errorf("configure token manager: %w", err)
	}

	// Composition happens here and nowhere else. Every other package receives
	// what it needs and never reaches out for a global.
	users := postgres.NewUserRepository(pool)
	userService := user.NewService(users, hasher, tokens)

	server := &http.Server{
		Addr: cfg.Addr(),

		// http.Server has no timeouts by default, which means a client can
		// open a connection, dribble out a request header a byte at a time and
		// hold a goroutine indefinitely. A few hundred of those exhausts the
		// server without a single valid request arriving — the Slowloris
		// attack, and what gosec's G112 flags.
		//
		// ReadHeaderTimeout closes that specific hole; the rest bound slow
		// bodies, slow readers and idle keep-alives.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,

		Handler: router.New(router.Dependencies{
			Logger:   logger,
			Auth:     handler.NewAuthHandler(userService),
			Users:    handler.NewUserHandler(userService),
			Health:   handler.NewHealthHandler(pool),
			Verifier: tokens,

			RequestTimeout:         cfg.RequestTimeout,
			CORSAllowedOrigins:     cfg.CORSAllowedOrigins,
			AuthRateLimitPerMinute: cfg.AuthRateLimitPerMinute,
			AuthRateLimitBurst:     cfg.AuthRateLimitBurst,
			EnableHSTS:             cfg.EnableHSTS(),
		}),
	}

	// Buffered so the goroutine can report a startup failure and exit even if
	// nobody is selecting yet. An unbuffered channel would leak it.
	serverErr := make(chan error, 1)

	go func() {
		logger.Info("http server listening", "addr", server.Addr, "env", cfg.AppEnv)

		// Shutdown makes ListenAndServe return ErrServerClosed. That is the
		// expected ending, not a failure.
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- fmt.Errorf("listen and serve: %w", err)
		}
	}()

	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining connections")
	}

	// A fresh context: ctx is already cancelled by the signal, so reusing it
	// would abort the drain immediately instead of allowing it.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}

	logger.Info("shutdown complete")

	return nil
}
