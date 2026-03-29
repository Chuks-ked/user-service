// Package config loads and validates runtime configuration.
//
// Configuration only ever enters the process through the environment, so the
// same binary can be promoted from a laptop to production without a rebuild.
package config

import (
	"fmt"
	"time"

	"github.com/caarlos0/env/v11"
)

// Config is the fully resolved configuration for one process.
type Config struct {
	AppEnv          string        `env:"APP_ENV" envDefault:"development"`
	HTTPPort        int           `env:"HTTP_PORT" envDefault:"8081"`
	LogLevel        string        `env:"LOG_LEVEL" envDefault:"info"`
	ShutdownTimeout time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"15s"`
	RequestTimeout  time.Duration `env:"REQUEST_TIMEOUT" envDefault:"20s"`

	// Empty by default: a service that allows no cross-origin callers until
	// somebody says otherwise fails closed, which is the right direction for a
	// setting people forget to configure.
	CORSAllowedOrigins []string `env:"CORS_ALLOWED_ORIGINS" envSeparator:","`
}

// IsDevelopment reports whether the process is running in a development
// environment. Used to pick human-readable log output over JSON.
func (c Config) IsDevelopment() bool { return c.AppEnv == "development" }

// Addr returns the TCP address the HTTP server should listen on.
//
// The default port is 8081 rather than 8080 so this service can run alongside
// the product service without a collision.
func (c Config) Addr() string { return fmt.Sprintf(":%d", c.HTTPPort) }

// Load reads configuration from the environment. It returns an error rather
// than exiting so that the caller decides how a misconfiguration is reported.
func Load() (Config, error) {
	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse environment: %w", err)
	}

	return cfg, nil
}
