// Package config loads and validates runtime configuration.
//
// Configuration only ever enters the process through the environment, so the
// same binary can be promoted from a laptop to production without a rebuild.
package config

import (
	"fmt"
	"net/url"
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

	DB  Database `envPrefix:"DB_"`
	JWT JWT      `envPrefix:"JWT_"`
}

// JWT holds the signing configuration for access tokens.
type JWT struct {
	// No default, and required: a signing secret that falls back to something
	// baked into the binary is the same as having no signing at all, because
	// anybody with the source can mint valid tokens.
	Secret string `env:"SECRET,required,notEmpty"`

	// Short by default. An access token cannot be revoked before it expires,
	// so its lifetime is the window an attacker keeps a stolen one.
	ExpiryMinutes int `env:"EXPIRY_MINUTES" envDefault:"60"`

	Issuer string `env:"ISSUER" envDefault:"user-service"`
}

// Expiry is the access token lifetime as a duration.
func (j JWT) Expiry() time.Duration {
	return time.Duration(j.ExpiryMinutes) * time.Minute
}

// Database holds everything needed to reach PostgreSQL.
type Database struct {
	Host     string `env:"HOST" envDefault:"localhost"`
	Port     int    `env:"PORT" envDefault:"5432"`
	User     string `env:"USER,required,notEmpty"`
	Password string `env:"PASSWORD,required,notEmpty"`
	Name     string `env:"NAME,required,notEmpty"`
	SSLMode  string `env:"SSLMODE" envDefault:"disable"`

	MaxConns        int32         `env:"MAX_CONNS" envDefault:"10"`
	MinConns        int32         `env:"MIN_CONNS" envDefault:"2"`
	MaxConnLifetime time.Duration `env:"MAX_CONN_LIFETIME" envDefault:"1h"`
}

// DSN builds a PostgreSQL connection string. The password is escaped rather
// than interpolated so that special characters cannot corrupt the URL.
func (d Database) DSN() string {
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(d.User, d.Password),
		Host:   fmt.Sprintf("%s:%d", d.Host, d.Port),
		Path:   d.Name,
	}
	q := u.Query()
	q.Set("sslmode", d.SSLMode)
	u.RawQuery = q.Encode()

	return u.String()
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
