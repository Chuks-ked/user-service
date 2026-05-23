// Package config loads and validates runtime configuration.
//
// Configuration only ever enters the process through the environment, so the
// same binary can be promoted from a laptop to production without a rebuild.
package config

import (
	"fmt"
	"net/url"
	"strings"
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

	// BcryptCost is the password hashing work factor. It is configurable so
	// it can be raised as hardware gets faster, and lowered in tests where a
	// quarter of a second per hash would dominate the run.
	BcryptCost int `env:"BCRYPT_COST" envDefault:"12"`

	// Auth endpoint throttling. Generous enough that a person fumbling their
	// password is never blocked, tight enough that a script is.
	AuthRateLimitPerMinute int `env:"AUTH_RATE_LIMIT_PER_MINUTE" envDefault:"20"`
	AuthRateLimitBurst     int `env:"AUTH_RATE_LIMIT_BURST" envDefault:"5"`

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

// MinJWTSecretLength is the shortest signing key that will be accepted.
//
// HMAC-SHA256 keys shorter than the 32-byte hash output add no security, and a
// short one is brute-forceable offline: an attacker only needs one token this
// service issued, and cracking the key lets them mint tokens for any account
// forever. RFC 7518 requires at least this length for HS256.
const MinJWTSecretLength = 32

// MaxJWTExpiryMinutes caps the token lifetime at 24 hours. Access tokens
// cannot be revoked before they expire, so the lifetime is exactly how long a
// stolen one keeps working.
const MaxJWTExpiryMinutes = 24 * 60

// placeholderMarkers are fragments that appear in example secrets. A key
// copied out of a README is public by definition.
var placeholderMarkers = []string{"change-me", "changeme", "your-secret", "super-secret", "example", "placeholder"}

// Validate checks the signing configuration.
//
// allowPlaceholder is true only in development, where the example secret from
// .env.example must keep working — otherwise nobody could run the quickstart.
// Outside development it is refused, because the single most common way a JWT
// service is compromised is shipping with the secret from its own README.
func (j JWT) Validate(allowPlaceholder bool) error {
	if len(j.Secret) < MinJWTSecretLength {
		return fmt.Errorf(
			"JWT_SECRET must be at least %d bytes, got %d; generate one with: openssl rand -base64 48",
			MinJWTSecretLength, len(j.Secret))
	}

	if j.ExpiryMinutes <= 0 {
		return fmt.Errorf("JWT_EXPIRY_MINUTES must be positive, got %d", j.ExpiryMinutes)
	}

	if j.ExpiryMinutes > MaxJWTExpiryMinutes {
		return fmt.Errorf(
			"JWT_EXPIRY_MINUTES must be at most %d (24 hours), got %d",
			MaxJWTExpiryMinutes, j.ExpiryMinutes)
	}

	if !allowPlaceholder {
		lowered := strings.ToLower(j.Secret)
		for _, marker := range placeholderMarkers {
			if strings.Contains(lowered, marker) {
				return fmt.Errorf(
					"JWT_SECRET looks like an example value (contains %q); generate a real one with: openssl rand -base64 48",
					marker)
			}
		}
	}

	return nil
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

// EnableHSTS reports whether Strict-Transport-Security should be sent.
//
// Derived from the environment rather than exposed as its own knob. HSTS is
// close to irreversible once a browser has seen it, so the failure mode of
// somebody forgetting to set it in production is far milder than the failure
// mode of it being on by accident against http://localhost.
func (c Config) EnableHSTS() bool { return !c.IsDevelopment() }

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

	// Validation happens at startup, not at first use. A service that boots
	// happily and then fails to sign its first token has already been marked
	// healthy and had traffic sent to it.
	if err := cfg.JWT.Validate(cfg.IsDevelopment()); err != nil {
		return Config{}, err
	}

	return cfg, nil
}
