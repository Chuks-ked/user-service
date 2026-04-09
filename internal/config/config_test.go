package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/config"
)

// setRequired fills in only the variables that have no default, so each test
// can focus on the one thing it is actually asserting.
func setRequired(t *testing.T) {
	t.Helper()
	t.Setenv("DB_USER", "user_service")
	t.Setenv("DB_PASSWORD", "secret")
	t.Setenv("DB_NAME", "user_service")
	t.Setenv("JWT_SECRET", "a-sufficiently-long-test-signing-secret")
}

func TestLoadAppliesDefaults(t *testing.T) {
	setRequired(t)

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Equal(t, "development", cfg.AppEnv)
	assert.True(t, cfg.IsDevelopment())
	// 8081, not 8080: this service has to coexist with the product service.
	assert.Equal(t, 8081, cfg.HTTPPort)
	assert.Equal(t, ":8081", cfg.Addr())
	assert.Equal(t, "info", cfg.LogLevel)
	assert.Equal(t, 15*time.Second, cfg.ShutdownTimeout)
	assert.Equal(t, 20*time.Second, cfg.RequestTimeout)
	assert.Empty(t, cfg.CORSAllowedOrigins, "CORS must fail closed by default")

	assert.Equal(t, "localhost", cfg.DB.Host)
	assert.Equal(t, 5432, cfg.DB.Port)
	assert.Equal(t, "disable", cfg.DB.SSLMode)
	assert.Equal(t, int32(10), cfg.DB.MaxConns)

	assert.Equal(t, 60, cfg.JWT.ExpiryMinutes)
	assert.Equal(t, time.Hour, cfg.JWT.Expiry())
	assert.Equal(t, "user-service", cfg.JWT.Issuer)
}

func TestLoadOverridesFromEnvironment(t *testing.T) {
	setRequired(t)
	t.Setenv("APP_ENV", "production")
	t.Setenv("HTTP_PORT", "9091")
	t.Setenv("SHUTDOWN_TIMEOUT", "30s")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://shop.example.com,https://admin.example.com")
	t.Setenv("JWT_EXPIRY_MINUTES", "15")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.False(t, cfg.IsDevelopment())
	assert.Equal(t, ":9091", cfg.Addr())
	assert.Equal(t, 30*time.Second, cfg.ShutdownTimeout)
	assert.Equal(t, 15*time.Minute, cfg.JWT.Expiry())
	assert.Equal(t,
		[]string{"https://shop.example.com", "https://admin.example.com"},
		cfg.CORSAllowedOrigins)
}

func TestLoadFailsOnMissingRequiredValues(t *testing.T) {
	tests := []struct {
		name  string
		blank string
	}{
		{name: "database user", blank: "DB_USER"},
		{name: "database password", blank: "DB_PASSWORD"},
		{name: "database name", blank: "DB_NAME"},
		{name: "jwt secret", blank: "JWT_SECRET"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequired(t)
			t.Setenv(tt.blank, "")

			_, err := config.Load()

			require.Error(t, err, "a missing %s must stop the process starting", tt.blank)
			assert.Contains(t, err.Error(), tt.blank)
		})
	}
}

func TestLoadRejectsUnparseableValues(t *testing.T) {
	setRequired(t)
	t.Setenv("HTTP_PORT", "not-a-number")

	_, err := config.Load()
	require.Error(t, err)
}

func TestJWTValidateRejectsWeakSecrets(t *testing.T) {
	const strong = "a-sufficiently-long-test-signing-secret"

	tests := []struct {
		name             string
		jwt              config.JWT
		allowPlaceholder bool
		wantErr          string
	}{
		{
			name:    "far too short",
			jwt:     config.JWT{Secret: "hunter2", ExpiryMinutes: 60},
			wantErr: "at least 32 bytes",
		},
		{
			// Boundary: 31 bytes fails, 32 passes.
			name:    "one byte under the minimum",
			jwt:     config.JWT{Secret: strings.Repeat("k", 31), ExpiryMinutes: 60},
			wantErr: "at least 32 bytes",
		},
		{
			name:    "zero expiry",
			jwt:     config.JWT{Secret: strong, ExpiryMinutes: 0},
			wantErr: "must be positive",
		},
		{
			name:    "negative expiry",
			jwt:     config.JWT{Secret: strong, ExpiryMinutes: -5},
			wantErr: "must be positive",
		},
		{
			name:    "expiry beyond a day",
			jwt:     config.JWT{Secret: strong, ExpiryMinutes: 60 * 24 * 7},
			wantErr: "at most 1440",
		},
		{
			name:             "placeholder outside development",
			jwt:              config.JWT{Secret: "change-me-this-is-not-a-real-secret-at-all", ExpiryMinutes: 60},
			allowPlaceholder: false,
			wantErr:          "example value",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.jwt.Validate(tt.allowPlaceholder)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestJWTValidateAcceptsGoodConfiguration(t *testing.T) {
	// Exactly at the minimum length.
	require.NoError(t, config.JWT{
		Secret: strings.Repeat("k", 32), ExpiryMinutes: 60,
	}.Validate(false))

	// The example secret is tolerated in development so the quickstart runs.
	require.NoError(t, config.JWT{
		Secret: "change-me-this-is-not-a-real-secret-at-all", ExpiryMinutes: 60,
	}.Validate(true))
}

func TestLoadRejectsAPlaceholderSecretInProduction(t *testing.T) {
	setRequired(t)
	t.Setenv("APP_ENV", "production")
	t.Setenv("JWT_SECRET", "super-secret-key-change-me-in-production")

	_, err := config.Load()

	// This is the exact value suggested in the plan document, which is
	// precisely why it must not survive a production boot.
	require.Error(t, err)
	assert.Contains(t, err.Error(), "example value")
}

func TestDatabaseDSN(t *testing.T) {
	tests := []struct {
		name string
		db   config.Database
		want string
	}{
		{
			name: "simple credentials",
			db: config.Database{
				Host: "localhost", Port: 5433,
				User: "user_service", Password: "secret",
				Name: "user_service", SSLMode: "disable",
			},
			want: "postgres://user_service:secret@localhost:5433/user_service?sslmode=disable",
		},
		{
			// A password containing URL metacharacters must not be able to
			// break out of its own field and rewrite the host or the database.
			name: "password needing escaping",
			db: config.Database{
				Host: "db.internal", Port: 6432,
				User: "user_service", Password: "p@ss:w/rd?",
				Name: "user_service", SSLMode: "require",
			},
			want: "postgres://user_service:p%40ss%3Aw%2Frd%3F@db.internal:6432/user_service?sslmode=require",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.db.DSN())
		})
	}
}
