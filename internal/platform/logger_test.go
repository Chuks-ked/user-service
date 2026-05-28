package platform_test

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/Chuks-ked/user-service/internal/config"
	"github.com/Chuks-ked/user-service/internal/platform"
)

func TestLogHandlerRedactsSensitiveAttributes(t *testing.T) {
	tests := []struct {
		name string
		key  string
	}{
		{name: "password", key: "password"},
		{name: "new password", key: "new_password"},
		{name: "current password", key: "current_password"},
		{name: "digest", key: "password_hash"},
		{name: "token", key: "token"},
		{name: "access token", key: "access_token"},
		{name: "authorization header", key: "authorization"},
		{name: "signing secret", key: "secret"},
		// Matching is case-insensitive, so a differently-cased key is caught.
		{name: "mixed case", key: "Password"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var captured testWriter

			logger := slog.New(platform.NewLogHandlerTo(&captured,
				config.Config{AppEnv: "development", LogLevel: "debug"}))

			logger.Info("careless log line", tt.key, "hunter2-the-actual-secret")

			logged := captured.String()
			assert.NotContains(t, logged, "hunter2-the-actual-secret",
				"a %q attribute must never reach the log", tt.key)
			assert.Contains(t, logged, "[REDACTED]")
		})
	}
}

func TestLogHandlerLeavesOrdinaryAttributesAlone(t *testing.T) {
	var captured testWriter

	logger := slog.New(platform.NewLogHandlerTo(&captured,
		config.Config{AppEnv: "development", LogLevel: "debug"}))

	logger.Info("normal line", "user_id", "abc-123", "status", 200)

	logged := captured.String()
	assert.Contains(t, logged, "abc-123")
	assert.Contains(t, logged, "200")
	assert.NotContains(t, logged, "[REDACTED]")
}

func TestLogLevelIsHonoured(t *testing.T) {
	var captured testWriter

	logger := slog.New(platform.NewLogHandlerTo(&captured,
		config.Config{AppEnv: "development", LogLevel: "warn"}))

	logger.Info("should be filtered")
	assert.Empty(t, captured.String())

	logger.Warn("should appear")
	assert.Contains(t, captured.String(), "should appear")
}

func TestUnrecognisedLevelFallsBackToInfo(t *testing.T) {
	var captured testWriter

	// A typo in LOG_LEVEL should not stop the service booting, and should not
	// silently turn logging off either.
	logger := slog.New(platform.NewLogHandlerTo(&captured,
		config.Config{AppEnv: "development", LogLevel: "verbose-ish"}))

	logger.Info("visible")
	assert.Contains(t, captured.String(), "visible")

	logger.Debug("not visible")
	assert.NotContains(t, captured.String(), "not visible")
}

// testWriter collects log output.
type testWriter struct{ buf []byte }

func (w *testWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)

	return len(p), nil
}

func (w *testWriter) String() string { return string(w.buf) }
