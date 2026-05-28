package middleware_test

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/adapter/http/middleware"
)

func newCapturingLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer

	return slog.New(middleware.NewContextLogHandler(
		slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))), &buf
}

func TestContextLogHandlerAddsTheRequestID(t *testing.T) {
	logger, buf := newCapturingLogger()

	ctx := middleware.WithRequestID(t.Context(), "trace-abc-123")
	logger.InfoContext(ctx, "something happened")

	assert.Contains(t, buf.String(), "request_id=trace-abc-123")
}

func TestContextLogHandlerOmitsTheIDWhenThereIsNone(t *testing.T) {
	logger, buf := newCapturingLogger()

	// Background work that no request started must not gain an empty
	// request_id field — a blank value is worse than no field, because it
	// looks like a correlation that was lost.
	logger.InfoContext(t.Context(), "background work")

	assert.NotContains(t, buf.String(), "request_id")
}

// TestContextLogHandlerSurvivesWith is the case the wrapper exists to get
// right, and the one that is easy to miss.
func TestContextLogHandlerSurvivesWith(t *testing.T) {
	logger, buf := newCapturingLogger()

	// A derived logger must keep the enrichment. Without rewrapping in
	// WithAttrs, logger.With(...) returns the inner handler and every call
	// site that scopes a logger silently stops being correlated.
	derived := logger.With("component", "user-service")

	ctx := middleware.WithRequestID(t.Context(), "trace-derived")
	derived.InfoContext(ctx, "still correlated")

	logged := buf.String()
	assert.Contains(t, logged, "component=user-service")
	assert.Contains(t, logged, "request_id=trace-derived")
}

func TestContextLogHandlerSurvivesWithGroup(t *testing.T) {
	logger, buf := newCapturingLogger()

	grouped := logger.WithGroup("request")

	ctx := middleware.WithRequestID(t.Context(), "trace-grouped")
	grouped.InfoContext(ctx, "still correlated")

	assert.Contains(t, buf.String(), "trace-grouped")
}

func TestContextLogHandlerRespectsTheLevel(t *testing.T) {
	var buf bytes.Buffer

	logger := slog.New(middleware.NewContextLogHandler(
		slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))

	// Wrapping must not accidentally bypass the inner handler's level filter.
	logger.InfoContext(middleware.WithRequestID(t.Context(), "x"), "should not appear")
	require.Empty(t, buf.String())

	logger.WarnContext(middleware.WithRequestID(t.Context(), "x"), "should appear")
	assert.Contains(t, buf.String(), "should appear")
}
