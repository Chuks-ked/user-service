package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/adapter/http/middleware"
)

// echoRequestID reports the correlation ID the middleware put on the context.
func echoRequestID(t *testing.T, inbound string) (fromContext, fromHeader string) {
	t.Helper()

	var seen string

	handler := middleware.RequestID(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = middleware.RequestIDFrom(r.Context())
	}))

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	if inbound != "" {
		req.Header.Set(middleware.HeaderRequestID, inbound)
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	return seen, rec.Header().Get(middleware.HeaderRequestID)
}

func TestRequestIDGeneratesOneWhenAbsent(t *testing.T) {
	fromContext, fromHeader := echoRequestID(t, "")

	assert.NotEmpty(t, fromContext)
	assert.Equal(t, fromContext, fromHeader, "the id on the context and in the header must match")
}

func TestRequestIDReusesACleanInboundValue(t *testing.T) {
	// Reusing it is what lets a trace be followed across a service hop.
	fromContext, fromHeader := echoRequestID(t, "trace-abc-123")

	assert.Equal(t, "trace-abc-123", fromContext)
	assert.Equal(t, "trace-abc-123", fromHeader)
}

func TestRequestIDRejectsHostileInboundValues(t *testing.T) {
	tests := []struct {
		name    string
		inbound string
		why     string
	}{
		{
			name:    "header injection",
			inbound: "abc\r\nX-Injected: yes",
			why:     "a newline would let a caller add headers to our response",
		},
		{
			name:    "log forging",
			inbound: "abc\nlevel=ERROR msg=\"fake entry\"",
			why:     "a newline would let a caller write their own log lines",
		},
		{
			name:    "spaces",
			inbound: "not a valid id",
			why:     "whitespace breaks logfmt parsing",
		},
		{
			name:    "too long",
			inbound: strings.Repeat("a", 65),
			why:     "an unbounded id is unbounded log volume",
		},
		{
			name:    "control characters",
			inbound: "abc\x00def",
			why:     "a NUL can truncate a value in downstream tooling",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fromContext, fromHeader := echoRequestID(t, tt.inbound)

			assert.NotEqual(t, tt.inbound, fromContext, tt.why)
			assert.NotEmpty(t, fromContext, "a replacement must still be generated")
			assert.NotContains(t, fromHeader, "\n")
			assert.NotContains(t, fromHeader, "\r")
			assert.NotContains(t, fromHeader, "Injected")
		})
	}
}

func TestRequestIDFromAnEmptyContextIsBlank(t *testing.T) {
	// Background work that no request started has no correlation id, and
	// asking for one must not panic.
	assert.Empty(t, middleware.RequestIDFrom(t.Context()))
}

func TestRequestIDsAreDistinctPerRequest(t *testing.T) {
	first, _ := echoRequestID(t, "")
	second, _ := echoRequestID(t, "")

	require.NotEmpty(t, first)
	assert.NotEqual(t, first, second)
}
