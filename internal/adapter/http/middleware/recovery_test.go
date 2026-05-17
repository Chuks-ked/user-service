package middleware_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/adapter/http/middleware"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRecovererTurnsAPanicIntoA500(t *testing.T) {
	handler := middleware.Recoverer(discardLogger())(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic("something went badly wrong")
		}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	// net/http would otherwise drop the connection, leaving the client with a
	// transport error instead of a status.
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "INTERNAL_ERROR")
	assert.Equal(t, "application/json; charset=utf-8", rec.Header().Get("Content-Type"))
}

func TestRecovererDoesNotLeakThePanicValue(t *testing.T) {
	handler := middleware.Recoverer(discardLogger())(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			// A panic message can carry anything that was in scope, which on
			// this service could be a password or a token.
			panic("password=hunter2 token=eyJhbGciOi")
		}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	body := rec.Body.String()
	assert.NotContains(t, body, "hunter2")
	assert.NotContains(t, body, "eyJhbGciOi")
	assert.NotContains(t, body, "goroutine", "no stack trace may reach the client")
}

func TestRecovererLetsANormalResponseThrough(t *testing.T) {
	handler := middleware.Recoverer(discardLogger())(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTeapot)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusTeapot, rec.Code)
	assert.JSONEq(t, `{"ok":true}`, rec.Body.String())
}

func TestRecovererRepanicsOnErrAbortHandler(t *testing.T) {
	handler := middleware.Recoverer(discardLogger())(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		}))

	// ErrAbortHandler is how a handler deliberately gives up on a connection.
	// Swallowing it would break that contract with net/http, so it must come
	// straight back out.
	assert.Panics(t, func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	})
}

func TestRecovererLogsTheStack(t *testing.T) {
	var captured strings.Builder

	logger := slog.New(slog.NewTextHandler(&captured, nil))

	handler := middleware.Recoverer(logger)(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic("boom")
		}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	logged := captured.String()

	// The stack is the entire value of the log line. Without it there is
	// nothing to debug from but the panic value.
	require.NotEmpty(t, logged)
	assert.Contains(t, logged, "boom")
	assert.Contains(t, logged, "stack")
}
