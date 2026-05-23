package router_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/adapter/http/router"
)

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	env := newTestEnv(t)

	// Including error responses and unauthenticated ones — a header that only
	// appears on the happy path is not a control.
	targets := []struct {
		name   string
		method string
		path   string
	}{
		{name: "health", method: http.MethodGet, path: "/healthz"},
		{name: "unauthenticated 401", method: http.MethodGet, path: "/api/v1/users/me"},
		{name: "unknown route 404", method: http.MethodGet, path: "/api/v1/nonsense"},
		{name: "bad login 401", method: http.MethodPost, path: "/api/v1/auth/login"},
	}

	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			rec := env.do(t, target.method, target.path, nil, "")

			assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
			assert.Equal(t, "DENY", rec.Header().Get("X-Frame-Options"))
			assert.Equal(t, "no-referrer", rec.Header().Get("Referrer-Policy"))
			assert.Contains(t, rec.Header().Get("Content-Security-Policy"), "default-src 'none'")
		})
	}
}

func TestHSTSIsOffByDefault(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/healthz", nil, "")

	// Sending HSTS from a development server on http://localhost would make
	// the browser refuse plain HTTP to that host for two years, for every
	// project sharing the port.
	assert.Empty(t, rec.Header().Get("Strict-Transport-Security"))
}

func TestHSTSIsSentWhenEnabled(t *testing.T) {
	env := newTestEnv(t, func(d *router.Dependencies) {
		d.EnableHSTS = true
	})

	rec := env.do(t, http.MethodGet, "/healthz", nil, "")

	hsts := rec.Header().Get("Strict-Transport-Security")
	require.NotEmpty(t, hsts)
	assert.Contains(t, hsts, "max-age=")
	assert.Contains(t, hsts, "includeSubDomains")
}

func TestJSONContentTypeIsAlwaysSet(t *testing.T) {
	env := newTestEnv(t)

	// nosniff only helps if the declared type is right in the first place.
	for _, path := range []string{"/healthz", "/api/v1/users/me", "/api/v1/nonsense"} {
		rec := env.do(t, http.MethodGet, path, nil, "")
		assert.Equal(t, "application/json; charset=utf-8", rec.Header().Get("Content-Type"),
			"path %s", path)
	}
}
