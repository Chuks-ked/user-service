package router_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/adapter/http/router"
)

func TestAuthEndpointsAreRateLimited(t *testing.T) {
	// Two per minute with a burst of two: the third attempt in quick
	// succession must be refused.
	env := newTestEnv(t, func(d *router.Dependencies) {
		d.AuthRateLimitPerMinute = 2
		d.AuthRateLimitBurst = 2
	})

	body := map[string]any{"email": "nobody@example.com", "password": "whatever it is"}

	for i := 1; i <= 2; i++ {
		rec := env.do(t, http.MethodPost, "/api/v1/auth/login", body, "")
		require.Equal(t, http.StatusUnauthorized, rec.Code,
			"attempt %d should reach the handler and simply fail", i)
	}

	rec := env.do(t, http.MethodPost, "/api/v1/auth/login", body, "")

	assert.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
	assert.Equal(t, "RATE_LIMITED", errorCode(t, rec))
	// Retry-After tells a well-behaved client when to come back rather than
	// leaving it to hammer the endpoint blindly.
	assert.NotEmpty(t, rec.Header().Get("Retry-After"))
}

func TestRateLimitCoversRegistrationToo(t *testing.T) {
	env := newTestEnv(t, func(d *router.Dependencies) {
		d.AuthRateLimitPerMinute = 1
		d.AuthRateLimitBurst = 1
	})

	first := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody(testEmail), "")
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())

	// Mass account creation is the other thing an unauthenticated POST invites.
	second := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody("other@example.com"), "")
	assert.Equal(t, http.StatusTooManyRequests, second.Code)
}

func TestRateLimitIsPerClientAddress(t *testing.T) {
	env := newTestEnv(t, func(d *router.Dependencies) {
		d.AuthRateLimitPerMinute = 1
		d.AuthRateLimitBurst = 1
	})

	send := func(remoteAddr string) int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			"/api/v1/auth/login", strings.NewReader(`{"email":"a@b.com","password":"xxxxxxxxxxxx"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remoteAddr

		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)

		return rec.Code
	}

	require.Equal(t, http.StatusUnauthorized, send("10.0.0.1:1234"))
	require.Equal(t, http.StatusTooManyRequests, send("10.0.0.1:5678"),
		"same address, different source port, still the same client")

	// A different client must not be punished for the first one's behaviour.
	assert.Equal(t, http.StatusUnauthorized, send("10.0.0.2:1234"))
}

func TestRateLimitIgnoresAForgedForwardedForHeader(t *testing.T) {
	env := newTestEnv(t, func(d *router.Dependencies) {
		d.AuthRateLimitPerMinute = 1
		d.AuthRateLimitBurst = 1
	})

	send := func(forwardedFor string) int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			"/api/v1/auth/login", strings.NewReader(`{"email":"a@b.com","password":"xxxxxxxxxxxx"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", forwardedFor)
		req.RemoteAddr = "10.0.0.9:1111"

		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)

		return rec.Code
	}

	require.Equal(t, http.StatusUnauthorized, send("1.1.1.1"))

	// Rotating the header must not buy another attempt. Honouring a
	// caller-supplied address would make the limiter trivially bypassable —
	// worse than having none, because it looks like there is one.
	assert.Equal(t, http.StatusTooManyRequests, send("2.2.2.2"))
	assert.Equal(t, http.StatusTooManyRequests, send("3.3.3.3"))
}

func TestProtectedRoutesAreNotRateLimited(t *testing.T) {
	// Exactly enough budget for the register and login that set this up, so
	// the auth bucket is empty by the time the loop below starts.
	env := newTestEnv(t, func(d *router.Dependencies) {
		d.AuthRateLimitPerMinute = 2
		d.AuthRateLimitBurst = 2
	})

	_, token := env.registerAndLogin(t, testEmail)

	// A further auth request would now be refused...
	assert.Equal(t, http.StatusTooManyRequests,
		env.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
			"email": testEmail, "password": testPassword,
		}, "").Code)

	// ...while protected routes are unaffected. The throttle is scoped to
	// /auth; an authenticated user reading their own profile in a loop is not
	// the threat it exists for.
	for i := range 5 {
		rec := env.do(t, http.MethodGet, "/api/v1/users/me", nil, token)
		require.Equal(t, http.StatusOK, rec.Code, "request %d", i)
	}
}

func TestCORS(t *testing.T) {
	const allowed = "https://shop.example.com"

	env := newTestEnv(t, func(d *router.Dependencies) {
		d.CORSAllowedOrigins = []string{allowed}
	})

	send := func(origin string, preflight bool) *httptest.ResponseRecorder {
		method := http.MethodGet
		if preflight {
			method = http.MethodOptions
		}

		req := httptest.NewRequestWithContext(t.Context(), method, "/healthz", nil)
		req.Header.Set("Origin", origin)

		if preflight {
			req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		}

		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)

		return rec
	}

	t.Run("an allowed origin is echoed", func(t *testing.T) {
		rec := send(allowed, false)
		assert.Equal(t, allowed, rec.Header().Get("Access-Control-Allow-Origin"))
	})

	t.Run("an unknown origin is not echoed", func(t *testing.T) {
		// Reflecting whatever Origin arrives would let any site a user visits
		// read this API's responses — and those responses carry access tokens.
		rec := send("https://evil.example.com", false)
		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"))
	})

	t.Run("Vary is always set", func(t *testing.T) {
		rec := send("https://evil.example.com", false)
		assert.Contains(t, rec.Header().Values("Vary"), "Origin")
	})

	t.Run("a preflight is answered without reaching a handler", func(t *testing.T) {
		rec := send(allowed, true)
		assert.Equal(t, http.StatusNoContent, rec.Code)
		assert.Empty(t, rec.Body.String())
	})

	t.Run("no origin is allowed by default", func(t *testing.T) {
		plain := newTestEnv(t)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
		req.Header.Set("Origin", allowed)

		rec := httptest.NewRecorder()
		plain.handler.ServeHTTP(rec, req)

		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Origin"),
			"an unconfigured service must fail closed")
	})
}

func TestOversizedBodyIsRejected(t *testing.T) {
	env := newTestEnv(t)

	// Two megabytes against a one megabyte cap. Without the cap an
	// unauthenticated caller can stream arbitrary data into memory before the
	// decoder ever decides the payload is invalid.
	huge := fmt.Sprintf(`{"email":"a@b.com","password":%q,"first_name":"J","last_name":"D"}`,
		strings.Repeat("x", 2<<20))

	rec := env.do(t, http.MethodPost, "/api/v1/auth/register", huge, "")

	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
}
