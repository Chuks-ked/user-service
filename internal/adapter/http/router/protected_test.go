package router_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/config"
	"github.com/Chuks-ked/user-service/internal/security"
)

// protectedRoutes is every endpoint that must refuse an anonymous caller.
// Keeping it as a table means a new protected route is one line away from
// being covered, rather than a test somebody forgets to write.
var protectedRoutes = []struct {
	method string
	path   string
	body   any
}{
	{method: http.MethodGet, path: "/api/v1/users/me"},
	{method: http.MethodPut, path: "/api/v1/users/me", body: map[string]any{"first_name": "X"}},
	{method: http.MethodDelete, path: "/api/v1/users/me"},
	{
		method: http.MethodPatch,
		path:   "/api/v1/users/me/password",
		body:   map[string]any{"current_password": "a", "new_password": "b"},
	},
}

func TestProtectedRoutesRejectAnonymousCallers(t *testing.T) {
	env := newTestEnv(t)

	for _, route := range protectedRoutes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			rec := env.do(t, route.method, route.path, route.body, "")

			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			assert.Equal(t, "INVALID_TOKEN", errorCode(t, rec))
			// Without this header a compliant client cannot know what kind of
			// credential was expected.
			assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Bearer")
		})
	}
}

func TestProtectedRoutesRejectBadTokens(t *testing.T) {
	env := newTestEnv(t)
	_, valid := env.registerAndLogin(t, testEmail)

	// A token signed with a different key: right shape, right issuer, wrong
	// secret. This is the case that matters most — if it passed, anybody could
	// mint access to any account.
	foreign, err := security.NewJWTManager(config.JWT{
		Secret:        "a-completely-different-signing-secret-value",
		ExpiryMinutes: 60,
		Issuer:        "user-service-test",
	})
	require.NoError(t, err)

	forged, err := foreign.Issue(uuid.New(), "attacker@example.com")
	require.NoError(t, err)

	// An expired token, issued an hour and a half ago against a one hour life.
	past := time.Now().Add(-90 * time.Minute)

	expiredManager, err := security.NewJWTManager(testConfig(),
		security.WithClock(func() time.Time { return past }))
	require.NoError(t, err)

	expired, err := expiredManager.Issue(uuid.New(), testEmail)
	require.NoError(t, err)

	// Signed with the real key but claiming alg=none is impossible; this one
	// is unsigned outright.
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.RegisteredClaims{
		Subject:   uuid.NewString(),
		Issuer:    "user-service-test",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	tests := []struct {
		name  string
		token string
	}{
		{name: "gibberish", token: "not-a-token"},
		{name: "two segments", token: "header.payload"},
		{name: "signature stripped", token: valid[:len(valid)-10]},
		{name: "signature replaced", token: valid[:len(valid)-4] + "AAAA"},
		{name: "signed with another key", token: forged.Value},
		{name: "expired", token: expired.Value},
		{name: "unsigned", token: unsigned},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := env.do(t, http.MethodGet, "/api/v1/users/me", nil, tt.token)

			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			// Every rejection reads the same, so the endpoint cannot be used
			// to work out which part of a forgery attempt was wrong.
			assert.Equal(t, "INVALID_TOKEN", errorCode(t, rec))
		})
	}
}

func TestAuthorizationHeaderParsing(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	tests := []struct {
		name   string
		header string
		want   int
	}{
		{name: "canonical", header: "Bearer " + token, want: http.StatusOK},
		// RFC 7235 makes the scheme case-insensitive.
		{name: "lowercase scheme", header: "bearer " + token, want: http.StatusOK},
		{name: "mixed case scheme", header: "BeArEr " + token, want: http.StatusOK},
		{name: "no scheme", header: token, want: http.StatusUnauthorized},
		{name: "wrong scheme", header: "Basic " + token, want: http.StatusUnauthorized},
		{name: "scheme only", header: "Bearer ", want: http.StatusUnauthorized},
		{name: "empty", header: "", want: http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptestRequest(t, http.MethodGet, "/api/v1/users/me")
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}

			rec := recordRequest(env, req)
			assert.Equal(t, tt.want, rec.Code, rec.Body.String())
		})
	}
}

func TestMeReturnsTheCallersOwnAccount(t *testing.T) {
	env := newTestEnv(t)

	id, token := env.registerAndLogin(t, testEmail)

	rec := env.do(t, http.MethodGet, "/api/v1/users/me", nil, token)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var got map[string]any
	decode(t, rec, &got)

	assert.Equal(t, id, got["id"])
	assert.Equal(t, testEmail, got["email"])
	// Still no credential material, on an authenticated route too.
	assert.NotContains(t, rec.Body.String(), "password")
	assert.NotContains(t, rec.Body.String(), "$2a$")
}

// TestOneAccountsTokenCannotReachAnother is the horizontal privilege check.
func TestOneAccountsTokenCannotReachAnother(t *testing.T) {
	env := newTestEnv(t)

	_, aliceToken := env.registerAndLogin(t, "alice@example.com")
	bobID, _ := env.registerAndLogin(t, "bob@example.com")

	// Alice's token on /users/me returns Alice, never Bob — there is no
	// parameter she could use to ask for anybody else.
	rec := env.do(t, http.MethodGet, "/api/v1/users/me", nil, aliceToken)
	require.Equal(t, http.StatusOK, rec.Code)

	var mine map[string]any
	decode(t, rec, &mine)
	assert.Equal(t, "alice@example.com", mine["email"])

	// And the public route, even holding a valid token, exposes only a display
	// name for somebody else.
	rec = env.do(t, http.MethodGet, "/api/v1/users/"+bobID, nil, aliceToken)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	body := rec.Body.String()
	assert.Contains(t, body, "John Doe")
	assert.NotContains(t, body, "bob@example.com", "another user's address must not be exposed")
	assert.NotContains(t, body, "phone")
	assert.NotContains(t, body, "is_active")
}

func TestPublicLookupRejectsAMalformedID(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/api/v1/users/not-a-uuid", nil, "")

	// A typo in a URL is the client's mistake and must read as one. Reporting
	// it as a 500 sends whoever is debugging looking for a server fault.
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "VALIDATION_ERROR", errorCode(t, rec))
}

func TestPublicLookupOfAnUnknownIDIsNotFound(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/api/v1/users/"+uuid.NewString(), nil, "")

	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, "USER_NOT_FOUND", errorCode(t, rec))
}

func TestATokenForADeletedAccountStopsWorking(t *testing.T) {
	env := newTestEnv(t)

	_, token := env.registerAndLogin(t, testEmail)

	require.Equal(t, http.StatusNoContent,
		env.do(t, http.MethodDelete, "/api/v1/users/me", nil, token).Code)

	// The token is still cryptographically valid — it has not expired and the
	// signature is fine — but the account behind it is gone, so the lookup
	// fails. This is exactly why the token carries no state beyond an id.
	rec := env.do(t, http.MethodGet, "/api/v1/users/me", nil, token)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "USER_NOT_FOUND", errorCode(t, rec))
}

func TestUnknownRouteAndMethodUseTheJSONEnvelope(t *testing.T) {
	env := newTestEnv(t)

	notFound := env.do(t, http.MethodGet, "/api/v1/nonsense", nil, "")
	assert.Equal(t, http.StatusNotFound, notFound.Code)
	assert.Equal(t, "ROUTE_NOT_FOUND", errorCode(t, notFound))

	notAllowed := env.do(t, http.MethodDelete, "/api/v1/auth/login", nil, "")
	assert.Equal(t, http.StatusMethodNotAllowed, notAllowed.Code)
	assert.Equal(t, "METHOD_NOT_ALLOWED", errorCode(t, notAllowed))
}

func TestHealthProbes(t *testing.T) {
	env := newTestEnv(t)

	assert.Equal(t, http.StatusOK, env.do(t, http.MethodGet, "/healthz", nil, "").Code)
	assert.Equal(t, http.StatusOK, env.do(t, http.MethodGet, "/readyz", nil, "").Code)
}

// httptestRequest and recordRequest exist because the do helper always builds
// a canonical Authorization header, and these tests need to send malformed
// ones.
func httptestRequest(t *testing.T, method, target string) *http.Request {
	t.Helper()

	return httptest.NewRequestWithContext(t.Context(), method, target, nil)
}

func recordRequest(env *testEnv, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)

	return rec
}
