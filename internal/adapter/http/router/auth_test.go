package router_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegister(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodPost, "/api/v1/auth/register", map[string]any{
		"email":      "John.Doe@Example.com",
		"password":   testPassword,
		"first_name": "John",
		"last_name":  "Doe",
		"phone":      "+2348000000000",
	}, "")

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var created map[string]any
	decode(t, rec, &created)

	// Stored normalised, or the user could never sign in with a different case.
	assert.Equal(t, "john.doe@example.com", created["email"])
	assert.Equal(t, "John Doe", created["full_name"])
	assert.NotEmpty(t, created["id"])
	assert.Equal(t, "/api/v1/users/"+created["id"].(string), rec.Header().Get("Location"))
}

// TestRegisterResponseNeverContainsCredentials is the single most important
// assertion in this file.
func TestRegisterResponseNeverContainsCredentials(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody(testEmail), "")
	require.Equal(t, http.StatusCreated, rec.Code)

	body := rec.Body.String()

	assert.NotContains(t, body, testPassword, "the password must never come back")
	assert.NotContains(t, body, "password_hash")
	assert.NotContains(t, body, "passwordHash")
	// bcrypt digests all start with $2. Catches the hash arriving under any
	// field name somebody might invent later.
	assert.NotContains(t, body, "$2a$")
	assert.NotContains(t, body, "$2b$")
}

func TestRegisterDoesNotReturnAToken(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody(testEmail), "")
	require.Equal(t, http.StatusCreated, rec.Code)

	assert.NotContains(t, rec.Body.String(), "access_token")
}

func TestRegisterRejectsBadRequests(t *testing.T) {
	tests := []struct {
		name     string
		body     any
		wantCode int
		wantErr  string
	}{
		{
			name:     "missing email",
			body:     map[string]any{"password": testPassword, "first_name": "J", "last_name": "D"},
			wantCode: http.StatusBadRequest,
			wantErr:  "VALIDATION_ERROR",
		},
		{
			name:     "malformed email",
			body:     map[string]any{"email": "nope", "password": testPassword, "first_name": "J", "last_name": "D"},
			wantCode: http.StatusBadRequest,
			wantErr:  "VALIDATION_ERROR",
		},
		{
			name:     "weak password",
			body:     map[string]any{"email": testEmail, "password": "short", "first_name": "J", "last_name": "D"},
			wantCode: http.StatusBadRequest,
			wantErr:  "WEAK_PASSWORD",
		},
		{
			name:     "common password",
			body:     map[string]any{"email": testEmail, "password": "welcome12345", "first_name": "J", "last_name": "D"},
			wantCode: http.StatusBadRequest,
			wantErr:  "WEAK_PASSWORD",
		},
		{
			// A client trying to grant itself something must be told the field
			// does not exist, not have it silently dropped.
			name:     "unknown field",
			body:     `{"email":"a@b.com","password":"correct horse battery staple 4","first_name":"J","last_name":"D","is_admin":true}`,
			wantCode: http.StatusBadRequest,
			wantErr:  "VALIDATION_ERROR",
		},
		{
			name:     "malformed json",
			body:     `{"email":`,
			wantCode: http.StatusBadRequest,
			wantErr:  "VALIDATION_ERROR",
		},
		{
			name:     "empty body",
			body:     ``,
			wantCode: http.StatusBadRequest,
			wantErr:  "VALIDATION_ERROR",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newTestEnv(t)

			rec := env.do(t, http.MethodPost, "/api/v1/auth/register", tt.body, "")

			assert.Equal(t, tt.wantCode, rec.Code, rec.Body.String())
			assert.Equal(t, tt.wantErr, errorCode(t, rec))
		})
	}
}

func TestRegisterRejectsADuplicateAddress(t *testing.T) {
	env := newTestEnv(t)

	first := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody(testEmail), "")
	require.Equal(t, http.StatusCreated, first.Code)

	// Different case, same address.
	second := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody("JOHN@EXAMPLE.COM"), "")

	assert.Equal(t, http.StatusConflict, second.Code, second.Body.String())
	assert.Equal(t, "EMAIL_ALREADY_EXISTS", errorCode(t, second))
}

func TestLogin(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody(testEmail), "")
	require.Equal(t, http.StatusCreated, rec.Code)

	rec = env.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": testEmail, "password": testPassword,
	}, "")

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var session struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		User        struct {
			Email string `json:"email"`
		} `json:"user"`
	}

	decode(t, rec, &session)

	assert.NotEmpty(t, session.AccessToken)
	assert.Equal(t, "Bearer", session.TokenType)
	assert.Equal(t, 3600, session.ExpiresIn)
	assert.Equal(t, testEmail, session.User.Email)

	// Credentials must not be cached by anything between the client and here.
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	// The token must actually verify against the real manager.
	claims, err := env.tokens.Verify(session.AccessToken)
	require.NoError(t, err)
	assert.Equal(t, testEmail, claims.Email)
}

func TestLoginAcceptsAnyCasing(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody("John.Doe@Example.com"), "")
	require.Equal(t, http.StatusCreated, rec.Code)

	for _, attempt := range []string{
		"john.doe@example.com",
		"John.Doe@Example.com",
		"JOHN.DOE@EXAMPLE.COM",
		"  john.doe@example.com  ",
	} {
		rec := env.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
			"email": attempt, "password": testPassword,
		}, "")

		assert.Equal(t, http.StatusOK, rec.Code, "login as %q should succeed: %s", attempt, rec.Body.String())
	}
}

// TestLoginFailuresAreIndistinguishableOverHTTP checks the property end to
// end: status, code and message must be byte-identical whichever way a login
// fails, or the endpoint tells an attacker which addresses hold accounts.
func TestLoginFailuresAreIndistinguishableOverHTTP(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody(testEmail), "")
	require.Equal(t, http.StatusCreated, rec.Code)

	attempts := []struct {
		name  string
		email string
		pass  string
	}{
		{name: "address has no account", email: "nobody@example.com", pass: testPassword},
		{name: "wrong password", email: testEmail, pass: "definitely not it"},
		{name: "malformed address", email: "not-an-email", pass: testPassword},
		{name: "empty password", email: testEmail, pass: " "},
	}

	var (
		firstStatus int
		firstBody   string
	)

	for i, attempt := range attempts {
		t.Run(attempt.name, func(t *testing.T) {
			rec := env.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
				"email": attempt.email, "password": attempt.pass,
			}, "")

			assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			assert.Equal(t, "INVALID_CREDENTIALS", errorCode(t, rec))

			if i == 0 {
				firstStatus, firstBody = rec.Code, rec.Body.String()

				return
			}

			// Byte-for-byte identical to the first failure.
			assert.Equal(t, firstStatus, rec.Code)
			assert.Equal(t, firstBody, rec.Body.String(),
				"every login failure must be indistinguishable")
		})
	}
}

func TestLoginOnADeactivatedAccount(t *testing.T) {
	env := newTestEnv(t)

	_, token := env.registerAndLogin(t, testEmail)

	require.Equal(t, http.StatusNoContent,
		env.do(t, http.MethodDelete, "/api/v1/users/me", nil, token).Code)

	// A deleted account looks exactly like one that never existed.
	rec := env.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": testEmail, "password": testPassword,
	}, "")

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, "INVALID_CREDENTIALS", errorCode(t, rec))
}

func TestDeletingAnAccountReleasesItsAddress(t *testing.T) {
	env := newTestEnv(t)

	_, token := env.registerAndLogin(t, testEmail)

	require.Equal(t, http.StatusNoContent,
		env.do(t, http.MethodDelete, "/api/v1/users/me", nil, token).Code)

	// The partial unique index only covers live rows, so the same person can
	// come back later with the same address and a fresh id.
	rec := env.do(t, http.MethodPost, "/api/v1/auth/register", registrationBody(testEmail), "")
	assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}
