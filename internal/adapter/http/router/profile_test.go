package router_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdateProfile(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	rec := env.do(t, http.MethodPut, "/api/v1/users/me", map[string]any{
		"first_name": "  Johnny ",
		"phone":      "+2348000000000",
	}, token)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var updated map[string]any
	decode(t, rec, &updated)

	assert.Equal(t, "Johnny", updated["first_name"])
	// A field the caller never sent is left alone rather than blanked.
	assert.Equal(t, "Doe", updated["last_name"])
	assert.Equal(t, "Johnny Doe", updated["full_name"])
	assert.Equal(t, "+2348000000000", updated["phone"])
}

func TestUpdateProfileCannotChangeTheSignInAddress(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	// There is no email field on the update DTO, so this is an unknown field
	// and must be refused rather than silently ignored. Quietly dropping it
	// would leave the caller believing their address had changed.
	rec := env.do(t, http.MethodPut, "/api/v1/users/me",
		`{"email":"attacker@example.com"}`, token)

	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	// And the address really is untouched.
	me := env.do(t, http.MethodGet, "/api/v1/users/me", nil, token)
	require.Equal(t, http.StatusOK, me.Code)

	var got map[string]any
	decode(t, me, &got)
	assert.Equal(t, testEmail, got["email"])
}

func TestUpdateProfileRejectsBlankNames(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	rec := env.do(t, http.MethodPut, "/api/v1/users/me", map[string]any{
		"first_name": "   ",
	}, token)

	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "VALIDATION_ERROR", errorCode(t, rec))
}

// TestChangePasswordEndToEnd is the flow that proves the whole credential path
// works: the old password stops opening the account and the new one starts.
func TestChangePasswordEndToEnd(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	const replacement = "an entirely different passphrase 7"

	rec := env.do(t, http.MethodPatch, "/api/v1/users/me/password", map[string]any{
		"current_password": testPassword,
		"new_password":     replacement,
	}, token)

	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	assert.Empty(t, rec.Body.String(), "a password change has nothing useful to return")

	t.Run("the old password no longer works", func(t *testing.T) {
		rec := env.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
			"email": testEmail, "password": testPassword,
		}, "")

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "INVALID_CREDENTIALS", errorCode(t, rec))
	})

	t.Run("the new password does", func(t *testing.T) {
		rec := env.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
			"email": testEmail, "password": replacement,
		}, "")

		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})
}

func TestChangePasswordRequiresTheCurrentOne(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	rec := env.do(t, http.MethodPatch, "/api/v1/users/me/password", map[string]any{
		"current_password": "not the current password",
		"new_password":     "an entirely different passphrase 7",
	}, token)

	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	// Specific here, unlike login: the caller has already proved who they are,
	// so naming the wrong field discloses nothing and saves a lot of guessing.
	assert.Equal(t, "INCORRECT_PASSWORD", errorCode(t, rec))

	// The original password still works, so nothing was written.
	login := env.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": testEmail, "password": testPassword,
	}, "")
	assert.Equal(t, http.StatusOK, login.Code)
}

func TestChangePasswordEnforcesThePolicy(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	tests := []struct {
		name        string
		newPassword string
		wantErr     string
	}{
		{name: "too short", newPassword: "short1A", wantErr: "WEAK_PASSWORD"},
		{name: "a common choice", newPassword: "welcome12345", wantErr: "WEAK_PASSWORD"},
		{name: "one character class", newPassword: "abcdefghijklm", wantErr: "WEAK_PASSWORD"},
		{name: "unchanged", newPassword: testPassword, wantErr: "PASSWORD_UNCHANGED"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := env.do(t, http.MethodPatch, "/api/v1/users/me/password", map[string]any{
				"current_password": testPassword,
				"new_password":     tt.newPassword,
			}, token)

			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, tt.wantErr, errorCode(t, rec))
		})
	}
}

// TestExistingTokensSurviveAPasswordChange pins a known limitation rather than
// a desired behaviour.
//
// Changing a password does not invalidate tokens already issued, because
// nothing about the token depends on the password. That is worth a failing
// test the day it is fixed, and worth documenting until then — it is the
// difference between "an attacker is locked out immediately" and "an attacker
// is locked out within an hour".
func TestExistingTokensSurviveAPasswordChange(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	rec := env.do(t, http.MethodPatch, "/api/v1/users/me/password", map[string]any{
		"current_password": testPassword,
		"new_password":     "an entirely different passphrase 7",
	}, token)
	require.Equal(t, http.StatusNoContent, rec.Code)

	me := env.do(t, http.MethodGet, "/api/v1/users/me", nil, token)

	assert.Equal(t, http.StatusOK, me.Code,
		"documented limitation: tokens outlive a password change until they expire")
}

func TestDeleteMeIsIdempotentlyNotFound(t *testing.T) {
	env := newTestEnv(t)
	_, token := env.registerAndLogin(t, testEmail)

	require.Equal(t, http.StatusNoContent,
		env.do(t, http.MethodDelete, "/api/v1/users/me", nil, token).Code)

	// The row is still there, just invisible — that is what soft delete means.
	assert.Len(t, env.repo.items, 1)

	// A second delete finds nothing live to delete.
	assert.Equal(t, http.StatusNotFound,
		env.do(t, http.MethodDelete, "/api/v1/users/me", nil, token).Code)
}
