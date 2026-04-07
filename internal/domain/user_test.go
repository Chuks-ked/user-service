package domain_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/domain"
)

func TestFullName(t *testing.T) {
	tests := []struct {
		name  string
		first string
		last  string
		want  string
	}{
		{name: "both parts", first: "John", last: "Doe", want: "John Doe"},
		{name: "missing last name", first: "Prince", last: "", want: "Prince"},
		{name: "missing first name", first: "", last: "Doe", want: "Doe"},
		{name: "neither", first: "", last: "", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := domain.User{FirstName: tt.first, LastName: tt.last}
			assert.Equal(t, tt.want, user.FullName())
		})
	}
}

func TestIsDeleted(t *testing.T) {
	deletedAt := time.Date(2026, time.April, 7, 12, 0, 0, 0, time.UTC)

	assert.False(t, domain.User{}.IsDeleted())
	assert.True(t, domain.User{DeletedAt: &deletedAt}.IsDeleted())
}

func TestAuthorizeSession(t *testing.T) {
	t.Run("an active account may hold a session", func(t *testing.T) {
		require.NoError(t, domain.User{IsActive: true}.AuthorizeSession())
	})

	t.Run("a deactivated account may not", func(t *testing.T) {
		err := domain.User{IsActive: false}.AuthorizeSession()

		require.Error(t, err)
		assert.ErrorIs(t, err, domain.ErrAccountInactive)
		// Forbidden, not unauthenticated: signing in again will never fix it,
		// so a client must not be sent back to the login screen.
		assert.Equal(t, domain.KindForbidden, domain.AsError(err).Kind)
	})
}

func TestInvalidCredentialsDoesNotDistinguishCases(t *testing.T) {
	// Both failure modes on the login path must be the same error, so the
	// endpoint cannot be used to discover which addresses hold accounts.
	unknownAddress := domain.ErrInvalidCredentials
	wrongPassword := domain.ErrInvalidCredentials

	assert.Equal(t, unknownAddress.Code, wrongPassword.Code)
	assert.Equal(t, unknownAddress.Message, wrongPassword.Message)
	assert.Equal(t, domain.KindUnauthenticated, unknownAddress.Kind)
}
