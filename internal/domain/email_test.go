package domain_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/domain"
)

func TestNewEmailNormalises(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "already normal", raw: "john@example.com", want: "john@example.com"},
		{name: "uppercase", raw: "JOHN@EXAMPLE.COM", want: "john@example.com"},
		{name: "mixed case", raw: "John.Doe@Example.Com", want: "john.doe@example.com"},
		{name: "surrounding whitespace", raw: "  john@example.com \n", want: "john@example.com"},
		{name: "subdomain", raw: "John@mail.example.co.uk", want: "john@mail.example.co.uk"},
		{name: "plus addressing is preserved", raw: "john+shop@example.com", want: "john+shop@example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := domain.NewEmail(tt.raw)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.String())
		})
	}
}

func TestNewEmailIsIdempotent(t *testing.T) {
	// Normalising an already-normalised address must not change it. If it did,
	// a stored address could stop matching itself on the next login.
	once, err := domain.NewEmail("John.Doe@Example.COM")
	require.NoError(t, err)

	twice, err := domain.NewEmail(once.String())
	require.NoError(t, err)

	assert.Equal(t, once, twice)
}

func TestNewEmailRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "whitespace only", raw: "   "},
		{name: "no at sign", raw: "john.example.com"},
		{name: "no local part", raw: "@example.com"},
		{name: "no domain", raw: "john@"},
		{name: "space inside", raw: "jo hn@example.com"},
		{name: "two at signs", raw: "john@@example.com"},
		// A legal address, but useless for a public signup form.
		{name: "dotless domain", raw: "john@localhost"},
		{name: "trailing dot in domain", raw: "john@example."},
		// ParseAddress accepts these; storing them would mean the address a
		// user signs in with is not the string in the database.
		{name: "display name form", raw: "John Doe <john@example.com>"},
		{name: "angle brackets", raw: "<john@example.com>"},
		{name: "over length limit", raw: strings.Repeat("a", 250) + "@example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := domain.NewEmail(tt.raw)

			require.Error(t, err, "%q should not be accepted", tt.raw)
			assert.ErrorIs(t, err, domain.ErrInvalidEmail)
		})
	}
}

func TestNewEmailMatchesAcrossRegistrationAndLogin(t *testing.T) {
	// The property that actually matters: however a user types their address,
	// it resolves to the same stored value. Normalising on only one of the two
	// paths locks people out of accounts they just created.
	registered, err := domain.NewEmail("  John.Doe@Example.com  ")
	require.NoError(t, err)

	for _, attempt := range []string{
		"john.doe@example.com",
		"JOHN.DOE@EXAMPLE.COM",
		"John.Doe@Example.com",
		" john.doe@EXAMPLE.com ",
	} {
		got, err := domain.NewEmail(attempt)
		require.NoError(t, err)
		assert.Equal(t, registered, got, "login as %q must find the registered account", attempt)
	}
}
