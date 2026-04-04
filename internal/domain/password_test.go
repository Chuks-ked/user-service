package domain_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/domain"
)

func TestValidatePasswordAccepts(t *testing.T) {
	tests := []struct {
		name     string
		password string
	}{
		{name: "long passphrase", password: "correct horse battery staple 4"},
		{name: "mixed case and digits", password: "Tr0ubad0urAndMore"},
		{name: "exactly at the minimum", password: "abcdefghijk1"},
		{name: "symbols", password: "!!!!!!!!!!!!aA"},
		{name: "unicode", password: "駱駝と馬とラクダ2024"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.NoError(t, domain.ValidatePassword(tt.password))
		})
	}
}

func TestValidatePasswordRejects(t *testing.T) {
	tests := []struct {
		name     string
		password string
		reason   string
	}{
		{
			name:     "too short",
			password: "Sh0rt!",
			reason:   "at least 12",
		},
		{
			name: "one byte under the minimum",
			// Boundary check: 11 characters must fail where 12 passes.
			password: "abcdefghij1",
			reason:   "at least 12",
		},
		{
			name: "longer than bcrypt will read",
			// bcrypt truncates at 72 bytes, so everything past it is theatre.
			password: strings.Repeat("a", 70) + "B1234",
			reason:   "at most 72",
		},
		{
			name:     "leading whitespace",
			password: " Tr0ubad0urAndMore",
			reason:   "whitespace",
		},
		{
			name:     "trailing whitespace",
			password: "Tr0ubad0urAndMore ",
			reason:   "whitespace",
		},
		{
			name:     "single repeated character",
			password: "aaaaaaaaaaaaaaaa",
			reason:   "repeated",
		},
		{
			name:     "all digits",
			password: "483920174856",
			reason:   "more than one kind",
		},
		{
			name:     "all lowercase",
			password: "abcdefghijkl",
			reason:   "more than one kind",
		},
		{
			name:     "common choice",
			password: "password123",
			reason:   "at least 12",
		},
		{
			name:     "common choice at full length",
			password: "welcome12345",
			reason:   "too common",
		},
		{
			name:     "common choice in a different case",
			password: "ChangeMe1234",
			reason:   "too common",
		},
		{
			name:     "empty",
			password: "",
			reason:   "at least 12",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := domain.ValidatePassword(tt.password)

			require.Error(t, err, "%q should be rejected", tt.password)
			assert.ErrorIs(t, err, domain.ErrWeakPassword)
			// The message has to say what is wrong. "Invalid password" alone
			// leaves the user guessing at a rule they cannot see.
			assert.Contains(t, strings.ToLower(err.Error()), strings.ToLower(tt.reason))
		})
	}
}

func TestPasswordLengthIsMeasuredInBytes(t *testing.T) {
	// Every rune here is three bytes, so this is 30 bytes from 10 characters.
	// A rune-based minimum would reject it; a rune-based maximum would let a
	// 72-rune password through and let bcrypt silently truncate it.
	short := strings.Repeat("あ", 10) + "A1"

	require.NoError(t, domain.ValidatePassword(short))

	tooLong := strings.Repeat("あ", 30) + "A1"
	assert.Error(t, domain.ValidatePassword(tooLong),
		"90 bytes must be rejected even though it is only 32 characters")
}

func TestPasswordRequirementsAreStated(t *testing.T) {
	// The rules have to be publishable. Making users discover a policy by
	// trial and error is how they end up appending "1" until something sticks.
	requirements := domain.PasswordRequirements()

	assert.Contains(t, requirements, "12")
	assert.NotEmpty(t, requirements)
}
