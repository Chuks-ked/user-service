package user_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/application/user"
	"github.com/Chuks-ked/user-service/internal/domain"
)

const newPassword = "an entirely different passphrase 7"

func TestChangePassword(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	var written string

	repo := &fakeUserRepo{
		getByIDFn: func(context.Context, uuid.UUID) (domain.User, error) {
			return account, nil
		},
		updateHashFn: func(_ context.Context, _ uuid.UUID, hash string) error {
			written = hash

			return nil
		},
	}

	err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		ChangePassword(context.Background(), account.ID, domain.ChangePasswordInput{
			CurrentPassword: validPassword,
			NewPassword:     newPassword,
		})
	require.NoError(t, err)

	assert.NotEmpty(t, written)
	assert.NotContains(t, written, newPassword)
	assert.NotEqual(t, account.PasswordHash, written, "the stored digest must actually change")
}

func TestChangePasswordRequiresTheCurrentOne(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	repo := &fakeUserRepo{
		getByIDFn: func(context.Context, uuid.UUID) (domain.User, error) {
			return account, nil
		},
		updateHashFn: func(context.Context, uuid.UUID, string) error {
			t.Fatal("the password must not be written when the current one is wrong")

			return nil
		},
	}

	err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		ChangePassword(context.Background(), account.ID, domain.ChangePasswordInput{
			CurrentPassword: "not the current password",
			NewPassword:     newPassword,
		})

	require.Error(t, err)
	// Specific, unlike login. The caller already proved who they are, so this
	// discloses nothing — and saves them wondering whether it was the *new*
	// password that was rejected.
	assert.ErrorIs(t, err, domain.ErrIncorrectPassword)
}

func TestChangePasswordRejectsBadNewPasswords(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	tests := []struct {
		name        string
		newPassword string
		wantErr     error
	}{
		{
			name:        "same as the current one",
			newPassword: validPassword,
			wantErr:     domain.ErrPasswordUnchanged,
		},
		{
			name:        "too short",
			newPassword: "short1A",
			wantErr:     domain.ErrWeakPassword,
		},
		{
			name:        "all one character class",
			newPassword: "abcdefghijklmnop",
			wantErr:     domain.ErrWeakPassword,
		},
		{
			name:        "a common choice",
			newPassword: "welcome12345",
			wantErr:     domain.ErrWeakPassword,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var written bool

			repo := &fakeUserRepo{
				getByIDFn: func(context.Context, uuid.UUID) (domain.User, error) {
					return account, nil
				},
				updateHashFn: func(context.Context, uuid.UUID, string) error {
					written = true

					return nil
				},
			}

			err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
				ChangePassword(context.Background(), account.ID, domain.ChangePasswordInput{
					CurrentPassword: validPassword,
					NewPassword:     tt.newPassword,
				})

			require.Error(t, err)
			assert.ErrorIs(t, err, tt.wantErr)
			assert.False(t, written, "nothing should be written when the new password is refused")
		})
	}
}

func TestChangePasswordChecksTheCurrentPasswordBeforeThePolicy(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	repo := &fakeUserRepo{
		getByIDFn: func(context.Context, uuid.UUID) (domain.User, error) {
			return account, nil
		},
	}

	// Both wrong: bad current password AND a weak new one. The current
	// password must be the complaint. Reporting the policy failure first would
	// tell somebody holding a stolen token which passwords the policy accepts,
	// without them ever proving they know the existing one.
	err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		ChangePassword(context.Background(), account.ID, domain.ChangePasswordInput{
			CurrentPassword: "wrong",
			NewPassword:     "weak",
		})

	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrIncorrectPassword)
	assert.NotErrorIs(t, err, domain.ErrWeakPassword)
}

func TestChangePasswordPropagatesAMissingUser(t *testing.T) {
	repo := &fakeUserRepo{
		getByIDFn: func(context.Context, uuid.UUID) (domain.User, error) {
			return domain.User{}, domain.ErrUserNotFound
		},
	}

	err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		ChangePassword(context.Background(), uuid.New(), domain.ChangePasswordInput{
			CurrentPassword: validPassword,
			NewPassword:     newPassword,
		})

	assert.ErrorIs(t, err, domain.ErrUserNotFound)
}
