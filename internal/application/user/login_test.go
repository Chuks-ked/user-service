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

func TestLoginIssuesAToken(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	repo := &fakeUserRepo{
		getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
			return account, nil
		},
	}

	issuer := &fakeIssuer{}

	got, token, err := user.NewService(repo, &fakeHasher{}, issuer).
		Login(context.Background(), domain.LoginInput{
			Email:    "john@example.com",
			Password: validPassword,
		})
	require.NoError(t, err)

	assert.Equal(t, account.ID, got.ID)
	assert.NotEmpty(t, token.Value)
	assert.Equal(t, "Bearer", token.TokenType)
	assert.Equal(t, account.ID, issuer.issuedFor)
	assert.Equal(t, "john@example.com", issuer.issuedEmail)
}

func TestLoginAcceptsTheAddressInAnyCase(t *testing.T) {
	account := storedUser("john.doe@example.com", validPassword)

	var lookedUp domain.Email

	repo := &fakeUserRepo{
		getByEmailFn: func(_ context.Context, email domain.Email) (domain.User, error) {
			lookedUp = email

			return account, nil
		},
	}

	svc := user.NewService(repo, &fakeHasher{}, &fakeIssuer{})

	for _, attempt := range []string{
		"john.doe@example.com",
		"John.Doe@Example.com",
		"JOHN.DOE@EXAMPLE.COM",
		"  john.doe@example.com  ",
	} {
		_, _, err := svc.Login(context.Background(), domain.LoginInput{
			Email:    attempt,
			Password: validPassword,
		})

		require.NoError(t, err, "login as %q should succeed", attempt)
		assert.Equal(t, domain.Email("john.doe@example.com"), lookedUp)
	}
}

// TestLoginFailuresAreIndistinguishable is the important one in this file.
//
// Every way a login can fail before the password is verified must produce the
// same error and burn the same work. If any of them returns early, or returns
// a different code, the endpoint becomes a way to discover which addresses
// hold accounts — which is the first step of a credential stuffing run.
func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	tests := []struct {
		name  string
		email string
		repo  func() *fakeUserRepo
	}{
		{
			name:  "address has no account",
			email: "nobody@example.com",
			repo: func() *fakeUserRepo {
				return &fakeUserRepo{
					getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
						return domain.User{}, domain.ErrUserNotFound
					},
				}
			},
		},
		{
			name:  "address is not even valid",
			email: "not-an-email-at-all",
			repo:  func() *fakeUserRepo { return &fakeUserRepo{} },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hasher := &fakeHasher{}

			_, _, err := user.NewService(tt.repo(), hasher, &fakeIssuer{}).
				Login(context.Background(), domain.LoginInput{
					Email:    tt.email,
					Password: validPassword,
				})

			require.Error(t, err)
			assert.ErrorIs(t, err, domain.ErrInvalidCredentials)

			// And the timing half of it: the work must still be spent even
			// though there is no stored hash to compare against.
			assert.Equal(t, 1, hasher.dummyCallCount(),
				"a login that finds no account must still burn a verification")
		})
	}
}

func TestLoginWithAWrongPasswordReportsTheSameError(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	repo := &fakeUserRepo{
		getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
			return account, nil
		},
	}

	hasher := &fakeHasher{}

	_, _, err := user.NewService(repo, hasher, &fakeIssuer{}).
		Login(context.Background(), domain.LoginInput{
			Email:    "john@example.com",
			Password: "the wrong password entirely",
		})

	require.Error(t, err)
	// Identical to the unknown-address case above.
	assert.ErrorIs(t, err, domain.ErrInvalidCredentials)

	// A real verification happened, so no dummy was needed.
	assert.Equal(t, 1, hasher.verifyCalls)
	assert.Zero(t, hasher.dummyCallCount())
}

func TestLoginRefusesADeactivatedAccountOnlyAfterThePassword(t *testing.T) {
	account := storedUser("john@example.com", validPassword)
	account.IsActive = false

	repo := &fakeUserRepo{
		getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
			return account, nil
		},
	}

	hasher := &fakeHasher{}
	svc := user.NewService(repo, hasher, &fakeIssuer{})

	t.Run("with the right password, the real reason is given", func(t *testing.T) {
		_, _, err := svc.Login(context.Background(), domain.LoginInput{
			Email:    "john@example.com",
			Password: validPassword,
		})

		require.Error(t, err)
		assert.ErrorIs(t, err, domain.ErrAccountInactive)
	})

	t.Run("with the wrong password, it looks like any other bad login", func(t *testing.T) {
		_, _, err := svc.Login(context.Background(), domain.LoginInput{
			Email:    "john@example.com",
			Password: "wrong",
		})

		require.Error(t, err)
		// Crucially not ErrAccountInactive: somebody who cannot prove they own
		// the account must not learn that it exists and is suspended.
		assert.ErrorIs(t, err, domain.ErrInvalidCredentials)
	})
}

func TestLoginDoesNotIssueATokenOnFailure(t *testing.T) {
	repo := &fakeUserRepo{
		getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
			return domain.User{}, domain.ErrUserNotFound
		},
	}

	issuer := &fakeIssuer{}

	_, _, err := user.NewService(repo, &fakeHasher{}, issuer).
		Login(context.Background(), domain.LoginInput{
			Email:    "nobody@example.com",
			Password: validPassword,
		})

	require.Error(t, err)
	assert.Zero(t, issuer.issueCalls)
}

func TestLoginPropagatesRepositoryFailures(t *testing.T) {
	repo := &fakeUserRepo{
		getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
			return domain.User{}, domain.ErrInternal
		},
	}

	_, _, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		Login(context.Background(), domain.LoginInput{
			Email:    "john@example.com",
			Password: validPassword,
		})

	require.Error(t, err)
	// A database outage must not be reported as bad credentials, or every user
	// starts resetting a password that was never wrong.
	assert.NotErrorIs(t, err, domain.ErrInvalidCredentials)
	assert.ErrorIs(t, err, domain.ErrInternal)
}

func TestLoginUpgradesAStaleHash(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	var written string

	repo := &fakeUserRepo{
		getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
			return account, nil
		},
		updateHashFn: func(_ context.Context, _ uuid.UUID, hash string) error {
			written = hash

			return nil
		},
	}

	// stale stands in for a raised work factor: the digest verifies, but it
	// was produced at a cost the service no longer uses.
	hasher := &fakeHasher{stale: true}

	_, token, err := user.NewService(repo, hasher, &fakeIssuer{}).
		Login(context.Background(), domain.LoginInput{
			Email: "john@example.com", Password: validPassword,
		})

	require.NoError(t, err)
	assert.NotEmpty(t, token.Value, "the login still succeeds")
	assert.NotEmpty(t, written, "and the digest is rewritten at the current cost")
}

func TestLoginDoesNotRehashWhenTheCostIsCurrent(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	repo := &fakeUserRepo{
		getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
			return account, nil
		},
		updateHashFn: func(context.Context, uuid.UUID, string) error {
			t.Fatal("a current digest must not be rewritten on every login")

			return nil
		},
	}

	_, _, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		Login(context.Background(), domain.LoginInput{
			Email: "john@example.com", Password: validPassword,
		})

	require.NoError(t, err)
}

func TestLoginSucceedsEvenIfTheRehashFails(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	repo := &fakeUserRepo{
		getByEmailFn: func(context.Context, domain.Email) (domain.User, error) {
			return account, nil
		},
		updateHashFn: func(context.Context, uuid.UUID, string) error {
			return domain.ErrInternal
		},
	}

	_, token, err := user.NewService(repo, &fakeHasher{stale: true}, &fakeIssuer{}).
		Login(context.Background(), domain.LoginInput{
			Email: "john@example.com", Password: validPassword,
		})

	// The user typed the right password and is entitled to their session.
	// Refusing to sign them in because a background upgrade failed would turn
	// a cost change into an outage.
	require.NoError(t, err)
	assert.NotEmpty(t, token.Value)
}
