package user_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Chuks-ked/user-service/internal/application/user"
	"github.com/Chuks-ked/user-service/internal/domain"
)

const validPassword = "correct horse battery staple 4"

func validRegistration() domain.RegisterInput {
	return domain.RegisterInput{
		Email:     "John.Doe@Example.com",
		Password:  validPassword,
		FirstName: "John",
		LastName:  "Doe",
	}
}

func TestRegisterNormalisesAndHashes(t *testing.T) {
	var stored domain.NewUser

	repo := &fakeUserRepo{
		createFn: func(_ context.Context, in domain.NewUser) (domain.User, error) {
			stored = in

			return domain.User{Email: in.Email}, nil
		},
	}

	svc := user.NewService(repo, &fakeHasher{}, &fakeIssuer{})

	in := validRegistration()
	in.FirstName = "  John "
	in.LastName = " Doe  "
	in.Phone = ptr("   ")

	_, err := svc.Register(context.Background(), in)
	require.NoError(t, err)

	// The address is normalised before it is stored, or the user could never
	// sign in with the same address in a different case.
	assert.Equal(t, domain.Email("john.doe@example.com"), stored.Email)
	assert.Equal(t, "John", stored.FirstName)
	assert.Equal(t, "Doe", stored.LastName)
	// Whitespace-only phone is the same as no phone.
	assert.Nil(t, stored.Phone)
}

func TestRegisterNeverStoresThePlaintextPassword(t *testing.T) {
	var stored domain.NewUser

	repo := &fakeUserRepo{
		createFn: func(_ context.Context, in domain.NewUser) (domain.User, error) {
			stored = in

			return domain.User{}, nil
		},
	}

	_, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		Register(context.Background(), validRegistration())
	require.NoError(t, err)

	// The single most important property of this whole service.
	assert.NotEqual(t, validPassword, stored.PasswordHash)
	assert.NotContains(t, stored.PasswordHash, validPassword)
	assert.NotEmpty(t, stored.PasswordHash)
}

func TestRegisterRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*domain.RegisterInput)
		wantErr error
	}{
		{
			name:    "malformed email",
			mutate:  func(in *domain.RegisterInput) { in.Email = "not-an-email" },
			wantErr: domain.ErrInvalidEmail,
		},
		{
			name:    "empty email",
			mutate:  func(in *domain.RegisterInput) { in.Email = "" },
			wantErr: domain.ErrInvalidEmail,
		},
		{
			name:    "blank first name",
			mutate:  func(in *domain.RegisterInput) { in.FirstName = "   " },
			wantErr: domain.ErrValidation,
		},
		{
			name:    "blank last name",
			mutate:  func(in *domain.RegisterInput) { in.LastName = "" },
			wantErr: domain.ErrValidation,
		},
		{
			name:    "password too short",
			mutate:  func(in *domain.RegisterInput) { in.Password = "short1A" },
			wantErr: domain.ErrWeakPassword,
		},
		{
			name:    "password is a common choice",
			mutate:  func(in *domain.RegisterInput) { in.Password = "welcome12345" },
			wantErr: domain.ErrWeakPassword,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := validRegistration()
			tt.mutate(&in)

			repo := &fakeUserRepo{}

			_, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
				Register(context.Background(), in)

			require.Error(t, err)
			assert.ErrorIs(t, err, tt.wantErr)
			// The stronger property: invalid input never reaches storage.
			assert.Zero(t, repo.calls, "storage must not be touched for invalid input")
		})
	}
}

func TestRegisterPropagatesADuplicateEmail(t *testing.T) {
	repo := &fakeUserRepo{
		createFn: func(context.Context, domain.NewUser) (domain.User, error) {
			return domain.User{}, domain.ErrEmailAlreadyExists
		},
	}

	_, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		Register(context.Background(), validRegistration())

	assert.ErrorIs(t, err, domain.ErrEmailAlreadyExists)
}

func TestRegisterDoesNotIssueAToken(t *testing.T) {
	issuer := &fakeIssuer{}

	_, err := user.NewService(&fakeUserRepo{}, &fakeHasher{}, issuer).
		Register(context.Background(), validRegistration())
	require.NoError(t, err)

	// Registration proves an account exists; it does not prove this browser
	// belongs to that person. Keeping them separate is what leaves room for
	// email verification to sit between the two later.
	assert.Zero(t, issuer.issueCalls, "registration must not sign the user in")
}
