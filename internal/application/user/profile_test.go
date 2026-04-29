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

func TestProfileReturnsTheAccount(t *testing.T) {
	account := storedUser("john@example.com", validPassword)

	repo := &fakeUserRepo{
		getByIDFn: func(context.Context, uuid.UUID) (domain.User, error) {
			return account, nil
		},
	}

	got, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		Profile(context.Background(), account.ID)
	require.NoError(t, err)

	assert.Equal(t, account.ID, got.ID)
	assert.Equal(t, "John Doe", got.FullName())
}

func TestProfilePropagatesNotFound(t *testing.T) {
	repo := &fakeUserRepo{
		getByIDFn: func(context.Context, uuid.UUID) (domain.User, error) {
			return domain.User{}, domain.ErrUserNotFound
		},
	}

	_, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		Profile(context.Background(), uuid.New())

	assert.ErrorIs(t, err, domain.ErrUserNotFound)
}

func TestUpdateProfileTrimsAndPassesThrough(t *testing.T) {
	var got domain.UpdateProfileInput

	repo := &fakeUserRepo{
		updateProfileFn: func(_ context.Context, _ uuid.UUID, in domain.UpdateProfileInput) (domain.User, error) {
			got = in

			return domain.User{}, nil
		},
	}

	_, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		UpdateProfile(context.Background(), uuid.New(), domain.UpdateProfileInput{
			FirstName: ptr("  Johnny "),
			Phone:     ptr(" +234 800 000 0000 "),
		})
	require.NoError(t, err)

	require.NotNil(t, got.FirstName)
	assert.Equal(t, "Johnny", *got.FirstName)

	require.NotNil(t, got.Phone)
	assert.Equal(t, "+234 800 000 0000", *got.Phone)

	// A field the caller never sent stays nil, so the repository leaves the
	// column alone rather than blanking it.
	assert.Nil(t, got.LastName)
}

func TestUpdateProfileRejectsBlankNames(t *testing.T) {
	tests := []struct {
		name  string
		input domain.UpdateProfileInput
	}{
		{name: "blank first name", input: domain.UpdateProfileInput{FirstName: ptr("   ")}},
		{name: "empty first name", input: domain.UpdateProfileInput{FirstName: ptr("")}},
		{name: "blank last name", input: domain.UpdateProfileInput{LastName: ptr("\t")}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fakeUserRepo{}

			_, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
				UpdateProfile(context.Background(), uuid.New(), tt.input)

			require.Error(t, err)
			assert.ErrorIs(t, err, domain.ErrValidation)
			assert.Zero(t, repo.calls, "a blank name must not reach storage")
		})
	}
}

func TestUpdateProfileClearsAWhitespaceOnlyPhone(t *testing.T) {
	var got domain.UpdateProfileInput

	repo := &fakeUserRepo{
		updateProfileFn: func(_ context.Context, _ uuid.UUID, in domain.UpdateProfileInput) (domain.User, error) {
			got = in

			return domain.User{}, nil
		},
	}

	_, err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		UpdateProfile(context.Background(), uuid.New(), domain.UpdateProfileInput{
			Phone: ptr("   "),
		})
	require.NoError(t, err)

	// A phone of spaces is the same as no phone. Storing the spaces would
	// leave a value that renders as blank but is not null.
	assert.Nil(t, got.Phone)
}

func TestDeactivateSoftDeletes(t *testing.T) {
	wantID := uuid.New()

	var gotID uuid.UUID

	repo := &fakeUserRepo{
		softDeleteFn: func(_ context.Context, id uuid.UUID) error {
			gotID = id

			return nil
		},
	}

	require.NoError(t, user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		Deactivate(context.Background(), wantID))

	assert.Equal(t, wantID, gotID)
}

func TestDeactivatePropagatesNotFound(t *testing.T) {
	repo := &fakeUserRepo{
		softDeleteFn: func(context.Context, uuid.UUID) error {
			return domain.ErrUserNotFound
		},
	}

	err := user.NewService(repo, &fakeHasher{}, &fakeIssuer{}).
		Deactivate(context.Background(), uuid.New())

	assert.ErrorIs(t, err, domain.ErrUserNotFound)
}
