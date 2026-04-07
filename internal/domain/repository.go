package domain

import (
	"context"

	"github.com/google/uuid"
)

// NewUser is what the repository needs in order to insert an account.
//
// It carries a hash, never a password. By the time anything reaches the
// storage layer the plaintext is already gone, so there is no code path where
// a repository, a query log or a database slow-query trace could ever hold a
// real password.
type NewUser struct {
	Email        Email
	PasswordHash string
	FirstName    string
	LastName     string
	Phone        *string
}

// UserRepository is the service's outbound port for persistence.
//
// It is declared here, next to the entity, rather than next to the PostgreSQL
// code that implements it: the domain states what it needs and storage adapts
// to it. That direction is what lets the whole service be tested against an
// in-memory fake.
type UserRepository interface {
	Create(ctx context.Context, in NewUser) (User, error)

	// GetByID returns ErrUserNotFound when the id is unknown or soft deleted.
	GetByID(ctx context.Context, id uuid.UUID) (User, error)

	// GetByEmail takes a normalised Email rather than a string, so it is not
	// possible to look up an address that skipped normalisation and get a
	// spurious miss.
	GetByEmail(ctx context.Context, email Email) (User, error)

	UpdateProfile(ctx context.Context, id uuid.UUID, in UpdateProfileInput) (User, error)

	// UpdatePasswordHash writes a new digest. It returns no user because the
	// caller has no business doing anything with the account afterwards, and
	// returning one is an invitation to serialise the hash by accident.
	UpdatePasswordHash(ctx context.Context, id uuid.UUID, hash string) error

	// SoftDelete stamps deleted_at rather than removing the row, so orders and
	// audit records that reference the user keep resolving.
	SoftDelete(ctx context.Context, id uuid.UUID) error

	ExistsByEmail(ctx context.Context, email Email) (bool, error)
}
