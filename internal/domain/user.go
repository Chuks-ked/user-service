// Package domain contains the entities and business rules of the user service.
//
// This package is deliberately dependency-free: no HTTP, no SQL, no JWT, no
// bcrypt. Everything else in the service points inwards at it, which is what
// keeps the transport, the storage and the crypto replaceable.
package domain

import (
	"time"

	"github.com/google/uuid"
)

// User is the central entity of the service.
type User struct {
	ID    uuid.UUID
	Email string

	// PasswordHash is a bcrypt digest and never the password itself.
	//
	// It must not leave this service. There is a separate wire type in the
	// HTTP layer precisely so that serialising a user cannot put this field on
	// the network, and nothing anywhere should log it.
	PasswordHash string

	FirstName string
	LastName  string
	Phone     *string

	IsActive  bool
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time
}

// IsDeleted reports whether the account has been soft deleted. Rows stay in
// the table so that orders referencing the user keep resolving.
func (u User) IsDeleted() bool { return u.DeletedAt != nil }

// RegisterInput carries everything needed to create an account.
//
// Password is the plaintext, and this is the only input type that carries one.
// It exists for exactly as long as it takes to hash: nothing stores it,
// returns it or logs it.
type RegisterInput struct {
	Email     string
	Password  string
	FirstName string
	LastName  string
	Phone     *string
}

// LoginInput carries a credential pair to be verified.
type LoginInput struct {
	Email    string
	Password string
}
