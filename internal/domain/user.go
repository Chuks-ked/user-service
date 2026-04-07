// Package domain contains the entities and business rules of the user service.
//
// This package is deliberately dependency-free: no HTTP, no SQL, no JWT, no
// bcrypt. Everything else in the service points inwards at it, which is what
// keeps the transport, the storage and the crypto replaceable.
package domain

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

// User is the central entity of the service.
type User struct {
	ID uuid.UUID

	// Email is the normalised form, never whatever the user typed. Storing the
	// value object rather than a string means a caller cannot accidentally
	// persist unnormalised input and create an account nobody can sign in to.
	Email Email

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

// FullName is the user's display name.
func (u User) FullName() string {
	return strings.TrimSpace(u.FirstName + " " + u.LastName)
}

// AuthorizeSession reports whether a verified user may actually be issued a
// session.
//
// This must be called only after the password has been checked, and the
// ordering is the whole point. Refusing a deactivated account before
// verifying the password would tell an anonymous caller that the address is
// registered — the same enumeration leak that ErrInvalidCredentials exists to
// close. Checking afterwards means only somebody who already proved they own
// the account learns why they cannot sign in, which is information they are
// entitled to and which saves a support ticket.
func (u User) AuthorizeSession() error {
	if !u.IsActive {
		return ErrAccountInactive
	}

	return nil
}

// RegisterInput carries everything needed to create an account.
//
// Password is the plaintext, and this is the only input type that carries one.
// It exists for exactly as long as it takes to hash: nothing stores it,
// returns it or logs it.
type RegisterInput struct {
	// Email is raw input straight off the wire. The application layer runs it
	// through NewEmail before it goes anywhere near storage.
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

// UpdateProfileInput describes a partial update to a profile. Every field is a
// pointer so that "set this to empty" is distinguishable from "leave it alone".
//
// Email is deliberately absent. Changing the address someone signs in with is
// an account recovery problem, not a profile edit: doing it without proving
// control of the new inbox turns a hijacked session into a permanent takeover.
type UpdateProfileInput struct {
	FirstName *string
	LastName  *string
	Phone     *string
}

// ChangePasswordInput carries both passwords.
//
// The current password is required even though the caller is already
// authenticated. A stolen access token should not be enough to lock the real
// owner out of their own account.
type ChangePasswordInput struct {
	CurrentPassword string
	NewPassword     string
}
