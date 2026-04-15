// Package security holds the cryptographic primitives the service depends on:
// password hashing and token signing.
//
// It sits beside the application layer rather than inside it, and is reached
// through interfaces, so that replacing bcrypt with argon2id or swapping HMAC
// signing for RSA is a change to one package.
package security

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/bcrypt"

	"github.com/Chuks-ked/user-service/internal/domain"
)

// DefaultBcryptCost is the work factor used unless configured otherwise.
//
// Cost is a base-2 exponent, so each step doubles the work. 12 is roughly a
// quarter of a second on current hardware, which is the balance point: low
// enough that a login feels instant, high enough that an attacker who steals
// the table cannot test billions of guesses a second against it.
//
// It is meant to be raised over time. Hashes carry their own cost, so old
// digests keep verifying after the default moves — a rehash-on-login is all
// that is needed to migrate them.
const DefaultBcryptCost = 12

// MinBcryptCost is the lowest work factor this service will accept.
//
// bcrypt itself allows 4, which hashes in under a millisecond and is
// effectively no protection at all. Refusing to start is better than running
// with a cost that only looks like security.
const MinBcryptCost = 10

// Hasher turns plaintext passwords into digests and checks them again.
//
// The application layer depends on this interface rather than on bcrypt
// directly, which is what lets its tests use a trivial fake instead of paying
// a quarter of a second per hash.
type Hasher interface {
	Hash(password string) (string, error)
	Verify(hash, password string) error
}

// BcryptHasher implements Hasher on top of golang.org/x/crypto/bcrypt.
type BcryptHasher struct {
	cost int
}

var _ Hasher = (*BcryptHasher)(nil)

// NewBcryptHasher returns a hasher using the given work factor.
//
// The cost is validated here rather than trusted, because it arrives from the
// environment. A typo that turns 12 into 1 would otherwise silently downgrade
// every password written from then on, and nothing would look wrong.
func NewBcryptHasher(cost int) (*BcryptHasher, error) {
	if cost < MinBcryptCost {
		return nil, fmt.Errorf(
			"bcrypt cost must be at least %d, got %d", MinBcryptCost, cost)
	}

	if cost > bcrypt.MaxCost {
		return nil, fmt.Errorf(
			"bcrypt cost must be at most %d, got %d", bcrypt.MaxCost, cost)
	}

	return &BcryptHasher{cost: cost}, nil
}

// Hash produces a digest for a plaintext password.
//
// No salt parameter appears anywhere here because bcrypt generates one per
// call and stores it inside the digest. That is why hashing the same password
// twice gives two different strings, and why there is no salt column in the
// schema.
func (h *BcryptHasher) Hash(password string) (string, error) {
	digest, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		// The error is wrapped without the password. It is the one value in
		// this service that must never reach a log line, and an error string
		// is a log line waiting to happen.
		return "", fmt.Errorf("hash password: %w", err)
	}

	return string(digest), nil
}

// Verify checks a plaintext password against a stored digest.
//
// A mismatch comes back as ErrInvalidCredentials — the same error the caller
// uses for an unknown address — so that nothing downstream can accidentally
// tell the two apart and turn login into an account-enumeration oracle.
func (h *BcryptHasher) Verify(hash, password string) error {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	if err == nil {
		return nil
	}

	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return domain.ErrInvalidCredentials
	}

	// Anything else means the stored digest is malformed or was written by a
	// version we cannot read. That is our bug, not the user's, so it must
	// surface as an internal error rather than as a failed login that sends
	// somebody resetting a password that was fine all along.
	return fmt.Errorf("compare password: %w", err)
}
