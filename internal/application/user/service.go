// Package user holds the use cases for accounts and authentication.
//
// The application layer is where business rules live. It depends on the domain
// and on the security interfaces, and on nothing else — no HTTP types, no SQL
// — so the same service can be driven by a REST handler, a gRPC server or a
// CLI without change.
package user

import (
	"context"
	"strings"

	"github.com/Chuks-ked/user-service/internal/domain"
	"github.com/Chuks-ked/user-service/internal/security"
)

// Service implements the account use cases.
type Service struct {
	users  domain.UserRepository
	hasher security.Hasher
	tokens security.TokenIssuer
}

// NewService wires the service to its repository and crypto.
func NewService(
	users domain.UserRepository,
	hasher security.Hasher,
	tokens security.TokenIssuer,
) *Service {
	return &Service{users: users, hasher: hasher, tokens: tokens}
}

// Register creates an account and returns it.
//
// It deliberately does not return a token. Signing somebody in as a side
// effect of registration conflates two decisions — "this account exists" and
// "this browser is now this person" — and it forecloses ever putting email
// verification between them.
func (s *Service) Register(ctx context.Context, in domain.RegisterInput) (domain.User, error) {
	email, err := domain.NewEmail(in.Email)
	if err != nil {
		return domain.User{}, err
	}

	firstName := strings.TrimSpace(in.FirstName)
	lastName := strings.TrimSpace(in.LastName)

	if firstName == "" {
		return domain.User{}, domain.ErrValidation.WithMessage("First name is required")
	}

	if lastName == "" {
		return domain.User{}, domain.ErrValidation.WithMessage("Last name is required")
	}

	if err = domain.ValidatePassword(in.Password); err != nil {
		return domain.User{}, err
	}

	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return domain.User{}, err
	}

	// No pre-flight "is this email taken" check. It would be a second round
	// trip that still races with a simultaneous registration, and the unique
	// index settles it correctly either way.
	return s.users.Create(ctx, domain.NewUser{
		Email:        email,
		PasswordHash: hash,
		FirstName:    firstName,
		LastName:     lastName,
		Phone:        normaliseOptional(in.Phone),
	})
}

// normaliseOptional trims an optional string and collapses an empty result to
// nil, so that "" and absent mean the same thing in storage.
func normaliseOptional(value *string) *string {
	if value == nil {
		return nil
	}

	trimmed := strings.TrimSpace(*value)
	if trimmed == "" {
		return nil
	}

	return &trimmed
}
