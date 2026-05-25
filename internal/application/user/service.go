// Package user holds the use cases for accounts and authentication.
//
// The application layer is where business rules live. It depends on the domain
// and on the security interfaces, and on nothing else — no HTTP types, no SQL
// — so the same service can be driven by a REST handler, a gRPC server or a
// CLI without change.
package user

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/google/uuid"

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

// Login verifies a credential pair and issues an access token.
//
// Every step below is written so that the answer takes the same shape and
// roughly the same time whether or not the address has an account. See the
// comments inline — the ordering is the security property, not an accident of
// how it reads.
func (s *Service) Login(ctx context.Context, in domain.LoginInput) (domain.User, security.Token, error) {
	email, err := domain.NewEmail(in.Email)
	if err != nil {
		// A malformed address cannot belong to an account, but saying "invalid
		// email" here and "invalid credentials" for a well-formed unknown
		// address still separates the two cases. One answer for both.
		s.hasher.VerifyDummy(in.Password)

		return domain.User{}, security.Token{}, domain.ErrInvalidCredentials
	}

	found, err := s.users.GetByEmail(ctx, email)
	if err != nil {
		if domain.AsError(err).Kind == domain.KindNotFound {
			// Spend the same work as a real verification. Without this the
			// unknown-address path returns in microseconds while the real one
			// takes a couple of hundred milliseconds, and the difference is
			// measurable from the far side of the internet.
			s.hasher.VerifyDummy(in.Password)

			return domain.User{}, security.Token{}, domain.ErrInvalidCredentials
		}

		return domain.User{}, security.Token{}, err
	}

	if err = s.hasher.Verify(found.PasswordHash, in.Password); err != nil {
		return domain.User{}, security.Token{}, err
	}

	// Only now, with ownership proven, is it safe to say why a login is being
	// refused. Checking this before the password would tell an anonymous
	// caller that the address is registered.
	if err = found.AuthorizeSession(); err != nil {
		return domain.User{}, security.Token{}, err
	}

	// A successful login is the only moment this service ever holds a
	// plaintext password for an existing account, so it is the only moment the
	// digest can be upgraded.
	s.rehashIfStale(ctx, found, in.Password)

	token, err := s.tokens.Issue(found.ID, found.Email.String())
	if err != nil {
		return domain.User{}, security.Token{}, err
	}

	return found, token, nil
}

// Profile returns the account behind an authenticated request.
func (s *Service) Profile(ctx context.Context, id uuid.UUID) (domain.User, error) {
	return s.users.GetByID(ctx, id)
}

// UpdateProfile applies a partial update to the caller's own account.
//
// There is no id parameter to choose a victim with: the caller can only ever
// reach this for the id in their own verified token. Authorisation done by
// making the wrong thing unrepresentable beats authorisation done by
// remembering to check.
func (s *Service) UpdateProfile(ctx context.Context, id uuid.UUID, in domain.UpdateProfileInput) (domain.User, error) {
	if in.FirstName != nil {
		trimmed := strings.TrimSpace(*in.FirstName)
		if trimmed == "" {
			return domain.User{}, domain.ErrValidation.WithMessage("First name cannot be blank")
		}

		in.FirstName = &trimmed
	}

	if in.LastName != nil {
		trimmed := strings.TrimSpace(*in.LastName)
		if trimmed == "" {
			return domain.User{}, domain.ErrValidation.WithMessage("Last name cannot be blank")
		}

		in.LastName = &trimmed
	}

	if in.Phone != nil {
		in.Phone = normaliseOptional(in.Phone)
	}

	return s.users.UpdateProfile(ctx, id, in)
}

// ChangePassword replaces the caller's password.
//
// The current password is required even though the caller already holds a
// valid token. An access token cannot be revoked before it expires, so if a
// stolen one were enough to set a new password, the theft would escalate from
// "an hour of access" to "the account, permanently" — and the real owner would
// be locked out of their own recovery.
func (s *Service) ChangePassword(ctx context.Context, id uuid.UUID, in domain.ChangePasswordInput) error {
	found, err := s.users.GetByID(ctx, id)
	if err != nil {
		return err
	}

	if err = s.hasher.Verify(found.PasswordHash, in.CurrentPassword); err != nil {
		// Here it is safe to be specific. Unlike login, the caller has already
		// proved who they are, so telling them the current password is wrong
		// discloses nothing they do not already know — and saves them
		// wondering whether it was the new password that was rejected.
		if errors.Is(err, domain.ErrInvalidCredentials) {
			return domain.ErrIncorrectPassword
		}

		return err
	}

	if in.NewPassword == in.CurrentPassword {
		return domain.ErrPasswordUnchanged
	}

	if err = domain.ValidatePassword(in.NewPassword); err != nil {
		return err
	}

	hash, err := s.hasher.Hash(in.NewPassword)
	if err != nil {
		return err
	}

	// Worth being honest about a gap here: tokens already issued stay valid
	// until they expire, so changing a password does not sign other sessions
	// out. Fixing that needs either a token version on the user or a
	// revocation list keyed on the jti that tokens already carry.
	return s.users.UpdatePasswordHash(ctx, id, hash)
}

// Deactivate soft deletes the caller's own account.
//
// The row survives so that orders and audit records referencing the user keep
// resolving, and because the unique email index covers only live rows, the
// address is released — the same person can register again later.
func (s *Service) Deactivate(ctx context.Context, id uuid.UUID) error {
	return s.users.SoftDelete(ctx, id)
}

// rehashIfStale rewrites a stored digest that was produced with a different
// work factor than the one now configured.
//
// Two reasons, and the second is the one that is easy to miss. Raising the
// cost protects nobody whose digest is never rewritten. And because
// VerifyDummy burns work at the configured cost while an old digest burns work
// at its own, a stale digest makes a real account verify measurably faster
// than an unknown one — reopening the enumeration channel that VerifyDummy
// exists to close.
//
// Failures here are logged and swallowed. The user typed the right password
// and is entitled to their session; refusing to sign them in because a
// background optimisation failed would turn a cost change into an outage.
func (s *Service) rehashIfStale(ctx context.Context, found domain.User, password string) {
	if !s.hasher.NeedsRehash(found.PasswordHash) {
		return
	}

	upgraded, err := s.hasher.Hash(password)
	if err != nil {
		slog.ErrorContext(ctx, "rehash password on login", "error", err, "user_id", found.ID)

		return
	}

	if err := s.users.UpdatePasswordHash(ctx, found.ID, upgraded); err != nil {
		slog.ErrorContext(ctx, "store rehashed password", "error", err, "user_id", found.ID)

		return
	}

	slog.InfoContext(ctx, "upgraded password hash to the current work factor", "user_id", found.ID)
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
