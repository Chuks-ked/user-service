package handler

import (
	"time"

	"github.com/google/uuid"

	"github.com/Chuks-ked/user-service/internal/domain"
	"github.com/Chuks-ked/user-service/internal/security"
)

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

// registerRequest is the body of POST /auth/register.
//
// The password has no `min` tag. Length is checked by the domain policy, which
// also knows about repeated characters, byte length and common choices — and
// which returns a message explaining the actual rule. Duplicating a bare
// minimum here would mean two places to change and a worse error.
type registerRequest struct {
	Email     string  `json:"email" validate:"required,email,max=254"`
	Password  string  `json:"password" validate:"required"`
	FirstName string  `json:"first_name" validate:"required,max=100"`
	LastName  string  `json:"last_name" validate:"required,max=100"`
	Phone     *string `json:"phone" validate:"omitempty,max=30"`
}

func (req registerRequest) toDomain() domain.RegisterInput {
	return domain.RegisterInput{
		Email:     req.Email,
		Password:  req.Password,
		FirstName: req.FirstName,
		LastName:  req.LastName,
		Phone:     req.Phone,
	}
}

// loginRequest is the body of POST /auth/login.
//
// Neither field carries a format constraint beyond being present. Rejecting a
// malformed address here with "must be a valid email" would tell a caller
// something the login endpoint is otherwise careful never to reveal — that the
// service is distinguishing between kinds of failure at all.
type loginRequest struct {
	Email    string `json:"email" validate:"required"`
	Password string `json:"password" validate:"required"`
}

func (req loginRequest) toDomain() domain.LoginInput {
	return domain.LoginInput{Email: req.Email, Password: req.Password}
}

// updateProfileRequest is the body of PUT /users/me.
//
// Every field is a pointer so that "set this to empty" is distinguishable from
// "leave it alone". There is no email field: changing a sign-in address is
// account recovery, not a profile edit.
type updateProfileRequest struct {
	FirstName *string `json:"first_name" validate:"omitempty,max=100"`
	LastName  *string `json:"last_name" validate:"omitempty,max=100"`
	Phone     *string `json:"phone" validate:"omitempty,max=30"`
}

func (req updateProfileRequest) toDomain() domain.UpdateProfileInput {
	return domain.UpdateProfileInput{
		FirstName: req.FirstName,
		LastName:  req.LastName,
		Phone:     req.Phone,
	}
}

// changePasswordRequest is the body of PATCH /users/me/password.
type changePasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required"`
	NewPassword     string `json:"new_password" validate:"required"`
}

func (req changePasswordRequest) toDomain() domain.ChangePasswordInput {
	return domain.ChangePasswordInput{
		CurrentPassword: req.CurrentPassword,
		NewPassword:     req.NewPassword,
	}
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

// userResponse is the wire representation of an account.
//
// It is a separate type from domain.User for one overriding reason: there is
// no PasswordHash field on it and there never can be. Serialising the entity
// directly would put the digest on the network, and it would do so silently,
// the first time somebody added a field without thinking about this endpoint.
type userResponse struct {
	ID        uuid.UUID `json:"id"`
	Email     string    `json:"email"`
	FirstName string    `json:"first_name"`
	LastName  string    `json:"last_name"`
	FullName  string    `json:"full_name"`
	Phone     *string   `json:"phone"`
	IsActive  bool      `json:"is_active"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func newUserResponse(u domain.User) userResponse {
	return userResponse{
		ID:        u.ID,
		Email:     u.Email.String(),
		FirstName: u.FirstName,
		LastName:  u.LastName,
		FullName:  u.FullName(),
		Phone:     u.Phone,
		IsActive:  u.IsActive,
		CreatedAt: u.CreatedAt,
		UpdatedAt: u.UpdatedAt,
	}
}

// publicUserResponse is what a stranger may see about somebody else.
//
// GET /users/{id} is reachable without proving anything about who is asking,
// so it exposes a display name and nothing more. Email addresses, phone
// numbers and account status are all things the owner would not expect a
// passer-by to be able to enumerate.
type publicUserResponse struct {
	ID        uuid.UUID `json:"id"`
	FirstName string    `json:"first_name"`
	LastName  string    `json:"last_name"`
	FullName  string    `json:"full_name"`
}

func newPublicUserResponse(u domain.User) publicUserResponse {
	return publicUserResponse{
		ID:        u.ID,
		FirstName: u.FirstName,
		LastName:  u.LastName,
		FullName:  u.FullName(),
	}
}

// tokenResponse follows the OAuth 2.0 field names, so a client can use an
// off-the-shelf helper rather than learning this service's own vocabulary.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

func newTokenResponse(token security.Token) tokenResponse {
	return tokenResponse{
		AccessToken: token.Value,
		TokenType:   token.TokenType,
		ExpiresIn:   token.ExpiresIn,
	}
}

// loginResponse returns the token and the account together, sparing a client
// an immediate follow-up call to /users/me just to learn its own name.
type loginResponse struct {
	tokenResponse

	User userResponse `json:"user"`
}
