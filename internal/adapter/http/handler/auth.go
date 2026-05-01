package handler

import (
	"net/http"

	"github.com/Chuks-ked/user-service/internal/application/user"
)

// AuthHandler serves the unauthenticated /auth endpoints.
//
// Handlers stay thin on purpose: decode, delegate, encode. Every rule about
// what makes a valid registration or a successful login lives in the
// application layer, so none of it has to be duplicated if a second transport
// is ever added.
type AuthHandler struct {
	users *user.Service
}

// NewAuthHandler returns a handler backed by the user service.
func NewAuthHandler(users *user.Service) *AuthHandler {
	return &AuthHandler{users: users}
}

// Register handles POST /auth/register.
//
// It answers 201 with the account and no token. Registration establishes that
// an account exists; it does not establish that this browser belongs to that
// person, and keeping the two apart is what leaves room for email
// verification to sit between them later.
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !bindJSON(w, r, &req) {
		return
	}

	created, err := h.users.Register(r.Context(), req.toDomain())
	if err != nil {
		writeError(w, r, err)

		return
	}

	w.Header().Set("Location", "/api/v1/users/"+created.ID.String())
	writeJSON(w, http.StatusCreated, newUserResponse(created))
}

// Login handles POST /auth/login.
//
// Every failure below leaves through writeError with the same
// ErrInvalidCredentials the service produced, so the response is identical
// whether the address was unknown, malformed or the password simply wrong.
// The handler does not get to add any detail of its own — there is deliberately
// nothing here to add it with.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !bindJSON(w, r, &req) {
		return
	}

	account, token, err := h.users.Login(r.Context(), req.toDomain())
	if err != nil {
		writeError(w, r, err)

		return
	}

	// Credentials must never be cached, by the browser or by anything between
	// it and here.
	w.Header().Set("Cache-Control", "no-store")

	writeJSON(w, http.StatusOK, loginResponse{
		tokenResponse: newTokenResponse(token),
		User:          newUserResponse(account),
	})
}
