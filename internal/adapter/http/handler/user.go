package handler

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Chuks-ked/user-service/internal/adapter/http/middleware"
	"github.com/Chuks-ked/user-service/internal/application/user"
	"github.com/Chuks-ked/user-service/internal/domain"
)

// UserHandler serves the /users endpoints.
type UserHandler struct {
	users *user.Service
}

// NewUserHandler returns a handler backed by the user service.
func NewUserHandler(users *user.Service) *UserHandler {
	return &UserHandler{users: users}
}

// Me handles GET /users/me.
//
// The id comes from the verified token, never from the URL or the body. That
// is what makes horizontal privilege escalation unrepresentable here rather
// than merely prevented: there is no parameter to tamper with.
func (h *UserHandler) Me(w http.ResponseWriter, r *http.Request) {
	claims, err := middleware.MustClaims(r.Context())
	if err != nil {
		writeError(w, r, err)

		return
	}

	account, err := h.users.Profile(r.Context(), claims.UserID)
	if err != nil {
		writeError(w, r, err)

		return
	}

	writeJSON(w, http.StatusOK, newUserResponse(account))
}

// UpdateMe handles PUT /users/me.
func (h *UserHandler) UpdateMe(w http.ResponseWriter, r *http.Request) {
	claims, err := middleware.MustClaims(r.Context())
	if err != nil {
		writeError(w, r, err)

		return
	}

	var req updateProfileRequest
	if !bindJSON(w, r, &req) {
		return
	}

	updated, err := h.users.UpdateProfile(r.Context(), claims.UserID, req.toDomain())
	if err != nil {
		writeError(w, r, err)

		return
	}

	writeJSON(w, http.StatusOK, newUserResponse(updated))
}

// ChangePassword handles PATCH /users/me/password.
func (h *UserHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, err := middleware.MustClaims(r.Context())
	if err != nil {
		writeError(w, r, err)

		return
	}

	var req changePasswordRequest
	if !bindJSON(w, r, &req) {
		return
	}

	if err := h.users.ChangePassword(r.Context(), claims.UserID, req.toDomain()); err != nil {
		writeError(w, r, err)

		return
	}

	// 204 with no body. Returning the account here would tempt somebody into
	// adding the new hash to the response "for completeness", and there is
	// nothing useful to say beyond that it worked.
	w.WriteHeader(http.StatusNoContent)
}

// DeleteMe handles DELETE /users/me.
func (h *UserHandler) DeleteMe(w http.ResponseWriter, r *http.Request) {
	claims, err := middleware.MustClaims(r.Context())
	if err != nil {
		writeError(w, r, err)

		return
	}

	if err := h.users.Deactivate(r.Context(), claims.UserID); err != nil {
		writeError(w, r, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// GetByID handles GET /users/{id}.
//
// This route is public, so it answers with the public projection only: a
// display name, and nothing that would let somebody walk the id space
// harvesting email addresses.
func (h *UserHandler) GetByID(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, r, domain.ErrValidation.
			WithMessage("id must be a valid UUID").
			Wrap(err))

		return
	}

	account, err := h.users.Profile(r.Context(), id)
	if err != nil {
		writeError(w, r, err)

		return
	}

	writeJSON(w, http.StatusOK, newPublicUserResponse(account))
}
