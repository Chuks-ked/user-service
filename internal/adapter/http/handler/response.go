// Package handler contains the HTTP transport. Handlers translate between the
// wire format and the application layer and do nothing else: no SQL, no
// business rules, no crypto.
package handler

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/Chuks-ked/user-service/internal/domain"
)

// FieldError describes one field that failed validation.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type errorPayload struct {
	Code    string       `json:"code"`
	Message string       `json:"message"`
	Fields  []FieldError `json:"fields,omitempty"`
}

// errorEnvelope is the single shape every error response takes, so a client
// can write one error handler instead of one per endpoint.
type errorEnvelope struct {
	Error errorPayload `json:"error"`
}

// statusFor maps a domain error kind onto an HTTP status.
//
// This function is the entire coupling between the domain's idea of what went
// wrong and HTTP's. The domain never imports net/http; it says
// KindUnauthenticated and this one place decides that means 401.
func statusFor(kind domain.Kind) int {
	switch kind {
	case domain.KindNotFound:
		return http.StatusNotFound
	case domain.KindConflict:
		return http.StatusConflict
	case domain.KindValidation:
		return http.StatusBadRequest
	case domain.KindUnauthenticated:
		return http.StatusUnauthorized
	case domain.KindForbidden:
		// 403, not 401. A client that retries authentication after a 401 will
		// loop forever on a suspended account; 403 tells it not to bother.
		return http.StatusForbidden
	case domain.KindInternal:
		return http.StatusInternalServerError
	default:
		return http.StatusInternalServerError
	}
}

// writeJSON serialises payload and writes it with the given status.
//
// The payload is marshalled before the status is written. Marshalling first
// means a failure can still be reported as a 500; calling WriteHeader first
// would leave a 200 already on the wire with a truncated body after it.
func writeJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Error("encode response body", "error", err)
		http.Error(w, `{"error":{"code":"INTERNAL_ERROR","message":"An unexpected error occurred"}}`,
			http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	if _, err := w.Write(body); err != nil {
		// The client hung up mid-response. Nothing to do but record it.
		slog.Debug("write response body", "error", err)
	}
}

// writeError turns any error into the standard error envelope.
//
// Anything that is not a domain error becomes a generic internal error for the
// client and a full log line for us. In this service that split matters more
// than most: a pgx error can carry the users table's contents, and a bcrypt or
// JWT error can describe the shape of our crypto.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	domainErr := domain.AsError(err)
	status := statusFor(domainErr.Kind)

	if status >= http.StatusInternalServerError {
		slog.ErrorContext(r.Context(), "request failed",
			"error", err,
			"method", r.Method,
			"path", r.URL.Path,
		)
	}

	// A 401 must say how to authenticate. Without this header a compliant
	// client has no way to know a bearer token was expected.
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="user-service"`)
	}

	writeJSON(w, status, errorEnvelope{Error: errorPayload{
		Code:    domainErr.Code,
		Message: domainErr.Message,
	}})
}

// writeValidationError reports field-level problems in the standard envelope.
func writeValidationError(w http.ResponseWriter, fields []FieldError) {
	writeJSON(w, http.StatusBadRequest, errorEnvelope{Error: errorPayload{
		Code:    domain.ErrValidation.Code,
		Message: domain.ErrValidation.Message,
		Fields:  fields,
	}})
}

// NotFound replaces the router's default 404, which is plain text. A client
// that has to parse JSON for every other response should not have to special
// case this one.
func NotFound(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusNotFound, errorEnvelope{Error: errorPayload{
		Code:    "ROUTE_NOT_FOUND",
		Message: "The requested endpoint does not exist",
	}})
}

// MethodNotAllowed replaces the router's default 405 for the same reason.
func MethodNotAllowed(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusMethodNotAllowed, errorEnvelope{Error: errorPayload{
		Code:    "METHOD_NOT_ALLOWED",
		Message: "That method is not supported on this endpoint",
	}})
}
