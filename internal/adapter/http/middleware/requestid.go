// Package middleware holds the cross-cutting HTTP concerns: correlation IDs,
// authentication, request logging, panic recovery, CORS and timeouts.
package middleware

import (
	"context"
	"net/http"

	"github.com/google/uuid"
)

// HeaderRequestID is the header carrying the correlation ID, both inbound and
// outbound.
const HeaderRequestID = "X-Request-ID"

// maxRequestIDLength bounds an inbound ID. See RequestID for why that matters.
const maxRequestIDLength = 64

// contextKey is unexported so no other package can collide with our keys. A
// plain string key would be reachable — and overwritable — by anything that
// happened to use the same literal, which for an auth context is not a
// theoretical concern.
type contextKey int

const (
	requestIDKey contextKey = iota
	claimsKey
)

// RequestID gives every request a correlation ID and echoes it back.
//
// An ID supplied by the caller is reused so a trace can be followed across
// service boundaries, but only after it is checked. An unvalidated header goes
// straight into log lines and into a response header, which makes it a way to
// forge log entries or to smuggle in a newline and split the response.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(HeaderRequestID)
		if !isSafeRequestID(id) {
			id = uuid.NewString()
		}

		w.Header().Set(HeaderRequestID, id)

		next.ServeHTTP(w, r.WithContext(WithRequestID(r.Context(), id)))
	})
}

// isSafeRequestID accepts only short, printable ASCII without whitespace.
func isSafeRequestID(id string) bool {
	if id == "" || len(id) > maxRequestIDLength {
		return false
	}

	for _, r := range id {
		isAllowed := (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.'

		if !isAllowed {
			return false
		}
	}

	return true
}

// WithRequestID stores a correlation ID on the context.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// RequestIDFrom returns the correlation ID on the context, or "" if there is
// none — which is the case for background work that no request started.
func RequestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey).(string)

	return id
}
