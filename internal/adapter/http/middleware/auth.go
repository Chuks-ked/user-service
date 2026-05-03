package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Chuks-ked/user-service/internal/domain"
	"github.com/Chuks-ked/user-service/internal/security"
)

// bearerPrefix is the scheme, with its trailing space, as it appears in an
// Authorization header.
const bearerPrefix = "Bearer "

// unauthorizedBody is written as a literal rather than built with the handler
// package's helpers, because middleware must not import the transport package
// that imports it.
const unauthorizedBody = `{"error":{"code":"INVALID_TOKEN","message":"The access token is missing, malformed or expired"}}`

// Authenticate rejects any request without a valid bearer token, and puts the
// verified claims on the context for handlers downstream.
//
// It is a positive gate, not a filter: a route wrapped in this middleware
// cannot be reached without a verified token, and a route not wrapped in it is
// public. There is no per-handler "if the user is logged in" check to forget
// on the one endpoint that needed it.
func Authenticate(verifier security.TokenVerifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, ok := bearerToken(r)
			if !ok {
				writeUnauthorized(w)

				return
			}

			claims, err := verifier.Verify(raw)
			if err != nil {
				// The verifier's reason is dropped on purpose. Expired,
				// wrong-key and malformed all look the same from out here,
				// so a caller cannot use the endpoint to learn which part of
				// a forgery attempt was wrong.
				writeUnauthorized(w)

				return
			}

			next.ServeHTTP(w, r.WithContext(WithClaims(r.Context(), claims)))
		})
	}
}

// bearerToken extracts the credential from an Authorization header.
//
// The scheme is compared case-insensitively, as RFC 7235 requires, but the
// token itself is taken verbatim.
func bearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	if len(header) < len(bearerPrefix) {
		return "", false
	}

	if !strings.EqualFold(header[:len(bearerPrefix)], bearerPrefix) {
		return "", false
	}

	token := strings.TrimSpace(header[len(bearerPrefix):])

	return token, token != ""
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("WWW-Authenticate", `Bearer realm="user-service"`)
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(unauthorizedBody))
}

// WithClaims stores verified token claims on the context.
func WithClaims(ctx context.Context, claims security.Claims) context.Context {
	return context.WithValue(ctx, claimsKey, claims)
}

// ClaimsFrom returns the verified claims on the context.
//
// The second result is false when the request did not pass through
// Authenticate. A handler behind the middleware can treat that as impossible,
// but it must still check: silently using a zero-value uuid would query the
// database for the nil user rather than failing.
func ClaimsFrom(ctx context.Context) (security.Claims, bool) {
	claims, ok := ctx.Value(claimsKey).(security.Claims)

	return claims, ok
}

// MustClaims returns the verified claims, or a domain error if the request
// somehow reached a protected handler without passing through Authenticate.
//
// That would be a routing bug rather than a client problem, but the failure
// has to be safe either way: unauthenticated is the only correct answer when
// we do not know who is asking.
func MustClaims(ctx context.Context) (security.Claims, error) {
	claims, ok := ClaimsFrom(ctx)
	if !ok {
		return security.Claims{}, domain.ErrInvalidToken
	}

	return claims, nil
}

// compile-time check that the literal body stays valid JSON.
var _ = func() bool {
	var probe map[string]any
	if err := json.Unmarshal([]byte(unauthorizedBody), &probe); err != nil {
		panic("unauthorizedBody is not valid JSON: " + err.Error())
	}

	return true
}()
