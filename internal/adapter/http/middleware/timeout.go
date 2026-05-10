package middleware

import (
	"context"
	"net/http"
	"time"
)

// Timeout bounds how long a single request may spend inside the handler chain.
//
// This works by cancelling the request context, not by abandoning the
// goroutine. Cancellation only helps if the work downstream actually watches
// the context — which is why every repository method in this service takes one
// and passes it to pgx.
//
// Note what it does not bound: bcrypt. A hash comparison is CPU-bound and
// takes no context, so a login already in the hasher runs to completion
// regardless. That is a deliberate limit rather than an oversight — the fix is
// the work factor and the rate limiter, not a timeout.
func Timeout(timeout time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if timeout <= 0 {
				next.ServeHTTP(w, r)

				return
			}

			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
