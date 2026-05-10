package middleware

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// preflightMaxAge is how long a browser may cache a preflight result. Without
// it every cross-origin request is preceded by an OPTIONS round trip.
const preflightMaxAge = 12 * time.Hour

// CORS answers cross-origin preflights and marks responses as shareable.
//
// The origin is echoed back only when it is on the allow list, never reflected
// blindly and never sent as "*". Reflecting an arbitrary Origin is the same as
// having no policy: any site a user visits could then read authenticated
// responses from this API — and on this service those responses contain
// access tokens.
func CORS(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, origin := range allowedOrigins {
		if trimmed := strings.TrimSpace(origin); trimmed != "" && trimmed != "*" {
			allowed[trimmed] = struct{}{}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")

			// Vary is set whether or not the origin matched. Caches key on it,
			// and omitting it lets a proxy serve one origin's response to
			// another.
			w.Header().Add("Vary", "Origin")

			if _, ok := allowed[origin]; origin != "" && ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods",
					"GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers",
					"Content-Type, Authorization, "+HeaderRequestID)
				w.Header().Set("Access-Control-Expose-Headers", HeaderRequestID)
				w.Header().Set("Access-Control-Max-Age",
					strconv.Itoa(int(preflightMaxAge.Seconds())))
			}

			// A preflight is answered here and never reaches a handler: it is
			// a question about policy, not a request for a resource.
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				w.WriteHeader(http.StatusNoContent)

				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
