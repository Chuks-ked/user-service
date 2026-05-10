package middleware

import (
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// rateLimitedBody is a literal for the same reason the auth one is: middleware
// must not import the transport package that imports it.
const rateLimitedBody = `{"error":{"code":"RATE_LIMITED","message":"Too many attempts, please try again shortly"}}`

// visitorTTL is how long an idle bucket is kept before it is swept. Without a
// sweep the map grows once per distinct client address and never shrinks,
// which is a slow memory leak that only shows up under real traffic.
const visitorTTL = 10 * time.Minute

type visitor struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// rateLimiter holds a token bucket per client address.
type rateLimiter struct {
	mu       sync.Mutex
	visitors map[string]*visitor

	limit rate.Limit
	burst int
}

// RateLimit throttles requests per client address.
//
// It exists for the auth endpoints specifically. Everything else here is
// protected by needing a valid token; /auth/login and /auth/register are
// reachable by anyone, and without a limit they are an open invitation to
// credential stuffing and to mass account creation.
//
// The limiter is in-process, which means N replicas allow N times the rate.
// That is an honest limitation of not having Redis in this service: it still
// removes the cheap single-source attack, and a real deployment would move
// this to a shared store or to the gateway.
func RateLimit(perMinute, burst int) func(http.Handler) http.Handler {
	limiter := &rateLimiter{
		visitors: make(map[string]*visitor),
		limit:    rate.Limit(float64(perMinute) / 60.0),
		burst:    burst,
	}

	go limiter.sweep()

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !limiter.allow(clientIP(r)) {
				// Retry-After tells a well-behaved client when to come back
				// instead of leaving it to hammer the endpoint blindly.
				w.Header().Set("Retry-After", strconv.Itoa(int(time.Minute.Seconds())))
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(rateLimitedBody))

				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	found, ok := l.visitors[key]
	if !ok {
		found = &visitor{limiter: rate.NewLimiter(l.limit, l.burst)}
		l.visitors[key] = found
	}

	found.lastSeen = time.Now()

	return found.limiter.Allow()
}

// sweep evicts buckets that have not been touched recently.
func (l *rateLimiter) sweep() {
	ticker := time.NewTicker(visitorTTL)
	defer ticker.Stop()

	for range ticker.C {
		l.mu.Lock()

		for key, v := range l.visitors {
			if time.Since(v.lastSeen) > visitorTTL {
				delete(l.visitors, key)
			}
		}

		l.mu.Unlock()
	}
}

// clientIP returns the address to key the limiter on.
//
// It uses RemoteAddr and deliberately ignores X-Forwarded-For. That header is
// caller-supplied, so trusting it here would let anyone bypass the limit
// entirely by sending a different value on every request — which is worse than
// having no limiter at all, because it looks like there is one.
//
// Behind a proxy this must become "read X-Forwarded-For, but only from a known
// proxy address". That needs to know the proxy, which is deployment
// configuration this service does not have yet.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}

	return host
}
