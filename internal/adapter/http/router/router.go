// Package router assembles the HTTP surface: middleware chain, routes and the
// handlers behind them.
//
// It lives in its own package rather than in a file called http so that
// nothing here has to import net/http under an alias.
package router

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Chuks-ked/user-service/internal/adapter/http/handler"
	"github.com/Chuks-ked/user-service/internal/adapter/http/middleware"
	"github.com/Chuks-ked/user-service/internal/security"
)

// Dependencies is everything the router needs. Passing a struct rather than a
// growing list of positional arguments means adding a handler later does not
// touch every call site.
type Dependencies struct {
	Logger *slog.Logger

	Auth   *handler.AuthHandler
	Users  *handler.UserHandler
	Health *handler.HealthHandler

	// Verifier gates every protected route.
	Verifier security.TokenVerifier

	// RequestTimeout bounds a single request. Zero disables the bound.
	RequestTimeout time.Duration
	// CORSAllowedOrigins is the exact list of origins allowed to call this API
	// from a browser. Empty means none.
	CORSAllowedOrigins []string

	AuthRateLimitPerMinute int
	AuthRateLimitBurst     int

	// EnableHSTS should be true only where the service is genuinely served
	// over TLS. See middleware.SecureHeaders for why it is not automatic.
	EnableHSTS bool
}

// Probe paths sit outside /api/v1 on purpose. They are operational endpoints
// for the orchestrator, not part of the public API, so they must not be
// versioned alongside it.
const (
	pathLiveness  = "/healthz"
	pathReadiness = "/readyz"
)

// New builds the HTTP handler for the service.
func New(deps Dependencies) http.Handler {
	r := chi.NewRouter()

	// Order is not cosmetic here.
	//
	// RequestID runs first so everything downstream, including the logger, can
	// see the correlation ID.
	//
	// RequestLogger runs before Recoverer so its deferred log line unwinds
	// last and therefore records the 500 that Recoverer wrote. Swap the two
	// and a panicking request is logged with the status it never sent.
	r.Use(middleware.RequestID)
	r.Use(middleware.SecureHeaders(deps.EnableHSTS))
	r.Use(middleware.RequestLogger(deps.Logger, pathLiveness, pathReadiness))
	r.Use(middleware.Recoverer(deps.Logger))
	r.Use(middleware.CORS(deps.CORSAllowedOrigins))
	r.Use(middleware.Timeout(deps.RequestTimeout))

	r.NotFound(handler.NotFound)
	r.MethodNotAllowed(handler.MethodNotAllowed)

	r.Get(pathLiveness, deps.Health.Live)
	r.Get(pathReadiness, deps.Health.Ready)

	r.Route("/api/v1", func(r chi.Router) {
		// Public. Anything reachable without a token lives in this block and
		// nowhere else, so the attack surface is one short list rather than
		// something to be reconstructed by reading every handler.
		r.Route("/auth", func(r chi.Router) {
			// Throttled, and only here. These are the two endpoints reachable
			// without a token, so they are the two that a credential-stuffing
			// or mass-signup script would aim at.
			r.Use(middleware.RateLimit(deps.AuthRateLimitPerMinute, deps.AuthRateLimitBurst))

			r.Post("/register", deps.Auth.Register)
			r.Post("/login", deps.Auth.Login)
		})

		r.Route("/users", func(r chi.Router) {
			// Protected. The Group scopes Authenticate to these routes only,
			// and because it is a gate rather than a per-handler check, a new
			// route added inside this block is protected by default —
			// the safe direction for a mistake to fall in.
			r.Group(func(r chi.Router) {
				r.Use(middleware.Authenticate(deps.Verifier))

				r.Get("/me", deps.Users.Me)
				r.Put("/me", deps.Users.UpdateMe)
				r.Delete("/me", deps.Users.DeleteMe)
				r.Patch("/me/password", deps.Users.ChangePassword)
			})

			// Public, and declared after /me so the static segment wins. chi
			// prefers a literal over a parameter regardless of order, but
			// relying on that silently would be a trap for the next person.
			r.Get("/{id}", deps.Users.GetByID)
		})
	})

	return r
}
