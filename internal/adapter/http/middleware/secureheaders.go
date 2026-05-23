package middleware

import (
	"net/http"
	"strconv"
	"time"
)

// hstsMaxAge is how long a browser should refuse to talk to this host over
// plain HTTP once it has seen the header. Two years is the commonly required
// minimum for preload lists.
const hstsMaxAge = 2 * 365 * 24 * time.Hour

// SecureHeaders sets the response headers that constrain what a browser will
// do with our replies.
//
// This is a JSON API, so most of these are about what happens when a response
// ends up somewhere it was never meant to be — rendered as a document,
// embedded in a frame, or sniffed into a script.
//
// enableHSTS is separate because Strict-Transport-Security is close to
// irreversible: a browser that has seen it will refuse plain HTTP to this host
// for the whole max-age, cached locally, with no way to reach back and undo
// it. Sending it from a development server on http://localhost is a good way
// to break every other project on that port.
func SecureHeaders(enableHSTS bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := w.Header()

			// Without this a browser may ignore our Content-Type and guess.
			// A JSON body containing attacker-supplied text that gets sniffed
			// as HTML is the whole content-sniffing XSS class.
			header.Set("X-Content-Type-Options", "nosniff")

			// Nothing here should ever be framed. Belt and braces alongside
			// the CSP below, for older browsers that ignore frame-ancestors.
			header.Set("X-Frame-Options", "DENY")

			// Do not leak the URL of the page that triggered a request to a
			// third party. On an auth service, referrers can carry tokens
			// that ended up in a query string somewhere upstream.
			header.Set("Referrer-Policy", "no-referrer")

			// An API that returns only JSON should not be able to load or
			// execute anything at all. If a response is ever rendered as a
			// document, this makes it inert.
			header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

			if enableHSTS {
				header.Set("Strict-Transport-Security",
					"max-age="+strconv.Itoa(int(hstsMaxAge.Seconds()))+"; includeSubDomains")
			}

			next.ServeHTTP(w, r)
		})
	}
}
