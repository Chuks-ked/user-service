package middleware

import (
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"
)

// panicResponse is written as a literal rather than built with the handler
// package's helpers, because the one thing this middleware must never do is
// panic while handling a panic.
const panicResponse = `{"error":{"code":"INTERNAL_ERROR","message":"An unexpected error occurred"}}`

// Recoverer turns a panic in a handler into a 500 instead of a dropped
// connection.
//
// net/http already recovers panics so one bad request cannot take the process
// down, but it closes the connection without a response. The client sees a
// transport error rather than a status, which is much harder to debug from the
// outside.
func Recoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				recovered := recover()
				if recovered == nil {
					return
				}

				// http.ErrAbortHandler is how a handler deliberately gives up
				// on a connection. Swallowing it would break that contract, so
				// it is passed straight back to net/http.
				if err, ok := recovered.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(recovered)
				}

				logger.ErrorContext(r.Context(), "recovered from panic",
					slog.Any("panic", recovered),
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					// The stack is the whole point of the log line; without it
					// there is nothing to go on but the panic value.
					slog.String("stack", string(debug.Stack())),
				)

				// If the handler already started writing, the status is gone
				// and anything more would corrupt the body.
				if headerWritten(w) {
					return
				}

				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(panicResponse))
			}()

			next.ServeHTTP(w, r)
		})
	}
}

// headerWritten reports whether the response has already begun.
//
// It relies on the recorder installed by RequestLogger. When that middleware
// is not in the chain there is no way to know, and the safe assumption is that
// nothing has been written — writing a 500 that net/http then ignores is
// harmless, whereas staying silent would leave the client with nothing.
func headerWritten(w http.ResponseWriter) bool {
	rec, ok := w.(*responseRecorder)

	return ok && rec.status != 0
}
