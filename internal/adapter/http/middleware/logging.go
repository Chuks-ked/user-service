package middleware

import (
	"log/slog"
	"net/http"
	"time"
)

// responseRecorder remembers what was written so the middleware can log it.
//
// net/http gives a handler no way to ask what status it already sent, so the
// only way to log one is to sit in front of WriteHeader and note it down.
type responseRecorder struct {
	http.ResponseWriter

	status int
	bytes  int
}

func (rec *responseRecorder) WriteHeader(status int) {
	// Only the first WriteHeader counts; net/http ignores later ones, and the
	// log should agree with what the client actually received.
	if rec.status == 0 {
		rec.status = status
	}

	rec.ResponseWriter.WriteHeader(status)
}

func (rec *responseRecorder) Write(b []byte) (int, error) {
	// A handler that writes without calling WriteHeader has implicitly sent a
	// 200, and the recorder has to make the same assumption.
	if rec.status == 0 {
		rec.status = http.StatusOK
	}

	n, err := rec.ResponseWriter.Write(b)
	rec.bytes += n

	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer, so wrapping
// does not cost the handler access to flushing or deadlines.
func (rec *responseRecorder) Unwrap() http.ResponseWriter { return rec.ResponseWriter }

// RequestLogger logs one structured line per completed request.
//
// One line per request, not one on the way in and one on the way out: a single
// record carrying the status and the duration is far easier to aggregate, and
// it halves the log volume.
//
// Note what is absent. There is no request body, no Authorization header and
// no query string on this service — the bodies are passwords, the header is a
// bearer token, and logging either would put credentials in plain text
// somewhere they will be retained far longer than any token's lifetime.
func RequestLogger(logger *slog.Logger, quiet ...string) func(http.Handler) http.Handler {
	silent := make(map[string]struct{}, len(quiet))
	for _, path := range quiet {
		silent[path] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &responseRecorder{ResponseWriter: w}

			defer func() {
				status := rec.status
				if status == 0 {
					status = http.StatusOK
				}

				// Probe endpoints are hit every few seconds forever, and left
				// unfiltered they bury every line somebody needs to read.
				// Failures on those paths are still logged.
				if _, isQuiet := silent[r.URL.Path]; isQuiet && status < http.StatusInternalServerError {
					return
				}

				level := slog.LevelInfo

				switch {
				case status >= http.StatusInternalServerError:
					level = slog.LevelError
				case status >= http.StatusBadRequest:
					level = slog.LevelWarn
				}

				attrs := []slog.Attr{
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Int("status", status),
					slog.Int("bytes", rec.bytes),
					slog.Duration("duration", time.Since(start)),
					slog.String("remote_addr", r.RemoteAddr),
				}

				// The authenticated user, when there is one. This is the field
				// that makes an audit trail possible, and it is safe to log
				// because it is an opaque id rather than a credential.
				if claims, ok := ClaimsFrom(r.Context()); ok {
					attrs = append(attrs, slog.String("user_id", claims.UserID.String()))
				}

				logger.LogAttrs(r.Context(), level, "http request", attrs...)
			}()

			next.ServeHTTP(rec, r)
		})
	}
}
