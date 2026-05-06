package middleware

import (
	"context"
	"log/slog"
)

// contextHandler copies request-scoped values off the context and onto every
// log record.
//
// Without it, only code holding a request-scoped logger can emit a request_id,
// which in practice means the deep call sites — the ones actually worth
// correlating — log without one. With it, any slog call given the request
// context is correlated automatically.
type contextHandler struct {
	slog.Handler
}

// NewContextLogHandler wraps a handler so records carry the correlation ID
// from their context.
func NewContextLogHandler(next slog.Handler) slog.Handler {
	return contextHandler{Handler: next}
}

func (h contextHandler) Handle(ctx context.Context, record slog.Record) error {
	if id := RequestIDFrom(ctx); id != "" {
		record.AddAttrs(slog.String("request_id", id))
	}

	return h.Handler.Handle(ctx, record)
}

// WithAttrs and WithGroup must rewrap, otherwise a logger derived with
// logger.With(...) quietly loses the context enrichment.
func (h contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return contextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h contextHandler) WithGroup(name string) slog.Handler {
	return contextHandler{Handler: h.Handler.WithGroup(name)}
}
