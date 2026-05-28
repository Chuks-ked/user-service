package platform

import (
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/Chuks-ked/user-service/internal/config"
)

// NewLogHandler builds the base slog handler for the process, writing to
// stdout.
func NewLogHandler(cfg config.Config) slog.Handler {
	return NewLogHandlerTo(os.Stdout, cfg)
}

// NewLogHandlerTo builds the handler against an explicit writer.
//
// The seam exists so the redaction below can be tested. A control nobody can
// observe failing is not a control, and this one is the last thing standing
// between a careless log call and a password in a log aggregator.
//
// Development gets human-readable text; everything else gets JSON, because a
// log aggregator can index structured fields and cannot index prose.
func NewLogHandlerTo(w io.Writer, cfg config.Config) slog.Handler {
	opts := &slog.HandlerOptions{
		Level: parseLevel(cfg.LogLevel),
		// ReplaceAttr is the last line of defence against a credential
		// reaching the log. Nothing in this service should ever put a
		// password, a hash or a token into a log record — but this service
		// handles all three, and "should never" is not a control.
		ReplaceAttr: redactSensitive,
	}

	if cfg.IsDevelopment() {
		return slog.NewTextHandler(w, opts)
	}

	return slog.NewJSONHandler(w, opts)
}

// sensitiveKeys are attribute names whose values are replaced with a marker.
var sensitiveKeys = map[string]struct{}{
	"password":         {},
	"new_password":     {},
	"current_password": {},
	"password_hash":    {},
	"token":            {},
	"access_token":     {},
	"authorization":    {},
	"jwt":              {},
	"secret":           {},
}

// redactSensitive blanks the value of any attribute with a sensitive name.
//
// It matches on the key, not the value, so it cannot accidentally redact
// something harmless — and it is deliberately not clever: a log line that
// wrote a whole struct would slip past it. The real defence is the wire types
// that keep these fields out of loggable structs in the first place.
func redactSensitive(_ []string, attr slog.Attr) slog.Attr {
	if _, sensitive := sensitiveKeys[strings.ToLower(attr.Key)]; sensitive {
		return slog.String(attr.Key, "[REDACTED]")
	}

	return attr
}

// parseLevel maps a configured level name onto a slog level, falling back to
// info. An unrecognised level is not worth refusing to start over.
func parseLevel(name string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
