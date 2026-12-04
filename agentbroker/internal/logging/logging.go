// Package logging configures PAMvMCP's structured operational logs: slog to
// stdout, one line per request and per brokered call, tagged by service so a
// SIEM can filter them. These are separate from the security audit trail, which
// lives in the store and is hash-chained; secrets never appear in either.
package logging

import (
	"log/slog"
	"os"
	"strings"
)

// Setup installs the process-wide logger. level is debug|info|warn|error
// (default info); format is json|text (default json).
func Setup(level, format string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: parseLevel(level)}
	var h slog.Handler
	if strings.EqualFold(format, "text") {
		h = slog.NewTextHandler(os.Stdout, opts)
	} else {
		h = slog.NewJSONHandler(os.Stdout, opts)
	}
	logger := slog.New(h)
	slog.SetDefault(logger)
	return logger
}

// Component returns the default logger tagged service=name.
func Component(name string) *slog.Logger {
	return slog.Default().With("service", name)
}

func parseLevel(level string) slog.Level {
	switch strings.ToLower(level) {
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
