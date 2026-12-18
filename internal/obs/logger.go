// Package obs constructs structured JSON slog loggers for Grove edge components.
package obs

import (
	"log/slog"
	"os"
	"strings"
)

// NewLogger creates a JSON stdout logger honoring APP_LOG_LEVEL / LOG_LEVEL (default INFO).
func NewLogger() *slog.Logger {
	level := slog.LevelInfo
	for _, env := range []string{"APP_LOG_LEVEL", "LOG_LEVEL"} {
		raw := strings.TrimSpace(os.Getenv(env))
		if raw == "" {
			continue
		}
		var parsed slog.Level
		if err := parsed.UnmarshalText([]byte(strings.ToUpper(raw))); err == nil {
			level = parsed
			break
		}
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
}
