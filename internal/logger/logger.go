package logger

import (
	"context"
	"io"
	"log/slog"
	"strings"
)

// Logger is the structured logging interface used by the data plane.
// Implementations must be safe for concurrent use.
type Logger interface {
	Info(msg string, keysAndValues ...interface{})
	Debug(msg string, keysAndValues ...interface{})
	Error(msg string, keysAndValues ...interface{})
	Warn(msg string, keysAndValues ...interface{})
}

// New returns a JSON logger writing to w. An empty level defaults to info.
func New(w io.Writer, level string) (Logger, error) {
	l, err := newSlog(w, level, "json")
	if err != nil {
		return nil, err
	}

	return l, nil
}

type contextKey struct{}

// WrapContext returns a copy of ctx carrying logger.
func WrapContext(ctx context.Context, logger Logger) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = nopLogger{}
	}
	return context.WithValue(ctx, contextKey{}, logger)
}

// UnwrapContext returns the logger stored in ctx, or a no-op Logger when the
// context carries none.
func UnwrapContext(ctx context.Context) Logger {
	if ctx == nil {
		return nopLogger{}
	}
	if logger, ok := ctx.Value(contextKey{}).(Logger); ok && logger != nil {
		return logger
	}
	return nopLogger{}
}

type nopLogger struct{}

func (nopLogger) Info(string, ...interface{})  {}
func (nopLogger) Debug(string, ...interface{}) {}
func (nopLogger) Error(string, ...interface{}) {}
func (nopLogger) Warn(string, ...interface{})  {}

func isSensitive(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "secret", "token", "password", "authorization", "api_key", "apikey",
		"private_key", "client_secret", "access_token", "refresh_token",
		"cookie", "set-cookie", "x-api-key":
		return true
	}
	for _, suffix := range []string{"_secret", "_token", "_password", "_api_key", "_private_key", "_cookie"} {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

func redactAttr(_ []string, attr slog.Attr) slog.Attr {
	if isSensitive(attr.Key) {
		return slog.String(attr.Key, "[REDACTED]")
	}
	return attr
}
