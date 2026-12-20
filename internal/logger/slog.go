// Package logger provides the structured logging abstraction and its
// slog-backed implementation.
package logger

import (
	"context"
	"fmt"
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
	l, err := NewSlog(w, level, "json")
	if err != nil {
		return nil, err
	}
	return FromSlog(l), nil
}

// NewText returns a human-readable text logger writing to w.
func NewText(w io.Writer, level string) (Logger, error) {
	l, err := NewSlog(w, level, "text")
	if err != nil {
		return nil, err
	}
	return FromSlog(l), nil
}

// MustNew is like New but panics on error.
func MustNew(w io.Writer, level string) Logger {
	l, err := New(w, level)
	if err != nil {
		panic(err)
	}
	return l
}

// FromSlog adapts an existing slog logger. A nil logger yields a no-op Logger.
func FromSlog(l *slog.Logger) Logger {
	if l == nil {
		return nopLogger{}
	}
	return &slogLogger{logger: l}
}

// NewSlog builds a slog.Logger with secret redaction applied to every record.
// An empty level defaults to info and an empty format defaults to JSON.
func NewSlog(w io.Writer, level, format string) (*slog.Logger, error) {
	parsed, err := parseLevel(level)
	if err != nil {
		return nil, err
	}
	if w == nil {
		w = io.Discard
	}

	opts := &slog.HandlerOptions{
		Level:       parsed,
		ReplaceAttr: redactAttr,
	}

	var handler slog.Handler
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "":
		handler = slog.NewJSONHandler(w, opts)
	case "text":
		handler = slog.NewTextHandler(w, opts)
	default:
		return nil, fmt.Errorf("unsupported log format %q", format)
	}
	return slog.New(handler), nil
}

func parseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("unsupported log level %q", level)
	}
}

type slogLogger struct {
	logger *slog.Logger
}

func (l *slogLogger) Info(msg string, keysAndValues ...interface{}) {
	l.logger.Info(msg, keysAndValues...)
}

func (l *slogLogger) Debug(msg string, keysAndValues ...interface{}) {
	l.logger.Debug(msg, keysAndValues...)
}

func (l *slogLogger) Error(msg string, keysAndValues ...interface{}) {
	l.logger.Error(msg, keysAndValues...)
}

func (l *slogLogger) Warn(msg string, keysAndValues ...interface{}) {
	l.logger.Warn(msg, keysAndValues...)
}

type nopLogger struct{}

func (nopLogger) Info(string, ...interface{})  {}
func (nopLogger) Debug(string, ...interface{}) {}
func (nopLogger) Error(string, ...interface{}) {}
func (nopLogger) Warn(string, ...interface{})  {}

func redactAttr(_ []string, attr slog.Attr) slog.Attr {
	if isSensitive(attr.Key) {
		return slog.String(attr.Key, "[REDACTED]")
	}
	return attr
}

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
