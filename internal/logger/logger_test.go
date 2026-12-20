package logger

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

type recordingLogger struct {
	messages []string
}

func (r *recordingLogger) Info(msg string, _ ...interface{}) {
	r.messages = append(r.messages, "info:"+msg)
}
func (r *recordingLogger) Debug(msg string, _ ...interface{}) {
	r.messages = append(r.messages, "debug:"+msg)
}
func (r *recordingLogger) Error(msg string, _ ...interface{}) {
	r.messages = append(r.messages, "error:"+msg)
}
func (r *recordingLogger) Warn(msg string, _ ...interface{}) {
	r.messages = append(r.messages, "warn:"+msg)
}

func TestNewWritesJSON(t *testing.T) {
	var buf bytes.Buffer

	l, err := New(&buf, "")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	l.Info("hello", "key", "value")

	out := buf.String()
	for _, want := range []string{`"level":"INFO"`, `"msg":"hello"`, `"key":"value"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output %q does not contain %q", out, want)
		}
	}
}

func TestNewTextWritesText(t *testing.T) {
	var buf bytes.Buffer

	l, err := NewText(&buf, "info")
	if err != nil {
		t.Fatalf("NewText() error = %v", err)
	}

	l.Info("hello", "key", "value")

	out := buf.String()
	for _, want := range []string{"level=INFO", "msg=hello", "key=value"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output %q does not contain %q", out, want)
		}
	}
	if strings.Contains(out, "{") {
		t.Fatalf("NewText() produced JSON output: %q", out)
	}
}

func TestNewFiltersBelowLevel(t *testing.T) {
	var buf bytes.Buffer

	l, err := New(&buf, "warn")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	l.Debug("debug-message")
	l.Info("info-message")
	l.Warn("warn-message")
	l.Error("error-message")

	out := buf.String()
	for _, suppressed := range []string{"debug-message", "info-message"} {
		if strings.Contains(out, suppressed) {
			t.Fatalf("log output %q contains suppressed %q", out, suppressed)
		}
	}
	for _, emitted := range []string{"warn-message", "error-message"} {
		if !strings.Contains(out, emitted) {
			t.Fatalf("log output %q does not contain %q", out, emitted)
		}
	}
}

func TestNewRedactsSecrets(t *testing.T) {
	var buf bytes.Buffer

	l, err := New(&buf, "debug")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	l.Info("test",
		"password", "hunter2",
		"db_password", "postgres",
		"Authorization", "Bearer abc",
		"x-api-key", "key-123",
		"safe", "banana",
	)

	out := buf.String()
	for _, secret := range []string{"hunter2", "postgres", "Bearer abc", "key-123"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log output leaked %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("log output missing redaction marker: %s", out)
	}
	if !strings.Contains(out, "banana") {
		t.Fatalf("log output over-redacted: %s", out)
	}
}

func TestIsSensitive(t *testing.T) {
	for _, key := range []string{
		"secret", "token", "password", "authorization", "api_key", "apikey",
		"private_key", "client_secret", "access_token", "refresh_token",
		"cookie", "set-cookie", "x-api-key",
		"PASSWORD", " db_password ", "service_token", "app_api_key", "session_cookie",
	} {
		if !isSensitive(key) {
			t.Errorf("isSensitive(%q) = false, want true", key)
		}
	}

	for _, key := range []string{"user", "monkey", "key", "message", "secretary", "tokens"} {
		if isSensitive(key) {
			t.Errorf("isSensitive(%q) = true, want false", key)
		}
	}
}

func TestNewSlogDefaultsAndFormats(t *testing.T) {
	var jsonBuf bytes.Buffer
	l, err := NewSlog(&jsonBuf, "", "")
	if err != nil {
		t.Fatalf("NewSlog() error = %v", err)
	}
	l.Info("default-json")
	if !strings.Contains(jsonBuf.String(), `"msg":"default-json"`) {
		t.Fatalf("default format is not JSON: %s", jsonBuf.String())
	}

	var textBuf bytes.Buffer
	l, err = NewSlog(&textBuf, "warning", "text")
	if err != nil {
		t.Fatalf("NewSlog() error = %v", err)
	}
	l.Warn("forced-text")
	if !strings.Contains(textBuf.String(), "msg=forced-text") {
		t.Fatalf("format is not text: %s", textBuf.String())
	}
}

func TestNewSlogInvalidOptions(t *testing.T) {
	if _, err := NewSlog(&bytes.Buffer{}, "verbose", "json"); err == nil {
		t.Fatal("NewSlog() error = nil for invalid level")
	}
	if _, err := NewSlog(&bytes.Buffer{}, "info", "xml"); err == nil {
		t.Fatal("NewSlog() error = nil for invalid format")
	}
}

func TestNewSlogNilWriter(t *testing.T) {
	l, err := NewSlog(nil, "info", "json")
	if err != nil {
		t.Fatalf("NewSlog(nil) error = %v", err)
	}
	if l == nil {
		t.Fatal("NewSlog(nil) returned nil logger")
	}
	l.Info("discarded")
}

func TestParseLevel(t *testing.T) {
	tests := map[string]slog.Level{
		"":        slog.LevelInfo,
		"info":    slog.LevelInfo,
		"DEBUG":   slog.LevelDebug,
		" Warn ":  slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
	}

	for input, want := range tests {
		got, err := parseLevel(input)
		if err != nil {
			t.Fatalf("parseLevel(%q) error = %v", input, err)
		}
		if got != want {
			t.Errorf("parseLevel(%q) = %v, want %v", input, got, want)
		}
	}

	if _, err := parseLevel("trace"); err == nil {
		t.Fatal("parseLevel(\"trace\") error = nil")
	}
}

func TestMustNewPanicsOnInvalidLevel(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("MustNew() did not panic")
		}
	}()
	_ = MustNew(&bytes.Buffer{}, "verbose")
}

func TestMustNewReturnsLogger(t *testing.T) {
	var buf bytes.Buffer
	l := MustNew(&buf, "debug")
	if l == nil {
		t.Fatal("MustNew() returned nil")
	}
	l.Debug("works")
	if !strings.Contains(buf.String(), "works") {
		t.Fatalf("MustNew() logger did not write: %s", buf.String())
	}
}

func TestFromSlogNilIsNoOp(t *testing.T) {
	if _, ok := FromSlog(nil).(nopLogger); !ok {
		t.Fatal("FromSlog(nil) does not return a no-op logger")
	}
}

func TestFromSlogWrites(t *testing.T) {
	var buf bytes.Buffer
	l := FromSlog(slog.New(slog.NewJSONHandler(&buf, nil)))
	l.Error("boom", "code", 500)
	if !strings.Contains(buf.String(), `"msg":"boom"`) {
		t.Fatalf("FromSlog() logger did not write: %s", buf.String())
	}
}

func TestContextRoundTrip(t *testing.T) {
	want := &recordingLogger{}
	ctx := WrapContext(context.Background(), want)

	got := UnwrapContext(ctx)
	if got != want {
		t.Fatalf("UnwrapContext() = %#v, want the wrapped logger", got)
	}

	got.Info("through-context")
	if len(want.messages) != 1 || want.messages[0] != "info:through-context" {
		t.Fatalf("wrapped logger messages = %#v", want.messages)
	}
}

func TestWrapContextNilContext(t *testing.T) {
	want := &recordingLogger{}
	ctx := WrapContext(nil, want)
	if ctx == nil {
		t.Fatal("WrapContext(nil) returned nil context")
	}
	if got := UnwrapContext(ctx); got != want {
		t.Fatalf("UnwrapContext() = %#v, want wrapped logger", got)
	}
}

func TestUnwrapContextFallbacks(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"nil":         nil,
		"background":  context.Background(),
		"foreign key": context.WithValue(context.Background(), struct{}{}, &recordingLogger{}),
		"nil value":   context.WithValue(context.Background(), contextKey{}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := UnwrapContext(ctx).(nopLogger); !ok {
				t.Fatalf("UnwrapContext() did not fall back to a no-op logger")
			}
		})
	}
}

func TestWrapContextNilLogger(t *testing.T) {
	ctx := WrapContext(context.Background(), nil)
	if _, ok := UnwrapContext(ctx).(nopLogger); !ok {
		t.Fatal("WrapContext(nil logger) did not store a no-op logger")
	}
}

func TestNoOpLoggerDoesNotPanic(t *testing.T) {
	l := UnwrapContext(context.Background())
	l.Info("info", "k", "v")
	l.Debug("debug", "k", "v")
	l.Warn("warn", "k", "v")
	l.Error("error", "k", "v")
}
