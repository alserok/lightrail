package otel

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

func TestClassifyError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ResultAllowed},
		{"no matching rule", errors.ErrNoMatchingRule, ResultDenied},
		{"wrapped no matching rule", fmt.Errorf("match: %w", errors.ErrNoMatchingRule), ResultDenied},
		{"schema validation", &validator.ValidationError{Host: "example.com", Err: io.ErrUnexpectedEOF}, ResultSchemaFailed},
		{"body too large", errors.ErrBodyTooLarge, ResultTooLarge},
		{"invalid JSON for masking", errors.ErrInvalidJSON, ResultInvalidRequest},
		{"malformed request", errors.ErrMalformedRequest, ResultInvalidRequest},
		{"unreadable request body", errors.ErrRequestBodyUnreadable, ResultInvalidRequest},
		{"masking failed", errors.ErrMaskingFailed, ResultMaskFailed},
		{"secret resolution failed", errors.ErrSecretResolutionFailed, ResultSecretFailed},
		{"tls not masked", errors.ErrTLSNotMasked, ResultUnsupported},
		{"masking unsupported protocol", errors.ErrMaskingUnsupportedProtocol, ResultUnsupported},
		{"generic", io.ErrUnexpectedEOF, ResultUpstreamFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyError(tc.err); got != tc.want {
				t.Fatalf("classifyError() = %q; want %q", got, tc.want)
			}
		})
	}
}

func TestRequestObserverFirstFailureWins(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(prev)
		_ = provider.Shutdown(context.Background())
	})

	r, err := NewRecorder("test")
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}

	timer := NewRequestObserver(r, "example.com", http.MethodGet)
	timer.Fail(errors.ErrNoMatchingRule)
	// A later, more generic failure must not overwrite the specific reason.
	timer.Fail(io.ErrUnexpectedEOF)
	timer.Succeed(ResultAllowed)
	timer.Done()

	if timer.result != ResultDenied {
		t.Fatalf("result = %q; want %q (first classification must win)", timer.result, ResultDenied)
	}
}

func TestRequestObserverNilSafe(t *testing.T) {
	var timer *requestObserver
	timer.Fail(errors.ErrNoMatchingRule)
	timer.Succeed(ResultAllowed)
	timer.Done()
}
