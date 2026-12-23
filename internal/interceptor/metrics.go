package interceptor

import (
	"errors"
	"time"

	"github.com/alserok/lightrail/internal/masking"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	"github.com/alserok/lightrail/internal/schema/validator"
)

// requestTimer accumulates the outcome of one inspected HTTP request so a
// single deferred call records both the counter and the latency histogram.
// The zero value is usable; a nil recorder makes every method a no-op.
type requestTimer struct {
	m      *metricsotel.Recorder
	host   string
	method string
	start  time.Time
	result string
}

func newRequestTimer(m *metricsotel.Recorder, host, method string) *requestTimer {
	return &requestTimer{m: m, host: host, method: method, start: time.Now()}
}

// fail marks the request as rejected by a policy stage and records the failure.
// The first classification wins: later, more generic failures must not overwrite
// the specific reason the request was actually refused.
func (t *requestTimer) fail(stage string) {
	if t == nil {
		return
	}
	if t.result == "" {
		t.result = stage
		t.m.PolicyFailure(t.host, stage)
	}
}

// succeed marks the request as handled without a policy rejection.
func (t *requestTimer) succeed(result string) {
	if t == nil {
		return
	}
	if t.result == "" {
		t.result = result
	}
}

// done records the request outcome and its latency.
func (t *requestTimer) done() {
	if t == nil {
		return
	}
	result := t.result
	if result == "" {
		result = metricsotel.ResultUpstreamFailed
	}
	t.m.ObserveRequest(t.host, t.method, result, time.Since(t.start))
}

// classifyError maps a data-path error onto a stable metric outcome. It mirrors
// the JSON error codes written to the client so metrics and responses agree.
func classifyError(err error) string {
	if err == nil {
		return metricsotel.ResultAllowed
	}

	var schemaErr *validator.ValidationError
	switch {
	case errors.Is(err, validator.ErrNoMatchingRule):
		return metricsotel.ResultDenied
	case errors.As(err, &schemaErr):
		return metricsotel.ResultSchemaFailed
	case errors.Is(err, errBodyTooLarge):
		return metricsotel.ResultTooLarge
	case errors.Is(err, masking.ErrInvalidJSON):
		return metricsotel.ResultInvalidRequest
	case errors.Is(err, ErrTLSNotMasked),
		errors.Is(err, ErrMaskingUnsupportedProtocol),
		errors.Is(err, validator.ErrTLSNotIntercepted),
		errors.Is(err, validator.ErrUnsupportedProtocol):
		return metricsotel.ResultUnsupported
	default:
		return metricsotel.ResultUpstreamFailed
	}
}
