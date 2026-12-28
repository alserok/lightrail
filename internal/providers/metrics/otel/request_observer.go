package otel

import (
	e "errors"
	"time"

	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
)

type RequestObserver interface {
	Done()
	Fail(err error)
	Succeed(result string)
}

func NewRequestObserver(m *Recorder, host, method string) *requestObserver {
	return &requestObserver{m: m, host: host, method: method, start: time.Now()}
}

// requestObserver accumulates the outcome of one inspected HTTP request so a
// single deferred call records both the counter and the latency histogram.
// The zero value is usable; a nil recorder makes every method a no-op.
type requestObserver struct {
	m      *Recorder
	host   string
	method string
	start  time.Time
	result string
}

// Fail marks the request as rejected by a policy stage and records the failure.
// The first classification wins: later, more generic failures must not overwrite
// the specific reason the request was actually refused.
func (t *requestObserver) Fail(err error) {
	if t == nil {
		return
	}
	if t.result == "" {
		t.result = classifyError(err)
		t.m.PolicyFailure(t.host, t.result)
	}
}

// Succeed marks the request as handled without a policy rejection.
func (t *requestObserver) Succeed(result string) {
	if t == nil {
		return
	}
	if t.result == "" {
		t.result = result
	}
}

// Done records the request outcome and its latency.
func (t *requestObserver) Done() {
	if t == nil {
		return
	}
	result := t.result
	if result == "" {
		result = ResultUpstreamFailed
	}
	t.m.ObserveRequest(t.host, t.method, result, time.Since(t.start))
}

// classifyError maps a data-path error onto a stable metric outcome. It mirrors
// the JSON error codes written to the client so metrics and responses agree.
func classifyError(err error) string {
	if err == nil {
		return ResultAllowed
	}

	var schemaErr *validator.ValidationError
	var respSchemaErr *validator.ResponseValidationError
	switch {
	case e.Is(err, errors.ErrNoMatchingRule):
		return ResultDenied
	case e.As(err, &schemaErr):
		return ResultSchemaFailed
	case e.As(err, &respSchemaErr), e.Is(err, errors.ErrResponseSchemaFailed):
		return ResultResponseSchema
	case e.Is(err, errors.ErrDestinationDenied),
		e.Is(err, errors.ErrDestinationMismatch),
		e.Is(err, errors.ErrDomainDenied),
		e.Is(err, errors.ErrDNSTunneling):
		return ResultDestination
	case e.Is(err, errors.ErrRateLimited):
		return ResultRateLimited
	case e.Is(err, errors.ErrToolDenied):
		return ResultToolDenied
	case e.Is(err, errors.ErrUpstreamTLS):
		return ResultUpstreamFailed
	case e.Is(err, errors.ErrInvalidJSON),
		e.Is(err, errors.ErrMalformedRequest),
		e.Is(err, errors.ErrRequestBodyUnreadable):
		return ResultInvalidRequest
	case e.Is(err, errors.ErrBodyTooLarge):
		return ResultTooLarge
	case e.Is(err, errors.ErrMaskingFailed):
		return ResultMaskFailed
	case e.Is(err, errors.ErrSecretResolutionFailed):
		return ResultSecretFailed
	case e.Is(err, errors.ErrTLSNotMasked),
		e.Is(err, errors.ErrMaskingUnsupportedProtocol),
		e.Is(err, errors.ErrTLSNotIntercepted),
		e.Is(err, errors.ErrUnsupportedProtocol):
		return ResultUnsupported
	default:
		return ResultUpstreamFailed
	}
}
