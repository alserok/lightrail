package otel

import (
	"context"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Request outcomes recorded in the result attribute of lightrail.requests.
// These are stable identifiers: dashboards and alerts depend on them.
const (
	ResultAllowed        = "allowed"            // forwarded upstream successfully
	ResultCached         = "cached"             // served from the response cache
	ResultPassthrough    = "passthrough"        // relayed without inspection
	ResultDenied         = "denied"             // no rule matched the destination
	ResultSchemaFailed   = "schema_failed"      // body failed JSON Schema validation
	ResultTooLarge       = "too_large"          // body over max_request_bytes or max_response_bytes
	ResultInvalidRequest = "invalid_request"    // malformed request or unreadable body
	ResultSecretFailed   = "secret_failed"      // secret resolution blocked the request
	ResultMaskFailed     = "mask_failed"        // masking could not be applied
	ResultUpstreamFailed = "upstream_failed"    // dial/write/read of upstream failed
	ResultUnsupported    = "unsupported"        // protocol cannot satisfy the rule
	ResultDestination    = "destination_denied" // SSRF/destination binding or DNS policy denied
	ResultRateLimited    = "rate_limited"       // token bucket rejected the request
	ResultToolDenied     = "tool_denied"        // MCP/JSON-RPC policy rejected the call
	ResultResponseSchema = "response_schema_failed"
)

// Cache lookup outcomes.
const (
	CacheHit   = "hit"
	CacheMiss  = "miss"
	CacheError = "error" // backend failed; treated as a miss (fail open)
)

// Recorder writes data-path observations to OpenTelemetry instruments. A nil
// *Recorder is a valid no-op, so call sites instrument unconditionally and pay
// nothing when monitoring is disabled.
type Recorder struct {
	requests      metric.Int64Counter
	duration      metric.Float64Histogram
	requestBytes  metric.Int64Histogram
	responseBytes metric.Int64Histogram
	connections   metric.Int64Counter
	activeConns   metric.Int64UpDownCounter
	cacheLookups  metric.Int64Counter
	policyFails   metric.Int64Counter
	upstreamResp  metric.Int64Counter
}

// Meter is the shared instrumentation scope for Lightrail metrics.
func Meter() metric.Meter {
	return otel.Meter("lightrail")
}

// NewRecorder builds the instruments against the global MeterProvider. It must
// be called after InitMetrics so the instruments bind to the configured
// provider rather than the default no-op one.
//
// Instrument creation only fails on invalid names or units, which are fixed
// here, so an error indicates a programming mistake and is surfaced to the
// caller rather than silently producing a recorder that drops observations.
func NewRecorder(version string) (*Recorder, error) {
	m := Meter()
	r := &Recorder{}
	var err error

	if r.requests, err = m.Int64Counter(
		"lightrail.requests",
		metric.WithDescription("Inspected egress requests by host, method, and outcome."),
		metric.WithUnit("{request}"),
	); err != nil {
		return nil, err
	}

	if r.duration, err = m.Float64Histogram(
		"lightrail.request.duration",
		metric.WithDescription("Time to fully handle an inspected egress request."),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(
			0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30,
		),
	); err != nil {
		return nil, err
	}

	if r.requestBytes, err = m.Int64Histogram(
		"lightrail.request.body.size",
		metric.WithDescription("Request body size after masking and secret injection."),
		metric.WithUnit("By"),
		metric.WithExplicitBucketBoundaries(256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216),
	); err != nil {
		return nil, err
	}

	if r.responseBytes, err = m.Int64Histogram(
		"lightrail.response.body.size",
		metric.WithDescription("Response body size written to the client."),
		metric.WithUnit("By"),
		metric.WithExplicitBucketBoundaries(256, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216),
	); err != nil {
		return nil, err
	}

	if r.connections, err = m.Int64Counter(
		"lightrail.connections",
		metric.WithDescription("Accepted egress connections by detected protocol."),
		metric.WithUnit("{connection}"),
	); err != nil {
		return nil, err
	}

	if r.activeConns, err = m.Int64UpDownCounter(
		"lightrail.connections.active",
		metric.WithDescription("Egress connections currently being handled."),
		metric.WithUnit("{connection}"),
	); err != nil {
		return nil, err
	}

	if r.cacheLookups, err = m.Int64Counter(
		"lightrail.cache.lookups",
		metric.WithDescription("Response cache lookups by host and outcome."),
		metric.WithUnit("{lookup}"),
	); err != nil {
		return nil, err
	}

	if r.policyFails, err = m.Int64Counter(
		"lightrail.policy.failures",
		metric.WithDescription("Requests rejected by a policy stage."),
		metric.WithUnit("{request}"),
	); err != nil {
		return nil, err
	}

	if r.upstreamResp, err = m.Int64Counter(
		"lightrail.upstream.responses",
		metric.WithDescription("Upstream responses by host and HTTP status class."),
		metric.WithUnit("{response}"),
	); err != nil {
		return nil, err
	}

	if version == "" {
		version = "dev"
	}
	buildInfo, err := m.Int64Counter(
		"lightrail.build.info",
		metric.WithDescription("Build metadata; always incremented once at startup."),
		metric.WithUnit("{build}"),
	)
	if err != nil {
		return nil, err
	}
	buildInfo.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("version", version),
	))

	return r, nil
}

// ConnectionAccepted increments the active-connection gauge. The protocol is
// not yet known at accept time; ProtocolDetected records it once peeked.
func (r *Recorder) ConnectionAccepted() {
	if r == nil {
		return
	}
	r.activeConns.Add(context.Background(), 1)
}

// ConnectionFinished decrements the active-connection gauge.
func (r *Recorder) ConnectionFinished() {
	if r == nil {
		return
	}
	r.activeConns.Add(context.Background(), -1)
}

// ProtocolDetected counts a connection by the protocol its first bytes showed.
func (r *Recorder) ProtocolDetected(protocol string) {
	if r == nil {
		return
	}
	r.connections.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("protocol", protocol),
	))
}

// ObserveRequest records a completed inspected request and its latency.
func (r *Recorder) ObserveRequest(host, method, result string, d time.Duration) {
	if r == nil {
		return
	}
	ctx := context.Background()
	r.requests.Add(ctx, 1, metric.WithAttributes(
		attribute.String("host", host),
		attribute.String("method", method),
		attribute.String("result", result),
	))
	r.duration.Record(ctx, d.Seconds(), metric.WithAttributes(
		attribute.String("host", host),
		attribute.String("result", result),
	))
}

// ObserveRequestBody records the outbound request body size.
func (r *Recorder) ObserveRequestBody(host string, n int) {
	if r == nil || n < 0 {
		return
	}
	r.requestBytes.Record(context.Background(), int64(n), metric.WithAttributes(
		attribute.String("host", host),
	))
}

// ObserveResponseBody records the response body size written to the client.
func (r *Recorder) ObserveResponseBody(host string, n int) {
	if r == nil || n < 0 {
		return
	}
	r.responseBytes.Record(context.Background(), int64(n), metric.WithAttributes(
		attribute.String("host", host),
	))
}

// CacheLookup records a response cache lookup outcome.
func (r *Recorder) CacheLookup(host, outcome string) {
	if r == nil {
		return
	}
	r.cacheLookups.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("host", host),
		attribute.String("outcome", outcome),
	))
}

// PolicyFailure records a request rejected by a policy stage.
func (r *Recorder) PolicyFailure(host, stage string) {
	if r == nil {
		return
	}
	r.policyFails.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("host", host),
		attribute.String("stage", stage),
	))
}

// UpstreamResponse records an upstream response status class such as "2xx".
func (r *Recorder) UpstreamResponse(host string, statusCode int) {
	if r == nil {
		return
	}
	r.upstreamResp.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String("host", host),
		attribute.String("status_class", StatusClass(statusCode)),
	))
}

// StatusClass buckets an HTTP status code into "2xx", "4xx", etc. Codes outside
// the valid range become "unknown" rather than inventing a bucket.
func StatusClass(code int) string {
	switch {
	case code >= 100 && code < 200:
		return "1xx"
	case code >= 200 && code < 300:
		return "2xx"
	case code >= 300 && code < 400:
		return "3xx"
	case code >= 400 && code < 500:
		return "4xx"
	case code >= 500 && code < 600:
		return "5xx"
	default:
		return "unknown"
	}
}
