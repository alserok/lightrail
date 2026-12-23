package interceptor

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/config"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// unvalidatedRule builds a rule with no JSON Schema at all. endpointRule takes
// a map, so passing nil yields a typed-nil interface that compiles to an empty
// schema; this helper leaves Schema genuinely unset so bodyless GETs pass.
func unvalidatedRule(host string) config.Rule {
	return config.Rule{
		Endpoint: config.Endpoint{Value: host},
		Rule: &config.TrafficRule{
			MaxRequestBytes: 1024,
			UpstreamTimeout: config.Duration(5 * time.Second),
		},
	}
}

// withMetrics binds a ManualReader-backed MeterProvider and attaches a recorder
// to the interceptor. A manual reader makes assertions deterministic: there is
// no export interval to wait for.
func withMetrics(t *testing.T, i *interceptor) func() metricdata.ResourceMetrics {
	t.Helper()

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(prev)
		_ = provider.Shutdown(context.Background())
	})

	r, err := metricsotel.NewRecorder("test")
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}
	i.SetMetrics(r)

	return func() metricdata.ResourceMetrics {
		t.Helper()
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatalf("Collect() error = %v", err)
		}
		return rm
	}
}

// metricSum adds the values of every data point of an int64 sum whose
// attributes contain all wanted key/value pairs. A nil want matches all
// points, which totals the metric.
func metricSum(t *testing.T, rm metricdata.ResourceMetrics, name string, want map[string]string) int64 {
	t.Helper()

	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("metric %q is %T; want Sum[int64]", name, m.Data)
			}
			var total int64
			for _, dp := range sum.DataPoints {
				if attrsMatch(dp.Attributes, want) {
					total += dp.Value
				}
			}
			return total
		}
	}
	return 0
}

func attrsMatch(set attribute.Set, want map[string]string) bool {
	for k, v := range want {
		got, ok := set.Value(attribute.Key(k))
		if !ok || got.AsString() != v {
			return false
		}
	}
	return true
}

// awaitRequests polls until the request counter reaches n. sendHTTP returns as
// soon as the response is read, which can precede the deferred observer.Done()
// unwinding; waiting keeps assertions off that race. It returns the gathered
// metrics so callers can also assert on them.
func awaitRequests(t *testing.T, gather func() metricdata.ResourceMetrics, n int64) metricdata.ResourceMetrics {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	var rm metricdata.ResourceMetrics
	for time.Now().Before(deadline) {
		rm = gather()
		if total := metricSum(t, rm, "lightrail.requests", nil); total >= n {
			return rm
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("request counter never reached %d", n)
	return rm
}

// assertSingleRequest guards against a regression where several observers
// record the same request: every inspected request must produce exactly one
// lightrail.requests point.
func assertSingleRequest(t *testing.T, rm metricdata.ResourceMetrics, want int64) {
	t.Helper()

	if got := metricSum(t, rm, "lightrail.requests", nil); got != want {
		t.Errorf("total requests = %d; want %d (one observer per request)", got, want)
	}
}

func TestMetricsAllowedRequest(t *testing.T) {
	upstream, _ := startUpstream(t)
	i := testInterceptor(t, []config.Rule{unvalidatedRule("api.example.com")})
	gather := withMetrics(t, i)

	raw := "POST /v1/chat HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}"
	resp, body := sendHTTP(t, i, upstream, raw)
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q; want 200 ok", resp.StatusCode, body)
	}

	rm := awaitRequests(t, gather, 1)
	assertSingleRequest(t, rm, 1)

	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"host": "api.example.com", "method": "POST", "result": metricsotel.ResultAllowed,
	}); got != 1 {
		t.Errorf("allowed requests = %d; want 1", got)
	}
	if got := metricSum(t, rm, "lightrail.upstream.responses", map[string]string{
		"host": "api.example.com", "status_class": "2xx",
	}); got != 1 {
		t.Errorf("2xx upstream responses = %d; want 1", got)
	}
	if got := metricSum(t, rm, "lightrail.policy.failures", nil); got != 0 {
		t.Errorf("policy failures = %d; want 0 for an allowed request", got)
	}
}

func TestMetricsDeniedRequest(t *testing.T) {
	upstream, _ := startUpstream(t)
	i := testInterceptor(t, []config.Rule{unvalidatedRule("api.example.com")})
	gather := withMetrics(t, i)

	raw := "GET / HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n"
	resp, body := sendHTTP(t, i, upstream, raw)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "egress_denied") {
		t.Fatalf("response = %d %q; want 403 egress_denied", resp.StatusCode, body)
	}

	rm := awaitRequests(t, gather, 1)
	assertSingleRequest(t, rm, 1)

	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"host": "evil.example.com", "result": metricsotel.ResultDenied,
	}); got != 1 {
		t.Errorf("denied requests = %d; want 1", got)
	}
	if got := metricSum(t, rm, "lightrail.policy.failures", map[string]string{
		"host": "evil.example.com", "stage": metricsotel.ResultDenied,
	}); got != 1 {
		t.Errorf("policy failures = %d; want 1", got)
	}
}

func TestMetricsSchemaFailure(t *testing.T) {
	upstream, _ := startUpstream(t)
	schema := map[string]any{"type": "object", "required": []any{"model"}}
	i := testInterceptor(t, []config.Rule{endpointRule("exact", "api.example.com", schema)})
	gather := withMetrics(t, i)

	raw := "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"other\":\"x\"}"
	resp, body := sendHTTP(t, i, upstream, raw)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "schema_validation_failed") {
		t.Fatalf("response = %d %q; want 403 schema_validation_failed", resp.StatusCode, body)
	}

	rm := awaitRequests(t, gather, 1)
	assertSingleRequest(t, rm, 1)

	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"host": "api.example.com", "result": metricsotel.ResultSchemaFailed,
	}); got != 1 {
		t.Errorf("schema_failed requests = %d; want 1", got)
	}
	if got := metricSum(t, rm, "lightrail.policy.failures", map[string]string{
		"stage": metricsotel.ResultSchemaFailed,
	}); got != 1 {
		t.Errorf("schema policy failures = %d; want 1", got)
	}
}

func TestMetricsRequestTooLarge(t *testing.T) {
	upstream, _ := startUpstream(t)
	rule := unvalidatedRule("api.example.com")
	rule.Rule.MaxRequestBytes = 8
	i := testInterceptor(t, []config.Rule{rule})
	gather := withMetrics(t, i)

	raw := "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 64\r\nConnection: close\r\n\r\n" +
		strings.Repeat("x", 64)
	resp, body := sendHTTP(t, i, upstream, raw)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(body, "request_too_large") {
		t.Fatalf("response = %d %q; want 413 request_too_large", resp.StatusCode, body)
	}

	rm := awaitRequests(t, gather, 1)
	assertSingleRequest(t, rm, 1)

	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"result": metricsotel.ResultTooLarge,
	}); got != 1 {
		t.Errorf("too_large requests = %d; want 1", got)
	}
}

func TestMetricsMalformedRequest(t *testing.T) {
	upstream, _ := startUpstream(t)
	i := testInterceptor(t, []config.Rule{unvalidatedRule("api.example.com")})
	gather := withMetrics(t, i)

	resp, body := sendHTTP(t, i, upstream, "garbage\r\n\r\n")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "invalid_request") {
		t.Fatalf("response = %d %q; want 400 invalid_request", resp.StatusCode, body)
	}

	rm := awaitRequests(t, gather, 1)
	assertSingleRequest(t, rm, 1)

	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"result": metricsotel.ResultInvalidRequest,
	}); got != 1 {
		t.Errorf("invalid_request outcomes = %d; want 1", got)
	}
}

func TestMetricsMaskFailedOnCompressedBody(t *testing.T) {
	upstream, _ := startUpstream(t)
	rule := unvalidatedRule("api.example.com")
	rule.Rule.Masking = []config.MaskRule{{
		Name:      "mask-credentials",
		Direction: "both",
		JSONPaths: []string{"credentials.token"},
	}}
	i := testInterceptor(t, []config.Rule{rule})
	gather := withMetrics(t, i)

	// A compressed body cannot be masked as configured, so the request is
	// rejected and classified as a masking failure.
	raw := "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Encoding: gzip\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"credentials\":{}}"
	resp, body := sendHTTP(t, i, upstream, raw)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "cannot mask a compressed request body") {
		t.Fatalf("response = %d %q; want 400 compressed-body rejection", resp.StatusCode, body)
	}

	rm := awaitRequests(t, gather, 1)
	assertSingleRequest(t, rm, 1)

	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"result": metricsotel.ResultMaskFailed,
	}); got != 1 {
		t.Errorf("mask_failed requests = %d; want 1", got)
	}
}

func TestMetricsCacheHitAndMiss(t *testing.T) {
	upstream, received := startUpstream(t)
	rule := unvalidatedRule("api.example.com")
	rule.Rule.CacheTTL = config.Duration(time.Minute)
	i := testInterceptor(t, []config.Rule{rule})
	gather := withMetrics(t, i)

	raw := "GET /resource HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"

	if resp, _ := sendHTTP(t, i, upstream, raw); resp.StatusCode != http.StatusOK {
		t.Fatalf("first response = %d; want 200", resp.StatusCode)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the first request")
	}

	// Second identical request must be served from cache without dialing.
	if resp, body := sendHTTP(t, i, upstream, raw); resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("cached response = %d %q; want 200 ok", resp.StatusCode, body)
	}

	rm := awaitRequests(t, gather, 2)
	assertSingleRequest(t, rm, 2)

	for outcome, want := range map[string]int64{metricsotel.CacheMiss: 1, metricsotel.CacheHit: 1} {
		if got := metricSum(t, rm, "lightrail.cache.lookups", map[string]string{
			"host": "api.example.com", "outcome": outcome,
		}); got != want {
			t.Errorf("cache lookups outcome=%s = %d; want %d", outcome, got, want)
		}
	}
	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"result": metricsotel.ResultCached,
	}); got != 1 {
		t.Errorf("cached requests = %d; want 1", got)
	}
	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"result": metricsotel.ResultAllowed,
	}); got != 1 {
		t.Errorf("allowed requests = %d; want 1", got)
	}
}

func TestMetricsUpstreamFailure(t *testing.T) {
	i := testInterceptor(t, []config.Rule{unvalidatedRule("api.example.com")})
	gather := withMetrics(t, i)

	raw := "GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"
	resp, body := sendHTTP(t, i, "127.0.0.1:1", raw)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "upstream") {
		t.Fatalf("response = %d %q; want 502 upstream failure", resp.StatusCode, body)
	}

	rm := awaitRequests(t, gather, 1)
	assertSingleRequest(t, rm, 1)

	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"result": metricsotel.ResultUpstreamFailed,
	}); got != 1 {
		t.Errorf("upstream_failed requests = %d; want 1", got)
	}
}

func TestMetricsDisabledIsSafe(t *testing.T) {
	upstream, _ := startUpstream(t)
	i := testInterceptor(t, []config.Rule{unvalidatedRule("api.example.com")})
	i.SetMetrics(nil)

	raw := "GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"
	if resp, body := sendHTTP(t, i, upstream, raw); resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q; want 200 ok", resp.StatusCode, body)
	}
}
