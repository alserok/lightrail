package otel

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// collect installs a ManualReader-backed MeterProvider, builds a recorder bound
// to it, and returns a function that gathers the current metrics. Using a
// manual reader makes assertions deterministic: no export interval to wait for.
func collect(t *testing.T) (*Recorder, func() metricdata.ResourceMetrics) {
	t.Helper()

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(prev)
		_ = provider.Shutdown(context.Background())
	})

	r, err := NewRecorder("test-version")
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}

	return r, func() metricdata.ResourceMetrics {
		t.Helper()
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatalf("Collect() error = %v", err)
		}
		return rm
	}
}

// findMetric locates a metric by name across all scopes.
func findMetric(rm metricdata.ResourceMetrics, name string) (metricdata.Metrics, bool) {
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name == name {
				return m, true
			}
		}
	}
	return metricdata.Metrics{}, false
}

// sumInt64 adds every data point value of an int64 sum whose attributes contain
// all of the wanted key/value pairs.
func sumInt64(t *testing.T, rm metricdata.ResourceMetrics, name string, want map[string]string) int64 {
	t.Helper()

	m, ok := findMetric(rm, name)
	if !ok {
		t.Fatalf("metric %q not found", name)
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

func attrsMatch(set attribute.Set, want map[string]string) bool {
	for k, v := range want {
		got, ok := set.Value(attribute.Key(k))
		if !ok || got.AsString() != v {
			return false
		}
	}
	return true
}

func histogramCount(t *testing.T, rm metricdata.ResourceMetrics, name string, want map[string]string) uint64 {
	t.Helper()

	m, ok := findMetric(rm, name)
	if !ok {
		t.Fatalf("metric %q not found", name)
	}
	h, ok := m.Data.(metricdata.Histogram[float64])
	if !ok {
		t.Fatalf("metric %q is %T; want Histogram[float64]", name, m.Data)
	}

	var total uint64
	for _, dp := range h.DataPoints {
		if attrsMatch(dp.Attributes, want) {
			total += dp.Count
		}
	}
	return total
}

func TestNilRecorderIsNoOp(t *testing.T) {
	var r *Recorder

	// Instrumentation is unconditional at call sites, so a disabled recorder
	// must tolerate every method without panicking.
	r.ConnectionAccepted()
	r.ConnectionFinished()
	r.ProtocolDetected("http")
	r.ObserveRequest("example.com", "GET", ResultAllowed, time.Second)
	r.ObserveRequestBody("example.com", 10)
	r.ObserveResponseBody("example.com", 20)
	r.CacheLookup("example.com", CacheHit)
	r.PolicyFailure("example.com", ResultDenied)
	r.UpstreamResponse("example.com", 200)
}

func TestStatusClass(t *testing.T) {
	tests := []struct {
		code int
		want string
	}{
		{100, "1xx"}, {200, "2xx"}, {204, "2xx"}, {301, "3xx"},
		{404, "4xx"}, {500, "5xx"}, {599, "5xx"},
		{0, "unknown"}, {99, "unknown"}, {600, "unknown"}, {-1, "unknown"},
	}
	for _, tc := range tests {
		if got := StatusClass(tc.code); got != tc.want {
			t.Errorf("StatusClass(%d) = %q; want %q", tc.code, got, tc.want)
		}
	}
}

func TestObserveRequestRecordsCounterAndHistogram(t *testing.T) {
	r, gather := collect(t)

	r.ObserveRequest("api.example.com", "POST", ResultAllowed, 150*time.Millisecond)
	r.ObserveRequest("api.example.com", "POST", ResultAllowed, 250*time.Millisecond)
	r.ObserveRequest("evil.example.com", "GET", ResultDenied, time.Millisecond)

	rm := gather()

	if got := sumInt64(t, rm, "lightrail.requests", map[string]string{
		"host": "api.example.com", "method": "POST", "result": ResultAllowed,
	}); got != 2 {
		t.Errorf("allowed requests = %d; want 2", got)
	}
	if got := sumInt64(t, rm, "lightrail.requests", map[string]string{
		"host": "evil.example.com", "result": ResultDenied,
	}); got != 1 {
		t.Errorf("denied requests = %d; want 1", got)
	}
	if got := histogramCount(t, rm, "lightrail.request.duration", map[string]string{
		"host": "api.example.com", "result": ResultAllowed,
	}); got != 2 {
		t.Errorf("duration observations = %d; want 2", got)
	}
}

func TestActiveConnectionsGauge(t *testing.T) {
	r, gather := collect(t)

	r.ConnectionAccepted()
	r.ConnectionAccepted()
	r.ConnectionFinished()

	rm := gather()
	// UpDownCounter reports the net change: +1 +1 -1 = 1.
	if got := sumInt64(t, rm, "lightrail.connections.active", nil); got != 1 {
		t.Errorf("active connections = %d; want 1", got)
	}

	r.ConnectionFinished()
	rm = gather()
	if got := sumInt64(t, rm, "lightrail.connections.active", nil); got != 0 {
		t.Errorf("active connections after drain = %d; want 0", got)
	}
}

func TestProtocolDetected(t *testing.T) {
	r, gather := collect(t)

	r.ProtocolDetected("http")
	r.ProtocolDetected("tls")
	r.ProtocolDetected("tls")

	rm := gather()
	if got := sumInt64(t, rm, "lightrail.connections", map[string]string{"protocol": "tls"}); got != 2 {
		t.Errorf("tls connections = %d; want 2", got)
	}
	if got := sumInt64(t, rm, "lightrail.connections", map[string]string{"protocol": "http"}); got != 1 {
		t.Errorf("http connections = %d; want 1", got)
	}
}

func TestCacheLookupsByOutcome(t *testing.T) {
	r, gather := collect(t)

	r.CacheLookup("api.example.com", CacheHit)
	r.CacheLookup("api.example.com", CacheMiss)
	r.CacheLookup("api.example.com", CacheError)

	rm := gather()
	for outcome, want := range map[string]int64{CacheHit: 1, CacheMiss: 1, CacheError: 1} {
		if got := sumInt64(t, rm, "lightrail.cache.lookups", map[string]string{
			"host": "api.example.com", "outcome": outcome,
		}); got != want {
			t.Errorf("cache lookups outcome=%s = %d; want %d", outcome, got, want)
		}
	}
}

func TestPolicyFailuresAndUpstreamStatus(t *testing.T) {
	r, gather := collect(t)

	r.PolicyFailure("evil.example.com", ResultDenied)
	r.PolicyFailure("api.example.com", ResultSchemaFailed)
	r.UpstreamResponse("api.example.com", 200)
	r.UpstreamResponse("api.example.com", 503)

	rm := gather()
	if got := sumInt64(t, rm, "lightrail.policy.failures", map[string]string{
		"host": "evil.example.com", "stage": ResultDenied,
	}); got != 1 {
		t.Errorf("policy failures = %d; want 1", got)
	}
	if got := sumInt64(t, rm, "lightrail.upstream.responses", map[string]string{
		"host": "api.example.com", "status_class": "2xx",
	}); got != 1 {
		t.Errorf("2xx responses = %d; want 1", got)
	}
	if got := sumInt64(t, rm, "lightrail.upstream.responses", map[string]string{
		"host": "api.example.com", "status_class": "5xx",
	}); got != 1 {
		t.Errorf("5xx responses = %d; want 1", got)
	}
}

func TestBodySizeHistogramsIgnoreNegative(t *testing.T) {
	r, gather := collect(t)

	r.ObserveRequestBody("api.example.com", 512)
	r.ObserveResponseBody("api.example.com", 2048)
	// Negative sizes are nonsensical and must not be recorded.
	r.ObserveRequestBody("api.example.com", -1)
	r.ObserveResponseBody("api.example.com", -1)

	rm := gather()

	m, ok := findMetric(rm, "lightrail.request.body.size")
	if !ok {
		t.Fatal("request body size metric missing")
	}
	h, ok := m.Data.(metricdata.Histogram[int64])
	if !ok {
		t.Fatalf("request body size is %T; want Histogram[int64]", m.Data)
	}
	var count uint64
	for _, dp := range h.DataPoints {
		count += dp.Count
	}
	if count != 1 {
		t.Errorf("request body observations = %d; want 1 (negative ignored)", count)
	}
}

func TestBuildInfoCarriesVersion(t *testing.T) {
	r, gather := collect(t)
	_ = r

	rm := gather()
	if got := sumInt64(t, rm, "lightrail.build.info", map[string]string{"version": "test-version"}); got != 1 {
		t.Errorf("build_info = %d; want 1", got)
	}
}
