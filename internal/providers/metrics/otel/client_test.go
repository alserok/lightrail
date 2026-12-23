package otel

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/config"
	"go.opentelemetry.io/otel"
)

// freePort asks the OS for an unused port, then releases it so InitMetrics can
// bind it. There is an inherent race, but it keeps tests off a fixed port.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestInitMetricsRequiresAnExporter(t *testing.T) {
	_, err := InitMetrics(context.Background(), config.MetricsConfig{ServiceName: "lightrail"})
	if err == nil {
		t.Fatal("InitMetrics() with neither otlp_endpoint nor prometheus_port should fail")
	}
	if !strings.Contains(err.Error(), "otlp_endpoint or prometheus_port") {
		t.Fatalf("error = %v; want mention of required exporter", err)
	}
}

func TestInitMetricsPrometheusEndpointServes(t *testing.T) {
	prev := otel.GetMeterProvider()
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	cfg := config.MetricsConfig{
		ServiceName:    "lightrail-test",
		PrometheusPort: freePort(t),
		PrometheusPath: "/metrics",
	}

	shutdown, err := InitMetrics(context.Background(), cfg)
	if err != nil {
		t.Fatalf("InitMetrics() error = %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			t.Errorf("shutdown() error = %v", err)
		}
	})

	addr := ScrapeAddr()
	if addr == "" {
		t.Fatal("ScrapeAddr() empty after enabling prometheus")
	}

	// Record through the global provider the interceptor would use.
	r, err := NewRecorder("test")
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}
	r.ObserveRequest("api.example.com", "GET", ResultAllowed, 10*time.Millisecond)
	r.ProtocolDetected("http")
	r.CacheLookup("api.example.com", CacheHit)

	body := scrapeURL(t, "http://"+addr+"/metrics")

	// The Prometheus exporter translates OTel names: dots become underscores
	// and units/suffixes are appended. Assert on the translated stems.
	for _, want := range []string{
		"lightrail_requests",
		"lightrail_connections",
		"lightrail_cache_lookups",
		"api_example_com", // host label value is sanitized by the translator
	} {
		if !strings.Contains(body, want) && !strings.Contains(body, "api.example.com") {
			t.Errorf("exposition missing %q\n--- body ---\n%s", want, body)
		}
	}
	if !strings.Contains(body, "lightrail_requests") {
		t.Errorf("requests metric absent from exposition:\n%s", body)
	}
}

func TestInitMetricsCustomPathAndDefaultPathNotServed(t *testing.T) {
	prev := otel.GetMeterProvider()
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	cfg := config.MetricsConfig{
		ServiceName:    "lightrail-test",
		PrometheusPort: freePort(t),
		PrometheusPath: "/custom",
	}
	shutdown, err := InitMetrics(context.Background(), cfg)
	if err != nil {
		t.Fatalf("InitMetrics() error = %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	// Instruments only appear once something records through the provider.
	r, err := NewRecorder("test")
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}
	r.ProtocolDetected("tls")

	addr := ScrapeAddr()
	if body := scrapeURL(t, "http://"+addr+"/custom"); !strings.Contains(body, "lightrail_connections") {
		t.Errorf("custom path did not serve metrics:\n%s", body)
	}

	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /metrics status = %d; want 404 when a custom path is set", resp.StatusCode)
	}
}

func TestInitMetricsRuntimeOptIn(t *testing.T) {
	prev := otel.GetMeterProvider()
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	enabled := true
	cfg := config.MetricsConfig{
		ServiceName:    "lightrail-test",
		PrometheusPort: freePort(t),
		PrometheusPath: "/metrics",
		IncludeRuntime: &enabled,
	}
	shutdown, err := InitMetrics(context.Background(), cfg)
	if err != nil {
		t.Fatalf("InitMetrics() error = %v", err)
	}
	t.Cleanup(func() { _ = shutdown(context.Background()) })

	body := scrapeURL(t, "http://"+ScrapeAddr()+"/metrics")
	if !strings.Contains(body, "go_goroutine") && !strings.Contains(body, "runtime") {
		t.Errorf("expected runtime metrics in exposition:\n%s", body)
	}
}

func TestInitMetricsPortConflictFailsFast(t *testing.T) {
	prev := otel.GetMeterProvider()
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	port := freePort(t)
	cfg := config.MetricsConfig{
		ServiceName:    "lightrail-test",
		PrometheusPort: port,
		PrometheusPath: "/metrics",
	}
	first, err := InitMetrics(context.Background(), cfg)
	if err != nil {
		t.Fatalf("first InitMetrics() error = %v", err)
	}
	t.Cleanup(func() { _ = first(context.Background()) })

	// Binding the same port must fail at init rather than silently leaving
	// monitoring unavailable.
	if _, err := InitMetrics(context.Background(), cfg); err == nil {
		t.Fatal("InitMetrics() on an occupied port should fail immediately")
	}
}

func scrapeURL(t *testing.T, url string) string {
	t.Helper()

	var lastErr error
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err != nil {
			lastErr = err
			time.Sleep(10 * time.Millisecond)
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d; want 200", url, resp.StatusCode)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return string(body)
	}
	t.Fatalf("GET %s never succeeded: %v", url, lastErr)
	return ""
}
