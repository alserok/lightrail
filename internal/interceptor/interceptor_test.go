package interceptor

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/logger"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func unvalidatedRule(host string) config.Rule {
	return config.Rule{
		Endpoint: config.Endpoint{Value: host},
		Rule: &config.TrafficRule{
			MaxRequestBytes: 1024,
			UpstreamTimeout: config.Duration(5 * time.Second),
		},
	}
}

func newTestInterceptor(t *testing.T, cfg *config.Config) *interceptor {
	t.Helper()
	if cfg == nil {
		cfg = config.Default()
	}
	ctx := logger.WrapContext(t.Context(), logger.UnwrapContext(t.Context()))
	i, err := NewInterceptor(ctx, cfg)
	if err != nil {
		t.Fatalf("NewInterceptor() error = %v", err)
	}
	t.Cleanup(func() { _ = i.Close() })
	return i
}

func startUpstream(t *testing.T, response string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				if req.Body != nil {
					_, _ = io.Copy(io.Discard, req.Body)
					_ = req.Body.Close()
				}
				_, _ = io.WriteString(conn, response)
			}(conn)
		}
	}()
	return listener.Addr().String()
}

func sendToHTTPHandler(t *testing.T, h interface {
	Handle(context.Context, net.Conn, *bufio.Reader, string, ...[]byte) error
}, upstream, raw string) (*http.Response, string) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	done := make(chan error, 1)
	go func() {
		done <- h.Handle(t.Context(), server, bufio.NewReader(server), upstream)
	}()
	go func() {
		_, _ = io.WriteString(client, raw)
	}()
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("ReadResponse() error = %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Handle() did not finish")
	}
	return resp, string(body)
}

func TestNewInterceptorWiresHandlersAndCompilesMasking(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nX-Api-Key: sk-live-abcdef123456\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream := startUpstream(t, response)

	cfg := config.Default()
	cfg.Rules = []config.Rule{{
		Endpoint: config.Endpoint{Value: "api.example.com"},
		Rule: &config.TrafficRule{
			MaxRequestBytes:  1024,
			MaxResponseBytes: 1024,
			UpstreamTimeout:  config.Duration(5 * time.Second),
			Masking: []config.MaskRule{{
				Headers: []string{"X-Api-Key"},
			}},
		},
	}}
	i := newTestInterceptor(t, cfg)
	if i.tlsHandler == nil || i.http1Handler == nil || i.http2Handler == nil || i.rawHandler == nil {
		t.Fatal("NewInterceptor() left a protocol handler unset")
	}

	resp, body := sendToHTTPHandler(t, i.http1Handler, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q, want 200 ok", resp.StatusCode, body)
	}
	if key := resp.Header.Get("X-Api-Key"); key != "****3456" {
		t.Fatalf("X-Api-Key = %q, want masked header", key)
	}
}

func TestNewInterceptorErrorsOnInvalidRuleConfiguration(t *testing.T) {
	t.Run("masking", func(t *testing.T) {
		cfg := config.Default()
		cfg.Rules = []config.Rule{{
			Endpoint: config.Endpoint{Value: "api.example.com"},
			Rule: &config.TrafficRule{
				Masking: []config.MaskRule{{Patterns: []string{"("}}},
			},
		}}
		_, err := NewInterceptor(t.Context(), cfg)
		if err == nil || !strings.Contains(err.Error(), "masking") {
			t.Fatalf("NewInterceptor() error = %v, want masking error", err)
		}
	})

	t.Run("mitm", func(t *testing.T) {
		cfg := config.Default()
		cfg.Rules = []config.Rule{{
			Endpoint: config.Endpoint{Value: "api.example.com"},
			Rule: &config.TrafficRule{
				MITMHosts:  []string{"api.example.com"},
				MITMCACert: "missing-ca.crt",
				MITMCACKey: "missing-ca.key",
			},
		}}
		_, err := NewInterceptor(t.Context(), cfg)
		if err == nil || !strings.Contains(err.Error(), "mitm") {
			t.Fatalf("NewInterceptor() error = %v, want mitm error", err)
		}
	})

	t.Run("cache", func(t *testing.T) {
		cfg := config.Default()
		cfg.Cache = config.CacheConfig{Backend: "unknown"}
		_, err := NewInterceptor(t.Context(), cfg)
		if err == nil || !strings.Contains(err.Error(), "cache") {
			t.Fatalf("NewInterceptor() error = %v, want cache error", err)
		}
	})
}

func TestInterceptorSetSecretResolverReachesHTTPHandler(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	auth := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		auth <- req.Header.Get("Authorization")
		_, _ = io.WriteString(conn, response)
	}()

	cfg := config.Default()
	cfg.Rules = []config.Rule{unvalidatedRule("api.example.com")}
	i := newTestInterceptor(t, cfg)
	resolver, err := secretproviders.NewResolver([]config.SecretBinding{{
		Name:     "token",
		Endpoint: config.Endpoint{Value: "api.example.com"},
		Ref:      "aws-sm://token",
		Inject:   config.SecretInject{Header: "Authorization", Prefix: "Bearer "},
	}}, map[string]secretproviders.Provider{
		"aws-sm": staticBackend{value: []byte("secret-value")},
	})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	i.SetSecretResolver(resolver)

	resp, body := sendToHTTPHandler(t, i.http1Handler, listener.Addr().String(), "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q, want 200 ok", resp.StatusCode, body)
	}
	select {
	case got := <-auth:
		if got != "Bearer secret-value" {
			t.Fatalf("Authorization = %q, want injected secret", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive request")
	}
}

type staticBackend struct {
	value []byte
}

func (b staticBackend) Get(context.Context, string) ([]byte, error) {
	return append([]byte(nil), b.value...), nil
}

func TestNilInterceptorSettersAreSafe(t *testing.T) {
	var i *interceptor
	i.SetMetrics(nil)
	i.SetSecretResolver(nil)
	if err := i.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestInterceptorRunAcceptsAndStops(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	cfg := config.Default()
	cfg.Port = port
	cfg.Rules = []config.Rule{unvalidatedRule("api.example.com")}
	i := newTestInterceptor(t, cfg)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- i.Run(ctx)
	}()

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(2 * time.Second)
	var conn net.Conn
	for {
		conn, err = net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("interceptor never accepted on %s: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = conn.Close()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not stop after context cancellation")
	}
}

// --- metrics wiring tests -------------------------------------------------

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

func TestMetricsAllowedAndDeniedRequests(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream := startUpstream(t, response)

	cfg := config.Default()
	cfg.Rules = []config.Rule{unvalidatedRule("api.example.com")}
	i := newTestInterceptor(t, cfg)
	gather := withMetrics(t, i)

	resp, body := sendToHTTPHandler(t, i.http1Handler, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("allowed response = %d %q", resp.StatusCode, body)
	}
	rm := awaitRequests(t, gather, 1)
	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"host": "api.example.com", "method": "GET", "result": metricsotel.ResultAllowed,
	}); got != 1 {
		t.Errorf("allowed requests = %d, want 1", got)
	}
	if got := metricSum(t, rm, "lightrail.requests", nil); got != 1 {
		t.Errorf("total requests = %d, want 1 (one observer per request)", got)
	}

	resp, body = sendToHTTPHandler(t, i.http1Handler, upstream, "GET / HTTP/1.1\r\nHost: denied.example\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "egress_denied") {
		t.Fatalf("denied response = %d %q", resp.StatusCode, body)
	}
	rm = awaitRequests(t, gather, 2)
	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"host": "denied.example", "method": "GET", "result": metricsotel.ResultDenied,
	}); got != 1 {
		t.Errorf("denied requests = %d, want 1", got)
	}
	if got := metricSum(t, rm, "lightrail.policy.failures", map[string]string{
		"host": "denied.example", "stage": metricsotel.ResultDenied,
	}); got != 1 {
		t.Errorf("policy failures = %d, want 1", got)
	}
}

func TestMetricsSchemaFailure(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream := startUpstream(t, response)

	cfg := config.Default()
	cfg.Rules = []config.Rule{{
		Endpoint: config.Endpoint{Value: "api.example.com"},
		Rule: &config.TrafficRule{
			MaxRequestBytes: 1024,
			UpstreamTimeout: config.Duration(5 * time.Second),
			Schema: map[string]any{
				"type":     "object",
				"required": []any{"repo"},
				"properties": map[string]any{
					"repo": map[string]any{"type": "string"},
				},
			},
		},
	}}
	i := newTestInterceptor(t, cfg)
	gather := withMetrics(t, i)

	raw := "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 11\r\n\r\n{\"repo\":42}"
	resp, body := sendToHTTPHandler(t, i.http1Handler, upstream, raw)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "schema_validation_failed") {
		t.Fatalf("response = %d %q, want 403 schema failure", resp.StatusCode, body)
	}
	rm := awaitRequests(t, gather, 1)
	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"host": "api.example.com", "method": "POST", "result": metricsotel.ResultSchemaFailed,
	}); got != 1 {
		t.Errorf("schema failed requests = %d, want 1", got)
	}
	if got := metricSum(t, rm, "lightrail.requests", nil); got != 1 {
		t.Errorf("total requests = %d, want 1 (one observer per request)", got)
	}
}

func TestMetricsH2CRequestAndSecretResolverWiring(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = upstream.Close() })

	auth := make(chan string, 1)
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		auth <- req.Header.Get("Authorization")
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	cfg := config.Default()
	cfg.Rules = []config.Rule{unvalidatedRule("api.example.com")}
	i := newTestInterceptor(t, cfg)
	gather := withMetrics(t, i)

	resolver, err := secretproviders.NewResolver([]config.SecretBinding{{
		Name:     "token",
		Endpoint: config.Endpoint{Value: "api.example.com"},
		Ref:      "aws-sm://token",
		Inject:   config.SecretInject{Header: "Authorization", Prefix: "Bearer "},
	}}, map[string]secretproviders.Provider{
		"aws-sm": staticBackend{value: []byte("secret-value")},
	})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	i.SetSecretResolver(resolver)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		done <- i.http2Handler.Handle(t.Context(), conn, bufio.NewReader(conn), upstream.Addr().String())
	}()

	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{
		Protocols: protocols,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport}

	resp, err := client.Get("http://api.example.com/v1")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || string(body) != "ok" {
		t.Fatalf("response = %d %s %q, want 200 HTTP/2 ok", resp.StatusCode, resp.Proto, body)
	}

	select {
	case got := <-auth:
		if got != "Bearer secret-value" {
			t.Fatalf("Authorization = %q, want injected secret", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive request")
	}

	rm := awaitRequests(t, gather, 1)
	if got := metricSum(t, rm, "lightrail.requests", map[string]string{
		"host": "api.example.com", "method": "GET", "result": metricsotel.ResultAllowed,
	}); got != 1 {
		t.Errorf("allowed requests = %d, want 1", got)
	}

	client.CloseIdleConnections()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Handle() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle() did not finish")
	}
}

func TestReloadSwapsDataPlaneAndRejectsInvalidOrPortChanges(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nX-Api-Key: sk-live-abcdef123456\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream := startUpstream(t, response)

	baseCfg := func() *config.Config {
		cfg := config.Default()
		cfg.Rules = []config.Rule{{
			Endpoint: config.Endpoint{Value: "api.example.com"},
			Rule: &config.TrafficRule{
				MaxRequestBytes:  1024,
				MaxResponseBytes: 1024,
				UpstreamTimeout:  config.Duration(5 * time.Second),
				Masking:          []config.MaskRule{{Headers: []string{"X-Api-Key"}}},
			},
		}}
		return cfg
	}
	cfg := baseCfg()
	i := newTestInterceptor(t, cfg)
	before := i.http1Handler

	// A masking-free policy becomes visible immediately after Reload.
	next := baseCfg()
	next.Rules[0].Rule.Masking = nil
	if err := i.Reload(t.Context(), next); err != nil {
		t.Fatalf("Reload() error = %v", err)
	}
	if i.http1Handler == before {
		t.Fatal("Reload() did not swap the compiled handler")
	}
	resp, body := sendToHTTPHandler(t, i.http1Handler, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q, want 200 ok", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-Api-Key"); got != "sk-live-abcdef123456" {
		t.Fatalf("X-Api-Key = %q, want unmasked after reload", got)
	}

	// Invalid candidates are rejected and leave the previous generation intact.
	active := i.http1Handler
	invalid := baseCfg()
	invalid.Rules[0].Rule.Masking = []config.MaskRule{{Patterns: []string{"("}}}
	if err := i.Reload(t.Context(), invalid); err == nil || !strings.Contains(err.Error(), "masking") {
		t.Fatalf("Reload(invalid) error = %v, want masking error", err)
	}
	if i.http1Handler != active {
		t.Fatal("Reload(invalid) swapped the active handler")
	}
	if resp, _ := sendToHTTPHandler(t, i.http1Handler, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n"); resp.StatusCode != http.StatusOK {
		t.Fatalf("status after rejected reload = %d, want 200", resp.StatusCode)
	}

	// Listener port changes require a restart.
	portCfg := baseCfg()
	portCfg.Port = cfg.Port + 1
	if err := i.Reload(t.Context(), portCfg); err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("Reload(port change) error = %v, want port error", err)
	}

	// Reload after Close is rejected.
	if err := i.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := i.Reload(t.Context(), baseCfg()); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("Reload(closed) error = %v, want closed error", err)
	}
}
