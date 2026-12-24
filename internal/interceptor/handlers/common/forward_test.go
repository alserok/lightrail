package common

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	e "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/cache/inmem"
	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/masking"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
)

// memConn is an in-memory net.Conn for tests that only need the response
// bytes written by the forwarding path. Deadlines are accepted and ignored.
type memConn struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *memConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *memConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}
func (c *memConn) Close() error                     { return nil }
func (c *memConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *memConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }
func (c *memConn) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

type testAddr string

func (a testAddr) Network() string { return "tcp" }
func (a testAddr) String() string  { return string(a) }

type capturedRequest struct {
	method string
	path   string
	query  string
	header http.Header
	body   string
}

// startUpstream starts an HTTP upstream that captures one request and writes
// response verbatim.
func startUpstream(t *testing.T, response string) (string, <-chan capturedRequest) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	received := make(chan capturedRequest, 1)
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
		body, _ := io.ReadAll(req.Body)
		received <- capturedRequest{
			method: req.Method,
			path:   req.URL.Path,
			query:  req.URL.RawQuery,
			header: req.Header.Clone(),
			body:   string(body),
		}
		_, _ = io.WriteString(conn, response)
	}()

	return listener.Addr().String(), received
}

// startCountingUpstream answers every request with response and counts served
// requests, so tests can tell a cache hit from an upstream call.
func startCountingUpstream(t *testing.T, response string) (string, *atomic.Int64, <-chan capturedRequest) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var count atomic.Int64
	received := make(chan capturedRequest, 16)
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
				body, _ := io.ReadAll(req.Body)
				received <- capturedRequest{
					method: req.Method,
					path:   req.URL.Path,
					query:  req.URL.RawQuery,
					header: req.Header.Clone(),
					body:   string(body),
				}
				count.Add(1)
				_, _ = io.WriteString(conn, response)
			}(conn)
		}
	}()

	return listener.Addr().String(), &count, received
}

func rawRequest(t *testing.T, raw string) *http.Request {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("ReadRequest() error = %v", err)
	}
	return req
}

func trafficRule(maxReq, maxResp int64, cacheTTL time.Duration) *validator.SelectedRule {
	return &validator.SelectedRule{
		Index: 0,
		Traffic: config.TrafficRule{
			MaxRequestBytes:  maxReq,
			MaxResponseBytes: maxResp,
			UpstreamTimeout:  config.Duration(5 * time.Second),
			CacheTTL:         config.Duration(cacheTTL),
		},
	}
}

func newObserver(host, method string) metricsotel.RequestObserver {
	return metricsotel.NewRequestObserver(nil, host, method)
}

func TestWriteJSONError(t *testing.T) {
	var buf bytes.Buffer
	WriteJSONError(&buf, http.StatusForbidden, "egress_denied", "no matching egress rule")

	out := buf.String()
	for _, want := range []string{
		"HTTP/1.1 403 Forbidden",
		"Content-Type: application/json",
		`"code":"egress_denied"`,
		`"message":"no matching egress rule"`,
		"Connection: close",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("WriteJSONError() = %q, want %q", out, want)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWriteJSONErrorIgnoresWriterFailure(t *testing.T) {
	WriteJSONError(failingWriter{}, http.StatusForbidden, "code", "message")
}

func TestPrepareRequestReadsBody(t *testing.T) {
	req := rawRequest(t, "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello")
	conn := &memConn{}
	obs := newObserver("api.example.com", "POST")

	prep, err := PrepareRequest(context.Background(), conn, req, trafficRule(10, 1024, 0), obs)
	if err != nil {
		t.Fatalf("PrepareRequest() error = %v", err)
	}
	if string(prep.Body) != "hello" {
		t.Fatalf("body = %q, want hello", prep.Body)
	}
	if conn.String() != "" {
		t.Fatalf("client received %q, want no response", conn.String())
	}
}

func TestPrepareRequestRepliesToExpectContinue(t *testing.T) {
	req := rawRequest(t, "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello")
	conn := &memConn{}

	prep, err := PrepareRequest(context.Background(), conn, req, trafficRule(10, 1024, 0), newObserver("api.example.com", "POST"))
	if err != nil {
		t.Fatalf("PrepareRequest() error = %v", err)
	}
	if string(prep.Body) != "hello" {
		t.Fatalf("body = %q, want hello", prep.Body)
	}
	if got := conn.String(); got != "HTTP/1.1 100 Continue\r\n\r\n" {
		t.Fatalf("client received %q, want 100 Continue", got)
	}
}

func TestPrepareRequestRejectsDeclaredOversizedBody(t *testing.T) {
	req := rawRequest(t, "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 11\r\n\r\nhello world")
	conn := &memConn{}

	_, err := PrepareRequest(context.Background(), conn, req, trafficRule(10, 1024, 0), newObserver("api.example.com", "POST"))
	if err == nil {
		t.Fatal("PrepareRequest() error = nil, want body too large")
	}
	if !strings.Contains(conn.String(), "413 Request Entity Too Large") ||
		!strings.Contains(conn.String(), "request_too_large") {
		t.Fatalf("client received %q, want 413 request_too_large", conn.String())
	}
}

func TestPrepareRequestRejectsStreamedOversizedBody(t *testing.T) {
	req := rawRequest(t, "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nhello world\r\n0\r\n\r\n")
	conn := &memConn{}

	_, err := PrepareRequest(context.Background(), conn, req, trafficRule(10, 1024, 0), newObserver("api.example.com", "POST"))
	if err == nil {
		t.Fatal("PrepareRequest() error = nil, want body too large")
	}
	if !strings.Contains(conn.String(), "413 Request Entity Too Large") {
		t.Fatalf("client received %q, want 413", conn.String())
	}
}

func TestForwardHTTPForwardsRequestAndResponse(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream, received := startUpstream(t, response)

	req := rawRequest(t, "POST /v1?page=1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"repo\":42}")
	conn := &memConn{}
	match := trafficRule(1024, 1024, 0)

	err := ForwardHTTP(context.Background(), ForwardRequest{
		Client:          conn,
		Request:         req,
		Body:            []byte(`{"repo":42}`),
		Host:            "api.example.com",
		Destination:     upstream,
		Match:           match,
		Observer:        newObserver("api.example.com", "POST"),
		SchemaValidator: nil,
		CacheStore:      cache.NewStore(inmem.New()),
	})
	if err != nil {
		t.Fatalf("ForwardHTTP() error = %v", err)
	}

	got := <-received
	if got.method != "POST" || got.path != "/v1" || got.query != "page=1" || got.body != `{"repo":42}` {
		t.Fatalf("upstream received %+v", got)
	}
	if !strings.Contains(conn.String(), "200 OK") || !strings.HasSuffix(conn.String(), "\r\n\r\nok") {
		t.Fatalf("client received %q", conn.String())
	}
}

type staticSecretBackend struct {
	value []byte
}

func (b staticSecretBackend) Get(context.Context, string) ([]byte, error) {
	return append([]byte(nil), b.value...), nil
}

func TestForwardHTTPMasksRequestThenInjectsSecrets(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream, received := startUpstream(t, response)

	masker, err := masking.Compile([]config.MaskRule{{
		Headers:   []string{"Authorization", "X-Secret"},
		JSONPaths: []string{"credentials.token"},
	}})
	if err != nil {
		t.Fatalf("masking.Compile() error = %v", err)
	}
	resolver, err := secretproviders.NewResolver([]config.SecretBinding{
		{
			Name:     "api-token",
			Endpoint: config.Endpoint{Value: "api.example.com"},
			Ref:      "aws-sm://test-secret",
			Inject:   config.SecretInject{Header: "Authorization", Prefix: "Bearer "},
		},
		{
			Name:     "body-token",
			Endpoint: config.Endpoint{Value: "api.example.com"},
			Ref:      "aws-sm://test-secret",
			Inject:   config.SecretInject{Body: "credentials.token"},
		},
	}, map[string]secretproviders.Provider{
		"aws-sm": staticSecretBackend{value: []byte("secret-value")},
	})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}

	body := `{"credentials":{"token":"placeholder123"}}`
	req := rawRequest(t, fmt.Sprintf(
		"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer client-token\r\nX-Secret: abcdefghij\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(body), body,
	))
	conn := &memConn{}

	err = ForwardHTTP(context.Background(), ForwardRequest{
		Client:          conn,
		Request:         req,
		Body:            []byte(body),
		Host:            "api.example.com",
		Destination:     upstream,
		Match:           trafficRule(1024, 1024, 0),
		Masker:          masker,
		Observer:        newObserver("api.example.com", "POST"),
		Resolver:        resolver,
		SchemaValidator: nil,
		CacheStore:      cache.NewStore(inmem.New()),
	})
	if err != nil {
		t.Fatalf("ForwardHTTP() error = %v", err)
	}

	got := <-received
	if auth := got.header.Get("Authorization"); auth != "Bearer secret-value" {
		t.Fatalf("Authorization = %q, want injected secret unmasked", auth)
	}
	if secret := got.header.Get("X-Secret"); secret == "abcdefghij" || !strings.Contains(secret, "*") || !strings.HasSuffix(secret, "ghij") {
		t.Fatalf("X-Secret = %q, want masked client value", secret)
	}
	var decoded map[string]map[string]string
	if err := json.Unmarshal([]byte(got.body), &decoded); err != nil {
		t.Fatalf("Unmarshal(%q) error = %v", got.body, err)
	}
	if token := decoded["credentials"]["token"]; token != "secret-value" {
		t.Fatalf("credentials.token = %q, want injected secret unmasked", token)
	}
}

type failingValidator struct{}

func (failingValidator) Match(context.Context, validator.Request) (*validator.SelectedRule, error) {
	return nil, errors.ErrNoMatchingRule
}

func (failingValidator) Validate(context.Context, *validator.SelectedRule, validator.Request) error {
	return &validator.ValidationError{RuleIndex: 0, Host: "api.example.com", Err: e.New("validation failed")}
}

func TestForwardHTTPValidatesBeforeServingCache(t *testing.T) {
	const cacheBody = "cached-should-not-be-served"
	store := cache.NewStore(inmem.New())
	body := []byte(`{"repo":42}`)
	key := cache.Key(http.MethodGet, "api.example.com", "/v1", "", body)
	if err := store.Set(context.Background(), key, cache.Entry{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       []byte(cacheBody),
	}, time.Minute); err != nil {
		t.Fatalf("cache Set() error = %v", err)
	}

	req := rawRequest(t, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 11\r\n\r\n{\"repo\":42}")
	match := trafficRule(1024, 1024, time.Minute)
	match.HasSchema = true
	conn := &memConn{}

	err := ForwardHTTP(context.Background(), ForwardRequest{
		Client:          conn,
		Request:         req,
		Body:            body,
		Host:            "api.example.com",
		Destination:     "127.0.0.1:1", // must not be dialed
		Match:           match,
		Observer:        newObserver("api.example.com", "GET"),
		SchemaValidator: failingValidator{},
		CacheStore:      store,
	})
	if err == nil {
		t.Fatal("ForwardHTTP() error = nil, want validation error")
	}
	if strings.Contains(conn.String(), cacheBody) {
		t.Fatalf("client received cached response despite validation failure: %q", conn.String())
	}
	if !strings.Contains(conn.String(), "403 Forbidden") || !strings.Contains(conn.String(), "schema_validation_failed") {
		t.Fatalf("client received %q, want 403 schema_validation_failed", conn.String())
	}
}

func TestForwardHTTPMasksResponseBeforeCaching(t *testing.T) {
	payload := `{"user":{"id":"user-1234"}}`
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, count, _ := startCountingUpstream(t, response)

	masker, err := masking.Compile([]config.MaskRule{{
		Direction: config.MaskDirectionResponse,
		JSONPaths: []string{"user.id"},
	}})
	if err != nil {
		t.Fatalf("masking.Compile() error = %v", err)
	}
	store := cache.NewStore(inmem.New())

	for attempt := range 2 {
		req := rawRequest(t, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
		conn := &memConn{}
		err = ForwardHTTP(context.Background(), ForwardRequest{
			Client:          conn,
			Request:         req,
			Body:            nil,
			Host:            "api.example.com",
			Destination:     upstream,
			Match:           trafficRule(1024, 4096, time.Minute),
			Masker:          masker,
			Observer:        newObserver("api.example.com", "GET"),
			SchemaValidator: nil,
			CacheStore:      store,
		})
		if err != nil {
			t.Fatalf("attempt %d: ForwardHTTP() error = %v", attempt, err)
		}
		if !strings.Contains(conn.String(), `"id":"****1234"`) {
			t.Fatalf("attempt %d: client response = %q, want masked id", attempt, conn.String())
		}
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("upstream served %d requests, want 1 (second must come from cache)", got)
	}
}

func TestForwardHTTPMasksSSEEventsAndDoesNotCacheStreams(t *testing.T) {
	payload := "data: {\"user\":{\"id\":\"user-1234\"}}\n\ndata: [DONE]\n\n"
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, received := startUpstream(t, response)

	masker, err := masking.Compile([]config.MaskRule{{
		Direction: config.MaskDirectionResponse,
		JSONPaths: []string{"user.id"},
	}})
	if err != nil {
		t.Fatalf("masking.Compile() error = %v", err)
	}
	store := cache.NewStore(inmem.New())
	conn := &memConn{}

	err = ForwardHTTP(context.Background(), ForwardRequest{
		Client:          conn,
		Request:         rawRequest(t, "GET /v1/events HTTP/1.1\r\nHost: api.example.com\r\n\r\n"),
		Host:            "api.example.com",
		Destination:     upstream,
		Match:           trafficRule(1024, 4096, time.Minute),
		Masker:          masker,
		Observer:        newObserver("api.example.com", "GET"),
		SchemaValidator: nil,
		CacheStore:      store,
	})
	if err != nil {
		t.Fatalf("ForwardHTTP() error = %v", err)
	}
	<-received

	out := conn.String()
	if !strings.Contains(out, `data: {"user":{"id":"****1234"}}`+"\n\n") {
		t.Fatalf("client response = %q, want masked SSE event", out)
	}
	if !strings.Contains(out, "data: [DONE]\n\n") {
		t.Fatalf("client response = %q, want SSE terminator preserved", out)
	}
	if _, err := store.Get(context.Background(), cache.Key(http.MethodGet, "api.example.com", "/v1/events", "", nil)); !e.Is(err, errors.ErrNotFound) {
		t.Fatalf("cache Get() error = %v, want ErrNotFound (streams are never cached)", err)
	}
}

func TestForwardHTTPStreamsIncrementally(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	firstEvent := "data: first\n\n"
	secondEvent := "data: second\n\n"
	release := make(chan struct{})

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
		_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n", len(firstEvent), firstEvent)
		<-release
		_, _ = fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(secondEvent), secondEvent)
	}()

	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	store := cache.NewStore(inmem.New())
	done := make(chan error, 1)
	go func() {
		done <- ForwardHTTP(context.Background(), ForwardRequest{
			Client:          server,
			Request:         rawRequest(t, "GET /v1/stream HTTP/1.1\r\nHost: api.example.com\r\n\r\n"),
			Host:            "api.example.com",
			Destination:     listener.Addr().String(),
			Match:           trafficRule(1024, 4096, time.Minute),
			Observer:        newObserver("api.example.com", "GET"),
			SchemaValidator: nil,
			CacheStore:      store,
		})
	}()

	if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("ReadResponse() error = %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	var received strings.Builder
	readUntil := func(want string) {
		t.Helper()
		buf := make([]byte, 1)
		deadline := time.Now().Add(3 * time.Second)
		for !strings.Contains(received.String(), want) {
			if time.Now().After(deadline) {
				t.Fatalf("streamed body = %q, want %q before timeout", received.String(), want)
			}
			_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, readErr := resp.Body.Read(buf)
			if n > 0 {
				received.Write(buf[:n])
				continue
			}
			if readErr != nil {
				var ne net.Error
				if e.As(readErr, &ne) && ne.Timeout() {
					continue
				}
				t.Fatalf("Read() error = %v (received %q)", readErr, received.String())
			}
		}
	}

	// The first event must arrive while the upstream is still holding the
	// second, proving the response is relayed incrementally rather than
	// buffered to EOF.
	readUntil(firstEvent)
	close(release)
	readUntil(firstEvent + secondEvent)

	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("drain body error = %v", err)
	}
	_ = resp.Body.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ForwardHTTP() error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ForwardHTTP() did not finish")
	}

	if _, err := store.Get(context.Background(), cache.Key(http.MethodGet, "api.example.com", "/v1/stream", "", nil)); !e.Is(err, errors.ErrNotFound) {
		t.Fatalf("cache Get() error = %v, want ErrNotFound (streams are never cached)", err)
	}
}

func TestForwardHTTPRejectsOversizedResponse(t *testing.T) {
	payload := strings.Repeat("x", 64)
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, received := startUpstream(t, response)
	conn := &memConn{}

	err := ForwardHTTP(context.Background(), ForwardRequest{
		Client:          conn,
		Request:         rawRequest(t, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n"),
		Host:            "api.example.com",
		Destination:     upstream,
		Match:           trafficRule(1024, 16, 0),
		Observer:        newObserver("api.example.com", "GET"),
		SchemaValidator: nil,
		CacheStore:      cache.NewStore(inmem.New()),
	})
	if err == nil {
		t.Fatal("ForwardHTTP() error = nil, want body too large")
	}
	<-received
	if !strings.Contains(conn.String(), "502 Bad Gateway") || !strings.Contains(conn.String(), "response body exceeds max_response_bytes") {
		t.Fatalf("client received %q, want 502 max_response_bytes error", conn.String())
	}
}

func TestForwardHTTPInjectsAndMasksURLQuery(t *testing.T) {
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream, received := startUpstream(t, response)

	masker, err := masking.Compile([]config.MaskRule{{Query: []string{"api_key"}}})
	if err != nil {
		t.Fatalf("masking.Compile() error = %v", err)
	}
	resolver, err := secretproviders.NewResolver([]config.SecretBinding{{
		Name:     "token",
		Endpoint: config.Endpoint{Value: "api.example.com"},
		Ref:      "aws-sm://token",
		Inject:   config.SecretInject{Query: "token"},
	}}, map[string]secretproviders.Provider{
		"aws-sm": staticSecretBackend{value: []byte("secret-value")},
	})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}

	req := rawRequest(t, "GET /v1?api_key=abcdef123456&page=1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	conn := &memConn{}
	err = ForwardHTTP(context.Background(), ForwardRequest{
		Client:          conn,
		Request:         req,
		Host:            "api.example.com",
		Destination:     upstream,
		Match:           trafficRule(1024, 1024, 0),
		Masker:          masker,
		Observer:        newObserver("api.example.com", "GET"),
		Resolver:        resolver,
		SchemaValidator: nil,
		CacheStore:      cache.NewStore(inmem.New()),
	})
	if err != nil {
		t.Fatalf("ForwardHTTP() error = %v", err)
	}

	got := <-received
	query, err := url.ParseQuery(got.query)
	if err != nil {
		t.Fatalf("ParseQuery(%q) error = %v", got.query, err)
	}
	if key := query.Get("api_key"); key != "****3456" {
		t.Fatalf("api_key = %q, want masked query value", key)
	}
	if token := query.Get("token"); token != "secret-value" {
		t.Fatalf("token = %q, want injected secret", token)
	}
	if page := query.Get("page"); page != "1" {
		t.Fatalf("page = %q, want 1", page)
	}
}

func TestPassthroughIsFullDuplex(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer upstream.Close()

	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()

	ctx := t.Context()
	pool := workerpool.New(ctx, 2)
	done := make(chan error, 1)
	go func() {
		done <- Passthrough(ctx, client, bufio.NewReader(client), upstream.Addr().String(), time.Minute, pool)
	}()

	// A serialized relay would deadlock here: the request side never reaches
	// EOF, so the response direction could not start.
	payload := []byte("ping")
	if _, err := peer.Write(payload); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(peer, echo); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	if string(echo) != string(payload) {
		t.Fatalf("echo = %q, want %q", echo, payload)
	}

	_ = peer.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Passthrough() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Passthrough() did not finish")
	}
}

func TestIsStreamingResponse(t *testing.T) {
	for _, tc := range []struct {
		contentType string
		want        bool
	}{
		{"text/event-stream", true},
		{"text/event-stream; charset=utf-8", true},
		{"application/x-ndjson", true},
		{"application/jsonl", true},
		{"application/json", false},
		{"text/plain", false},
		{"", false},
	} {
		resp := &http.Response{Header: http.Header{"Content-Type": []string{tc.contentType}}}
		if got := isStreamingResponse(resp); got != tc.want {
			t.Errorf("isStreamingResponse(%q) = %v, want %v", tc.contentType, got, tc.want)
		}
	}
}
