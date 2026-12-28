package http2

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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/cache/inmem"
	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/protocols"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
)

func newTestHandler(t *testing.T, rules []config.Rule) *handler {
	t.Helper()
	v, err := validator.NewValidator(t.Context(), rules)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	maskers := make(map[int]*masking.RuleMasker)
	for idx, rule := range rules {
		if rule.Rule == nil || len(rule.Rule.Masking) == 0 {
			continue
		}
		m, err := masking.Compile(rule.Rule.Masking)
		if err != nil {
			t.Fatalf("masking.Compile(rules[%d]) error = %v", idx, err)
		}
		maskers[idx] = m
	}

	return NewHandler(v, maskers, inmem.New())
}

func ruleWith(host string, configure func(*config.TrafficRule)) config.Rule {
	traffic := &config.TrafficRule{
		MaxRequestBytes: 4096,
		UpstreamTimeout: config.Duration(5 * time.Second),
	}
	if configure != nil {
		configure(traffic)
	}
	return config.Rule{
		Endpoint: config.Endpoint{Value: host},
		Rule:     traffic,
	}
}

func startH2CInterceptor(t *testing.T, h *handler, destination string) string {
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
				reader := bufio.NewReaderSize(conn, common.ReadBufSize)
				proto, _, err := protocols.DetectProtocol(t.Context(), reader)
				if err != nil || *proto != protocols.HTTP2 {
					return
				}
				_ = h.Handle(t.Context(), conn, reader, destination)
			}(conn)
		}
	}()
	return listener.Addr().String()
}

func newH2CClient(t *testing.T, addr string) *http.Client {
	t.Helper()
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{
		Protocols: protocols,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

type capturedUpstreamRequest struct {
	method string
	path   string
	query  string
	header http.Header
	body   string
}

func startCountingUpstream(t *testing.T, response string) (string, *atomic.Int64, <-chan capturedUpstreamRequest) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var count atomic.Int64
	received := make(chan capturedUpstreamRequest, 8)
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
				received <- capturedUpstreamRequest{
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

type staticSecretBackend struct {
	value []byte
}

func (b staticSecretBackend) Get(context.Context, string) ([]byte, error) {
	return append([]byte(nil), b.value...), nil
}

func TestHandleH2CPipelineMasksInjectsValidates(t *testing.T) {
	payload := `{"user":{"id":"user-1234"},"ok":true}`
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, count, received := startCountingUpstream(t, response)

	h := newTestHandler(t, []config.Rule{ruleWith("api.example.com", func(traffic *config.TrafficRule) {
		traffic.Schema = map[string]any{
			"type":     "object",
			"required": []any{"repo", "credentials"},
			"properties": map[string]any{
				"repo": map[string]any{"type": "string"},
				"credentials": map[string]any{
					"type":     "object",
					"required": []any{"token"},
					"properties": map[string]any{
						"token": map[string]any{"type": "string"},
					},
				},
			},
		}
		traffic.Masking = []config.MaskRule{
			{
				Direction: config.MaskDirectionRequest,
				Headers:   []string{"X-Secret"},
				JSONPaths: []string{"credentials.token"},
			},
			{
				Direction: config.MaskDirectionResponse,
				JSONPaths: []string{"user.id"},
			},
		}
	})})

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
	h.SetSecretResolver(resolver)

	addr := startH2CInterceptor(t, h, upstream)
	client := newH2CClient(t, addr)
	body := `{"repo":"acme","credentials":{"token":"placeholder123"}}`

	req, err := http.NewRequest(http.MethodPost, "http://api.example.com/v1?page=1", strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Secret", "abcdefghij")
	req.Header.Set("Authorization", "Bearer client-token")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	respBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("response protocol = %s, want HTTP/2", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %q", resp.StatusCode, respBody)
	}

	var decoded map[string]any
	if err := json.Unmarshal(respBody, &decoded); err != nil {
		t.Fatalf("Unmarshal(%q) error = %v", respBody, err)
	}
	user, _ := decoded["user"].(map[string]any)
	if id := user["id"]; id != "****1234" {
		t.Fatalf("user.id = %q, want masked id", id)
	}

	select {
	case got := <-received:
		if got.method != http.MethodPost || got.path != "/v1" || got.query != "page=1" {
			t.Fatalf("upstream received %s %s?%s", got.method, got.path, got.query)
		}
		if auth := got.header.Get("Authorization"); auth != "Bearer secret-value" {
			t.Fatalf("upstream Authorization = %q, want injected secret", auth)
		}
		if secret := got.header.Get("X-Secret"); secret == "abcdefghij" || !strings.Contains(secret, "*") || !strings.HasSuffix(secret, "ghij") {
			t.Fatalf("upstream X-Secret = %q, want masked client value", secret)
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(got.body), &decoded); err != nil {
			t.Fatalf("upstream body = %q, error = %v", got.body, err)
		}
		credentials, _ := decoded["credentials"].(map[string]any)
		if token := credentials["token"]; token != "secret-value" {
			t.Fatalf("upstream credentials.token = %q, want injected secret", token)
		}
	default:
		t.Fatal("upstream did not receive the HTTP/2 request")
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("upstream served %d requests, want 1", got)
	}
}

func TestHandleH2CCachesMaskedResponses(t *testing.T) {
	payload := `{"user":{"id":"user-1234"}}`
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, count, _ := startCountingUpstream(t, response)

	h := newTestHandler(t, []config.Rule{ruleWith("api.example.com", func(traffic *config.TrafficRule) {
		traffic.CacheTTL = config.Duration(time.Minute)
		traffic.Masking = []config.MaskRule{{
			Direction: config.MaskDirectionResponse,
			JSONPaths: []string{"user.id"},
		}}
	})})
	addr := startH2CInterceptor(t, h, upstream)
	client := newH2CClient(t, addr)

	for attempt := range 2 {
		resp, err := client.Get("http://api.example.com/v1/cache")
		if err != nil {
			t.Fatalf("attempt %d: Get() error = %v", attempt, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("attempt %d: ReadAll() error = %v", attempt, err)
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			t.Fatalf("attempt %d: response = %d %s", attempt, resp.StatusCode, resp.Proto)
		}
		if !strings.Contains(string(body), `"id":"****1234"`) {
			t.Fatalf("attempt %d: body = %q, want masked id", attempt, body)
		}
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("upstream served %d requests, want 1 (second response must come from cache)", got)
	}
}

func TestHandleH2CDeniesUnmatchedHost(t *testing.T) {
	h := newTestHandler(t, []config.Rule{ruleWith("allowed.example.com", nil)})
	addr := startH2CInterceptor(t, h, "127.0.0.1:1")
	client := newH2CClient(t, addr)

	resp, err := client.Get("http://api.example.com/v1")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(string(body), "egress_denied") {
		t.Fatalf("body = %q, want egress_denied", body)
	}
}

func TestHandleH2CReportsSchemaFailure(t *testing.T) {
	upstream, _, _ := startCountingUpstream(t, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	h := newTestHandler(t, []config.Rule{ruleWith("api.example.com", func(traffic *config.TrafficRule) {
		traffic.Schema = map[string]any{
			"type":     "object",
			"required": []any{"repo"},
			"properties": map[string]any{
				"repo": map[string]any{"type": "string"},
			},
		}
	})})
	addr := startH2CInterceptor(t, h, upstream)
	client := newH2CClient(t, addr)

	resp, err := client.Post("http://api.example.com/v1", "application/json", strings.NewReader(`{"repo":42}`))
	if err != nil {
		t.Fatalf("Post() error = %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "schema_validation_failed") {
		t.Fatalf("response = %d %q, want 403 schema_validation_failed", resp.StatusCode, body)
	}
}

func TestHandleH2CStreamsIncrementallyAndNeverCaches(t *testing.T) {
	firstEvent := "data: first\n\n"
	secondEvent := "data: second\n\n"
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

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

	h := newTestHandler(t, []config.Rule{ruleWith("api.example.com", func(traffic *config.TrafficRule) {
		traffic.CacheTTL = config.Duration(time.Minute)
	})})
	addr := startH2CInterceptor(t, h, listener.Addr().String())
	client := newH2CClient(t, addr)

	resp, err := client.Get("http://api.example.com/v1/stream")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("response protocol = %s, want HTTP/2", resp.Proto)
	}

	firstCh := make(chan []byte, 1)
	firstErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, len(firstEvent))
		if _, err := io.ReadFull(resp.Body, buf); err != nil {
			firstErrCh <- err
			return
		}
		firstCh <- buf
	}()

	select {
	case err := <-firstErrCh:
		t.Fatalf("reading first event error = %v", err)
	case got := <-firstCh:
		if string(got) != firstEvent {
			t.Fatalf("first event = %q, want %q", got, firstEvent)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first event was not flushed while upstream still held the stream")
	}

	close(release)
	rest, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if string(rest) != secondEvent {
		t.Fatalf("remaining stream = %q, want %q", rest, secondEvent)
	}

	key := cache.Key(http.MethodGet, "api.example.com", "/v1/stream", "", nil)
	if _, err := h.cache.Get(t.Context(), key); !e.Is(err, errors.ErrNotFound) {
		t.Fatalf("cache Get() error = %v, want ErrNotFound (streams are never cached)", err)
	}
}

func TestHandleH2CAbortsOversizedStream(t *testing.T) {
	payload := strings.Repeat("x", 128)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			return
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(payload), payload)
	}()

	h := newTestHandler(t, []config.Rule{ruleWith("api.example.com", func(traffic *config.TrafficRule) {
		traffic.MaxResponseBytes = 16
		traffic.CacheTTL = config.Duration(time.Minute)
	})})
	addr := startH2CInterceptor(t, h, listener.Addr().String())
	client := newH2CClient(t, addr)

	resp, err := client.Get("http://api.example.com/v1/stream")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr == nil {
		t.Fatalf("stream completed cleanly with %d bytes, want the stream reset after overflow", len(body))
	}
	if len(body) > 16 {
		t.Fatalf("client received %d bytes, want at most max_response_bytes", len(body))
	}
	if bytes.Contains(body, []byte(payload)) {
		t.Fatal("client received the oversized payload")
	}
	key := cache.Key(http.MethodGet, "api.example.com", "/v1/stream", "", nil)
	if _, err := h.cache.Get(t.Context(), key); !e.Is(err, errors.ErrNotFound) {
		t.Fatalf("cache Get() error = %v, want ErrNotFound (streams are never cached)", err)
	}
}
