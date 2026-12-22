package interceptor

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/cache/inmem"
	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/logger"
	"github.com/alserok/lightrail/internal/masking"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
)

func testInterceptor(t *testing.T, rules []config.Rule) *interceptor {
	t.Helper()
	v, err := validator.NewValidator(context.Background(), rules)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}
	ctx := t.Context()

	i := &interceptor{
		l:                        logger.UnwrapContext(ctx),
		maxConcurrentConnections: 4,
		connectionPool:           workerpool.New(ctx, 4),
		handlerPool:              workerpool.New(ctx, 8),
		validator:                v,
		cacheStore:               cache.NewStore(inmem.New()),
	}

	for idx, rule := range rules {
		if rule.Rule == nil || len(rule.Rule.Masking) == 0 {
			continue
		}
		m, err := masking.Compile(rule.Rule.Masking)
		if err != nil {
			t.Fatalf("masking.Compile(rules[%d]) error = %v", idx, err)
		}
		i.maskers.Store(idx, m)
	}

	return i
}

func endpointRule(kind, value string, schema map[string]any) config.Rule {
	var typ *string
	if kind != "" {
		typ = &kind
	}
	return config.Rule{
		Endpoint: config.Endpoint{Type: typ, Value: value},
		Rule: &config.TrafficRule{
			MaxRequestBytes: 1024,
			UpstreamTimeout: config.Duration(5 * time.Second),
			Schema:          schema,
		},
	}
}

func startUpstream(t *testing.T) (string, <-chan string) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	received := make(chan string, 1)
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
		received <- req.Method + " " + req.URL.Path + " " + string(body)

		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	return listener.Addr().String(), received
}

func sendHTTP(t *testing.T, i *interceptor, upstream, raw string) (*http.Response, string) {
	t.Helper()

	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	go func() {
		_ = i.handleHTTP(t.Context(), server, bufio.NewReader(server), upstream)
	}()

	go func() {
		_, _ = io.WriteString(client, raw)
	}()

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("ReadResponse() error = %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	return resp, string(body)
}

func TestHandleHTTPValidatesAndForwards(t *testing.T) {
	upstream, received := startUpstream(t)
	i := testInterceptor(t, []config.Rule{
		endpointRule("exact", "api.example.com", map[string]any{
			"type":     "object",
			"required": []any{"repo"},
			"properties": map[string]any{
				"repo": map[string]any{"type": "string"},
			},
		}),
	})

	requestBody := `{"repo":"acme"}  `
	req := fmt.Sprintf("POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(requestBody), requestBody)
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	select {
	case got := <-received:
		if got != `POST /v1 {"repo":"acme"}  ` {
			t.Fatalf("upstream received %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("upstream did not receive the request")
	}
}

type interceptorSecretBackend struct {
	value []byte
}

func (b interceptorSecretBackend) Get(context.Context, string) ([]byte, error) {
	return append([]byte(nil), b.value...), nil
}

func TestHandleHTTPInjectsSecretBeforeSchemaValidation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	type upstreamRequest struct {
		authorization string
		body          string
	}
	received := make(chan upstreamRequest, 1)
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
		requestBody, _ := io.ReadAll(req.Body)
		received <- upstreamRequest{
			authorization: req.Header.Get("Authorization"),
			body:          string(requestBody),
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()
	upstream := listener.Addr().String()
	i := testInterceptor(t, []config.Rule{
		endpointRule("exact", "api.example.com", map[string]any{
			"type":     "object",
			"required": []any{"credentials"},
			"properties": map[string]any{
				"credentials": map[string]any{
					"type":     "object",
					"required": []any{"token"},
					"properties": map[string]any{
						"token": map[string]any{"type": "string"},
					},
				},
			},
		}),
	})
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
		"aws-sm": interceptorSecretBackend{value: []byte("secret-value")},
	})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	i.SetSecretResolver(resolver)

	requestBody := `{}`
	req := fmt.Sprintf("POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(requestBody), requestBody)
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	select {
	case got := <-received:
		if got.authorization != "Bearer secret-value" {
			t.Fatalf("authorization = %q", got.authorization)
		}
		if got.body != `{"credentials":{"token":"secret-value"}}` {
			t.Fatalf("upstream request body = %q", got.body)
		}
	case <-time.After(time.Second):
		t.Fatal("upstream did not receive the request")
	}
}

func TestHandleHTTPRejectsSchemaViolation(t *testing.T) {
	upstream, _ := startUpstream(t)
	i := testInterceptor(t, []config.Rule{
		endpointRule("exact", "api.example.com", map[string]any{
			"type":     "object",
			"required": []any{"repo"},
			"properties": map[string]any{
				"repo": map[string]any{"type": "string"},
			},
		}),
	})

	requestBody := `{"repo":42}`
	req := fmt.Sprintf("POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: %d\r\n\r\n%s", len(requestBody), requestBody)
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(body, "schema_validation_failed") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPRejectsNoMatchingRule(t *testing.T) {
	upstream, _ := startUpstream(t)
	i := testInterceptor(t, []config.Rule{endpointRule("exact", "api.example.com", nil)})

	resp, body := sendHTTP(t, i, upstream, "GET / HTTP/1.1\r\nHost: denied.example\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(body, "egress_denied") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPRejectsOversizedRequest(t *testing.T) {
	upstream, _ := startUpstream(t)
	i := testInterceptor(t, []config.Rule{endpointRule("exact", "api.example.com", nil)})

	req := "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 2048\r\n\r\n"
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	if !strings.Contains(body, "request_too_large") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPRejectsMalformedRequest(t *testing.T) {
	upstream, _ := startUpstream(t)
	i := testInterceptor(t, []config.Rule{endpointRule("exact", "api.example.com", nil)})

	resp, body := sendHTTP(t, i, upstream, "garbage\r\n\r\n")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if !strings.Contains(body, "invalid_request") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleTLSRejectsSchemaRule(t *testing.T) {
	i := testInterceptor(t, []config.Rule{
		endpointRule("exact", "api.example.com", map[string]any{"type": "object"}),
	})

	err := i.handleTLS(t.Context(), nil, nil, "api.example.com:443", clientHello("api.example.com"))
	if !strings.Contains(err.Error(), "TLS request cannot be schema-validated") {
		t.Fatalf("handleTLS() error = %v", err)
	}
}

func TestPassthroughIsFullDuplex(t *testing.T) {
	i := testInterceptor(t, nil)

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

	done := make(chan error, 1)
	go func() {
		done <- i.passthrough(t.Context(), client, bufio.NewReader(client), upstream.Addr().String(), time.Minute)
	}()

	// A serialized proxy would deadlock here: the request side never reaches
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
			t.Fatalf("passthrough() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("passthrough() did not finish")
	}
}
