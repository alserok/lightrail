package http1

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/cache/inmem"
	"github.com/alserok/lightrail/internal/config"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
	"github.com/andybalholm/brotli"
)

func newTestHandler(t *testing.T, rules []config.Rule) *handler {
	t.Helper()
	ctx := t.Context()
	v, err := validator.NewValidator(ctx, rules)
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

func maskingRule(masking ...config.MaskRule) config.Rule {
	return ruleWith("api.example.com", func(traffic *config.TrafficRule) {
		traffic.Masking = masking
	})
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
		req, err := nethttp.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		body, _ := io.ReadAll(req.Body)
		received <- req.Method + " " + req.URL.Path + " " + string(body)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()
	return listener.Addr().String(), received
}

type capturedRequest struct {
	method string
	path   string
	query  string
	header nethttp.Header
	body   string
}

func startUpstreamWith(t *testing.T, response string) (string, <-chan capturedRequest) {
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
		req, err := nethttp.ReadRequest(bufio.NewReader(conn))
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

func startCountingUpstream(t *testing.T, response string) (string, *atomic.Int64) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var count atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := nethttp.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				if req.Body != nil {
					_, _ = io.Copy(io.Discard, req.Body)
					_ = req.Body.Close()
				}
				count.Add(1)
				_, _ = io.WriteString(conn, response)
			}(conn)
		}
	}()
	return listener.Addr().String(), &count
}

func sendHTTP(t *testing.T, h *handler, upstream, raw string) (*nethttp.Response, string) {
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
	resp, err := nethttp.ReadResponse(bufio.NewReader(client), nil)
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

type interceptorSecretBackend struct {
	value []byte
}

func (b interceptorSecretBackend) Get(context.Context, string) ([]byte, error) {
	return append([]byte(nil), b.value...), nil
}

func TestHandleHTTPValidatesAndForwards(t *testing.T) {
	upstream, received := startUpstream(t)
	h := newTestHandler(t, []config.Rule{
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
	resp, body := sendHTTP(t, h, upstream, req)
	if resp.StatusCode != nethttp.StatusOK || body != "ok" {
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
		req, err := nethttp.ReadRequest(bufio.NewReader(conn))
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

	h := newTestHandler(t, []config.Rule{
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
	h.SetSecretResolver(resolver)

	requestBody := `{}`
	req := fmt.Sprintf("POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(requestBody), requestBody)
	resp, body := sendHTTP(t, h, listener.Addr().String(), req)
	if resp.StatusCode != nethttp.StatusOK || body != "ok" {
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
	h := newTestHandler(t, []config.Rule{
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
	resp, body := sendHTTP(t, h, upstream, req)
	if resp.StatusCode != nethttp.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(body, "schema_validation_failed") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPRejectsNoMatchingRule(t *testing.T) {
	upstream, _ := startUpstream(t)
	h := newTestHandler(t, []config.Rule{endpointRule("exact", "api.example.com", nil)})

	resp, body := sendHTTP(t, h, upstream, "GET / HTTP/1.1\r\nHost: denied.example\r\n\r\n")
	if resp.StatusCode != nethttp.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(body, "egress_denied") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPRejectsOversizedRequest(t *testing.T) {
	upstream, _ := startUpstream(t)
	h := newTestHandler(t, []config.Rule{endpointRule("exact", "api.example.com", nil)})

	req := "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 2048\r\n\r\n"
	resp, body := sendHTTP(t, h, upstream, req)
	if resp.StatusCode != nethttp.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	if !strings.Contains(body, "request_too_large") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPRejectsMalformedRequest(t *testing.T) {
	upstream, _ := startUpstream(t)
	h := newTestHandler(t, []config.Rule{endpointRule("exact", "api.example.com", nil)})

	resp, body := sendHTTP(t, h, upstream, "garbage\r\n\r\n")
	if resp.StatusCode != nethttp.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if !strings.Contains(body, "invalid_request") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPMasksRequestBeforeForwarding(t *testing.T) {
	const okResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream, received := startUpstreamWith(t, okResponse)
	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{
			Headers:   []string{"X-User-SSN"},
			Query:     []string{"api_key"},
			JSONPaths: []string{"user.ssn"},
		}),
	})

	requestBody := `{"user":{"ssn":"123-45-6789","name":"Alice"}}`
	req := fmt.Sprintf(
		"POST /v1?api_key=abcdef123456&page=1 HTTP/1.1\r\nHost: api.example.com\r\nX-User-SSN: 123-45-6789\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody), requestBody,
	)
	resp, body := sendHTTP(t, h, upstream, req)
	if resp.StatusCode != nethttp.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	var got capturedRequest
	select {
	case got = <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive the request")
	}

	if ssn := got.header.Get("X-User-SSN"); ssn != "****6789" {
		t.Fatalf("X-User-SSN = %q, want ****6789", ssn)
	}
	query, err := url.ParseQuery(got.query)
	if err != nil {
		t.Fatalf("ParseQuery(%q) error = %v", got.query, err)
	}
	if key := query.Get("api_key"); key != "****3456" {
		t.Fatalf("query api_key = %q, want ****3456", key)
	}
	if page := query.Get("page"); page != "1" {
		t.Fatalf("query page = %q, want 1", page)
	}
	var payload map[string]map[string]any
	if err := json.Unmarshal([]byte(got.body), &payload); err != nil {
		t.Fatalf("Unmarshal(%q) error = %v", got.body, err)
	}
	if ssn := payload["user"]["ssn"]; ssn != "****6789" {
		t.Fatalf("user.ssn = %v, want ****6789", ssn)
	}
	if name := payload["user"]["name"]; name != "Alice" {
		t.Fatalf("user.name = %v, want Alice", name)
	}
}

func TestHandleHTTPMasksResponseBeforeDelivery(t *testing.T) {
	payload := `{"user":{"id":"user-1234","email":"alice@example.com"}}`
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Api-Key: sk-live-abcdef123456\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, _ := startUpstreamWith(t, response)
	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{
			Headers:   []string{"X-Api-Key"},
			JSONPaths: []string{"user.id"},
		}),
	})

	resp, body := sendHTTP(t, h, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != nethttp.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if key := resp.Header.Get("X-Api-Key"); key != "****3456" {
		t.Fatalf("X-Api-Key = %q, want ****3456", key)
	}
	if resp.ContentLength != int64(len(body)) {
		t.Fatalf("Content-Length = %d, want %d", resp.ContentLength, len(body))
	}
	var decoded map[string]map[string]string
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("Unmarshal(%q) error = %v", body, err)
	}
	if id := decoded["user"]["id"]; id != "****1234" {
		t.Fatalf("user.id = %q, want ****1234", id)
	}
	if email := decoded["user"]["email"]; email != "alice@example.com" {
		t.Fatalf("user.email = %q, want alice@example.com", email)
	}
}

func TestHandleHTTPMasksGzipResponse(t *testing.T) {
	payload := `{"user":{"id":"user-1234"}}`
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write([]byte(payload)); err != nil {
		t.Fatalf("gzip.Write() error = %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip.Close() error = %v", err)
	}

	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		compressed.Len(), compressed.String(),
	)
	upstream, _ := startUpstreamWith(t, response)
	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{JSONPaths: []string{"user.id"}}),
	})

	resp, body := sendHTTP(t, h, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != nethttp.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" {
		t.Fatalf("Content-Encoding = %q, want empty (body is forwarded decompressed)", encoding)
	}
	var decoded map[string]map[string]string
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("Unmarshal(%q) error = %v", body, err)
	}
	if id := decoded["user"]["id"]; id != "****1234" {
		t.Fatalf("user.id = %q, want ****1234", id)
	}
}

func TestHandleHTTPRejectsCorruptCompressedResponse(t *testing.T) {
	payload := `{"user":{"id":"user-1234"}}`
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: br\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, _ := startUpstreamWith(t, response)
	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{JSONPaths: []string{"user.id"}}),
	})

	resp, body := sendHTTP(t, h, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != nethttp.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (must not forward an unmasked body)", resp.StatusCode)
	}
	if !strings.Contains(body, "response could not be decoded") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPMasksBrotliResponse(t *testing.T) {
	payload := `{"user":{"id":"user-1234"}}`
	var compressed bytes.Buffer
	bw := brotli.NewWriter(&compressed)
	if _, err := bw.Write([]byte(payload)); err != nil {
		t.Fatalf("brotli.Write() error = %v", err)
	}
	if err := bw.Close(); err != nil {
		t.Fatalf("brotli.Close() error = %v", err)
	}

	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: br\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		compressed.Len(), compressed.String(),
	)
	upstream, _ := startUpstreamWith(t, response)
	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{JSONPaths: []string{"user.id"}}),
	})

	resp, body := sendHTTP(t, h, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != nethttp.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var decoded map[string]map[string]string
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("Unmarshal(%q) error = %v", body, err)
	}
	if id := decoded["user"]["id"]; id != "****1234" {
		t.Fatalf("user.id = %q, want ****1234", id)
	}
}

func TestHandleHTTPMasksPlainTextResponseWithPII(t *testing.T) {
	payload := "contact alice@example.com for details"
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, _ := startUpstreamWith(t, response)
	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{
			JSONPaths: []string{"user.email"},
			PII:       []string{config.MaskPIIEmail},
		}),
	})

	resp, body := sendHTTP(t, h, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != nethttp.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if body != "contact ****.com for details" {
		t.Fatalf("body = %q, want %q", body, "contact ****.com for details")
	}
}

func TestHandleHTTPRejectsNonJSONRequestForJSONPathMasking(t *testing.T) {
	const okResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream, _ := startUpstreamWith(t, okResponse)
	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{JSONPaths: []string{"user.ssn"}}),
	})

	requestBody := "not json {"
	req := fmt.Sprintf(
		"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody), requestBody,
	)
	resp, body := sendHTTP(t, h, upstream, req)
	if resp.StatusCode != nethttp.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if !strings.Contains(body, "invalid_request") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPDecodesCompressedRequestBeforeMasking(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	type receivedRequest struct {
		encoding string
		body     string
	}
	received := make(chan receivedRequest, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := nethttp.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		requestBody, _ := io.ReadAll(req.Body)
		received <- receivedRequest{encoding: req.Header.Get("Content-Encoding"), body: string(requestBody)}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	}()

	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{JSONPaths: []string{"user.ssn"}}),
	})

	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write([]byte(`{"user":{"ssn":"123-45-6789"}}`)); err != nil {
		t.Fatalf("gzip.Write() error = %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip.Close() error = %v", err)
	}

	req := fmt.Sprintf(
		"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s",
		compressed.Len(), compressed.String(),
	)
	resp, body := sendHTTP(t, h, listener.Addr().String(), req)
	if resp.StatusCode != nethttp.StatusOK {
		t.Fatalf("status = %d, want 200; body = %q", resp.StatusCode, body)
	}
	select {
	case got := <-received:
		if got.encoding != "" {
			t.Fatalf("forwarded Content-Encoding = %q, want empty", got.encoding)
		}
		var decoded map[string]map[string]string
		if err := json.Unmarshal([]byte(got.body), &decoded); err != nil {
			t.Fatalf("forwarded body %q is not JSON: %v", got.body, err)
		}
		if ssn := decoded["user"]["ssn"]; ssn != "****6789" {
			t.Fatalf("forwarded ssn = %q, want masked", ssn)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive request")
	}
}

func TestHandleHTTPInjectsSecretAfterMasking(t *testing.T) {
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
		req, err := nethttp.ReadRequest(bufio.NewReader(conn))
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

	h := newTestHandler(t, []config.Rule{
		maskingRule(config.MaskRule{
			Headers:   []string{"Authorization"},
			JSONPaths: []string{"credentials.token"},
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
	h.SetSecretResolver(resolver)

	requestBody := `{"credentials":{"token":"placeholder123"}}`
	req := fmt.Sprintf(
		"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer client-token\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody), requestBody,
	)
	resp, body := sendHTTP(t, h, listener.Addr().String(), req)
	if resp.StatusCode != nethttp.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	var got upstreamRequest
	select {
	case got = <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive the request")
	}
	if got.authorization != "Bearer secret-value" {
		t.Fatalf("authorization = %q, want the injected secret unmasked", got.authorization)
	}
	if !strings.Contains(got.body, `"token":"secret-value"`) {
		t.Fatalf("upstream request body = %q, want the injected secret unmasked", got.body)
	}
}

func TestHandleHTTPServesMaskedResponseFromCache(t *testing.T) {
	payload := `{"user":{"id":"user-1234"}}`
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, count := startCountingUpstream(t, response)

	rule := maskingRule(config.MaskRule{JSONPaths: []string{"user.id"}})
	rule.Rule.CacheTTL = config.Duration(time.Minute)
	h := newTestHandler(t, []config.Rule{rule})

	for attempt := range 2 {
		resp, body := sendHTTP(t, h, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
		if resp.StatusCode != nethttp.StatusOK {
			t.Fatalf("attempt %d: status = %d, want 200", attempt, resp.StatusCode)
		}
		var decoded map[string]map[string]string
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatalf("attempt %d: Unmarshal(%q) error = %v", attempt, body, err)
		}
		if id := decoded["user"]["id"]; id != "****1234" {
			t.Fatalf("attempt %d: user.id = %q, want ****1234", attempt, id)
		}
	}
	if got := count.Load(); got != 1 {
		t.Fatalf("upstream served %d requests, want 1 (second response must come from cache)", got)
	}
}
