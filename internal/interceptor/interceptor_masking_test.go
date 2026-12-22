package interceptor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/config"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
)

type capturedRequest struct {
	method string
	path   string
	query  string
	header http.Header
	body   string
}

// startUpstreamWith starts an upstream that captures the first request it
// receives and then writes the provided raw response.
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

// startCountingUpstream starts an upstream that answers every connection with
// the provided raw response and counts how many requests it served.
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
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				count.Add(1)
				_, _ = io.WriteString(conn, response)
			}(conn)
		}
	}()

	return listener.Addr().String(), &count
}

func waitRequest(t *testing.T, received <-chan capturedRequest) capturedRequest {
	t.Helper()
	select {
	case got := <-received:
		return got
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive the request")
		return capturedRequest{}
	}
}

func maskingRule(masking ...config.MaskRule) config.Rule {
	return config.Rule{
		Endpoint: config.Endpoint{Value: "api.example.com"},
		Rule: &config.TrafficRule{
			MaxRequestBytes: 4096,
			UpstreamTimeout: config.Duration(5 * time.Second),
			Masking:         masking,
		},
	}
}

func TestHandleHTTPMasksRequestBeforeForwarding(t *testing.T) {
	const okResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream, received := startUpstreamWith(t, okResponse)

	i := testInterceptor(t, []config.Rule{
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
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}

	got := waitRequest(t, received)

	if ssN := got.header.Get("X-User-SSN"); ssN != "****6789" {
		t.Fatalf("X-User-SSN = %q, want ****6789", ssN)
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

	i := testInterceptor(t, []config.Rule{
		maskingRule(config.MaskRule{
			Headers:   []string{"X-Api-Key"},
			JSONPaths: []string{"user.id"},
		}),
	})

	resp, body := sendHTTP(t, i, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != http.StatusOK {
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

	i := testInterceptor(t, []config.Rule{
		maskingRule(config.MaskRule{JSONPaths: []string{"user.id"}}),
	})

	resp, body := sendHTTP(t, i, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" {
		t.Fatalf("Content-Encoding = %q, want empty (body is forwarded decompressed)", encoding)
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
}

func TestHandleHTTPRejectsUnsupportedResponseEncoding(t *testing.T) {
	payload := `{"user":{"id":"user-1234"}}`
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: br\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, _ := startUpstreamWith(t, response)

	i := testInterceptor(t, []config.Rule{
		maskingRule(config.MaskRule{JSONPaths: []string{"user.id"}}),
	})

	resp, body := sendHTTP(t, i, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (must not forward an unmasked body)", resp.StatusCode)
	}
	if !strings.Contains(body, "response could not be masked") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPMasksPlainTextResponseWithPII(t *testing.T) {
	payload := "contact alice@example.com for details"
	response := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload), payload,
	)
	upstream, _ := startUpstreamWith(t, response)

	// json_paths cannot apply to a plain-text body; regex/PII must still run.
	i := testInterceptor(t, []config.Rule{
		maskingRule(config.MaskRule{
			JSONPaths: []string{"user.email"},
			PII:       []string{config.MaskPIIEmail},
		}),
	})

	resp, body := sendHTTP(t, i, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if body != "contact ****.com for details" {
		t.Fatalf("body = %q, want %q", body, "contact ****.com for details")
	}
}

func TestHandleHTTPRejectsNonJSONRequestForJSONPathMasking(t *testing.T) {
	const okResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream, _ := startUpstreamWith(t, okResponse)

	i := testInterceptor(t, []config.Rule{
		maskingRule(config.MaskRule{JSONPaths: []string{"user.ssn"}}),
	})

	requestBody := "not json {"
	req := fmt.Sprintf(
		"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody), requestBody,
	)
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if !strings.Contains(body, "invalid_request") {
		t.Fatalf("body = %q", body)
	}
}

func TestHandleHTTPRejectsCompressedRequestForBodyMasking(t *testing.T) {
	const okResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
	upstream, _ := startUpstreamWith(t, okResponse)

	i := testInterceptor(t, []config.Rule{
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
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (masking a compressed body would corrupt it)", resp.StatusCode)
	}
	if !strings.Contains(body, "invalid_request") {
		t.Fatalf("body = %q", body)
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

	// Authorization and credentials.token are masked on the way out, but the
	// brokered secret is injected after masking, so it must arrive intact.
	i := testInterceptor(t, []config.Rule{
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
	i.SetSecretResolver(resolver)

	requestBody := `{"credentials":{"token":"placeholder123"}}`
	req := fmt.Sprintf(
		"POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer client-token\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody), requestBody,
	)
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusOK || body != "ok" {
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
	i := testInterceptor(t, []config.Rule{rule})

	for attempt := 0; attempt < 2; attempt++ {
		resp, body := sendHTTP(t, i, upstream, "GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
		if resp.StatusCode != http.StatusOK {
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

func TestHandleTLSRejectsMaskingRule(t *testing.T) {
	i := testInterceptor(t, []config.Rule{
		maskingRule(config.MaskRule{Headers: []string{"X-Secret"}}),
	})

	err := i.handleTLS(t.Context(), nil, nil, "api.example.com:443", clientHello("api.example.com"))
	if err == nil || !strings.Contains(err.Error(), "TLS request cannot be masked") {
		t.Fatalf("handleTLS() error = %v, want ErrTLSNotMasked", err)
	}
}

func TestHandleRawRejectsMaskingRule(t *testing.T) {
	i := testInterceptor(t, []config.Rule{
		maskingRule(config.MaskRule{Headers: []string{"X-Secret"}}),
	})

	err := i.handleRaw(t.Context(), nil, nil, "api.example.com:443")
	if err == nil || !strings.Contains(err.Error(), "traffic cannot be masked") {
		t.Fatalf("handleRaw() error = %v, want ErrMaskingUnsupportedProtocol", err)
	}
}
