package interceptor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/cache/inmem"
	"github.com/alserok/lightrail/internal/cache/redis"
	"github.com/alserok/lightrail/internal/cache/rocks"
	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/masking"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	"github.com/alserok/lightrail/internal/schema/validator"
)

func peekPrefix(reader *bufio.Reader) ([]byte, error) {
	prefix, err := reader.Peek(8)
	if err != nil {
		return nil, err
	}

	if isTLSHello(prefix) {
		length := int(binary.BigEndian.Uint16(prefix[3:5]))
		if length <= 0 || length > maxTLSRecord {
			return nil, fmt.Errorf("invalid TLS record length %d", length)
		}
		return reader.Peek(5 + length)
	}

	return prefix, nil
}

func isTLSHello(prefix []byte) bool {
	return len(prefix) >= 3 && prefix[0] == 0x16 && prefix[1] == 0x03
}

var methods = []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE "}

func isHTTP(prefix []byte) bool {
	for _, method := range methods {
		if bytes.HasPrefix(prefix, []byte(method)) {
			return true
		}
	}
	return false
}

func splitDestination(destination string) (host, port string) {
	return splitHostPort(destination)
}

func splitHostPort(authority string) (host, port string) {
	if authority == "" {
		return "", ""
	}
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return authority, ""
	}
	return h, p
}

var errBodyTooLarge = errors.New("request body too large")

func readLimited(r io.Reader, max int64) ([]byte, error) {
	if max <= 0 {
		max = 1 << 20
	}
	if r == nil {
		return nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}

	if int64(len(body)) > max {
		return nil, errBodyTooLarge
	}

	return body, nil
}

// readGzipLimited decompresses body, refusing to return more than maxBytes so
// a small compressed payload cannot expand past the configured response limit.
func readGzipLimited(body []byte, maxBytes int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("open gzip response body: %w", err)
	}
	defer zr.Close()

	decoded, err := readLimited(zr, maxBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			return nil, err
		}
		return nil, fmt.Errorf("decompress gzip response body: %w", err)
	}

	return decoded, nil
}

func writeJSONError(w io.Writer, status int, code, message string) {
	body := fmt.Sprintf("{\"error\":{\"code\":%q,\"message\":%q}}\n", code, message)
	_, _ = fmt.Fprintf(
		w,
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body,
	)
}

// wildcardMatch matches a host against a pattern that may contain '*'.
// '*' spans any sequence of characters, including dots. Matching is
// case-insensitive.
func wildcardMatch(pattern, host string) bool {
	pattern = strings.ToLower(pattern)
	host = strings.ToLower(host)

	if !strings.Contains(pattern, "*") {
		return pattern == host
	}

	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(host, parts[0]) {
		return false
	}
	host = host[len(parts[0]):]

	for _, part := range parts[1 : len(parts)-1] {
		index := strings.Index(host, part)
		if index < 0 {
			return false
		}
		host = host[index+len(part):]
	}

	return strings.HasSuffix(host, parts[len(parts)-1])
}

// maskUpstreamResponse applies response masking to an already-read upstream
// response body. Compressed bodies are decompressed first so masking operates
// on plaintext, and Content-Encoding is stripped because the body is then
// forwarded uncompressed. An encoding that cannot be decoded fails closed
// rather than forwarding an unmasked body.
func maskUpstreamResponse(masker *masking.RuleMasker, resp *http.Response, body []byte, maxBytes int64) ([]byte, error) {
	// Header-only masking, or an empty body: the payload is never inspected or
	// modified, so a compressed response is forwarded untouched.
	if len(body) == 0 || !masker.HasResponseBodyMasking() {
		_, err := masker.MaskResponse(resp.Header, nil)
		return body, err
	}

	var (
		encoding = strings.TrimSpace(resp.Header.Get("Content-Encoding"))
		plain    = body

		decompressed bool
	)

	switch {
	case encoding == "" || strings.EqualFold(encoding, "identity"):
		// Body is already plaintext.

	case strings.EqualFold(encoding, "gzip"):
		decoded, err := readGzipLimited(body, maxBytes)
		if err != nil {
			return nil, err
		}
		plain = decoded
		decompressed = true
		// The delivered body is plaintext, so drop the encoding header.
		resp.Header.Del("Content-Encoding")

	default:
		return nil, fmt.Errorf("response masking does not support Content-Encoding %q", encoding)
	}

	masked, err := masker.MaskResponse(resp.Header, plain)
	if err != nil {
		return nil, err
	}
	if decompressed || !bytes.Equal(masked, plain) {
		// The upstream checksum no longer describes the delivered body.
		resp.Header.Del("Content-MD5")
	}
	return masked, nil
}

// newCacheStore builds the configured response cache backend. Construction
// fails on misconfiguration (unknown backend, missing settings, unusable
// password variable, unopenable database path) so problems surface at startup
// rather than on the first request. Failures after startup are handled
// per-request as cache misses.
func newCacheStore(cfg config.CacheConfig) (*cache.Store, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Backend)) {
	case "", config.CacheBackendInmem:
		return cache.NewStore(inmem.New()), nil

	case config.CacheBackendRedis:
		if cfg.Redis == nil {
			return nil, errors.New("cache.redis is required when cache.backend is redis")
		}
		backend, err := redis.New(*cfg.Redis)
		if err != nil {
			return nil, err
		}
		return cache.NewStore(backend), nil

	// "rocks" is the accepted alias for the Pebble backend, mirroring the
	// normalization applied by config.Parse.
	case config.CacheBackendPebble, "rocks":
		if cfg.Pebble == nil {
			return nil, errors.New("cache.pebble is required when cache.backend is pebble")
		}
		backend, err := rocks.New(*cfg.Pebble)
		if err != nil {
			return nil, err
		}
		return cache.NewStore(backend), nil

	default:
		return nil, fmt.Errorf("unknown cache backend %q (want inmem, redis, or pebble)", cfg.Backend)
	}
}

// requestTimer accumulates the outcome of one inspected HTTP request so a
// single deferred call records both the counter and the latency histogram.
// The zero value is usable; a nil recorder makes every method a no-op.
type requestTimer struct {
	m      *metricsotel.Recorder
	host   string
	method string
	start  time.Time
	result string
}

func newRequestTimer(m *metricsotel.Recorder, host, method string) *requestTimer {
	return &requestTimer{m: m, host: host, method: method, start: time.Now()}
}

// fail marks the request as rejected by a policy stage and records the failure.
// The first classification wins: later, more generic failures must not overwrite
// the specific reason the request was actually refused.
func (t *requestTimer) fail(stage string) {
	if t == nil {
		return
	}
	if t.result == "" {
		t.result = stage
		t.m.PolicyFailure(t.host, stage)
	}
}

// succeed marks the request as handled without a policy rejection.
func (t *requestTimer) succeed(result string) {
	if t == nil {
		return
	}
	if t.result == "" {
		t.result = result
	}
}

// done records the request outcome and its latency.
func (t *requestTimer) done() {
	if t == nil {
		return
	}
	result := t.result
	if result == "" {
		result = metricsotel.ResultUpstreamFailed
	}
	t.m.ObserveRequest(t.host, t.method, result, time.Since(t.start))
}

// classifyError maps a data-path error onto a stable metric outcome. It mirrors
// the JSON error codes written to the client so metrics and responses agree.
func classifyError(err error) string {
	if err == nil {
		return metricsotel.ResultAllowed
	}

	var schemaErr *validator.ValidationError
	switch {
	case errors.Is(err, validator.ErrNoMatchingRule):
		return metricsotel.ResultDenied
	case errors.As(err, &schemaErr):
		return metricsotel.ResultSchemaFailed
	case errors.Is(err, errBodyTooLarge):
		return metricsotel.ResultTooLarge
	case errors.Is(err, masking.ErrInvalidJSON):
		return metricsotel.ResultInvalidRequest
	case errors.Is(err, ErrTLSNotMasked),
		errors.Is(err, ErrMaskingUnsupportedProtocol),
		errors.Is(err, validator.ErrTLSNotIntercepted),
		errors.Is(err, validator.ErrUnsupportedProtocol):
		return metricsotel.ResultUnsupported
	default:
		return metricsotel.ResultUpstreamFailed
	}
}
