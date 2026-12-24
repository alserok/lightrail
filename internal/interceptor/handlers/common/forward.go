package common

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	e "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/logger"
	"github.com/alserok/lightrail/internal/masking"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/schema/validator"
	"github.com/alserok/lightrail/internal/utils/readers"
	"github.com/alserok/lightrail/internal/utils/workerpool"
)

const (
	ReadBufSize = 64 * 1024
)

// PreparedRequest is the inbound HTTP request state needed to forward it:
// the buffered body read before any policy rewrite.
type PreparedRequest struct {
	Body []byte
}

// PrepareRequest reads and bounds the inbound request body, replying 100
// Continue when the client expects it. The caller owns the request observer
// and is responsible for its Done call; this function records a failure on it.
// On preparation failures (body too large, unreadable body) the JSON error
// response has already been written to client.
func PrepareRequest(
	ctx context.Context,
	client net.Conn,
	req *http.Request,
	match *validator.SelectedRule,
	observer metricsotel.RequestObserver,
) (PreparedRequest, error) {
	traffic := match.Traffic

	maxBody := traffic.MaxRequestBytes
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	if req.ContentLength > maxBody {
		observer.Fail(errors.ErrBodyTooLarge)
		WriteJSONError(client, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds max_request_bytes")
		return PreparedRequest{}, e.New("request body exceeds max_request_bytes")
	}

	if strings.EqualFold(strings.TrimSpace(req.Header.Get("Expect")), "100-continue") {
		if _, err := io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return PreparedRequest{}, fmt.Errorf("write 100-continue: %w", err)
		}
	}

	body, err := readers.ReadLimited(req.Body, maxBody)
	if err != nil {
		if e.Is(err, errors.ErrBodyTooLarge) {
			observer.Fail(errors.ErrBodyTooLarge)
			WriteJSONError(client, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds max_request_bytes")
		} else {
			observer.Fail(errors.ErrRequestBodyUnreadable)
			WriteJSONError(client, http.StatusBadRequest, "invalid_request", "failed to read request body")
		}
		return PreparedRequest{}, err
	}

	return PreparedRequest{Body: body}, nil
}

// ForwardRequest carries the per-request state ForwardHTTP needs to mask,
// validate, cache, and forward an already-prepared HTTP request.
type ForwardRequest struct {
	Client          net.Conn
	Request         *http.Request
	Body            []byte
	Host            string
	Destination     string
	Match           *validator.SelectedRule
	TLSUpstream     bool
	Masker          *masking.RuleMasker
	Observer        metricsotel.RequestObserver
	Resolver        *secretproviders.Resolver
	SchemaValidator validator.Validator
	CacheStore      *cache.Store
	Metrics         *metricsotel.Recorder
}

// ForwardHTTP applies request masking, secret injection, schema validation,
// upstream forwarding, response masking, and response caching for an
// already-prepared HTTP request. tlsUpstream indicates whether the upstream
// connection should use TLS (true for MITM-intercepted HTTPS). The caller owns
// the request observer and is responsible for its Done call; ForwardHTTP marks
// the outcome on it.
func ForwardHTTP(ctx context.Context, in ForwardRequest) error {
	l := logger.UnwrapContext(ctx)

	client := in.Client
	req := in.Request
	body := in.Body
	host := in.Host
	traffic := in.Match.Traffic
	observer := in.Observer

	// Request masking runs before secret injection so brokered secrets are
	// never masked, and before schema validation so the upstream sees the
	// masked shape the schema describes.
	var err error
	if in.Masker.HasRequestMasking() {
		encoding := strings.TrimSpace(req.Header.Get("Content-Encoding"))
		if in.Masker.HasRequestBodyMasking() && encoding != "" && !strings.EqualFold(encoding, "identity") {
			observer.Fail(errors.ErrMaskingFailed)
			WriteJSONError(client, http.StatusBadRequest, "invalid_request", "cannot mask a compressed request body")
			return fmt.Errorf("request masking does not support Content-Encoding %q", encoding)
		}
		body, err = in.Masker.MaskRequest(req.Header, req.URL, body)
		if err != nil {
			if e.Is(err, errors.ErrInvalidJSON) {
				observer.Fail(err)
				WriteJSONError(client, http.StatusBadRequest, "invalid_request", "request body is not valid JSON for json_paths masking")
			} else {
				observer.Fail(errors.ErrMaskingFailed)
				WriteJSONError(client, http.StatusBadRequest, "invalid_request", "failed to mask request")
			}
			return err
		}
	}

	if in.Resolver != nil {
		headers := make(map[string][]string, len(req.Header))
		for key, values := range req.Header {
			headers[key] = append([]string(nil), values...)
		}

		headers, body, err = in.Resolver.Inject(ctx, host, req.URL, headers, body)
		if err != nil {
			observer.Fail(errors.ErrSecretResolutionFailed)
			WriteJSONError(client, http.StatusBadGateway, "secret_resolution_failed", "failed to prepare outbound request credentials")
			return fmt.Errorf("resolve outbound request secrets: %w", err)
		}

		req.Header = make(http.Header, len(headers))
		for key, values := range headers {
			req.Header[key] = values
		}
	}

	if in.Match.HasSchema {
		err = in.SchemaValidator.Validate(ctx, in.Match, validator.Request{Host: host, Port: "", Body: body})
		if err != nil {
			observer.Fail(err)
			l.Warn("schema validation failed", "host", host, "rule", in.Match.Index, "error", err)
			WriteJSONError(client, http.StatusForbidden, "schema_validation_failed", "request body does not match the endpoint schema")
			return err
		}
	}

	in.Metrics.ObserveRequestBody(host, len(body))

	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.TransferEncoding = nil
	req.Header.Del("Transfer-Encoding")
	req.Header.Del("Expect")
	req.RequestURI = ""
	req.Close = true
	req.Header.Set("Connection", "close")

	// Check the response cache before dialing upstream. The cache identity is
	// computed after request policy transforms so masked/injected payloads and
	// rewritten query parameters are part of the key, and a request rejected
	// by masking, secrets, or schema validation never reaches the cache.
	cacheTTL := traffic.CacheTTL.Std()
	var cacheKey string
	if cacheTTL > 0 && cache.CacheableMethod(req.Method) {
		cacheKey = cache.Key(req.Method, host, req.URL.Path, req.URL.RawQuery, body)

		entry, cacheErr := in.CacheStore.Get(ctx, cacheKey)
		switch {
		case cacheErr == nil:
			in.Metrics.CacheLookup(host, metricsotel.CacheHit)
			cachedResp := entry.ToHTTP(req)
			cachedResp.Header.Del("Transfer-Encoding")
			cachedResp.Header.Del("Content-Length")
			cachedResp.ContentLength = int64(len(entry.Body))
			cachedResp.Close = true
			if err = cachedResp.Write(client); err != nil {
				observer.Fail(err)
				return fmt.Errorf("write cached response: %w", err)
			}
			in.Metrics.ObserveResponseBody(host, len(entry.Body))
			in.Metrics.UpstreamResponse(host, entry.StatusCode)
			observer.Succeed(metricsotel.ResultCached)
			return nil
		case e.Is(cacheErr, errors.ErrNotFound):
			// Cache miss: fall through to the upstream.
			in.Metrics.CacheLookup(host, metricsotel.CacheMiss)
		default:
			// Fail open: rules, masking, and schema validation still run.
			in.Metrics.CacheLookup(host, metricsotel.CacheError)
			l.Warn("response cache read failed, treating as miss", "host", host, "error", cacheErr)
		}
	}

	timeout := traffic.UpstreamTimeout.Std()
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var upstream net.Conn
	if in.TLSUpstream {
		rawConn, dialErr := (&net.Dialer{}).DialContext(dialCtx, "tcp", in.Destination)
		if dialErr != nil {
			observer.Fail(dialErr)
			WriteJSONError(client, http.StatusBadGateway, "upstream_unreachable", "failed to connect to upstream")
			return fmt.Errorf("dial upstream %s: %w", in.Destination, dialErr)
		}
		// SNI must carry the hostname the client asked for, not the dialed IP:
		// CDN and virtual-hosted APIs select their certificate and route on it.
		upstream = tls.Client(rawConn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
			NextProtos:         []string{"http/1.1"},
		})
	} else {
		var dialErr error
		upstream, dialErr = (&net.Dialer{}).DialContext(dialCtx, "tcp", in.Destination)
		if dialErr != nil {
			observer.Fail(dialErr)
			WriteJSONError(client, http.StatusBadGateway, "upstream_unreachable", "failed to connect to upstream")
			return fmt.Errorf("dial upstream %s: %w", in.Destination, dialErr)
		}
	}
	defer upstream.Close()

	if err = req.Write(upstream); err != nil {
		observer.Fail(err)
		WriteJSONError(client, http.StatusBadGateway, "upstream_write_failed", "failed to send request upstream")
		return fmt.Errorf("write upstream request: %w", err)
	}

	if err = client.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear client deadline: %w", err)
	}

	resp, err := http.ReadResponse(bufio.NewReaderSize(upstream, ReadBufSize), req)
	if err != nil {
		observer.Fail(err)
		WriteJSONError(client, http.StatusBadGateway, "upstream_response_failed", "failed to read upstream response")
		return fmt.Errorf("read upstream response: %w", err)
	}
	defer resp.Body.Close()

	in.Metrics.UpstreamResponse(host, resp.StatusCode)

	maxResp := traffic.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = 8 << 20
	}

	// Streaming responses are relayed chunk-by-chunk as soon as headers arrive,
	// so LLM token streams are not buffered. Response body masking still needs
	// the full body and takes the buffered path below; header-only masking (or
	// no response masking) streams untouched.
	streaming := isStreamingResponse(resp)

	if streaming && (in.Masker == nil || !in.Masker.HasResponseBodyMasking()) {
		if in.Masker != nil && in.Masker.HasResponseMasking() {
			in.Masker.MaskResponseHeaders(resp.Header)
		}
		if err = streamResponse(ctx, client, resp, host, maxResp, observer, in.Metrics); err != nil {
			return err
		}
		return nil
	}

	respBody, err := readers.ReadLimited(resp.Body, maxResp)
	if err != nil {
		observer.Fail(err)
		if e.Is(err, errors.ErrBodyTooLarge) {
			WriteJSONError(client, http.StatusBadGateway, "upstream", "response body exceeds max_response_bytes")
		} else {
			WriteJSONError(client, http.StatusBadGateway, "upstream_response_failed", "failed to read upstream response")
		}
		return err
	}

	// Response masking runs before the cache store so cached entries are
	// already masked, and before the response is written to the client.
	if in.Masker != nil && in.Masker.HasResponseMasking() {
		masked, maskErr := masking.MaskUpstreamResponse(in.Masker, resp, respBody, maxResp)
		if maskErr != nil {
			observer.Fail(maskErr)
			if e.Is(maskErr, errors.ErrBodyTooLarge) {
				WriteJSONError(client, http.StatusBadGateway, "upstream", "response body exceeds max_response_bytes")
			} else {
				WriteJSONError(client, http.StatusBadGateway, "upstream", "response could not be masked")
			}
			return maskErr
		}
		respBody = masked
	}

	resp.Body = io.NopCloser(bytes.NewReader(respBody))
	resp.ContentLength = int64(len(respBody))
	resp.Header.Del("Transfer-Encoding")
	resp.Header.Del("Content-Length")
	resp.Close = true

	// Store successful response in cache if caching is enabled for this rule.
	// A store failure is logged and dropped: the response is already on its
	// way to the client, so failing the request would buy nothing. Streams are
	// never buffered or cached.
	if cacheKey != "" && !streaming && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		entry := cache.Entry{
			StatusCode: resp.StatusCode,
			Header:     resp.Header.Clone(),
			Body:       append([]byte(nil), respBody...),
		}
		if err = in.CacheStore.Set(ctx, cacheKey, entry, cacheTTL); err != nil {
			l.Warn("response cache write failed", "host", host, "error", err)
		}
	}

	if err = resp.Write(client); err != nil {
		observer.Fail(err)
		return fmt.Errorf("write client response: %w", err)
	}

	in.Metrics.ObserveResponseBody(host, len(respBody))

	observer.Succeed(metricsotel.ResultAllowed)

	return nil
}

// Passthrough relays bytes between client and destination without HTTP
// inspection. pool runs the two copy directions so a connection never blocks
// the reader side on a single goroutine; callers should size it at two workers
// per concurrent connection slot.
func Passthrough(
	ctx context.Context,
	client net.Conn,
	reader *bufio.Reader,
	destination string,
	timeout time.Duration,
	pool workerpool.Pool,
) error {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	upstream, err := (&net.Dialer{}).DialContext(
		dialCtx,
		"tcp",
		destination,
	)
	if err != nil {
		return fmt.Errorf(
			"dial upstream %s: %w",
			destination,
			err,
		)
	}
	defer upstream.Close()

	if err = client.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear client deadline: %w", err)
	}

	if err = relay(ctx, client, upstream, reader, pool); err != nil {
		return fmt.Errorf("relay %s: %w", destination, err)
	}

	return nil
}

// relay copies both directions concurrently on pool workers and waits for both
// to finish.
func relay(
	ctx context.Context,
	client net.Conn,
	upstream net.Conn,
	reader io.Reader,
	pool workerpool.Pool,
) error {
	results := make(chan error, 2)

	copyDirection := func(dst net.Conn, src io.Reader) {
		_, err := io.Copy(dst, src)

		if tcp, ok := dst.(*net.TCPConn); ok {
			if closeErr := tcp.CloseWrite(); err == nil {
				// CloseWrite is best-effort here.
				_ = closeErr
			}
		}

		results <- err
	}

	submit := func(fn func()) error {
		err := pool.Add(ctx, func() error {
			fn()
			return nil
		})
		if err != nil {
			// The task never ran; report it as a finished direction so the
			// wait loop below still observes two results.
			select {
			case results <- err:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}

	if err := submit(func() { copyDirection(upstream, reader) }); err != nil {
		return err
	}
	if err := submit(func() { copyDirection(client, upstream) }); err != nil {
		return err
	}

	completed := 0

	for completed < 2 {
		select {
		case <-ctx.Done():
			_ = client.Close()
			_ = upstream.Close()
			return ctx.Err()

		case err := <-results:
			if err != nil {
				_ = client.Close()
				_ = upstream.Close()
				return fmt.Errorf("copy connection data: %w", err)
			}

			completed++
		}
	}

	return nil
}

// isStreamingResponse reports whether the upstream response uses a streaming
// media type. These responses are forwarded incrementally instead of being
// buffered up to max_response_bytes, which is what LLM token streams (SSE,
// Ollama NDJSON) and streamable MCP responses need.
func isStreamingResponse(resp *http.Response) bool {
	mediaType := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if idx := strings.IndexByte(mediaType, ';'); idx >= 0 {
		mediaType = strings.TrimSpace(mediaType[:idx])
	}

	switch mediaType {
	case "text/event-stream",
		"application/x-ndjson",
		"application/ndjson",
		"application/jsonl",
		"application/x-jsonlines",
		"application/x-json-stream":
		return true
	default:
		return false
	}
}

// streamResponse forwards a streaming upstream response to the client as
// HTTP/1.1 chunked encoding, writing every chunk as soon as it arrives so LLM
// token streams are not buffered. The connection is closed after the stream
// ends. The body is still bounded by max_response_bytes.
func streamResponse(
	ctx context.Context,
	client net.Conn,
	resp *http.Response,
	host string,
	maxResp int64,
	observer metricsotel.RequestObserver,
	metrics *metricsotel.Recorder,
) error {
	if maxResp <= 0 {
		maxResp = 8 << 20
	}

	for _, header := range []string{
		"Transfer-Encoding", "Content-Length", "Connection", "Keep-Alive",
		"Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection",
		"Te", "Trailer", "Upgrade",
	} {
		resp.Header.Del(header)
	}
	resp.Header.Set("Transfer-Encoding", "chunked")
	resp.Header.Set("Connection", "close")

	status := resp.StatusCode
	if _, err := fmt.Fprintf(client, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status)); err != nil {
		observer.Fail(err)
		return fmt.Errorf("write streaming response status: %w", err)
	}
	if err := resp.Header.Write(client); err != nil {
		observer.Fail(err)
		return fmt.Errorf("write streaming response headers: %w", err)
	}
	if _, err := io.WriteString(client, "\r\n"); err != nil {
		observer.Fail(err)
		return fmt.Errorf("write streaming response header terminator: %w", err)
	}

	chunked := httputil.NewChunkedWriter(client)
	buf := make([]byte, 32*1024)
	var total int64

	for {
		if err := ctx.Err(); err != nil {
			observer.Fail(err)
			return err
		}

		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxResp {
				// Do not terminate the chunked stream: closing mid-stream lets
				// the client detect a truncated response instead of treating it
				// as a complete one.
				observer.Fail(errors.ErrBodyTooLarge)
				return errors.ErrBodyTooLarge
			}
			if _, writeErr := chunked.Write(buf[:n]); writeErr != nil {
				observer.Fail(writeErr)
				return fmt.Errorf("write streaming response body: %w", writeErr)
			}
		}

		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			observer.Fail(readErr)
			return fmt.Errorf("read streaming upstream response: %w", readErr)
		}
	}

	if err := chunked.Close(); err != nil {
		observer.Fail(err)
		return fmt.Errorf("terminate streaming response: %w", err)
	}
	// ChunkedWriter.Close writes only the terminating "0\r\n"; the final CRLF
	// that ends the (trailer-free) chunked body must follow it.
	if _, err := io.WriteString(client, "\r\n"); err != nil {
		observer.Fail(err)
		return fmt.Errorf("terminate streaming response: %w", err)
	}

	metrics.ObserveResponseBody(host, int(total))
	observer.Succeed(metricsotel.ResultAllowed)
	return nil
}
