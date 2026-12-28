package common

import (
	"bytes"
	"context"
	"crypto/tls"
	e "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/interceptor/destination"
	"github.com/alserok/lightrail/internal/logger"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/ratelimit"
	"github.com/alserok/lightrail/internal/utils/readers"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
	"github.com/alserok/lightrail/internal/utils/upstreamtls"
	"go.opentelemetry.io/otel/trace"
)

type ResponseWriter interface {
	WriteJSONError(status int, code, message string)
	WriteContinue() error
	WriteResponse(resp *http.Response, body []byte) error
	WriteStreamingResponse(
		ctx context.Context,
		resp *http.Response,
		host string,
		maxResp int64,
		observer metricsotel.RequestObserver,
		metrics *metricsotel.Recorder,
	) error
}

const (
	ReadBufSize = 64 * 1024
)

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
	HTTP2Upstream   bool
	Masker          *masking.RuleMasker
	Observer        metricsotel.RequestObserver
	Resolver        *secretproviders.Resolver
	SchemaValidator validator.Validator
	CacheStore      cache.Cache
	Metrics         *metricsotel.Recorder

	// Compiled per-rule policy collaborators. When omitted for programmatic
	// rules, ForwardHTTP compiles destination and TLS policy from the rule on
	// demand so direct handler use still enforces configured policy.
	DestinationGuard   *destination.Guard
	UpstreamTLS        *tls.Config
	RateLimiter        *ratelimit.Limiter
	RateIdentityHeader string
	Audit              bool
}

func ForwardHTTP(ctx context.Context, in ForwardRequest, w ResponseWriter) (retErr error) {
	l := logger.UnwrapContext(ctx)

	req := in.Request
	body := in.Body
	host := in.Host
	traffic := in.Match.Traffic
	observer := in.Observer

	if in.Audit {
		sc := trace.SpanContextFromContext(ctx)
		l.Info("audit request",
			"event", "request",
			"host", host,
			"method", req.Method,
			"path", req.URL.Path,
			"destination", in.Destination,
			"rule_index", in.Match.Index,
			"trace_id", sc.TraceID().String(),
			"span_id", sc.SpanID().String(),
		)
		defer func() {
			attrs := []any{
				"event", "response",
				"host", host,
				"method", req.Method,
				"path", req.URL.Path,
				"rule_index", in.Match.Index,
			}
			if retErr != nil {
				attrs = append(attrs, "outcome", "failed", "error", retErr.Error())
			} else {
				attrs = append(attrs, "outcome", "allowed")
			}
			l.Info("audit request outcome", attrs...)
		}()
	}

	// Destination binding/SSRF policy runs before any body work or upstream
	// dial: the original destination IP must be a resolved address of the
	// matched host and must satisfy the rule's CIDR/metadata policy.
	guard := in.DestinationGuard
	if guard == nil && traffic.DestinationPolicy != nil {
		var guardErr error
		guard, guardErr = destination.NewGuard(traffic.DestinationPolicy, nil)
		if guardErr != nil {
			observer.Fail(errors.ErrDestinationDenied)
			w.WriteJSONError(http.StatusForbidden, "destination_denied", "destination policy is invalid")
			return guardErr
		}
	}
	if guard != nil {
		if err := guard.Check(ctx, host, in.Destination); err != nil {
			observer.Fail(err)
			w.WriteJSONError(http.StatusForbidden, "destination_denied", "destination is not allowed by policy")
			return err
		}
	}

	// Per-rule token bucket. The identity header partitions tenants/agents so
	// they share a rule without sharing quota.
	if in.RateLimiter != nil {
		key := ""
		if in.RateIdentityHeader != "" {
			key = strings.TrimSpace(req.Header.Get(in.RateIdentityHeader))
		}
		if !in.RateLimiter.Allow(key) {
			observer.Fail(errors.ErrRateLimited)
			w.WriteJSONError(http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
			return errors.ErrRateLimited
		}
	}

	var err error

	// Decode compressed requests whenever a policy stage needs to inspect the
	// payload (masking, schema, MCP policy). The decoded body is forwarded
	// uncompressed with Content-Encoding removed. Rules that do not inspect
	// the body forward compressed bytes untouched.
	encoding := strings.TrimSpace(req.Header.Get("Content-Encoding"))
	needsRequestBody := !isIdentityEncoding(encoding) && ((in.Masker != nil && in.Masker.HasRequestBodyMasking()) || in.Match.HasSchema || traffic.MCPPolicy != nil)
	if needsRequestBody {
		maxReq := traffic.MaxRequestBytes
		if maxReq <= 0 {
			maxReq = 1 << 20
		}
		body, err = readers.DecodeLimited(encoding, body, maxReq)
		if err != nil {
			if e.Is(err, errors.ErrBodyTooLarge) {
				observer.Fail(errors.ErrBodyTooLarge)
				w.WriteJSONError(http.StatusRequestEntityTooLarge, "request_too_large", "decompressed request body exceeds max_request_bytes")
			} else {
				observer.Fail(errors.ErrInvalidJSON)
				w.WriteJSONError(http.StatusBadRequest, "invalid_request", "failed to decode request body")
			}
			return err
		}
		req.Header.Del("Content-Encoding")
		req.Header.Del("Content-MD5")
	}

	// Request masking runs before secret injection so brokered secrets are
	// never masked, and before schema validation so the upstream sees the
	// masked shape the schema describes.
	if in.Masker != nil && in.Masker.HasRequestMasking() {
		body, err = in.Masker.MaskRequest(req.Header, req.URL, body)
		if err != nil {
			if e.Is(err, errors.ErrInvalidJSON) {
				observer.Fail(err)
				w.WriteJSONError(http.StatusBadRequest, "invalid_request", "request body is not valid JSON for json_paths masking")
			} else {
				observer.Fail(errors.ErrMaskingFailed)
				w.WriteJSONError(http.StatusBadRequest, "invalid_request", "failed to mask request")
			}
			return err
		}
	}

	if in.Resolver != nil {
		headers := make(map[string][]string, len(req.Header))
		for key, values := range req.Header {
			headers[key] = append([]string(nil), values...)
		}

		var injected []string
		headers, body, injected, err = in.Resolver.InjectRequest(ctx, host, req.Method, req.URL.Path, req.URL, headers, body)
		if err != nil {
			observer.Fail(errors.ErrSecretResolutionFailed)
			w.WriteJSONError(http.StatusBadGateway, "secret_resolution_failed", "failed to prepare outbound request credentials")
			return fmt.Errorf("resolve outbound request secrets: %w", err)
		}
		if len(injected) > 0 {
			l.Debug("secrets injected", "host", host, "bindings", injected)
		}

		req.Header = make(http.Header, len(headers))
		for key, values := range headers {
			req.Header[key] = values
		}
	}

	if in.Match.HasSchema {
		err = in.SchemaValidator.Validate(ctx, in.Match, validator.Request{
			Host:    host,
			Method:  req.Method,
			Path:    req.URL.Path,
			Headers: req.Header,
			Query:   req.URL.Query(),
			Body:    body,
		})
		if err != nil {
			observer.Fail(err)
			l.Warn("schema validation failed", "host", host, "rule", in.Match.Index, "error", err)
			w.WriteJSONError(http.StatusForbidden, "schema_validation_failed", "request body does not match the endpoint schema")
			return err
		}
	}

	if traffic.MCPPolicy != nil {
		if err = in.SchemaValidator.CheckMCPPolicy(in.Match, body); err != nil {
			observer.Fail(err)
			l.Warn("MCP policy rejected request", "host", host, "rule", in.Match.Index, "error", err)
			w.WriteJSONError(http.StatusForbidden, "tool_denied", "request is not allowed by tool policy")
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
	// by masking, secrets, schema, tool policy, destination policy or rate
	// limiting never reaches the cache.
	cacheTTL := traffic.CacheTTL.Std()
	var cacheKey string
	if cacheTTL > 0 && cache.CacheableMethod(req.Method) {
		cacheKey = cache.Key(req.Method, host, req.URL.Path, req.URL.RawQuery, body)

		b, cacheErr := in.CacheStore.Get(ctx, cacheKey)
		switch {
		case cacheErr == nil:
			var entry cache.Entry
			if err = entry.Decode(b); err != nil {
				break
			}

			in.Metrics.CacheLookup(host, metricsotel.CacheHit)
			cachedResp := entry.ToHTTP(req)
			cachedResp.Header.Del("Transfer-Encoding")
			cachedResp.Header.Del("Content-Length")
			cachedResp.ContentLength = int64(len(entry.Body))
			cachedResp.Close = true
			if err = w.WriteResponse(cachedResp, entry.Body); err != nil {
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

	tlsBase := in.UpstreamTLS
	if in.TLSUpstream && tlsBase == nil && traffic.UpstreamTLS != nil {
		tlsBase, err = upstreamtls.Compile(traffic.UpstreamTLS)
		if err != nil {
			observer.Fail(errors.ErrUpstreamTLS)
			w.WriteJSONError(http.StatusBadGateway, "upstream_tls_failed", "upstream TLS configuration is invalid")
			return fmt.Errorf("compile upstream TLS policy: %w", err)
		}
	}

	var roundTrip roundTripFunc
	if in.HTTP2Upstream {
		roundTrip = transportRoundTripper(host, in.Destination, in.TLSUpstream, tlsBase, timeout)
	} else {
		roundTrip = rawRoundTripper(host, in.Destination, in.TLSUpstream, tlsBase, timeout)
	}

	resp, err := roundTrip(ctx, req)
	if err != nil {
		observer.Fail(err)
		switch {
		case e.Is(err, errors.ErrUpstreamDial):
			w.WriteJSONError(http.StatusBadGateway, "upstream_unreachable", "failed to connect to upstream")
		case e.Is(err, errors.ErrUpstreamWrite):
			w.WriteJSONError(http.StatusBadGateway, "upstream_write_failed", "failed to send request upstream")
		case e.Is(err, errors.ErrUpstreamTLS):
			w.WriteJSONError(http.StatusBadGateway, "upstream_tls_failed", "upstream TLS verification failed")
		default:
			w.WriteJSONError(http.StatusBadGateway, "upstream_response_failed", "failed to read upstream response")
		}
		return err
	}
	defer resp.Body.Close()

	in.Metrics.UpstreamResponse(host, resp.StatusCode)

	maxResp := traffic.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = 8 << 20
	}

	hasResponseBodyMasking := in.Masker != nil && in.Masker.HasResponseBodyMasking()
	hasResponseSchema := in.Match.HasResponseSchema

	// Streaming responses are relayed chunk-by-chunk as soon as headers arrive,
	// so LLM token streams are not buffered. Response body masking is applied
	// incrementally line by line for SSE/NDJSON streams. Response schema
	// validation needs the complete body, so streams with a response_schema
	// take the buffered (bounded) path below.
	streaming := isStreamingResponse(resp)

	if streaming && !hasResponseSchema {
		if in.Masker != nil && in.Masker.HasResponseMasking() {
			in.Masker.MaskResponseHeaders(resp.Header)
		}
		if hasResponseBodyMasking {
			respEncoding := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
			if !isIdentityEncoding(respEncoding) {
				decoded, decodeErr := readers.NewDecodingReader(respEncoding, resp.Body)
				if decodeErr != nil {
					observer.Fail(decodeErr)
					w.WriteJSONError(http.StatusBadGateway, "upstream", "response could not be decoded")
					return decodeErr
				}
				resp.Body = decoded
				resp.Header.Del("Content-Encoding")
				resp.Header.Del("Content-MD5")
				resp.Header.Del("Content-Length")
			}
			resp.Body = io.NopCloser(masking.NewStreamMasker(resp.Body, in.Masker, resp.Header.Get("Content-Type")))
			resp.Header.Del("Content-Length")
		}
		if err = w.WriteStreamingResponse(ctx, resp, host, maxResp, observer, in.Metrics); err != nil {
			return err
		}
		return nil
	}

	respBody, err := readers.ReadLimited(resp.Body, maxResp)
	if err != nil {
		observer.Fail(err)
		if e.Is(err, errors.ErrBodyTooLarge) {
			w.WriteJSONError(http.StatusBadGateway, "upstream", "response body exceeds max_response_bytes")
		} else {
			w.WriteJSONError(http.StatusBadGateway, "upstream_response_failed", "failed to read upstream response")
		}
		return err
	}

	respEncoding := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
	if !isIdentityEncoding(respEncoding) && (hasResponseSchema || hasResponseBodyMasking) {
		respBody, err = readers.DecodeLimited(respEncoding, respBody, maxResp)
		if err != nil {
			observer.Fail(err)
			if e.Is(err, errors.ErrBodyTooLarge) {
				w.WriteJSONError(http.StatusBadGateway, "upstream", "response body exceeds max_response_bytes")
			} else {
				w.WriteJSONError(http.StatusBadGateway, "upstream", "response could not be decoded")
			}
			return err
		}
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-MD5")
	}

	// Response schema validation applies to the complete upstream body before
	// response masking and before anything is cached or delivered.
	if hasResponseSchema {
		err = in.SchemaValidator.ValidateResponse(ctx, in.Match, validator.Request{
			Host:    host,
			Method:  req.Method,
			Path:    req.URL.Path,
			Headers: req.Header,
			Query:   req.URL.Query(),
			Body:    respBody,
		})
		if err != nil {
			observer.Fail(err)
			l.Warn("response schema validation failed", "host", host, "rule", in.Match.Index, "error", err)
			w.WriteJSONError(http.StatusBadGateway, "response_schema_failed", "upstream response does not match the endpoint schema")
			return err
		}
	}

	// Response masking runs before the cache store so cached entries are
	// already masked, and before the response is written to the client.
	if in.Masker != nil && in.Masker.HasResponseMasking() {
		if hasResponseBodyMasking {
			masked, maskErr := masking.MaskUpstreamResponse(in.Masker, resp, respBody, maxResp)
			if maskErr != nil {
				observer.Fail(maskErr)
				if e.Is(maskErr, errors.ErrBodyTooLarge) {
					w.WriteJSONError(http.StatusBadGateway, "upstream", "response body exceeds max_response_bytes")
				} else {
					w.WriteJSONError(http.StatusBadGateway, "upstream", "response could not be masked")
				}
				return maskErr
			}
			respBody = masked
		} else {
			in.Masker.MaskResponseHeaders(resp.Header)
		}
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

		b, err := entry.Encode()
		if err == nil {
			if err = in.CacheStore.Set(ctx, cacheKey, b, cacheTTL); err != nil {
				l.Warn("response cache write failed", "host", host, "error", err)
			}
		}
	}

	if err = w.WriteResponse(resp, respBody); err != nil {
		observer.Fail(err)
		return fmt.Errorf("write client response: %w", err)
	}

	in.Metrics.ObserveResponseBody(host, len(respBody))

	observer.Succeed(metricsotel.ResultAllowed)

	return nil
}

func isIdentityEncoding(encoding string) bool {
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	return encoding == "" || encoding == "identity"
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
