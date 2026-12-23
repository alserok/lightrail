// Package interceptor implements the transparent TCP egress data path.
package interceptor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"crypto/tls"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/interceptor/remote"
	interceptortls "github.com/alserok/lightrail/internal/interceptor/tls"
	"github.com/alserok/lightrail/internal/logger"
	"github.com/alserok/lightrail/internal/masking"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/providers/tracing/otel"
	"github.com/alserok/lightrail/internal/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
	"go.opentelemetry.io/otel/attribute"
)

const (
	peekTimeout  = 10 * time.Second
	readBufSize  = 64 * 1024
	maxTLSRecord = 64 * 1024
)

var (
	// ErrTLSNotMasked means a rule requires masking, but the TLS traffic is
	// not intercepted, so the encrypted payload cannot be masked.
	ErrTLSNotMasked = errors.New("TLS request cannot be masked")
	// ErrMaskingUnsupportedProtocol means a rule requires masking, but the
	// traffic cannot be parsed as HTTP.
	ErrMaskingUnsupportedProtocol = errors.New("traffic cannot be masked")
)

// TODO:
// 1. support databases, queues, grpc etc.
// 2. kv aware routing?

// Interceptor accepts redirected egress connections.
type Interceptor interface {
	Run(ctx context.Context) error
}

// NewInterceptor builds an interceptor and compiles the configured rules.
func NewInterceptor(ctx context.Context, cfg *config.Config) (*interceptor, error) {
	v, err := validator.NewValidator(ctx, cfg.Rules)
	if err != nil {
		return nil, fmt.Errorf("build validator: %w", err)
	}

	maxConns := max(1, cfg.Throughput.MaxConcurrentConnections)

	i := &interceptor{
		l:                        logger.UnwrapContext(ctx),
		port:                     cfg.Port,
		maxConcurrentConnections: maxConns,
		connectionPool:           workerpool.New(ctx, maxConns),
		handlerPool:              workerpool.New(ctx, maxConns*2),
		validator:                v,
	}

	for idx, rule := range cfg.Rules {
		traffic := rule.Rule

		if traffic != nil && len(traffic.MITMHosts) > 0 {
			terminator, err := interceptortls.NewMITMTerminator(traffic.MITMCACert, traffic.MITMCACKey)
			if err != nil {
				return nil, fmt.Errorf("rules[%d].mitm: %w", idx, err)
			}

			i.mitmTerminators.Store(idx, terminator)
		}

		if traffic != nil && len(traffic.Masking) > 0 {
			ruleMasker, err := masking.Compile(traffic.Masking)
			if err != nil {
				return nil, fmt.Errorf("rules[%d].masking: %w", idx, err)
			}

			i.maskers.Store(idx, ruleMasker)
		}
	}

	cacheStore, err := newCacheStore(cfg.Cache)
	if err != nil {
		return nil, fmt.Errorf("cache: %w", err)
	}
	i.cacheStore = cacheStore

	return i, nil
}

type interceptor struct {
	l logger.Logger

	port                     int
	maxConcurrentConnections int

	// connectionPool bounds how many connections are handled at once.
	connectionPool workerpool.Pool
	// handlerPool runs the two copy directions of a proxied connection.
	handlerPool workerpool.Pool

	validator      validator.Validator
	secretResolver *secretproviders.Resolver

	// mitmTerminators maps a rule index to its TLS MITM terminator, when the
	// rule configures mitm_hosts with a CA certificate/key. The table is
	// populated at construction and read concurrently while matching.
	mitmTerminators sync.Map // int -> *interceptortls.MITMTerminator

	// maskers maps a rule index to its compiled masking rules, when the rule
	// configures masking. Masking runs on requests before secret injection and
	// on responses before they are cached and written to the client. The table
	// is populated at construction and read concurrently while matching.
	maskers sync.Map // int -> *masking.RuleMasker

	// cacheStore holds upstream responses for rules that configure cache_ttl.
	// It is shared by every rule; the configured backend decides whether the
	// data is process-local, on disk, or shared across instances.
	cacheStore *cache.Store

	// metrics records what the data path did through OpenTelemetry. It is nil
	// when monitoring is disabled; every method on it is nil-safe, so call
	// sites need no guards.
	metrics *metricsotel.Recorder
}

// SetMetrics attaches an OpenTelemetry recorder. Passing nil disables recording.
func (i *interceptor) SetMetrics(m *metricsotel.Recorder) {
	i.metrics = m
}

// Close releases the resources held by the interceptor, currently the cache
// backend. It is safe to call more than once.
func (i *interceptor) Close() error {
	if i == nil {
		return nil
	}

	return i.cacheStore.Close()
}

// maskerFor returns the compiled masker for a matched rule, or nil when the
// rule configures no masking.
func (i *interceptor) maskerFor(match *validator.SelectedRule) *masking.RuleMasker {
	if i == nil || match == nil {
		return nil
	}

	masker, ok := i.maskers.Load(match.Index)
	if !ok {
		return nil
	}

	return masker.(*masking.RuleMasker)
}

// SetSecretResolver attaches the configured secret resolver to the interceptor.
func (i *interceptor) SetSecretResolver(resolver *secretproviders.Resolver) {
	i.secretResolver = resolver
}

// Run accepts connections until ctx is cancelled.
func (i *interceptor) Run(ctx context.Context) error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", i.port))
	if err != nil {
		return err
	}
	defer listener.Close()

	// Unblock Accept when the process is shutting down.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-stop:
		}
	}()

	for {
		client, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			i.l.Warn("accept failed", "error", err)
			continue
		}

		i.l.Info("accepted connection", "remote", client.RemoteAddr())

		// Add enqueues without waiting, so the accept loop keeps serving while
		// connectionPool workers handle connections concurrently. The span must
		// live inside the task: it ends when the connection finishes.
		err = i.connectionPool.Add(ctx, func() error {
			spanCtx, span := otel.Tracer.Start(ctx, "lightrail.proxy")
			defer span.End()

			i.metrics.ConnectionAccepted()
			defer i.metrics.ConnectionFinished()

			span.SetAttributes(attribute.String("network.peer.address", client.RemoteAddr().String()))

			if err = i.handleConnection(spanCtx, client); err != nil {
				span.RecordError(err)
				i.l.Debug("connection closed", "error", err)
			}

			return nil
		})
		if err != nil {
			_ = client.Close()
			if ctx.Err() != nil {
				return nil
			}
			i.l.Warn("reject connection", "error", err)
		}
	}
}

func (i *interceptor) handleConnection(
	ctx context.Context,
	client net.Conn,
) error {
	defer client.Close()

	tcpClient, ok := client.(*net.TCPConn)
	if !ok {
		return errors.New("connection is not TCP")
	}

	destination, err := remote.GetOriginalDestination(tcpClient)
	if err != nil {
		return fmt.Errorf("get original destination: %w", err)
	}

	if err = client.SetReadDeadline(time.Now().Add(peekTimeout)); err != nil {
		return fmt.Errorf("set peek deadline: %w", err)
	}

	reader := bufio.NewReaderSize(client, readBufSize)

	prefix, err := peekPrefix(reader)
	if err != nil {
		return fmt.Errorf("peek protocol: %w", err)
	}

	// The peek deadline must not constrain the rest
	// of the connection lifetime.
	if err = client.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear peek deadline: %w", err)
	}

	switch {
	case isTLSHello(prefix):
		i.metrics.ProtocolDetected("tls")
		return i.handleTLS(
			ctx, client, reader, destination, prefix,
		)

	case isHTTP(prefix):
		i.metrics.ProtocolDetected("http")
		return i.handleHTTP(
			ctx, client, reader, destination,
		)

	default:
		i.metrics.ProtocolDetected("raw")
		return i.handleRaw(
			ctx, client, reader, destination,
		)
	}
}

func (i *interceptor) handleTLS(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string, prefix []byte) error {
	host, port := splitDestination(destination)
	if sni, ok := interceptortls.ParseClientHelloSNI(prefix); ok {
		host = sni
	}

	timer := newRequestTimer(i.metrics, host, "")
	defer timer.done()

	match, err := i.validator.Match(ctx, validator.Request{
		Host: host,
		Port: port,
		TLS:  true,
	})
	if err != nil {
		timer.fail(classifyError(err))
		return err
	}

	// If this host is configured for TLS MITM, terminate TLS, inspect the
	// HTTP request, apply secrets/schema validation, and re-encrypt upstream.
	if len(match.Traffic.MITMHosts) > 0 && i.isMITMHost(match, host) {
		// The MITM path records its own per-request outcome; this timer only
		// covers connections that never reach an inspected request.
		timer.succeed(metricsotel.ResultPassthrough)
		return i.handleTLSTMITM(ctx, client, reader, destination, match, prefix)
	}

	if match.HasSchema {
		timer.fail(metricsotel.ResultUnsupported)
		return fmt.Errorf("%w for host %q", validator.ErrTLSNotIntercepted, host)
	}
	if i.secretResolver != nil && i.secretResolver.HasBindingsForHost(host) {
		timer.fail(metricsotel.ResultUnsupported)
		return fmt.Errorf("TLS secret injection is unsupported without TLS interception for host %q", host)
	}
	if i.maskerFor(match) != nil {
		timer.fail(metricsotel.ResultUnsupported)
		return fmt.Errorf("%w for host %q", ErrTLSNotMasked, host)
	}

	if err := i.passthrough(ctx, client, reader, destination, match.Traffic.UpstreamTimeout.Std()); err != nil {
		timer.fail(metricsotel.ResultUpstreamFailed)
		return err
	}
	timer.succeed(metricsotel.ResultPassthrough)
	return nil
}

// isMITMHost reports whether host matches any entry in the matched rule's
// mitm_hosts list (exact or wildcard match).
func (i *interceptor) isMITMHost(match *validator.SelectedRule, host string) bool {
	for _, pattern := range match.Traffic.MITMHosts {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if strings.EqualFold(pattern, host) {
			return true
		}
		if strings.Contains(pattern, "*") && wildcardMatch(pattern, host) {
			return true
		}
	}
	return false
}

func (i *interceptor) handleRaw(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string) error {
	host, port := splitDestination(destination)

	timer := newRequestTimer(i.metrics, host, "")
	defer timer.done()

	match, err := i.validator.Match(ctx, validator.Request{Host: host, Port: port})
	if err != nil {
		timer.fail(classifyError(err))
		return err
	}
	if match.HasSchema {
		timer.fail(metricsotel.ResultUnsupported)
		return fmt.Errorf("%w for host %q: egress is not HTTP", validator.ErrUnsupportedProtocol, host)
	}
	if i.maskerFor(match) != nil {
		timer.fail(metricsotel.ResultUnsupported)
		return fmt.Errorf("%w for host %q: egress is not HTTP", ErrMaskingUnsupportedProtocol, host)
	}

	if err := i.passthrough(ctx, client, reader, destination, match.Traffic.UpstreamTimeout.Std()); err != nil {
		timer.fail(metricsotel.ResultUpstreamFailed)
		return err
	}
	timer.succeed(metricsotel.ResultPassthrough)
	return nil
}

func (i *interceptor) handleHTTP(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string) error {
	req, err := http.ReadRequest(reader)
	if err != nil {
		timer := newRequestTimer(i.metrics, "", "")
		timer.fail(metricsotel.ResultInvalidRequest)
		timer.done()
		writeJSONError(client, http.StatusBadRequest, "invalid_request", "malformed HTTP request")
		return fmt.Errorf("read HTTP request: %w", err)
	}
	defer req.Body.Close()

	host, port := splitHostPort(req.Host)
	if host == "" {
		host, port = splitDestination(destination)
	} else if port == "" {
		_, port = splitDestination(destination)
	}

	timer := newRequestTimer(i.metrics, host, req.Method)
	defer timer.done()

	match, err := i.validator.Match(ctx, validator.Request{Host: host, Port: port})
	if err != nil {
		timer.fail(classifyError(err))
		writeJSONError(client, http.StatusForbidden, "egress_denied", "egress is not allowed for this endpoint")
		return err
	}

	return i.forwardHTTP(ctx, client, req, host, destination, match, false, timer)
}

// handleTLSTMITM terminates TLS for a host configured in mitm_hosts, inspects
// the HTTP request, applies secret injection and schema validation, then
// re-encrypts and forwards to the upstream.
func (i *interceptor) handleTLSTMITM(
	ctx context.Context,
	client net.Conn,
	reader *bufio.Reader,
	destination string,
	match *validator.SelectedRule,
	prefix []byte,
) error {
	host, _ := splitDestination(destination)

	terminator, ok := i.mitmTerminators.Load(match.Index)
	if !ok {
		return fmt.Errorf("no MITM terminator configured for rule %d", match.Index)
	}

	cert, err := terminator.(*interceptortls.MITMTerminator).GetCertificate(host)
	if err != nil {
		return fmt.Errorf("generate MITM certificate for %q: %w", host, err)
	}

	// The ClientHello was already peeked by bufio. Prepend those bytes so the
	// TLS handshake can consume them from the underlying connection.
	tlsConn := tls.Server(interceptortls.NewPeekedConn(client, prefix), &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return cert, nil
		},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}
	defer tlsConn.Close()

	tlsReader := bufio.NewReaderSize(tlsConn, readBufSize)
	req, err := http.ReadRequest(tlsReader)
	if err != nil {
		timer := newRequestTimer(i.metrics, host, "")
		timer.fail(metricsotel.ResultInvalidRequest)
		timer.done()
		writeJSONError(tlsConn, http.StatusBadRequest, "invalid_request", "malformed HTTP request")
		return fmt.Errorf("read HTTP request over TLS: %w", err)
	}
	defer req.Body.Close()

	mitmHost, _ := splitHostPort(req.Host)
	if mitmHost == "" {
		mitmHost = host
	}

	timer := newRequestTimer(i.metrics, mitmHost, req.Method)
	defer timer.done()

	return i.forwardHTTP(ctx, tlsConn, req, mitmHost, destination, match, true, timer)
}

// forwardHTTP applies secret injection, schema validation, and upstream
// forwarding for an already-parsed HTTP request. tlsUpstream indicates whether
// the upstream connection should use TLS (true for MITM-intercepted HTTPS).
func (i *interceptor) forwardHTTP(
	ctx context.Context,
	client net.Conn,
	req *http.Request,
	host string,
	destination string,
	match *validator.SelectedRule,
	tlsUpstream bool,
	timer *requestTimer,
) error {
	traffic := match.Traffic

	maxBody := traffic.MaxRequestBytes
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	if req.ContentLength > maxBody {
		timer.fail(metricsotel.ResultTooLarge)
		writeJSONError(client, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds max_request_bytes")
		return errors.New("request body exceeds max_request_bytes")
	}

	if strings.EqualFold(strings.TrimSpace(req.Header.Get("Expect")), "100-continue") {
		if _, err := io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return fmt.Errorf("write 100-continue: %w", err)
		}
	}

	body, err := readLimited(req.Body, maxBody)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			timer.fail(metricsotel.ResultTooLarge)
			writeJSONError(client, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds max_request_bytes")
		} else {
			timer.fail(metricsotel.ResultInvalidRequest)
			writeJSONError(client, http.StatusBadRequest, "invalid_request", "failed to read request body")
		}
		return err
	}

	// Request masking runs before secret injection so brokered secrets are
	// never masked, and before schema validation so the upstream sees the
	// masked shape the schema describes.
	if masker := i.maskerFor(match); masker.HasRequestMasking() {
		encoding := strings.TrimSpace(req.Header.Get("Content-Encoding"))
		if masker.HasRequestBodyMasking() && encoding != "" && !strings.EqualFold(encoding, "identity") {
			timer.fail(metricsotel.ResultMaskFailed)
			writeJSONError(client, http.StatusBadRequest, "invalid_request", "cannot mask a compressed request body")
			return fmt.Errorf("request masking does not support Content-Encoding %q", encoding)
		}
		body, err = masker.MaskRequest(req.Header, req.URL, body)
		if err != nil {
			timer.fail(metricsotel.ResultMaskFailed)
			if errors.Is(err, masking.ErrInvalidJSON) {
				writeJSONError(client, http.StatusBadRequest, "invalid_request", "request body is not valid JSON for json_paths masking")
			} else {
				writeJSONError(client, http.StatusBadRequest, "invalid_request", "failed to mask request")
			}
			return err
		}
	}

	if i.secretResolver != nil {
		headers := make(map[string][]string, len(req.Header))
		for key, values := range req.Header {
			headers[key] = append([]string(nil), values...)
		}

		headers, body, err = i.secretResolver.Inject(ctx, host, req.URL, headers, body)
		if err != nil {
			timer.fail(metricsotel.ResultSecretFailed)
			writeJSONError(client, http.StatusBadGateway, "secret_resolution_failed", "failed to prepare outbound request credentials")
			return fmt.Errorf("resolve outbound request secrets: %w", err)
		}

		req.Header = make(http.Header, len(headers))
		for key, values := range headers {
			req.Header[key] = values
		}
	}

	if match.HasSchema {
		err = i.validator.Validate(ctx, match, validator.Request{Host: host, Port: "", Body: body})
		if err != nil {
			timer.fail(metricsotel.ResultSchemaFailed)
			i.l.Warn("schema validation failed", "host", host, "rule", match.Index, "error", err)
			writeJSONError(client, http.StatusForbidden, "schema_validation_failed", "request body does not match the endpoint schema")
			return err
		}
	}

	i.metrics.ObserveRequestBody(host, len(body))

	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.TransferEncoding = nil
	req.Header.Del("Transfer-Encoding")
	req.Header.Del("Expect")
	req.RequestURI = ""
	req.Close = true
	req.Header.Set("Connection", "close")

	// Check response cache before dialing upstream.
	cacheTTL := traffic.CacheTTL.Std()

	var cacheKey string
	if cacheTTL > 0 && cache.CacheableMethod(req.Method) {
		cacheKey = cache.Key(req.Method, host, req.URL.Path, req.URL.RawQuery, body)

		entry, cacheErr := i.cacheStore.Get(ctx, cacheKey)

		switch {
		case cacheErr == nil:
			i.metrics.CacheLookup(host, metricsotel.CacheHit)
			cachedResp := entry.ToHTTP(req)
			cachedResp.Header.Del("Transfer-Encoding")
			cachedResp.Header.Del("Content-Length")
			cachedResp.ContentLength = int64(len(entry.Body))
			cachedResp.Close = true
			if err = cachedResp.Write(client); err != nil {
				timer.fail(metricsotel.ResultUpstreamFailed)
				return fmt.Errorf("write cached response: %w", err)
			}
			i.metrics.ObserveResponseBody(host, len(entry.Body))
			i.metrics.UpstreamResponse(host, entry.StatusCode)
			timer.succeed(metricsotel.ResultCached)
			return nil
		case errors.Is(cacheErr, cache.ErrNotFound):
			// Cache miss: fall through to the upstream.
			i.metrics.CacheLookup(host, metricsotel.CacheMiss)
		default:
			// Fail open: rules, masking, and schema validation still run.
			i.metrics.CacheLookup(host, metricsotel.CacheError)
			i.l.Warn("response cache read failed, treating as miss", "host", host, "error", cacheErr)
		}
	}

	timeout := traffic.UpstreamTimeout.Std()
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var upstream net.Conn
	if tlsUpstream {
		rawConn, dialErr := (&net.Dialer{}).DialContext(dialCtx, "tcp", destination)
		if dialErr != nil {
			timer.fail(metricsotel.ResultUpstreamFailed)
			writeJSONError(client, http.StatusBadGateway, "upstream_unreachable", "failed to connect to upstream")
			return fmt.Errorf("dial upstream %s: %w", destination, dialErr)
		}
		upstream = tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true})
	} else {
		var dialErr error
		upstream, dialErr = (&net.Dialer{}).DialContext(dialCtx, "tcp", destination)
		if dialErr != nil {
			timer.fail(metricsotel.ResultUpstreamFailed)
			writeJSONError(client, http.StatusBadGateway, "upstream_unreachable", "failed to connect to upstream")
			return fmt.Errorf("dial upstream %s: %w", destination, dialErr)
		}
	}
	defer upstream.Close()

	if err = req.Write(upstream); err != nil {
		timer.fail(metricsotel.ResultUpstreamFailed)
		writeJSONError(client, http.StatusBadGateway, "upstream_write_failed", "failed to send request upstream")
		return fmt.Errorf("write upstream request: %w", err)
	}

	if err = client.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear client deadline: %w", err)
	}

	resp, err := http.ReadResponse(bufio.NewReaderSize(upstream, readBufSize), req)
	if err != nil {
		timer.fail(metricsotel.ResultUpstreamFailed)
		writeJSONError(client, http.StatusBadGateway, "upstream_response_failed", "failed to read upstream response")
		return fmt.Errorf("read upstream response: %w", err)
	}
	defer resp.Body.Close()

	i.metrics.UpstreamResponse(host, resp.StatusCode)

	maxResp := traffic.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = 8 << 20
	}

	respBody, err := readLimited(resp.Body, maxResp)
	if err != nil {
		timer.fail(metricsotel.ResultUpstreamFailed)
		if errors.Is(err, errBodyTooLarge) {
			writeJSONError(client, http.StatusBadGateway, "upstream", "response body exceeds max_response_bytes")
		} else {
			writeJSONError(client, http.StatusBadGateway, "upstream_response_failed", "failed to read upstream response")
		}
		return err
	}

	// Response masking runs before the cache store so cached entries are
	// already masked, and before the response is written to the client.
	if masker := i.maskerFor(match); masker.HasResponseMasking() {
		masked, maskErr := maskUpstreamResponse(masker, resp, respBody, maxResp)
		if maskErr != nil {
			timer.fail(metricsotel.ResultMaskFailed)
			if errors.Is(maskErr, errBodyTooLarge) {
				writeJSONError(client, http.StatusBadGateway, "upstream", "response body exceeds max_response_bytes")
			} else {
				writeJSONError(client, http.StatusBadGateway, "upstream", "response could not be masked")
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
	// way to the client, so failing the request would buy nothing.
	if cacheKey != "" && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		entry := cache.Entry{
			StatusCode: resp.StatusCode,
			Header:     resp.Header.Clone(),
			Body:       append([]byte(nil), respBody...),
		}
		if err = i.cacheStore.Set(ctx, cacheKey, entry, cacheTTL); err != nil {
			i.l.Warn("response cache write failed", "host", host, "error", err)
		}
	}

	if err = resp.Write(client); err != nil {
		timer.fail(metricsotel.ResultUpstreamFailed)
		return fmt.Errorf("write client response: %w", err)
	}

	i.metrics.ObserveResponseBody(host, len(respBody))
	timer.succeed(metricsotel.ResultAllowed)

	return nil
}

func (i *interceptor) passthrough(
	ctx context.Context,
	client net.Conn,
	reader *bufio.Reader,
	destination string,
	timeout time.Duration,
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

	if err = i.relay(ctx, client, upstream, reader); err != nil {
		return fmt.Errorf("relay %s: %w", destination, err)
	}

	return nil
}

// relay copies both directions concurrently on handlerPool workers and waits
// for both to finish. handlerPool is sized at two workers per connection slot,
// so both directions of every admitted connection can always run.
func (i *interceptor) relay(
	ctx context.Context,
	client net.Conn,
	upstream net.Conn,
	reader io.Reader,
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

	directions := []struct {
		dst net.Conn
		src io.Reader
	}{
		{upstream, reader}, // client -> upstream
		{client, upstream}, // upstream -> client
	}

	for _, dir := range directions {
		err := i.handlerPool.Add(ctx, func() error {
			copyDirection(dir.dst, dir.src)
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
