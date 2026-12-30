// Package http2 serves inspected HTTP/2 traffic, both plaintext prior-knowledge
// h2c connections and TLS connections terminated by the MITM path.
package http2

import (
	"bufio"
	"context"
	"crypto/tls"
	e "errors"
	"fmt"
	"net"
	"net/http"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/errors"
	destinationpkg "github.com/alserok/lightrail/internal/interceptor/destination"
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/policies"
	"github.com/alserok/lightrail/internal/logger"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
)

// NewHandler builds the HTTP/2 handler. maskers and the validator are fixed
// after construction and read concurrently; Resolver and Metrics are attached
// before serving through SetSecretResolver and SetMetrics.
func NewHandler(
	v validator.Validator,
	maskers map[int]*masking.RuleMasker,
	cache cache.Cache,
) *handler {
	return &handler{
		validator: v,
		maskers:   maskers,
		cache:     cache,
	}
}

type handler struct {
	validator      validator.Validator
	secretResolver *secretproviders.Resolver

	cache cache.Cache

	// maskers maps a rule index to its compiled masking rules, when the rule
	// configures masking. Populated at construction and read-only afterwards.
	maskers map[int]*masking.RuleMasker

	// metrics records what the data path did through OpenTelemetry. It is nil
	// when monitoring is disabled; every method on it is nil-safe.
	metrics *metricsotel.Recorder

	policies *policies.Set
}

func (h *handler) SetPolicies(p *policies.Set) { h.policies = p }

func (h *handler) SetSecretResolver(resolver *secretproviders.Resolver) {
	h.secretResolver = resolver
}

func (h *handler) SetMetrics(metrics *metricsotel.Recorder) {
	h.metrics = metrics
}

type serveOptions struct {
	destination  string
	fallbackHost string
	fixedMatch   *validator.SelectedRule
	tlsUpstream  bool
}

// Handle serves a plaintext HTTP/2 connection using prior knowledge (h2c).
func (h *handler) Handle(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string, _ ...[]byte) error {
	conn := &bufferedConn{Conn: client, reader: reader}
	return h.serveConn(ctx, conn, serveOptions{destination: destination})
}

// ServeTLS serves HTTP/2 on an already-handshaked TLS connection terminated by
// the MITM path. host is the SNI host selected for the connection and match is
// the rule already matched for it.
func (h *handler) ServeTLS(
	ctx context.Context,
	conn *tls.Conn,
	destination string,
	host string,
	match *validator.SelectedRule,
) error {
	return h.serveConn(ctx, conn, serveOptions{
		destination:  destination,
		fallbackHost: host,
		fixedMatch:   match,
		tlsUpstream:  true,
	})
}

func (h *handler) serveConn(ctx context.Context, conn net.Conn, opts serveOptions) error {
	// Use the standard library HTTP/2 server on a one-connection listener so
	// h2c prior knowledge and already-terminated MITM TLS connections share
	// the same server implementation as the rest of net/http. HTTP/1.x is
	// disabled here because protocol detection already selected HTTP/2.
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)

	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			h.serveRequest(req.Context(), w, req, opts)
		}),
		Protocols: protocols,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}

	listener := newSingleConnListener(conn)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.CloseConn()
		case <-stop:
		}
	}()

	err := server.Serve(listener)
	if e.Is(err, net.ErrClosed) || e.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

func (h *handler) serveRequest(ctx context.Context, w http.ResponseWriter, req *http.Request, opts serveOptions) {
	host, port := requestHost(req, opts)

	match := opts.fixedMatch
	var err error
	match, err = h.validator.Match(ctx, validator.Request{
		Host:    host,
		Port:    port,
		Method:  req.Method,
		Path:    req.URL.Path,
		Headers: req.Header,
		Query:   req.URL.Query(),
	})
	if err != nil {
		observer := metricsotel.NewRequestObserver(h.metrics, host, req.Method)
		defer observer.Done()
		observer.Fail(err)
		errors.WriteHTTP2JSONError(w, http.StatusForbidden, "egress_denied", "egress is not allowed for this endpoint")
		return
	}

	observer := metricsotel.NewRequestObserver(h.metrics, host, req.Method)
	defer observer.Done()

	err = serve(ctx, request{
		Writer:          w,
		Request:         req,
		Host:            host,
		Destination:     opts.destination,
		Match:           match,
		TLSUpstream:     opts.tlsUpstream,
		HTTP2Upstream:   opts.tlsUpstream,
		Masker:          h.maskers[match.Index],
		Observer:        observer,
		Resolver:        h.secretResolver,
		SchemaValidator: h.validator,
		CacheStore:      h.cache,
		Metrics:         h.metrics,
		Policies:        h.policies,
	})
	if err != nil {
		logger.UnwrapContext(ctx).Debug("HTTP/2 request failed", "host", host, "error", err)
	}
}

// serve prepares and forwards an HTTP/2 request through the same
// masking, secret injection, schema validation, caching, and response
// pipeline as HTTP/1.x. The caller owns the request observer and is
// responsible for its Done call.
func serve(ctx context.Context, in request) error {
	w := NewResponseWriter(in.Writer)

	b, err := common.PrepareRequest(ctx, in.Request, in.Match, in.Observer, w)
	if err != nil {
		return err
	}

	rp := in.Policies.For(in.Match.Index)
	return common.ForwardHTTP(ctx, common.ForwardRequest{
		Request:            in.Request,
		Body:               b,
		Host:               in.Host,
		Destination:        in.Destination,
		Match:              in.Match,
		TLSUpstream:        in.TLSUpstream,
		HTTP2Upstream:      in.HTTP2Upstream,
		Masker:             in.Masker,
		Observer:           in.Observer,
		Resolver:           in.Resolver,
		SchemaValidator:    in.SchemaValidator,
		CacheStore:         in.CacheStore,
		Metrics:            in.Metrics,
		DestinationGuard:   rp.Guard,
		UpstreamTLS:        rp.UpstreamTLS,
		RateLimiter:        rp.RateLimiter,
		RateIdentityHeader: rp.RateIdentityHeader,
		Audit:              policies.AuditEnabled(in.Policies),
	}, w)
}

// requestHost derives the policy host and fallback port from the HTTP/2
// :authority (Host), falling back to the SNI/destination for the host and the
// original destination for the port, matching the HTTP/1.x handlers.
func requestHost(req *http.Request, opts serveOptions) (host, port string) {
	host, port = destinationpkg.SplitDestination(req.Host)
	if host == "" {
		host = opts.fallbackHost
	}
	if host == "" {
		host, _ = destinationpkg.SplitDestination(opts.destination)
	}
	if port == "" {
		_, port = destinationpkg.SplitDestination(opts.destination)
	}
	return host, port
}

// bufferedConn presents the bytes already buffered by a bufio.Reader before
// reading from the underlying connection, so protocol detection does not lose
// the start of the HTTP/2 preface or any frames that followed it.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *bufferedConn) String() string {
	return fmt.Sprintf("bufferedConn(%s)", c.Conn.RemoteAddr())
}
