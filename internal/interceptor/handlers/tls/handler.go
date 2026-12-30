package tls

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/errors"
	destinationpkg "github.com/alserok/lightrail/internal/interceptor/destination"
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/handlers/http1"
	"github.com/alserok/lightrail/internal/interceptor/handlers/http2"
	"github.com/alserok/lightrail/internal/interceptor/policies"
	interceptortls "github.com/alserok/lightrail/internal/interceptor/tls"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/matchers"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
)

// NewHandler builds the TLS handler. maskers, mitmTerminators, and the
// validator are fixed after construction; Resolver and Metrics are attached
// before serving through SetSecretResolver and SetMetrics.
func NewHandler(
	v validator.Validator,
	maskers map[int]*masking.RuleMasker,
	mitmTerminators map[int]*interceptortls.MITMTerminator,
	cacheStore cache.Cache,
	relayPool workerpool.Pool,
) *handler {
	return &handler{
		validator:       v,
		maskers:         maskers,
		mitmTerminators: mitmTerminators,
		cacheStore:      cacheStore,
		relayPool:       relayPool,
		http2Handler:    http2.NewHandler(v, maskers, cacheStore),
	}
}

// http2Handler serves connections that negotiate HTTP/2 via TLS ALPN after
// MITM termination, sharing the same policy configuration as the TLS handler.
type http2Handler interface {
	ServeTLS(ctx context.Context, conn *tls.Conn, destination, host string, match *validator.SelectedRule) error
	SetSecretResolver(*secretproviders.Resolver)
	SetMetrics(*metricsotel.Recorder)
}

type handler struct {
	secretResolver *secretproviders.Resolver

	validator validator.Validator

	// cacheStore holds upstream responses for rules that configure cache_ttl.
	// It is shared by every rule; the configured backend decides whether the
	// data is process-local, on disk, or shared across instances.
	cacheStore cache.Cache

	// mitmTerminators maps a rule index to its TLS MITM terminator, when the
	// rule configures mitm_hosts with a CA certificate/key. The map is
	// populated at construction and read-only afterwards, so concurrent reads
	// need no locking.
	mitmTerminators map[int]*interceptortls.MITMTerminator

	// maskers maps a rule index to its compiled masking rules, when the rule
	// configures masking. Populated at construction and read-only afterwards.
	maskers map[int]*masking.RuleMasker

	// relayPool runs the two copy directions of passthrough connections.
	relayPool workerpool.Pool

	// http2Handler serves HTTP/2 connections negotiated through TLS ALPN
	// after MITM termination.
	http2Handler http2Handler

	// metrics records what the data path did through OpenTelemetry. It is nil
	// when monitoring is disabled; every method on it is nil-safe, so call
	// sites need no guards.
	metrics *metricsotel.Recorder

	policies *policies.Set
}

func (h *handler) SetPolicies(p *policies.Set) {
	h.policies = p
	if setter, ok := h.http2Handler.(interface{ SetPolicies(*policies.Set) }); ok {
		setter.SetPolicies(p)
	}
}

func (h *handler) SetSecretResolver(resolver *secretproviders.Resolver) {
	h.secretResolver = resolver
	if h.http2Handler != nil {
		h.http2Handler.SetSecretResolver(resolver)
	}
}

func (h *handler) SetMetrics(metrics *metricsotel.Recorder) {
	h.metrics = metrics
	if h.http2Handler != nil {
		h.http2Handler.SetMetrics(metrics)
	}
}

func (h *handler) Handle(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string, p ...[]byte) error {
	host, port := destinationpkg.SplitDestination(destination)

	var prefix []byte
	if len(p) > 0 {
		prefix = p[0]
	}

	if sni, ok := interceptortls.ParseClientHelloSNI(prefix); ok {
		host = sni
	}

	match, err := h.validator.Match(ctx, validator.Request{
		Host:        host,
		Port:        port,
		TLS:         true,
		IgnoreMatch: true,
	})
	if err != nil {
		observer := metricsotel.NewRequestObserver(h.metrics, host, "")
		observer.Fail(err)
		observer.Done()
		return err
	}

	rp := h.policies.For(match.Index)
	if err := policies.CheckDestination(ctx, rp.Guard, match.Traffic, host, destination); err != nil {
		observer := metricsotel.NewRequestObserver(h.metrics, host, "")
		observer.Fail(err)
		observer.Done()
		return err
	}

	// If this host is configured for TLS MITM, terminate TLS, inspect the
	// HTTP request, apply secrets/schema validation, and re-encrypt upstream.
	// The MITM path owns its request observer; nothing is recorded here so
	// the connection is not counted as a passthrough.
	if len(match.Traffic.MITMHosts) > 0 && h.isMITMHost(match, host) {
		return h.handleTLSTMITM(ctx, client, destination, host, match, prefix)
	}
	if match.Match != nil || match.HasResponseSchema || match.Traffic.MCPPolicy != nil || match.Traffic.RateLimit != nil {
		observer := metricsotel.NewRequestObserver(h.metrics, host, "")
		observer.Fail(errors.ErrTLSNotIntercepted)
		observer.Done()
		return fmt.Errorf("%w for host %q: rule requires HTTP inspection", errors.ErrTLSNotIntercepted, host)
	}

	observer := metricsotel.NewRequestObserver(h.metrics, host, "")
	defer observer.Done()

	if match.HasSchema {
		observer.Fail(errors.ErrTLSNotIntercepted)
		return fmt.Errorf("%w for host %q", errors.ErrTLSNotIntercepted, host)
	}
	if h.secretResolver != nil && h.secretResolver.HasBindingsForHost(host) {
		observer.Fail(errors.ErrUnsupportedProtocol)
		return fmt.Errorf("TLS secret injection is unsupported without TLS interception for host %q", host)
	}

	if h.maskers[match.Index] != nil {
		observer.Fail(errors.ErrTLSNotMasked)
		return fmt.Errorf("%w for host %q", errors.ErrTLSNotMasked, host)
	}

	if err = common.Passthrough(ctx, client, reader, destination, match.Traffic.UpstreamTimeout.Std(), h.relayPool); err != nil {
		observer.Fail(err)
		return err
	}

	observer.Succeed(metricsotel.ResultPassthrough)

	return nil
}

// isMITMHost reports whether host matches any entry in the matched rule's
// mitm_hosts list (exact or wildcard match).
func (h *handler) isMITMHost(match *validator.SelectedRule, host string) bool {
	for _, pattern := range match.Traffic.MITMHosts {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if strings.EqualFold(pattern, host) {
			return true
		}
		if strings.Contains(pattern, "*") && matchers.Wildcard(pattern, host) {
			return true
		}
	}
	return false
}

// handleTLSTMITM terminates TLS for a host configured in mitm_hosts, inspects
// the HTTP request, applies secret injection and schema validation, then
// re-encrypts and forwards to the upstream.
func (h *handler) handleTLSTMITM(
	ctx context.Context,
	client net.Conn,
	destination string,
	host string,
	match *validator.SelectedRule,
	prefix []byte,
) error {
	terminator, ok := h.mitmTerminators[match.Index]
	if !ok {
		return fmt.Errorf("no MITM terminator configured for rule %d", match.Index)
	}

	// The leaf certificate must be minted for the SNI the client asked for
	// (host), not the destination IP: clients verify the name they dialed.
	cert, err := terminator.GetCertificate(host)
	if err != nil {
		return fmt.Errorf("generate MITM certificate for %q: %w", host, err)
	}

	// The ClientHello was already peeked by bufio. Prepend those bytes so the
	// TLS handshake can consume them from the underlying connection. Offer h2
	// and HTTP/1.1 so clients that support HTTP/2 negotiate it while HTTP/1.1
	// clients keep the existing raw HTTP path.
	tlsConn := tls.Server(interceptortls.NewPeekedConn(client, prefix), &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return cert, nil
		},
	})
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}
	defer tlsConn.Close()

	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		if h.http2Handler == nil {
			return fmt.Errorf("no HTTP/2 handler configured for MITM rule %d", match.Index)
		}
		return h.http2Handler.ServeTLS(ctx, tlsConn, destination, host, match)
	}

	tlsReader := bufio.NewReaderSize(tlsConn, common.ReadBufSize)
	req, err := http.ReadRequest(tlsReader)
	if err != nil {
		observer := metricsotel.NewRequestObserver(h.metrics, host, "")
		observer.Fail(errors.ErrMalformedRequest)
		observer.Done()
		errors.WriteHTTP1JSONError(tlsConn, http.StatusBadRequest, "invalid_request", "malformed HTTP request")
		return fmt.Errorf("read HTTP request over TLS: %w", err)
	}
	defer req.Body.Close()

	observer := metricsotel.NewRequestObserver(h.metrics, host, req.Method)
	defer observer.Done()

	mitmHost, _ := destinationpkg.SplitDestination(req.Host)
	if mitmHost == "" {
		mitmHost = host
	}

	// Re-run matching now that the decrypted method, path, headers and query
	// are visible, so path-scoped rules apply to intercepted HTTPS too.
	match, err = h.validator.Match(ctx, validator.Request{
		Host:    mitmHost,
		Port:    "",
		Method:  req.Method,
		Path:    req.URL.Path,
		Headers: req.Header,
		Query:   req.URL.Query(),
	})
	if err != nil {
		observer.Fail(err)
		errors.WriteHTTP1JSONError(tlsConn, http.StatusForbidden, "egress_denied", "egress is not allowed for this endpoint")
		return err
	}

	rr := http1.NewResponseWriter(tlsConn)

	b, err := common.PrepareRequest(ctx, req, match, observer, rr)
	if err != nil {
		return err
	}

	rp := h.policies.For(match.Index)
	return common.ForwardHTTP(ctx, common.ForwardRequest{
		Client:             tlsConn,
		Request:            req,
		Body:               b,
		Host:               mitmHost,
		Destination:        destination,
		Match:              match,
		TLSUpstream:        true,
		Masker:             h.maskers[match.Index],
		Observer:           observer,
		Resolver:           h.secretResolver,
		SchemaValidator:    h.validator,
		CacheStore:         h.cacheStore,
		Metrics:            h.metrics,
		DestinationGuard:   rp.Guard,
		UpstreamTLS:        rp.UpstreamTLS,
		RateLimiter:        rp.RateLimiter,
		RateIdentityHeader: rp.RateIdentityHeader,
		Audit:              policies.AuditEnabled(h.policies),
	}, rr)
}
