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
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/remote"
	interceptortls "github.com/alserok/lightrail/internal/interceptor/tls"
	"github.com/alserok/lightrail/internal/masking"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/schema/validator"
	"github.com/alserok/lightrail/internal/utils/matchers"
	"github.com/alserok/lightrail/internal/utils/workerpool"
)

// NewHandler builds the TLS handler. maskers, mitmTerminators, and the
// validator are fixed after construction; Resolver and Metrics are attached
// before serving through SetSecretResolver and SetMetrics.
func NewHandler(
	v validator.Validator,
	maskers map[int]*masking.RuleMasker,
	mitmTerminators map[int]*interceptortls.MITMTerminator,
	cacheStore *cache.Store,
	relayPool workerpool.Pool,
) *handler {
	return &handler{
		validator:       v,
		maskers:         maskers,
		mitmTerminators: mitmTerminators,
		cacheStore:      cacheStore,
		relayPool:       relayPool,
	}
}

type handler struct {
	secretResolver *secretproviders.Resolver

	validator validator.Validator

	// cacheStore holds upstream responses for rules that configure cache_ttl.
	// It is shared by every rule; the configured backend decides whether the
	// data is process-local, on disk, or shared across instances.
	cacheStore *cache.Store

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

	// metrics records what the data path did through OpenTelemetry. It is nil
	// when monitoring is disabled; every method on it is nil-safe, so call
	// sites need no guards.
	metrics *metricsotel.Recorder
}

func (h *handler) SetSecretResolver(resolver *secretproviders.Resolver) {
	h.secretResolver = resolver
}

func (h *handler) SetMetrics(metrics *metricsotel.Recorder) {
	h.metrics = metrics
}

func (h *handler) Handle(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string, p ...[]byte) error {
	host, port := remote.SplitDestination(destination)

	var prefix []byte
	if len(p) > 0 {
		prefix = p[0]
	}

	if sni, ok := interceptortls.ParseClientHelloSNI(prefix); ok {
		host = sni
	}

	match, err := h.validator.Match(ctx, validator.Request{
		Host: host,
		Port: port,
		TLS:  true,
	})
	if err != nil {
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
	// TLS handshake can consume them from the underlying connection. Only
	// HTTP/1.1 is advertised: request inspection operates on HTTP/1.x.
	tlsConn := tls.Server(interceptortls.NewPeekedConn(client, prefix), &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return cert, nil
		},
	})
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS handshake: %w", err)
	}
	defer tlsConn.Close()

	tlsReader := bufio.NewReaderSize(tlsConn, common.ReadBufSize)
	req, err := http.ReadRequest(tlsReader)
	if err != nil {
		observer := metricsotel.NewRequestObserver(h.metrics, host, "")
		observer.Fail(errors.ErrMalformedRequest)
		observer.Done()
		common.WriteJSONError(tlsConn, http.StatusBadRequest, "invalid_request", "malformed HTTP request")
		return fmt.Errorf("read HTTP request over TLS: %w", err)
	}
	defer req.Body.Close()

	observer := metricsotel.NewRequestObserver(h.metrics, host, req.Method)
	defer observer.Done()

	mitmHost, _ := remote.SplitDestination(req.Host)
	if mitmHost == "" {
		mitmHost = host
	}

	prep, err := common.PrepareRequest(ctx, tlsConn, req, match, observer)
	if err != nil {
		return err
	}

	return common.ForwardHTTP(ctx, common.ForwardRequest{
		Client:          tlsConn,
		Request:         req,
		Body:            prep.Body,
		Host:            mitmHost,
		Destination:     destination,
		Match:           match,
		TLSUpstream:     true,
		Masker:          h.maskers[match.Index],
		Observer:        observer,
		Resolver:        h.secretResolver,
		SchemaValidator: h.validator,
		CacheStore:      h.cacheStore,
		Metrics:         h.metrics,
	})
}
