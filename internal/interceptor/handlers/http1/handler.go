package http1

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/errors"
	destinationpkg "github.com/alserok/lightrail/internal/interceptor/destination"
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/policies"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
)

// NewHandler builds the plain-HTTP handler. maskers and the validator are
// fixed after construction and read concurrently; Resolver and Metrics are
// attached before serving through SetSecretResolver and SetMetrics.
func NewHandler(
	v validator.Validator,
	maskers map[int]*masking.RuleMasker,
	cacheStore cache.Cache,
) *handler {
	return &handler{
		validator:  v,
		maskers:    maskers,
		cacheStore: cacheStore,
	}
}

type handler struct {
	validator validator.Validator

	secretResolver *secretproviders.Resolver

	// cacheStore holds upstream responses for rules that configure cache_ttl.
	// It is shared by every rule; the configured backend decides whether the
	// data is process-local, on disk, or shared across instances.
	cacheStore cache.Cache

	// maskers maps a rule index to its compiled masking rules, when the rule
	// configures masking. The map is populated at construction and read-only
	// afterwards, so concurrent reads need no locking.
	maskers map[int]*masking.RuleMasker

	// metrics records what the data path did through OpenTelemetry. It is nil
	// when monitoring is disabled; every method on it is nil-safe, so call
	// sites need no guards.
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

func (h *handler) Handle(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string, _ ...[]byte) error {
	req, err := http.ReadRequest(reader)
	if err != nil {
		observer := metricsotel.NewRequestObserver(h.metrics, "", "")
		observer.Fail(errors.ErrMalformedRequest)
		observer.Done()
		errors.WriteHTTP1JSONError(client, http.StatusBadRequest, "invalid_request", "malformed HTTP request")
		return fmt.Errorf("read HTTP request: %w", err)
	}
	defer req.Body.Close()

	// Matching is on the HTTP Host header, falling back to the redirect
	// destination when the request carries none.
	host, port := destinationpkg.SplitDestination(req.Host)
	if host == "" {
		host, port = destinationpkg.SplitDestination(destination)
	} else if port == "" {
		_, port = destinationpkg.SplitDestination(destination)
	}

	observer := metricsotel.NewRequestObserver(h.metrics, host, req.Method)
	defer observer.Done()

	match, err := h.validator.Match(ctx, validator.Request{
		Host:    host,
		Port:    port,
		Method:  req.Method,
		Path:    req.URL.Path,
		Headers: req.Header,
		Query:   req.URL.Query(),
	})
	if err != nil {
		observer.Fail(err)
		errors.WriteHTTP1JSONError(client, http.StatusForbidden, "egress_denied", "egress is not allowed for this endpoint")
		return err
	}

	b, err := common.PrepareRequest(ctx, req, match, observer, NewResponseWriter(client))
	if err != nil {
		return err
	}

	rp := h.policies.For(match.Index)
	return ForwardHTTP(ctx, common.ForwardRequest{
		Client:             client,
		Request:            req,
		Body:               b,
		Host:               host,
		Destination:        destination,
		Match:              match,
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
	})
}

// ForwardHTTP applies request masking, secret injection, schema validation,
// upstream forwarding, response masking, and response caching for an
// already-prepared HTTP/1.x request. tlsUpstream indicates whether the
// upstream connection should use TLS (true for MITM-intercepted HTTPS). The
// caller owns the request observer and is responsible for its Done call;
// ForwardHTTP marks the outcome on it.
func ForwardHTTP(ctx context.Context, in common.ForwardRequest) error {
	w := NewResponseWriter(in.Client)
	if err := in.Client.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear client deadline: %w", err)
	}
	return common.ForwardHTTP(ctx, in, w)
}
