package http

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/remote"
	"github.com/alserok/lightrail/internal/masking"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/schema/validator"
)

// NewHandler builds the plain-HTTP handler. maskers and the validator are
// fixed after construction and read concurrently; Resolver and Metrics are
// attached before serving through SetSecretResolver and SetMetrics.
func NewHandler(
	v validator.Validator,
	maskers map[int]*masking.RuleMasker,
	cacheStore *cache.Store,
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
	cacheStore *cache.Store

	// maskers maps a rule index to its compiled masking rules, when the rule
	// configures masking. The map is populated at construction and read-only
	// afterwards, so concurrent reads need no locking.
	maskers map[int]*masking.RuleMasker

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

func (h *handler) Handle(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string, _ ...[]byte) error {
	req, err := http.ReadRequest(reader)
	if err != nil {
		observer := metricsotel.NewRequestObserver(h.metrics, "", "")
		observer.Fail(errors.ErrMalformedRequest)
		observer.Done()
		common.WriteJSONError(client, http.StatusBadRequest, "invalid_request", "malformed HTTP request")
		return fmt.Errorf("read HTTP request: %w", err)
	}
	defer req.Body.Close()

	// Matching is on the HTTP Host header, falling back to the redirect
	// destination when the request carries none.
	host, port := remote.SplitDestination(req.Host)
	if host == "" {
		host, port = remote.SplitDestination(destination)
	} else if port == "" {
		_, port = remote.SplitDestination(destination)
	}

	observer := metricsotel.NewRequestObserver(h.metrics, host, req.Method)
	defer observer.Done()

	match, err := h.validator.Match(ctx, validator.Request{Host: host, Port: port})
	if err != nil {
		observer.Fail(err)
		common.WriteJSONError(client, http.StatusForbidden, "egress_denied", "egress is not allowed for this endpoint")
		return err
	}

	prep, err := common.PrepareRequest(ctx, client, req, match, observer)
	if err != nil {
		return err
	}

	return common.ForwardHTTP(ctx, common.ForwardRequest{
		Client:          client,
		Request:         req,
		Body:            prep.Body,
		Host:            host,
		Destination:     destination,
		Match:           match,
		Masker:          h.maskers[match.Index],
		Observer:        observer,
		Resolver:        h.secretResolver,
		SchemaValidator: h.validator,
		CacheStore:      h.cacheStore,
		Metrics:         h.metrics,
	})
}
