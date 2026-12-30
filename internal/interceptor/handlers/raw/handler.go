package raw

import (
	"bufio"
	"context"
	"fmt"
	"net"

	"github.com/alserok/lightrail/internal/errors"
	destinationpkg "github.com/alserok/lightrail/internal/interceptor/destination"
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/policies"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
)

// NewHandler builds the opaque-TCP passthrough handler. maskers and the
// validator are fixed after construction; Metrics is attached before serving
// through SetMetrics.
func NewHandler(
	v validator.Validator,
	maskers map[int]*masking.RuleMasker,
	relayPool workerpool.Pool,
) *handler {
	return &handler{
		validator: v,
		maskers:   maskers,
		relayPool: relayPool,
	}
}

type handler struct {
	validator validator.Validator

	// maskers maps a rule index to its compiled masking rules. Only its
	// presence matters here: raw TCP cannot be inspected or masked, so a
	// matched rule that configures masking is rejected. The map is populated
	// at construction and read-only afterwards.
	maskers map[int]*masking.RuleMasker

	relayPool workerpool.Pool

	// metrics records what the data path did through OpenTelemetry. It is nil
	// when monitoring is disabled; every method on it is nil-safe, so call
	// sites need no guards.
	metrics *metricsotel.Recorder

	policies *policies.Set
}

func (h *handler) SetPolicies(p *policies.Set) { h.policies = p }

func (h *handler) SetMetrics(metrics *metricsotel.Recorder) {
	h.metrics = metrics
}

func (h *handler) Handle(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string, _ ...[]byte) error {
	host, port := destinationpkg.SplitDestination(destination)

	observer := metricsotel.NewRequestObserver(h.metrics, host, "")
	defer observer.Done()

	match, err := h.validator.Match(ctx, validator.Request{Host: host, Port: port})
	if err != nil {
		observer.Fail(err)
		return err
	}

	rp := h.policies.For(match.Index)
	if err = policies.CheckDestination(ctx, rp.Guard, match.Traffic, host, destination); err != nil {
		observer.Fail(err)
		return err
	}

	if match.HasSchema || match.HasResponseSchema || match.Traffic.MCPPolicy != nil || match.Traffic.RateLimit != nil {
		observer.Fail(errors.ErrUnsupportedProtocol)
		return fmt.Errorf("%w for host %q: egress is not HTTP", errors.ErrUnsupportedProtocol, host)
	}

	if h.maskers[match.Index] != nil {
		observer.Fail(errors.ErrMaskingUnsupportedProtocol)
		return fmt.Errorf("%w for host %q: egress is not HTTP", errors.ErrMaskingUnsupportedProtocol, host)
	}

	if err = common.Passthrough(ctx, client, reader, destination, match.Traffic.UpstreamTimeout.Std(), h.relayPool); err != nil {
		observer.Fail(err)
		return err
	}

	observer.Succeed(metricsotel.ResultPassthrough)

	return nil
}
