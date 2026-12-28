package policies

import (
	"context"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/interceptor/destination"
)

// CheckDestination enforces destination binding for non-HTTP paths (TLS
// passthrough and raw TCP) where ForwardHTTP does not run. If the compiled
// guard is absent but the rule carries a destination policy, it is compiled on
// demand so programmatic handlers still fail closed.
func CheckDestination(ctx context.Context, guard *destination.Guard, traffic config.TrafficRule, host, dest string) error {
	if guard == nil && traffic.DestinationPolicy != nil {
		var err error
		guard, err = destination.NewGuard(traffic.DestinationPolicy, nil)
		if err != nil {
			return err
		}
	}

	if guard == nil {
		return nil
	}

	return guard.Check(ctx, host, dest)
}
