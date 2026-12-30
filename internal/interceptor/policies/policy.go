package policies

import (
	"crypto/tls"
	"fmt"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/interceptor/destination"
	"github.com/alserok/lightrail/internal/interceptor/policies/dns"
	"github.com/alserok/lightrail/internal/utils/ratelimit"
	"github.com/alserok/lightrail/internal/utils/upstreamtls"
)

// Rule is the compiled policy bundle for one configured rule.
type Rule struct {
	Guard              *destination.Guard
	UpstreamTLS        *tls.Config
	RateLimiter        *ratelimit.Limiter
	RateIdentityHeader string
}

// Set is the compiled policy for every rule index plus global flags.
type Set struct {
	Rules map[int]*Rule
	Audit bool
	DNS   *dnspolicy.Policy
}

// AuditEnabled reports whether structured request audit logging is enabled.
func AuditEnabled(s *Set) bool {
	return s != nil && s.Audit
}

// For returns the compiled rule policy, or an empty bundle when none exists.
func (s *Set) For(index int) *Rule {
	if s == nil {
		return &Rule{}
	}
	if r, ok := s.Rules[index]; ok {
		return r
	}
	return &Rule{}
}

// Compile builds the policy bundle for cfg.
func Compile(cfg *config.Config) (*Set, error) {
	dns, err := dnspolicy.NewPolicy(cfg.DNS)
	if err != nil {
		return nil, fmt.Errorf("dns policy: %w", err)
	}
	set := &Set{
		Rules: make(map[int]*Rule, len(cfg.Rules)),
		Audit: cfg.Audit != nil && cfg.Audit.Enabled,
		DNS:   dns,
	}
	for i := range cfg.Rules {
		rule := cfg.Rules[i]
		var traffic *config.TrafficRule
		if rule.Rule != nil {
			traffic = rule.Rule
		}
		bundle := &Rule{}
		if traffic != nil {
			guard, err := destination.NewGuard(traffic.DestinationPolicy, dns)
			if err != nil {
				return nil, fmt.Errorf("rules[%d].destination_policy: %w", i, err)
			}
			bundle.Guard = guard

			tlsCfg, err := upstreamtls.Compile(traffic.UpstreamTLS)
			if err != nil {
				return nil, fmt.Errorf("rules[%d].upstream_tls: %w", i, err)
			}
			bundle.UpstreamTLS = tlsCfg

			if traffic.RateLimit != nil {
				bundle.RateLimiter = ratelimit.New(traffic.RateLimit)
				bundle.RateIdentityHeader = traffic.RateLimit.IdentityHeader
			}
		}
		set.Rules[i] = bundle
	}
	return set, nil
}
