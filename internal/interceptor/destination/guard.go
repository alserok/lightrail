// Package destination implements destination-address binding and SSRF
// protection for matched traffic.
package destination

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/alserok/lightrail/internal/config"
	lrerrors "github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/interceptor/policies/dns"
)

// Resolver resolves hostnames during destination checks. Tests can substitute
// a deterministic resolver.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Guard validates original destinations against a rule's DestinationPolicy.
type Guard struct {
	policy   *config.DestinationPolicy
	dns      *dnspolicy.Policy
	resolver Resolver
	allowed  []netip.Prefix
	denied   []netip.Prefix
}

// NewGuard compiles a guard. A nil policy means destination enforcement is
// disabled (used by programmatic legacy configurations); parsed YAML always
// supplies a policy.
func NewGuard(policy *config.DestinationPolicy, dns *dnspolicy.Policy) (*Guard, error) {
	if policy == nil {
		return nil, nil
	}
	g := &Guard{policy: policy, dns: dns, resolver: net.DefaultResolver}
	for _, raw := range policy.AllowedCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("allowed_cidrs %q: %w", raw, err)
		}
		g.allowed = append(g.allowed, prefix.Masked())
	}
	for _, raw := range policy.DeniedCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("denied_cidrs %q: %w", raw, err)
		}
		g.denied = append(g.denied, prefix.Masked())
	}
	return g, nil
}

// SetResolver overrides DNS resolution (tests).
func (g *Guard) SetResolver(r Resolver) {
	if g != nil && r != nil {
		g.resolver = r
	}
}

// Check verifies that destination is consistent with host and the policy.
func (g *Guard) Check(ctx context.Context, host, destination string) error {
	if g == nil || !g.policy.EnforceBinding() {
		return nil
	}
	host = normalizeHost(host)
	destHost, _, err := net.SplitHostPort(destination)
	if err != nil {
		destHost = destination
	}
	destHost = strings.Trim(destHost, "[]")
	destAddr, err := netip.ParseAddr(destHost)
	if err != nil {
		return fmt.Errorf("%w: original destination %q is not an IP address", lrerrors.ErrDestinationDenied, destHost)
	}
	destAddr = destAddr.Unmap()

	if host == "" {
		host = destAddr.String()
	}

	if hostAddr, err := netip.ParseAddr(host); err == nil {
		if hostAddr.Unmap() != destAddr {
			return fmt.Errorf("%w: host %s does not match destination %s", lrerrors.ErrDestinationMismatch, host, destAddr)
		}
	} else {
		if g.dns != nil {
			if err := g.dns.CheckName(host); err != nil {
				return err
			}
		}
		if g.policy.ResolveHostnameEnabled() {
			ips, err := g.resolver.LookupIPAddr(ctx, host)
			if err != nil {
				return fmt.Errorf("%w: resolve %s: %v", lrerrors.ErrDestinationMismatch, host, err)
			}
			matched := false
			for _, ip := range ips {
				if addr, ok := netip.AddrFromSlice(ip.IP); ok && addr.Unmap() == destAddr {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("%w: %s did not resolve to destination %s", lrerrors.ErrDestinationMismatch, host, destAddr)
			}
		}
	}

	if err := g.checkAddr(destAddr); err != nil {
		return err
	}
	return nil
}

func (g *Guard) checkAddr(addr netip.Addr) error {
	for _, prefix := range g.denied {
		if prefix.Contains(addr) {
			return fmt.Errorf("%w: destination %s matches denied CIDR %s", lrerrors.ErrDestinationDenied, addr, prefix)
		}
	}
	if dnspolicy.IsMetadataAddress(addr) && !g.policy.AllowLinkLocal {
		return fmt.Errorf("%w: metadata destination %s is blocked", lrerrors.ErrDestinationDenied, addr)
	}
	explicitAllow := false
	for _, prefix := range g.allowed {
		if prefix.Contains(addr) {
			explicitAllow = true
			break
		}
	}
	if explicitAllow {
		// Even an explicit CIDR allow cannot reach link-local metadata unless
		// link-local is explicitly enabled.
		if isLinkLocal(addr) && !g.policy.AllowLinkLocal {
			return fmt.Errorf("%w: link-local destination %s is blocked", lrerrors.ErrDestinationDenied, addr)
		}
		return nil
	}
	switch {
	case isLinkLocal(addr):
		if !g.policy.AllowLinkLocal {
			return fmt.Errorf("%w: link-local destination %s is blocked", lrerrors.ErrDestinationDenied, addr)
		}
	case addr.IsLoopback():
		if !g.policy.AllowLoopback {
			return fmt.Errorf("%w: loopback destination %s is blocked", lrerrors.ErrDestinationDenied, addr)
		}
	case isPrivate(addr):
		if !g.policy.AllowPrivateNetworks {
			return fmt.Errorf("%w: private destination %s is blocked", lrerrors.ErrDestinationDenied, addr)
		}
	case addr.IsUnspecified() || addr.IsMulticast():
		return fmt.Errorf("%w: destination %s is not a unicast host address", lrerrors.ErrDestinationDenied, addr)
	}
	return nil
}

func isLinkLocal(addr netip.Addr) bool {
	return addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || dnspolicy.IsMetadataAddress(addr)
}

func isPrivate(addr netip.Addr) bool {
	return addr.IsPrivate() || dnspolicy.IsCGNAT(addr)
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(strings.TrimSuffix(host, "."), "[]")
}
