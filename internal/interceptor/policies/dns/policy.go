// Package dnspolicy implements DNS-name policy checks and a minimal DNS wire
// parser used by the optional policy-aware DNS proxy and destination guard.
package dnspolicy

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"unicode"

	"github.com/alserok/lightrail/internal/config"
	lrerrors "github.com/alserok/lightrail/internal/errors"
)

// Policy is a compiled, immutable DNS policy. It is safe for concurrent use.
type Policy struct {
	allowed       []string
	denied        []string
	blockInternal bool
	blockPrivate  bool
}

// NewPolicy compiles cfg. A nil cfg yields a nil policy.
func NewPolicy(cfg *config.DNSConfig) (*Policy, error) {
	if cfg == nil {
		return nil, nil
	}
	p := &Policy{
		blockInternal: cfg.BlockInternalNamesEnabled(),
		blockPrivate:  cfg.BlockPrivateAnswersEnabled(),
	}
	for _, d := range cfg.AllowedDomains {
		d = normalizeName(d)
		if d == "" {
			return nil, errors.New("dns allowed_domains contains an empty entry")
		}
		p.allowed = append(p.allowed, d)
	}
	for _, d := range cfg.DeniedDomains {
		d = normalizeName(d)
		if d == "" {
			return nil, errors.New("dns denied_domains contains an empty entry")
		}
		p.denied = append(p.denied, d)
	}
	return p, nil
}

// BlockInternalNames reports whether internal-only names should be denied.
func (p *Policy) BlockInternalNames() bool { return p != nil && p.blockInternal }

// BlockPrivateAnswers reports whether private/link-local answers should be
// rejected by the DNS proxy.
func (p *Policy) BlockPrivateAnswers() bool { return p != nil && p.blockPrivate }

// CheckName applies allow/deny lists and internal-name blocking. Deny wins
// over allow.
func (p *Policy) CheckName(name string) error {
	name = normalizeName(name)

	if name == "" {
		return fmt.Errorf("%w: empty DNS name", lrerrors.ErrDomainDenied)
	}

	for _, pattern := range p.denied {
		if domainMatches(pattern, name) {
			return fmt.Errorf("%w: %s is denied", lrerrors.ErrDomainDenied, name)
		}
	}

	if p.blockInternal && IsInternalName(name) {
		return fmt.Errorf("%w: internal name %s is denied", lrerrors.ErrDomainDenied, name)
	}

	if len(p.allowed) > 0 {
		matched := false
		for _, pattern := range p.allowed {
			if domainMatches(pattern, name) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: %s is not in the DNS allowlist", lrerrors.ErrDomainDenied, name)
		}
	}

	return nil
}

// CheckAnswers rejects private, loopback and link-local addresses when the
// policy blocks private answers. It is used on DNS proxy responses to prevent
// split-horizon/rebinding answers from steering clients to internal services.
func (p *Policy) CheckAnswers(name string, addrs []netip.Addr) error {
	if p == nil || !p.blockPrivate {
		return nil
	}
	for _, addr := range addrs {
		addr = addr.Unmap()
		if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() || addr.IsUnspecified() || IsCGNAT(addr) {
			return fmt.Errorf("%w: %s resolved to private address %s", lrerrors.ErrDomainDenied, name, addr)
		}
	}
	return nil
}

// IsInternalName reports whether name is a single-label or reserved/internal
// DNS name that should not be reachable from a production egress policy.
func IsInternalName(name string) bool {
	name = normalizeName(name)
	if name == "" {
		return true
	}

	if !strings.Contains(name, ".") {
		return true
	}

	for _, suffix := range []string{".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".lan", ".corp", ".intranet"} {
		if name == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(name, suffix) {
			return true
		}
	}

	return false
}

// IsCGNAT reports whether addr is in 100.64.0.0/10.
func IsCGNAT(addr netip.Addr) bool {
	return addr.Is4() && addr.As4()[0] == 100 && addr.As4()[1] >= 64 && addr.As4()[1] <= 127
}

// IsMetadataAddress reports whether addr is a well-known cloud metadata
// endpoint that must never be reachable unless explicitly allowed.
func IsMetadataAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}

	switch addr.String() {
	case "169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254":
		return true
	}

	return false
}

// SuspiciousQueryName applies a conservative tunneling/exfiltration heuristic:
// very long labels, high label entropy, or an unusually large number of labels.
func SuspiciousQueryName(name string, maxLabelLength int) bool {
	name = normalizeName(name)
	if name == "" {
		return false
	}

	if maxLabelLength <= 0 {
		maxLabelLength = 40
	}

	labels := strings.Split(name, ".")
	if len(labels) > 10 {
		return true
	}

	for _, label := range labels {
		if len(label) > maxLabelLength {
			return true
		}
		if len(label) >= 24 && shannonEntropy(label) >= 4.2 {
			return true
		}
	}

	return false
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}

	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}

	entropy := 0.0
	n := float64(len(s))

	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * (math.Log(p) / math.Ln2)
	}

	return entropy
}

func normalizeName(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	name = strings.TrimSuffix(name, ".")
	for _, r := range name {
		if unicode.IsSpace(r) || r == '/' || r == '\\' {
			return ""
		}
	}
	return name
}

func domainMatches(pattern, name string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(name, suffix) && len(name) > len(suffix)
	}
	return name == pattern || strings.HasSuffix(name, "."+pattern)
}
