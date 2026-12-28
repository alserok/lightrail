// Package redirect installs the netfilter rules that transparently steer
// outbound TCP from a shared network namespace into Lightrail's listener, and
// rejects non-DNS UDP so QUIC/HTTP3 clients fall back to TCP instead of
// bypassing policy.
//
// Rules are programmed over netlink through nftables, so the static
// distroless image needs neither a shell nor an iptables binary.
package init

import "fmt"

const (
	// TableName is the nftables table that owns Lightrail's redirect rules.
	// Installing replaces any previous table with this name.
	TableName = "lightrail"

	// DefaultUID is the uid of the distroless nonroot user the published
	// Lightrail image runs as. It is exempted from the redirect so the
	// sidecar's own upstream dials do not loop back into its listener.
	DefaultUID = uint32(65532)
	// DefaultGID is the gid paired with DefaultUID.
	DefaultGID = uint32(65532)
)

// Config describes the redirect rules to install.
type Config struct {
	// Port is Lightrail's transparent listener port. Outbound TCP that is not
	// exempted is redirected here.
	Port int
	// DNSPort, when non-zero, redirects client DNS (port 53 UDP/TCP) to the
	// Lightrail policy-aware DNS proxy. Zero leaves DNS untouched.
	DNSPort int
	// ExemptUID identifies the sidecar's own traffic by socket owner. It is
	// left untouched so the sidecar's upstream dials, DNS and control-plane
	// connections never loop back into its listener.
	ExemptUID uint32
}

func (c Config) validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("redirect listener port %d is out of range 1-65535", c.Port)
	}
	if c.DNSPort < 0 || c.DNSPort > 65535 {
		return fmt.Errorf("redirect DNS port %d is out of range 1-65535", c.DNSPort)
	}
	return nil
}
