// Package redirect installs the netfilter rules that transparently steer
// outbound TCP from a shared network namespace into Lightrail's listener, and
// rejects non-DNS UDP so QUIC/HTTP3 clients fall back to TCP instead of
// bypassing policy.
//
// Rules are programmed over netlink through nftables, so the static
// distroless image needs neither a shell nor an iptables binary.
package redirect

import (
	"errors"
	"fmt"
)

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

// ErrUnsupported is returned on platforms where transparent netfilter
// redirection is not implemented (everything except Linux).
var ErrUnsupported = errors.New("transparent redirect rules are only supported on Linux")

// Config describes the redirect rules to install.
type Config struct {
	// Port is Lightrail's transparent listener port. Outbound TCP that is not
	// exempted is redirected here.
	Port int
	// ExemptUID identifies the sidecar's own traffic by socket owner. It is
	// left untouched so the sidecar's upstream dials, DNS and control-plane
	// connections never loop back into its listener.
	ExemptUID uint32
}

func (c Config) validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("redirect listener port %d is out of range 1-65535", c.Port)
	}
	return nil
}
