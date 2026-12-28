package destination

import (
	"context"
	"net"
	"testing"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/interceptor/policies/dns"
	lrerrors "github.com/alserok/lightrail/internal/errors"
)

type fakeResolver struct {
	ips map[string][]net.IPAddr
}

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	return f.ips[host], nil
}

func boolPtr(b bool) *bool { return &b }

func TestGuardBlocksPrivateAndMetadataByDefault(t *testing.T) {
	guard, err := NewGuard(&config.DestinationPolicy{}, nil)
	if err != nil {
		t.Fatalf("NewGuard() error = %v", err)
	}
	guard.SetResolver(fakeResolver{ips: map[string][]net.IPAddr{
		"internal.example.com": {{IP: net.ParseIP("10.0.0.5")}},
		"public.example.com":   {{IP: net.ParseIP("93.184.216.34")}},
	}})

	cases := []struct {
		name    string
		host    string
		dest    string
		wantErr error
	}{
		{"public", "public.example.com", "93.184.216.34:443", nil},
		{"private", "internal.example.com", "10.0.0.5:443", lrerrors.ErrDestinationDenied},
		{"loopback", "public.example.com", "127.0.0.1:443", lrerrors.ErrDestinationMismatch},
		{"metadata", "169.254.169.254", "169.254.169.254:80", lrerrors.ErrDestinationDenied},
		{"ip mismatch", "93.184.216.34", "93.184.216.35:443", lrerrors.ErrDestinationMismatch},
		{"hostname mismatch", "public.example.com", "1.1.1.1:443", lrerrors.ErrDestinationMismatch},
		{"unspecified", "0.0.0.0", "0.0.0.0:80", lrerrors.ErrDestinationDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := guard.Check(context.Background(), tc.host, tc.dest)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Check() error = %v, want nil", err)
				}
				return
			}
			if err == nil || !isErr(err, tc.wantErr) {
				t.Fatalf("Check() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func isErr(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestGuardAllowsPrivateWhenConfiguredAndStillBlocksMetadata(t *testing.T) {
	guard, err := NewGuard(&config.DestinationPolicy{
		AllowPrivateNetworks: true,
		AllowLoopback:        true,
		AllowedCIDRs:         []string{"169.254.0.0/16"},
	}, nil)
	if err != nil {
		t.Fatalf("NewGuard() error = %v", err)
	}
	// Explicit CIDR allow still cannot reach metadata unless link-local is on.
	if err := guard.Check(context.Background(), "169.254.169.254", "169.254.169.254:80"); err == nil {
		t.Fatal("Check(metadata) error = nil, want denied")
	}
	if err := guard.Check(context.Background(), "10.1.2.3", "10.1.2.3:443"); err != nil {
		t.Fatalf("Check(10.1.2.3) error = %v", err)
	}
	if err := guard.Check(context.Background(), "127.0.0.1", "127.0.0.1:8080"); err != nil {
		t.Fatalf("Check(loopback) error = %v", err)
	}
}

func TestGuardDeniedCIDRAndDisableEnforce(t *testing.T) {
	guard, err := NewGuard(&config.DestinationPolicy{
		AllowPrivateNetworks: true,
		DeniedCIDRs:          []string{"10.9.0.0/16"},
	}, nil)
	if err != nil {
		t.Fatalf("NewGuard() error = %v", err)
	}
	if err := guard.Check(context.Background(), "10.9.1.1", "10.9.1.1:443"); err == nil {
		t.Fatal("Check(denied CIDR) error = nil, want denied")
	}

	disabled, err := NewGuard(&config.DestinationPolicy{Enforce: boolPtr(false)}, nil)
	if err != nil {
		t.Fatalf("NewGuard() error = %v", err)
	}
	if err := disabled.Check(context.Background(), "example.com", "127.0.0.1:80"); err != nil {
		t.Fatalf("Check(enforce=false) error = %v, want nil", err)
	}
}

func TestGuardDNSInternalNameBlocked(t *testing.T) {
	policy, err := dnspolicy.NewPolicy(&config.DNSConfig{})
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	guard, err := NewGuard(&config.DestinationPolicy{AllowPrivateNetworks: true}, policy)
	if err != nil {
		t.Fatalf("NewGuard() error = %v", err)
	}
	guard.SetResolver(fakeResolver{ips: map[string][]net.IPAddr{
		"metadata.internal": {{IP: net.ParseIP("10.0.0.1")}},
	}})
	if err := guard.Check(context.Background(), "metadata.internal", "10.0.0.1:80"); err == nil {
		t.Fatal("Check(internal name) error = nil, want denied")
	}
}
