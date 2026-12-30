// Package secrets defines the interface shared by secret backends.
package secrets

import (
	"context"

	"github.com/alserok/lightrail/internal/providers/secrets/lease"
)

// Provider resolves a backend-specific secret reference to its raw value.
type Provider interface {
	Get(ctx context.Context, ref string) ([]byte, error)
}

// Closer is implemented by providers that hold resources requiring shutdown.
type Closer interface {
	Close() error
}

// Secret is a resolved value plus optional lease metadata for dynamic secrets.
type Secret = lease.Secret

// LeaseProvider is optionally implemented by providers that return dynamic
// leased credentials (for example Vault database/cloud credential engines).
// Resolver uses it when available; plain Provider implementations still work.
type LeaseProvider = lease.Provider

// LeaseRenewer is optionally implemented by providers whose leases can be
// renewed in place instead of re-fetching a new credential.
type LeaseRenewer = lease.Renewer
