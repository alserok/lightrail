// Package secrets defines the interface shared by secret backends.
package secrets

import "context"

// Provider resolves a backend-specific secret reference to its raw value.
type Provider interface {
	Get(ctx context.Context, ref string) ([]byte, error)
}

// Closer is implemented by providers that hold resources requiring shutdown.
type Closer interface {
	Close() error
}
