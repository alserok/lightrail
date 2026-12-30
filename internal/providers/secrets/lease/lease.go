// Package lease defines optional dynamic-secret lease contracts shared by
// providers and the resolver without import cycles.
package lease

import (
	"context"
	"time"
)

// Secret is a resolved value plus optional lease metadata.
type Secret struct {
	Value         []byte
	LeaseID       string
	LeaseDuration time.Duration
	Renewable     bool
}

// Provider is optionally implemented by providers returning leased secrets.
type Provider interface {
	GetWithLease(ctx context.Context, ref string) (Secret, error)
}

// Renewer is optionally implemented by providers whose leases can be renewed.
type Renewer interface {
	RenewLease(ctx context.Context, leaseID string, increment time.Duration) (time.Duration, error)
}
