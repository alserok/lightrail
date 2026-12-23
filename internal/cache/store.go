package cache

import (
	"context"
	"time"

	"github.com/alserok/lightrail/internal/errors"
)

// Store reads and writes typed entries through a Backend, owning the
// serialization so backends only ever handle opaque bytes. Every method is
// nil-safe: a Store built on a nil backend reports ErrNotFound for reads and
// silently accepts writes.
type Store struct {
	backend Backend
}

// NewStore wraps backend in a Store.
func NewStore(backend Backend) *Store {
	return &Store{backend: backend}
}

// Get returns the entry stored under key, or ErrNotFound when it is absent or
// expired. Backend failures are returned unchanged so callers can decide
// whether to fail open.
func (s *Store) Get(ctx context.Context, key string) (Entry, error) {
	if s == nil || s.backend == nil {
		return Entry{}, errors.ErrNotFound
	}
	if ctx == nil {
		ctx = context.Background()
	}

	data, err := s.backend.Get(ctx, key)
	if err != nil {
		return Entry{}, err
	}
	return Decode(data)
}

// Set stores entry under key for ttl. A ttl <= 0 means the entry never expires.
func (s *Store) Set(ctx context.Context, key string, entry Entry, ttl time.Duration) error {
	if s == nil || s.backend == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	data, err := Encode(entry)
	if err != nil {
		return err
	}
	return s.backend.Set(ctx, key, data, ttl)
}

// Close releases the underlying backend.
func (s *Store) Close() error {
	if s == nil || s.backend == nil {
		return nil
	}
	return s.backend.Close()
}
