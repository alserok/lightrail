// Package inmem provides a process-local, in-memory response cache backend.
package inmem

import (
	"context"
	"sync"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/errors"
)

// pruneInterval bounds how often Set scans for expired entries, so the map
// cannot grow without bound when keys are written but never read again.
const pruneInterval = time.Minute

// Cache is a thread-safe, in-memory Backend.
type Cache struct {
	mu        sync.RWMutex
	items     map[string]entry
	lastPrune time.Time
}

type entry struct {
	value     []byte
	expiresAt time.Time // zero means the entry never expires
}

// New creates an empty in-memory cache.
func New() *Cache {
	return &Cache{items: make(map[string]entry)}
}

// Get returns the value stored under key, or cache.ErrNotFound when the key is
// missing or has expired. An expired key is dropped so it cannot be served
// later.
func (c *Cache) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.mu.RLock()
	e, ok := c.items[key]
	c.mu.RUnlock()

	if !ok {
		return nil, errors.ErrNotFound
	}

	now := time.Now()
	if !e.expiresAt.IsZero() && now.After(e.expiresAt) {
		c.mu.Lock()
		// Re-check under the write lock: the key may have been rewritten with
		// a fresh expiry since it was read.
		if current, still := c.items[key]; still &&
			!current.expiresAt.IsZero() && now.After(current.expiresAt) {
			delete(c.items, key)
		}
		c.mu.Unlock()
		return nil, errors.ErrNotFound
	}

	// Copy so the caller cannot mutate the stored value.
	return append([]byte(nil), e.value...), nil
}

// Set stores value under key for ttl. A ttl <= 0 means the entry never expires.
func (c *Cache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	e := entry{value: append([]byte(nil), value...)}
	if ttl > 0 {
		e.expiresAt = time.Now().Add(ttl)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	if now.Sub(c.lastPrune) >= pruneInterval {
		c.lastPrune = now
		for k, existing := range c.items {
			if !existing.expiresAt.IsZero() && now.After(existing.expiresAt) {
				delete(c.items, k)
			}
		}
	}
	c.items[key] = e
	return nil
}

// Close implements cache.Backend. The in-memory cache owns no external
// resources, so this is a no-op.
func (c *Cache) Close() error { return nil }

var _ cache.Backend = (*Cache)(nil)
