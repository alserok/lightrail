// Package rocks provides an embedded, on-disk response cache backend built on
// Pebble, a RocksDB-compatible LSM key-value store. It is pure Go, so it needs
// no cgo and cross-compiles with the rest of Lightrail.
package rocks

import (
	"context"
	"encoding/binary"
	e "errors"
	"fmt"
	"time"

	"github.com/alserok/lightrail/internal/errors"
	"github.com/cockroachdb/pebble/v2"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/config"
)

// expiryLen is the size of the big-endian expiry prefix stored ahead of each
// value. A zero timestamp means the entry never expires.
const expiryLen = 8

// Cache is an embedded, on-disk Backend.
type Cache struct {
	db *pebble.DB
}

// New opens, creating it if necessary, the Pebble store at cfg.Path.
func New(cfg config.PebbleCache) (*Cache, error) {
	db, err := pebble.Open(cfg.Path, &pebble.Options{})
	if err != nil {
		return nil, fmt.Errorf("open cache database at %q: %w", cfg.Path, err)
	}
	return &Cache{db: db}, nil
}

// Get returns the value stored under key, or cache.ErrNotFound when the key is
// missing or has expired. An expired key is dropped so it cannot be served
// later.
func (c *Cache) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Pebble only guarantees the returned slice is valid until the closer runs,
	// so it is copied before the closer is released.
	value, closer, err := c.db.Get([]byte(key))
	if err != nil {
		if e.Is(err, pebble.ErrNotFound) {
			return nil, errors.ErrNotFound
		}
		return nil, fmt.Errorf("cache get: %w", err)
	}
	stored := append([]byte(nil), value...)
	_ = closer.Close()

	if len(stored) < expiryLen {
		return nil, errors.ErrNotFound
	}
	if expiresAt := int64(binary.BigEndian.Uint64(stored[:expiryLen])); expiresAt != 0 {
		if time.Now().UnixNano() > expiresAt {
			// Best-effort cleanup; the next Get repeats it if this fails.
			_ = c.db.Delete([]byte(key), pebble.NoSync)
			return nil, errors.ErrNotFound
		}
	}
	return stored[expiryLen:], nil
}

// Set stores value under key for ttl. A ttl <= 0 means the entry never expires.
//
// Writes are not synced: a response cache does not need crash durability, reads
// served from the memtable are visible immediately, and losing recent entries
// across a crash only costs a re-fetch from the upstream.
func (c *Cache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	stored := make([]byte, expiryLen+len(value))
	if ttl > 0 {
		binary.BigEndian.PutUint64(stored, uint64(time.Now().Add(ttl).UnixNano()))
	}
	copy(stored[expiryLen:], value)

	if err := c.db.Set([]byte(key), stored, pebble.NoSync); err != nil {
		return fmt.Errorf("cache set: %w", err)
	}
	return nil
}

// Close flushes and releases the database.
func (c *Cache) Close() error {
	return c.db.Close()
}

var _ cache.Backend = (*Cache)(nil)
