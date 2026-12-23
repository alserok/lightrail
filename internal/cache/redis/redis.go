// Package redis provides a Redis-backed response cache backend, suitable for
// sharing cached responses across sidecar instances.
package redis

import (
	"context"
	"crypto/tls"
	e "errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/alserok/lightrail/internal/errors"
	goredis "github.com/redis/go-redis/v9"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/config"
)

// Cache is a Redis Backend.
type Cache struct {
	client *goredis.Client
	prefix string
}

// New creates a Redis backend. The client connects lazily: an unreachable
// server surfaces as an error from Get or Set, which callers are expected to
// treat as a cache miss rather than a request failure.
//
// The password is read from the environment variable named by cfg.PasswordEnv,
// so secret values stay out of the configuration file. Naming a variable that
// is unset or empty is a configuration error, not a silent fallback.
func New(cfg config.RedisCache) (*Cache, error) {
	var password string
	if name := strings.TrimSpace(cfg.PasswordEnv); name != "" {
		password = os.Getenv(name)
		if password == "" {
			return nil, fmt.Errorf("redis cache: environment variable %q is unset or empty", name)
		}
	}

	opts := &goredis.Options{
		Addr:     cfg.Addr,
		Username: cfg.Username,
		Password: password,
		DB:       cfg.DB,
	}
	if cfg.TLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &Cache{client: goredis.NewClient(opts), prefix: cfg.Prefix}, nil
}

// Get returns the value stored under key, or cache.ErrNotFound when Redis
// reports the key as absent.
func (c *Cache) Get(ctx context.Context, key string) ([]byte, error) {
	value, err := c.client.Get(ctx, c.prefix+key).Bytes()
	if err != nil {
		if e.Is(err, goredis.Nil) {
			return nil, errors.ErrNotFound
		}
		return nil, fmt.Errorf("redis get: %w", err)
	}
	return value, nil
}

// Set stores value under key for ttl. A ttl <= 0 means the entry never expires.
func (c *Cache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	// Clamp negative durations to zero: go-redis reserves -1 (KeepTTL) for its
	// own meaning, which is not the "never expires" contract of this interface.
	if ttl < 0 {
		ttl = 0
	}
	if err := c.client.Set(ctx, c.prefix+key, value, ttl).Err(); err != nil {
		return fmt.Errorf("redis set: %w", err)
	}
	return nil
}

// Close releases the connection pool.
func (c *Cache) Close() error {
	return c.client.Close()
}

var _ cache.Backend = (*Cache)(nil)
