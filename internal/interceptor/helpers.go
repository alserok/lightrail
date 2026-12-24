package interceptor

import (
	"errors"
	"fmt"
	"strings"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/cache/inmem"
	"github.com/alserok/lightrail/internal/cache/redis"
	"github.com/alserok/lightrail/internal/cache/rocks"
	"github.com/alserok/lightrail/internal/config"
)

// newCacheStore builds the configured response cache backend. Construction
// fails on misconfiguration (unknown backend, missing settings, unusable
// password variable, unopenable database path) so problems surface at startup
// rather than on the first request. Failures after startup are handled
// per-request as cache misses.
func newCacheStore(cfg config.CacheConfig) (*cache.Store, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Backend)) {
	case "", config.CacheBackendInmem:
		return cache.NewStore(inmem.New()), nil

	case config.CacheBackendRedis:
		if cfg.Redis == nil {
			return nil, errors.New("cache.redis is required when cache.backend is redis")
		}

		backend, err := redis.New(*cfg.Redis)
		if err != nil {
			return nil, err
		}

		return cache.NewStore(backend), nil

	// "rocks" is the accepted alias for the Pebble backend, mirroring the
	// normalization applied by config.Parse.
	case config.CacheBackendPebble, "rocks":
		if cfg.Pebble == nil {
			return nil, errors.New("cache.pebble is required when cache.backend is pebble")
		}

		backend, err := rocks.New(*cfg.Pebble)
		if err != nil {
			return nil, err
		}

		return cache.NewStore(backend), nil

	default:
		return nil, fmt.Errorf("unknown cache backend %q (want inmem, redis, or pebble)", cfg.Backend)
	}
}
