package redis

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/cache/cachetest"
	"github.com/alserok/lightrail/internal/config"
)

// newTestCache starts a miniredis server and returns a backend pointed at it.
// ClockTTL makes miniredis advance key TTLs with the wall clock, which the
// conformance suite's sleep-based expiry checks rely on.
func newTestCache(t *testing.T) *Cache {
	t.Helper()

	server := miniredis.RunT(t)
	server.ClockTTL(true)

	backend, err := New(config.RedisCache{Addr: server.Addr()})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	return backend
}

func TestBackend(t *testing.T) {
	cachetest.Run(t, func(t *testing.T) cache.Backend {
		return newTestCache(t)
	})
}

func TestGetMissOnUnreachableServer(t *testing.T) {
	// A closed server: miniredis.RunT then Close gives a live-then-dead addr.
	server := miniredis.RunT(t)
	addr := server.Addr()
	server.Close()

	backend, err := New(config.RedisCache{Addr: addr})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer backend.Close()

	// Failures other than a miss are returned to the caller, which fails open.
	if _, err := backend.Get(context.Background(), "key"); err == nil {
		t.Fatal("Get() error = nil, want an error for an unreachable server")
	}
}

func TestMissingPasswordEnvFailsStartup(t *testing.T) {
	t.Setenv("LIGHTRAIL_TEST_REDIS_PASSWORD", "")

	_, err := New(config.RedisCache{
		Addr:        "127.0.0.1:6379",
		PasswordEnv: "LIGHTRAIL_TEST_REDIS_PASSWORD",
	})
	if err == nil {
		t.Fatal("New() error = nil, want an error for an unset password variable")
	}
}

func TestPasswordReadFromEnv(t *testing.T) {
	t.Setenv("LIGHTRAIL_TEST_REDIS_PASSWORD", "s3cret")

	server := miniredis.RunT(t)
	server.RequireAuth("s3cret")

	backend, err := New(config.RedisCache{
		Addr:        server.Addr(),
		PasswordEnv: "LIGHTRAIL_TEST_REDIS_PASSWORD",
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer backend.Close()

	ctx := context.Background()
	if err := backend.Set(ctx, "key", []byte("val"), time.Minute); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if _, err := backend.Get(ctx, "key"); err != nil {
		t.Fatalf("Get() error = %v", err)
	}
}

func TestKeyPrefixIsolation(t *testing.T) {
	server := miniredis.RunT(t)

	other, err := New(config.RedisCache{Addr: server.Addr(), Prefix: "other:"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer other.Close()

	backend := newTestCache(t)

	if err := backend.Set(context.Background(), "key", []byte("mine"), time.Minute); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if _, err := other.Get(context.Background(), "key"); err == nil {
		t.Fatal("prefixed backend saw an unprefixed key")
	}
}
