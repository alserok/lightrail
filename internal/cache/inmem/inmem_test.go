package inmem

import (
	"context"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/cache/cachetest"
)

func TestBackend(t *testing.T) {
	cachetest.Run(t, func(t *testing.T) cache.Backend {
		return New()
	})
}

func TestGetReturnsACopy(t *testing.T) {
	c := New()
	ctx := context.Background()

	if err := c.Set(ctx, "key", []byte("original"), time.Minute); err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	got, err := c.Get(ctx, "key")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	copy(got, "mutated")

	again, err := c.Get(ctx, "key")
	if err != nil {
		t.Fatalf("second Get() error = %v", err)
	}
	if string(again) != "original" {
		t.Fatalf("stored value = %q, want %q", again, "original")
	}
}

func TestSetPrunesExpiredEntries(t *testing.T) {
	c := &Cache{
		items: map[string]entry{
			"stale": {value: []byte("v"), expiresAt: time.Now().Add(-time.Minute)},
			"fresh": {value: []byte("v"), expiresAt: time.Now().Add(time.Hour)},
		},
		// An old baseline makes the next Set run a full prune.
		lastPrune: time.Now().Add(-2 * pruneInterval),
	}

	if err := c.Set(context.Background(), "new", []byte("v"), time.Minute); err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if _, ok := c.items["stale"]; ok {
		t.Fatal("expired entry was not pruned")
	}
	if _, ok := c.items["fresh"]; !ok {
		t.Fatal("unexpired entry was pruned")
	}
	if _, ok := c.items["new"]; !ok {
		t.Fatal("new entry missing")
	}
}

func TestGetDropsExpiredEntry(t *testing.T) {
	c := New()
	ctx := context.Background()

	if err := c.Set(ctx, "key", []byte("v"), time.Nanosecond); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	time.Sleep(time.Millisecond)

	if _, err := c.Get(ctx, "key"); err != cache.ErrNotFound {
		t.Fatalf("Get() error = %v, want ErrNotFound", err)
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if _, ok := c.items["key"]; ok {
		t.Fatal("expired entry is still present after Get")
	}
}
