package rocks

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/cache/cachetest"
	"github.com/alserok/lightrail/internal/config"
)

func TestBackend(t *testing.T) {
	cachetest.Run(t, func(t *testing.T) cache.Backend {
		t.Helper()
		backend, err := New(config.PebbleCache{Path: filepath.Join(t.TempDir(), "cache")})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		t.Cleanup(func() { _ = backend.Close() })
		return backend
	})
}

func TestGetReturnsACopy(t *testing.T) {
	backend, err := New(config.PebbleCache{Path: filepath.Join(t.TempDir(), "cache")})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer backend.Close()
	ctx := context.Background()

	if err := backend.Set(ctx, "key", []byte("original"), time.Minute); err != nil {
		t.Fatalf("Set() error = %v", err)
	}

	got, err := backend.Get(ctx, "key")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	copy(got, "mutated")

	again, err := backend.Get(ctx, "key")
	if err != nil {
		t.Fatalf("second Get() error = %v", err)
	}
	if string(again) != "original" {
		t.Fatalf("stored value = %q, want %q", again, "original")
	}
}

func TestPersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache")

	backend, err := New(config.PebbleCache{Path: path})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := backend.Set(context.Background(), "key", []byte("durable"), time.Minute); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if err := backend.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	reopened, err := New(config.PebbleCache{Path: path})
	if err != nil {
		t.Fatalf("reopen error = %v", err)
	}
	defer reopened.Close()

	got, err := reopened.Get(context.Background(), "key")
	if err != nil {
		t.Fatalf("Get() after reopen error = %v", err)
	}
	if string(got) != "durable" {
		t.Fatalf("Get() = %q, want %q", got, "durable")
	}
}

func TestExpiredEntryIsDeletedOnRead(t *testing.T) {
	backend, err := New(config.PebbleCache{Path: filepath.Join(t.TempDir(), "cache")})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer backend.Close()
	ctx := context.Background()

	if err := backend.Set(ctx, "key", []byte("v"), 10*time.Nanosecond); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	time.Sleep(time.Millisecond)

	if _, err := backend.Get(ctx, "key"); err == nil {
		t.Fatal("Get() error = nil, want ErrNotFound for an expired key")
	}
}
