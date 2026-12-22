// Package cachetest provides a conformance suite that every cache.Backend
// implementation must satisfy.
package cachetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/cache"
)

const (
	// ttl must stay well above a millisecond because Redis stores expirations
	// with millisecond granularity.
	ttl = 50 * time.Millisecond
	// wait must comfortably exceed ttl for every backend's clock resolution.
	wait = 250 * time.Millisecond
)

// Run exercises the Backend contract against newBackend.
func Run(t *testing.T, newBackend func(t *testing.T) cache.Backend) {
	t.Helper()

	t.Run("GetMissing", func(t *testing.T) {
		b := newBackend(t)

		_, err := b.Get(context.Background(), "missing")
		if !errors.Is(err, cache.ErrNotFound) {
			t.Fatalf("Get(missing) error = %v, want ErrNotFound", err)
		}
	})

	t.Run("SetAndGet", func(t *testing.T) {
		b := newBackend(t)
		want := []byte(`{"ok":true}`)

		if err := b.Set(context.Background(), "key", want, time.Minute); err != nil {
			t.Fatalf("Set() error = %v", err)
		}
		got, err := b.Get(context.Background(), "key")
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if string(got) != string(want) {
			t.Fatalf("Get() = %q, want %q", got, want)
		}
	})

	t.Run("Overwrite", func(t *testing.T) {
		b := newBackend(t)
		ctx := context.Background()

		if err := b.Set(ctx, "key", []byte("first"), time.Minute); err != nil {
			t.Fatalf("Set(first) error = %v", err)
		}
		if err := b.Set(ctx, "key", []byte("second"), time.Minute); err != nil {
			t.Fatalf("Set(second) error = %v", err)
		}

		got, err := b.Get(ctx, "key")
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if string(got) != "second" {
			t.Fatalf("Get() = %q, want %q", got, "second")
		}
	})

	t.Run("BinarySafe", func(t *testing.T) {
		b := newBackend(t)
		ctx := context.Background()
		// Entries are JSON, which is UTF-8, but the Backend must not assume it.
		want := []byte{0x00, 0xff, 0x7f, 0x80, 0x0a}

		if err := b.Set(ctx, "key", want, time.Minute); err != nil {
			t.Fatalf("Set() error = %v", err)
		}
		got, err := b.Get(ctx, "key")
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if string(got) != string(want) {
			t.Fatalf("Get() = %v, want %v", got, want)
		}
	})

	t.Run("ExpiresAfterTTL", func(t *testing.T) {
		b := newBackend(t)
		ctx := context.Background()

		if err := b.Set(ctx, "key", []byte("val"), ttl); err != nil {
			t.Fatalf("Set() error = %v", err)
		}
		if _, err := b.Get(ctx, "key"); err != nil {
			t.Fatalf("immediate Get() error = %v, want nil", err)
		}

		time.Sleep(wait)

		if _, err := b.Get(ctx, "key"); !errors.Is(err, cache.ErrNotFound) {
			t.Fatalf("Get() after TTL error = %v, want ErrNotFound", err)
		}
	})

	t.Run("ZeroTTLNeverExpires", func(t *testing.T) {
		b := newBackend(t)
		ctx := context.Background()

		if err := b.Set(ctx, "key", []byte("val"), 0); err != nil {
			t.Fatalf("Set() error = %v", err)
		}
		time.Sleep(wait)

		if _, err := b.Get(ctx, "key"); err != nil {
			t.Fatalf("Get() with zero TTL error = %v, want nil", err)
		}
	})

	t.Run("NegativeTTLNeverExpires", func(t *testing.T) {
		b := newBackend(t)
		ctx := context.Background()

		if err := b.Set(ctx, "key", []byte("val"), -time.Second); err != nil {
			t.Fatalf("Set() error = %v", err)
		}
		if _, err := b.Get(ctx, "key"); err != nil {
			t.Fatalf("Get() with negative TTL error = %v, want nil", err)
		}
	})

	t.Run("CanceledContext", func(t *testing.T) {
		b := newBackend(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		// Backends surface cancellation with their own wrapping, so only the
		// presence of an error is asserted.
		if err := b.Set(ctx, "key", []byte("val"), time.Minute); err == nil {
			t.Fatal("Set(canceled) error = nil, want an error")
		}
		if _, err := b.Get(ctx, "key"); err == nil {
			t.Fatal("Get(canceled) error = nil, want an error")
		}
	})
}
