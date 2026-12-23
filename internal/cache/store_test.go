package cache

import (
	"context"
	e "errors"
	"net/http"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/errors"
)

type mapBackend struct {
	items map[string][]byte
	ttls  map[string]time.Duration
}

func newMapBackend() *mapBackend {
	return &mapBackend{items: map[string][]byte{}, ttls: map[string]time.Duration{}}
}

func (b *mapBackend) Get(_ context.Context, key string) ([]byte, error) {
	value, ok := b.items[key]
	if !ok {
		return nil, errors.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}

func (b *mapBackend) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	b.items[key] = append([]byte(nil), value...)
	b.ttls[key] = ttl
	return nil
}

func (b *mapBackend) Close() error { return nil }

func TestStoreRoundTrip(t *testing.T) {
	backend := newMapBackend()
	store := NewStore(backend)
	ctx := context.Background()

	want := Entry{
		StatusCode: 200,
		Header:     http.Header{"X-A": []string{"1"}},
		Body:       []byte("payload"),
	}
	if err := store.Set(ctx, "key", want, time.Minute); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if backend.ttls["key"] != time.Minute {
		t.Fatalf("forwarded ttl = %v, want 1m", backend.ttls["key"])
	}

	got, err := store.Get(ctx, "key")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got.StatusCode != want.StatusCode || string(got.Body) != string(want.Body) {
		t.Fatalf("Get() = %+v, want %+v", got, want)
	}
	if got.Header.Get("X-A") != "1" {
		t.Fatalf("Header = %v", got.Header)
	}
}

func TestStoreMissingKey(t *testing.T) {
	store := NewStore(newMapBackend())

	if _, err := store.Get(context.Background(), "missing"); !e.Is(err, errors.ErrNotFound) {
		t.Fatalf("Get(missing) error = %v, want ErrNotFound", err)
	}
}

func TestNilStoreIsSafe(t *testing.T) {
	ctx := context.Background()

	var nilStore *Store
	if _, err := nilStore.Get(ctx, "key"); !e.Is(err, errors.ErrNotFound) {
		t.Fatalf("nil Store Get() error = %v, want ErrNotFound", err)
	}
	if err := nilStore.Set(ctx, "key", Entry{}, time.Minute); err != nil {
		t.Fatalf("nil Store Set() error = %v, want nil", err)
	}
	if err := nilStore.Close(); err != nil {
		t.Fatalf("nil Store Close() error = %v, want nil", err)
	}

	empty := NewStore(nil)
	if _, err := empty.Get(ctx, "key"); !e.Is(err, errors.ErrNotFound) {
		t.Fatalf("nil-backend Get() error = %v, want ErrNotFound", err)
	}
	if err := empty.Set(ctx, "key", Entry{}, time.Minute); err != nil {
		t.Fatalf("nil-backend Set() error = %v, want nil", err)
	}
	if err := empty.Close(); err != nil {
		t.Fatalf("nil-backend Close() error = %v, want nil", err)
	}
}
