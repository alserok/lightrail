package interceptor

import (
	"net/http"
	"testing"
	"time"
)

func TestCacheSetAndGet(t *testing.T) {
	cache := newResponseCache()

	resp := cachedResponse{
		statusCode: 200,
		header:     http.Header{"Content-Type": []string{"application/json"}},
		body:       []byte(`{"ok":true}`),
	}
	cache.Set("key1", resp, time.Minute)

	cached, ok := cache.Get("key1")
	if !ok {
		t.Fatal("cache.Get() ok = false, want true")
	}
	if cached.statusCode != 200 {
		t.Fatalf("statusCode = %d, want 200", cached.statusCode)
	}
	if string(cached.body) != `{"ok":true}` {
		t.Fatalf("body = %q", cached.body)
	}
}

func TestCacheGetMissing(t *testing.T) {
	cache := newResponseCache()

	_, ok := cache.Get("missing")
	if ok {
		t.Fatal("cache.Get() ok = true, want false for missing key")
	}
}

func TestCacheExpiresAfterTTL(t *testing.T) {
	cache := newResponseCache()

	cache.Set("key1", cachedResponse{statusCode: 200, body: []byte("val")}, 10*time.Nanosecond)
	if _, ok := cache.Get("key1"); !ok {
		t.Fatal("immediate cache.Get() ok = false, want true")
	}

	time.Sleep(50 * time.Nanosecond)
	if _, ok := cache.Get("key1"); ok {
		t.Fatal("cache.Get() ok = true, want false after TTL expiry")
	}
}

func TestCacheNeverExpiresWithZeroTTL(t *testing.T) {
	cache := newResponseCache()

	cache.Set("key1", cachedResponse{statusCode: 200, body: []byte("val")}, 0)

	time.Sleep(50 * time.Nanosecond)
	_, ok := cache.Get("key1")
	if !ok {
		t.Fatal("cache.Get() ok = false, want true for zero TTL")
	}
}

func TestCacheKeyDeterministic(t *testing.T) {
	k1 := cacheKey("GET", "example.com", "/path", "a=1", []byte("body"))
	k2 := cacheKey("GET", "example.com", "/path", "a=1", []byte("body"))
	if k1 != k2 {
		t.Fatalf("cacheKey() not deterministic: %q != %q", k1, k2)
	}

	k3 := cacheKey("GET", "example.com", "/path", "a=1", []byte("different-body"))
	if k1 == k3 {
		t.Fatal("cacheKey() should differ for different bodies")
	}

	k4 := cacheKey("POST", "example.com", "/path", "a=1", []byte("body"))
	if k1 == k4 {
		t.Fatal("cacheKey() should differ for different methods")
	}
}

func TestCacheableMethod(t *testing.T) {
	if !cacheableMethod("GET") {
		t.Fatal("GET should be cacheable")
	}
	if !cacheableMethod("HEAD") {
		t.Fatal("HEAD should be cacheable")
	}
	if cacheableMethod("POST") {
		t.Fatal("POST should not be cacheable")
	}
	if cacheableMethod("PUT") {
		t.Fatal("PUT should not be cacheable")
	}
	if cacheableMethod("DELETE") {
		t.Fatal("DELETE should not be cacheable")
	}
}
