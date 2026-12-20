// Package interceptor implements the transparent TCP egress data path.
package interceptor

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// cachedResponse stores an upstream response that can be served from cache.
type cachedResponse struct {
	statusCode int
	header     http.Header
	body       []byte
}

// responseCache is a thread-safe in-memory cache of upstream responses.
// Entries expire after their configured TTL.
type responseCache struct {
	mu    sync.RWMutex
	items map[string]cacheEntry
}

type cacheEntry struct {
	response  cachedResponse
	expiresAt time.Time
}

// newResponseCache creates an empty response cache.
func newResponseCache() *responseCache {
	return &responseCache{
		items: make(map[string]cacheEntry),
	}
}

// Get returns the cached response for key, or ok=false if not present or expired.
func (c *responseCache) Get(key string) (cachedResponse, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.items[key]
	if !ok {
		return cachedResponse{}, false
	}
	if time.Now().After(entry.expiresAt) {
		return cachedResponse{}, false
	}
	return entry.response, true
}

// Set stores a response in the cache with the given TTL. Zero TTL means never expire.
func (c *responseCache) Set(key string, resp cachedResponse, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry := cacheEntry{
		response:  resp,
		expiresAt: time.Time{},
	}
	if ttl > 0 {
		entry.expiresAt = time.Now().Add(ttl)
	}
	c.items[key] = entry
}

// cacheKey builds a deterministic cache key from the request identity.
// It includes method, host, path, query, and a hash of the body.
func cacheKey(method, host, path, query string, body []byte) string {
	h := sha256.Sum256(body)
	return fmt.Sprintf("%s|%s|%s|%s|%x", method, host, path, query, h)
}

// cacheableMethod reports whether the HTTP method is safe to cache.
func cacheableMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "GET", "HEAD":
		return true
	default:
		return false
	}
}

// cachedResponseToHTTP converts a cached response into an http.Response.
func cachedResponseToHTTP(cached cachedResponse, req *http.Request) *http.Response {
	resp := &http.Response{
		StatusCode:    cached.statusCode,
		Status:        http.StatusText(cached.statusCode),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        cached.header.Clone(),
		Body:          io.NopCloser(strings.NewReader(string(cached.body))),
		ContentLength: int64(len(cached.body)),
		Request:       req,
	}
	return resp
}
