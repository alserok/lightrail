package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/alserok/lightrail/internal/cache/inmem"
	"github.com/alserok/lightrail/internal/cache/pebble"
	"github.com/alserok/lightrail/internal/cache/redis"
	"github.com/alserok/lightrail/internal/config"
)

type Cache interface {
	// Get returns the value stored under key, or ErrNotFound.
	Get(ctx context.Context, key string) ([]byte, error)
	// Set stores value under key for ttl.
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	// Close releases the resources held by the backend.
	Close() error
}

// NewCache builds the configured response cache backend. Construction fails on
// misconfiguration (unknown backend, missing settings, unusable password
// variable, unopenable database path) so problems surface at startup rather
// than on the first request.
func NewCache(cfg config.CacheConfig) (Cache, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Backend)) {
	case "", config.CacheBackendInmem:
		return inmem.New(), nil

	case config.CacheBackendRedis:
		if cfg.Redis == nil {
			return nil, fmt.Errorf("cache.redis is required when cache.backend is redis")
		}
		return redis.New(*cfg.Redis)

	case config.CacheBackendPebble, "rocks":
		if cfg.Pebble == nil {
			return nil, fmt.Errorf("cache.pebble is required when cache.backend is pebble")
		}
		return pebble.New(*cfg.Pebble)

	default:
		return nil, fmt.Errorf("unknown cache backend %q (want inmem, redis, or pebble)", cfg.Backend)
	}
}

// Entry is a cached upstream response.
type Entry struct {
	StatusCode int         `json:"status_code"`
	Header     http.Header `json:"header"`
	Body       []byte      `json:"body"`
}

// Encode serializes an entry for storage in a Cache.
func (e Entry) Encode() ([]byte, error) {
	if e.Header == nil {
		e.Header = http.Header{}
	}

	data, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("encode cache entry: %w", err)
	}

	return data, nil
}

// Decode deserializes a value previously produced by Encode.
func (e *Entry) Decode(data []byte) error {
	if err := json.Unmarshal(data, &e); err != nil {
		return fmt.Errorf("decode cache entry: %w", err)
	}

	if e.Header == nil {
		e.Header = http.Header{}
	}

	return nil
}

// ToHTTP converts the entry into an http.Response for req, ready to be written
// back to a client connection.
func (e Entry) ToHTTP(req *http.Request) *http.Response {
	header := e.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{
		StatusCode:    e.StatusCode,
		Status:        http.StatusText(e.StatusCode),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(e.Body)),
		ContentLength: int64(len(e.Body)),
		Request:       req,
	}
}

// Key builds a deterministic cache key from the request identity. It includes
// method, host, path, query, and a hash of the body.
func Key(method, host, path, query string, body []byte) string {
	h := sha256.Sum256(body)
	return fmt.Sprintf("%s|%s|%s|%s|%x", method, host, path, query, h)
}

// CacheableMethod reports whether an HTTP method may be served from cache.
func CacheableMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead:
		return true
	default:
		return false
	}
}
