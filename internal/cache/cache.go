// Package cache defines the pluggable response-cache backend interface and the
// serializable entry envelope shared by every backend.
package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ErrNotFound is returned when a key is absent or has expired.
var ErrNotFound = errors.New("cache: entry not found")

// Backend stores opaque byte values. Implementations must be safe for
// concurrent use and must honor the TTL passed to Set: a ttl <= 0 means the
// entry never expires.
type Backend interface {
	// Get returns the value stored under key, or ErrNotFound.
	Get(ctx context.Context, key string) ([]byte, error)
	// Set stores value under key for ttl.
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	// Close releases the resources held by the backend.
	Close() error
}

// Entry is a cached upstream response.
type Entry struct {
	StatusCode int         `json:"status_code"`
	Header     http.Header `json:"header"`
	Body       []byte      `json:"body"`
}

// Encode serializes an entry for storage in a Backend.
func Encode(e Entry) ([]byte, error) {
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
func Decode(data []byte) (Entry, error) {
	var e Entry
	if err := json.Unmarshal(data, &e); err != nil {
		return Entry{}, fmt.Errorf("decode cache entry: %w", err)
	}
	if e.Header == nil {
		e.Header = http.Header{}
	}
	return e, nil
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
