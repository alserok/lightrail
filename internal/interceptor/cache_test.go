package interceptor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/config"
)

func TestNewCacheStoreSelectsBackend(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.CacheConfig
		wantErr string
	}{
		{name: "empty defaults to inmem", cfg: config.CacheConfig{}},
		{name: "inmem", cfg: config.CacheConfig{Backend: config.CacheBackendInmem}},
		{
			name: "pebble",
			cfg: config.CacheConfig{
				Backend: config.CacheBackendPebble,
				Pebble:  &config.PebbleCache{Path: filepath.Join(t.TempDir(), "cache")},
			},
		},
		{
			name: "rocks alias",
			cfg: config.CacheConfig{
				Backend: "rocks",
				Pebble:  &config.PebbleCache{Path: filepath.Join(t.TempDir(), "cache")},
			},
		},
		{
			name: "redis",
			cfg: config.CacheConfig{
				Backend: config.CacheBackendRedis,
				Redis:   &config.RedisCache{Addr: miniredis.RunT(t).Addr()},
			},
		},
		{name: "unknown", cfg: config.CacheConfig{Backend: "memcached"}, wantErr: "unknown cache backend"},
		{
			name:    "redis block missing",
			cfg:     config.CacheConfig{Backend: config.CacheBackendRedis},
			wantErr: "cache.redis is required",
		},
		{
			name:    "pebble block missing",
			cfg:     config.CacheConfig{Backend: config.CacheBackendPebble},
			wantErr: "cache.pebble is required",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store, err := newCacheStore(tc.cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("newCacheStore() error = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("newCacheStore() error = %v", err)
			}
			if err := store.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
		})
	}
}

// explodingBackend fails every operation, standing in for an unreachable
// Redis or a broken disk.
type explodingBackend struct{}

func (explodingBackend) Get(context.Context, string) ([]byte, error) {
	return nil, errors.New("backend exploded")
}

func (explodingBackend) Set(context.Context, string, []byte, time.Duration) error {
	return errors.New("backend exploded")
}

func (explodingBackend) Close() error { return nil }

// TestCacheFailsOpenOnBackendError asserts that a broken cache backend neither
// serves stale data nor blocks the request: rules, masking, and schema
// validation still run and the upstream is reached.
func TestCacheFailsOpenOnBackendError(t *testing.T) {
	upstream, received := startUpstream(t)
	i := testInterceptor(t, []config.Rule{cacheRule("api.example.com")})
	i.cacheStore = cache.NewStore(explodingBackend{})

	req := "GET /v1?x=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"
	resp, body := sendHTTP(t, i, upstream, req)
	if resp.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("response = %d %q, want 200 %q", resp.StatusCode, body, "ok")
	}

	select {
	case got := <-received:
		if got != "GET /v1 " {
			t.Fatalf("upstream received %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("upstream did not receive the request")
	}
}

// TestCacheServesRepeatedRequestFromStore asserts the read path: the second
// identical request must be answered without touching the upstream, which
// accepts exactly one connection.
func TestCacheServesRepeatedRequestFromStore(t *testing.T) {
	upstream, received := startUpstream(t)
	i := testInterceptor(t, []config.Rule{cacheRule("api.example.com")})

	req := "GET /v1?x=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"
	for attempt := 1; attempt <= 2; attempt++ {
		resp, body := sendHTTP(t, i, upstream, req)
		if resp.StatusCode != http.StatusOK || body != "ok" {
			t.Fatalf("attempt %d: response = %d %q", attempt, resp.StatusCode, body)
		}
	}

	select {
	case <-received:
	case <-time.After(time.Second):
		t.Fatal("upstream did not receive the first request")
	}
	select {
	case got := <-received:
		t.Fatalf("upstream received a second request %q; the response was not cached", got)
	case <-time.After(150 * time.Millisecond):
	}
}

// TestCacheSkipsNonCacheableMethod asserts that a POST bypasses the cache
// entirely and always reaches the upstream.
func TestCacheSkipsNonCacheableMethod(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	received := make(chan string, 4)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				req, readErr := http.ReadRequest(bufio.NewReader(conn))
				if readErr != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				received <- req.Method + " " + req.URL.Path
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}()
		}
	}()

	i := testInterceptor(t, []config.Rule{cacheRule("api.example.com")})

	for attempt := 1; attempt <= 2; attempt++ {
		body := "{}"
		req := fmt.Sprintf("POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		resp, got := sendHTTP(t, i, listener.Addr().String(), req)
		if resp.StatusCode != http.StatusOK || got != "ok" {
			t.Fatalf("attempt %d: response = %d %q", attempt, resp.StatusCode, got)
		}
	}

	for attempt := 1; attempt <= 2; attempt++ {
		select {
		case <-received:
		case <-time.After(time.Second):
			t.Fatalf("upstream did not receive POST attempt %d", attempt)
		}
	}
}

// cacheRule builds a rule that opts in to response caching.
func cacheRule(host string) config.Rule {
	return config.Rule{
		Endpoint: config.Endpoint{Value: host},
		Rule: &config.TrafficRule{
			MaxRequestBytes: 1024,
			UpstreamTimeout: config.Duration(5 * time.Second),
			CacheTTL:        config.Duration(time.Minute),
		},
	}
}
