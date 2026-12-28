package secrets

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/config"
)

type leaseBackend struct {
	mu         sync.Mutex
	value      []byte
	calls      int
	renewCalls int
	leaseID    string
	leaseDur   time.Duration
	failRenew  bool
	failGet    bool
	getStarted chan struct{}
	releaseGet chan struct{}
}

func (b *leaseBackend) Get(ctx context.Context, ref string) ([]byte, error) {
	sec, err := b.GetWithLease(ctx, ref)
	return sec.Value, err
}

func (b *leaseBackend) GetWithLease(context.Context, string) (Secret, error) {
	b.mu.Lock()
	b.calls++
	started, release := b.getStarted, b.releaseGet
	b.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if release != nil {
		<-release
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failGet {
		return Secret{}, errors.New("provider unavailable")
	}
	return Secret{
		Value:         append([]byte(nil), b.value...),
		LeaseID:       b.leaseID,
		LeaseDuration: b.leaseDur,
		Renewable:     true,
	}, nil
}

func (b *leaseBackend) RenewLease(context.Context, string, time.Duration) (time.Duration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.renewCalls++
	if b.failRenew {
		return 0, errors.New("renew failed")
	}
	return b.leaseDur, nil
}

func (b *leaseBackend) setFailure(fail bool) {
	b.mu.Lock()
	b.failGet = fail
	b.mu.Unlock()
}

func (b *leaseBackend) renewCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.renewCalls
}

func (b *leaseBackend) callCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

func TestResolverScopedBindingMatch(t *testing.T) {
	backend := &leaseBackend{value: []byte("tenant-secret")}
	resolver, err := NewResolver([]config.SecretBinding{{
		Name:     "scoped",
		Endpoint: config.Endpoint{Value: "api.example.com"},
		Match: &config.RequestMatch{
			Methods: []string{"POST"},
			Paths:   []string{"/v1/*"},
			Headers: map[string]string{"X-Tenant": "acme"},
			Query:   map[string]string{"mode": "write"},
		},
		Ref:    "aws-sm://scoped",
		Inject: config.SecretInject{Header: "Authorization", Prefix: "Bearer "},
	}}, map[string]Provider{"aws-sm": backend})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}

	target, _ := url.Parse("https://api.example.com/v1/items?mode=write")
	headers := map[string][]string{"X-Tenant": {"acme"}}
	got, _, names, err := resolver.InjectRequest(context.Background(), "api.example.com", http.MethodPost, "/v1/items", target, headers, nil)
	if err != nil {
		t.Fatalf("InjectRequest() error = %v", err)
	}
	if len(names) != 1 || names[0] != "scoped" {
		t.Fatalf("injected names = %v, want [scoped]", names)
	}
	if got["Authorization"][0] != "Bearer tenant-secret" {
		t.Fatalf("Authorization = %v", got["Authorization"])
	}

	for _, tc := range []struct {
		method, path, tenant, query string
	}{
		{http.MethodGet, "/v1/items", "acme", "mode=write"},
		{http.MethodPost, "/v2/items", "acme", "mode=write"},
		{http.MethodPost, "/v1/items", "other", "mode=write"},
		{http.MethodPost, "/v1/items", "acme", "mode=read"},
	} {
		target, _ := url.Parse("https://api.example.com" + tc.path + "?" + tc.query)
		headers := map[string][]string{"X-Tenant": {tc.tenant}}
		_, _, names, err := resolver.InjectRequest(context.Background(), "api.example.com", tc.method, tc.path, target, headers, nil)
		if err != nil {
			t.Fatalf("InjectRequest(%+v) error = %v", tc, err)
		}
		if len(names) != 0 {
			t.Fatalf("InjectRequest(%+v) injected %v, want none", tc, names)
		}
	}
	if backend.callCount() != 1 {
		t.Fatalf("backend calls = %d, want 1 (non-matching requests must not fetch)", backend.callCount())
	}
}

func TestResolverStaleTTLAndSingleFlight(t *testing.T) {
	backend := &leaseBackend{value: []byte("v1")}
	resolver, err := NewResolver([]config.SecretBinding{{
		Name:          "token",
		Endpoint:      config.Endpoint{Value: "example.com"},
		Ref:           "aws-sm://token",
		Inject:        config.SecretInject{Header: "X-Token"},
		TTL:           config.Duration(2 * time.Second),
		RefreshBefore: config.Duration(1500 * time.Millisecond),
		StaleTTL:      config.Duration(5 * time.Second),
	}}, map[string]Provider{"aws-sm": backend})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	defer resolver.Close()

	headers, _, err := resolver.Inject(context.Background(), "example.com", nil, nil, nil)
	if err != nil || string(headers["X-Token"][0]) != "v1" {
		t.Fatalf("first Inject() = %v, %v", headers, err)
	}
	// After the refresh point but within stale_ttl, a failing refresh serves stale.
	time.Sleep(600 * time.Millisecond)
	backend.setFailure(true)
	headers, _, err = resolver.Inject(context.Background(), "example.com", nil, nil, nil)
	if err != nil {
		t.Fatalf("stale Inject() error = %v", err)
	}
	if got := headers["X-Token"][0]; got != "v1" {
		t.Fatalf("stale value = %q, want v1", got)
	}
	if backend.callCount() < 2 {
		t.Fatalf("backend calls = %d, want refresh attempt", backend.callCount())
	}

	// Concurrent refreshes of the same key collapse into one provider call.
	backend2 := &leaseBackend{
		value:      []byte("shared"),
		getStarted: make(chan struct{}, 1),
		releaseGet: make(chan struct{}),
	}
	resolver2, err := NewResolver([]config.SecretBinding{{
		Name:     "shared",
		Endpoint: config.Endpoint{Value: "example.com"},
		Ref:      "aws-sm://shared",
		Inject:   config.SecretInject{Header: "X-Token"},
		TTL:      config.Duration(time.Minute),
	}}, map[string]Provider{"aws-sm": backend2})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	var wg sync.WaitGroup
	results := make([]string, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h, _, err := resolver2.Inject(context.Background(), "example.com", nil, nil, nil)
			if err == nil {
				results[i] = h["X-Token"][0]
			}
		}(i)
	}
	select {
	case <-backend2.getStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("provider fetch did not start")
	}
	time.Sleep(20 * time.Millisecond)
	close(backend2.releaseGet)
	wg.Wait()
	for i, got := range results {
		if got != "shared" {
			t.Fatalf("result[%d] = %q, want shared", i, got)
		}
	}
	if calls := backend2.callCount(); calls != 1 {
		t.Fatalf("backend2 calls = %d, want 1 (single-flight)", calls)
	}
}

func TestResolverRenewsDynamicLease(t *testing.T) {
	backend := &leaseBackend{
		value:    []byte("dynamic"),
		leaseID:  "lease-1",
		leaseDur: 60 * time.Millisecond,
	}
	resolver, err := NewResolver([]config.SecretBinding{{
		Name:     "dynamic",
		Endpoint: config.Endpoint{Value: "example.com"},
		Ref:      "aws-sm://dynamic",
		Inject:   config.SecretInject{Header: "X-Token"},
		TTL:      config.Duration(time.Hour),
	}}, map[string]Provider{"aws-sm": backend})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	defer resolver.Close()

	headers, _, err := resolver.Inject(context.Background(), "example.com", nil, nil, nil)
	if err != nil || headers["X-Token"][0] != "dynamic" {
		t.Fatalf("Inject() = %v, %v", headers, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for backend.renewCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if backend.renewCount() == 0 {
		t.Fatal("lease was not renewed in the background")
	}
	if calls := backend.callCount(); calls != 1 {
		t.Fatalf("backend GetWithLease calls = %d, want 1 (renewed in place)", calls)
	}
	if err := resolver.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := resolver.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}
