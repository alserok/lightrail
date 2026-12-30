package secrets

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"

	"github.com/alserok/lightrail/internal/config"
	lrerrors "github.com/alserok/lightrail/internal/errors"
)

type testBackend struct {
	value []byte
	err   error
	calls int
}

func (b *testBackend) Get(context.Context, string) ([]byte, error) {
	b.calls++
	return append([]byte(nil), b.value...), b.err
}

func TestResolverInjectsHeaderQueryAndJSONPath(t *testing.T) {
	backend := &testBackend{value: []byte("secret-value")}
	resolver, err := NewResolver([]config.SecretBinding{
		{Name: "header-token", Endpoint: config.Endpoint{Value: "example.com"}, Ref: "aws-sm://header", Inject: config.SecretInject{Header: "Authorization", Prefix: "Bearer "}},
		{Name: "query-token", Endpoint: config.Endpoint{Value: "example.com"}, Ref: "aws-sm://query", Inject: config.SecretInject{Query: "token"}},
		{Name: "body-token", Endpoint: config.Endpoint{Value: "example.com"}, Ref: "aws-sm://body", Inject: config.SecretInject{Body: "credentials.token"}},
	}, map[string]Provider{"aws-sm": backend})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}

	target, _ := url.Parse("https://example.com/path?existing=value")
	headers, body, err := resolver.Inject(context.Background(), "example.com", target, nil, []byte(`{"message":"hello"}`))
	if err != nil {
		t.Fatalf("Inject() error = %v", err)
	}
	if got := headers["Authorization"]; len(got) != 1 || got[0] != "Bearer secret-value" {
		t.Fatalf("Authorization = %#v", got)
	}
	if got := target.Query().Get("token"); got != "secret-value" {
		t.Fatalf("query token = %q", got)
	}
	if string(body) != `{"credentials":{"token":"secret-value"},"message":"hello"}` {
		t.Fatalf("body = %s", body)
	}
	if backend.calls != 3 {
		t.Fatalf("backend calls = %d, want 3", backend.calls)
	}
}

func TestResolverTTLCache(t *testing.T) {
	backend := &testBackend{value: []byte("cached")}
	resolver, err := NewResolver([]config.SecretBinding{
		{Name: "token", Endpoint: config.Endpoint{Value: "example.com"}, Ref: "aws-sm://token", TTL: config.Duration(60_000_000_000), Inject: config.SecretInject{Header: "X-Token"}},
	}, map[string]Provider{"aws-sm": backend})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	for range 2 {
		if _, _, err := resolver.Inject(context.Background(), "example.com", nil, nil, nil); err != nil {
			t.Fatalf("Inject() error = %v", err)
		}
	}
	if backend.calls != 1 {
		t.Fatalf("backend calls = %d, want 1", backend.calls)
	}
}

func TestResolverRequiresProvider(t *testing.T) {
	_, err := NewResolver([]config.SecretBinding{
		{Name: "token", Endpoint: config.Endpoint{Value: "example.com"}, Ref: "aws-sm://secret", Inject: config.SecretInject{Header: "Authorization"}},
	}, nil)
	if !errors.Is(err, lrerrors.ErrProviderMissing) {
		t.Fatalf("NewResolver() error = %v, want ErrProviderMissing", err)
	}
}

func TestResolverEnvReference(t *testing.T) {
	t.Setenv("LIGHTRAIL_TEST_TOKEN", "env-secret")
	resolver, err := NewResolver([]config.SecretBinding{
		{Name: "token", Endpoint: config.Endpoint{Value: "example.com"}, Ref: "env://LIGHTRAIL_TEST_TOKEN", Inject: config.SecretInject{Header: "X-Token"}},
	}, map[string]Provider{"env": envProvider{}})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	headers, _, err := resolver.Inject(context.Background(), "example.com", nil, nil, nil)
	if err != nil {
		t.Fatalf("Inject() error = %v", err)
	}
	if got := headers["X-Token"]; len(got) != 1 || got[0] != "env-secret" {
		t.Fatalf("X-Token = %#v", got)
	}
}

func TestResolverEnvReferenceMissing(t *testing.T) {
	const key = "LIGHTRAIL_TEST_MISSING_SECRET"
	if _, ok := os.LookupEnv(key); ok {
		t.Skip("test environment unexpectedly defines secret variable")
	}
	resolver, err := NewResolver([]config.SecretBinding{
		{Name: "token", Endpoint: config.Endpoint{Value: "example.com"}, Ref: "env://" + key, Inject: config.SecretInject{Header: "X-Token"}},
	}, map[string]Provider{"env": envProvider{}})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	if _, _, err := resolver.Inject(context.Background(), "example.com", nil, nil, nil); err == nil {
		t.Fatal("Inject() error = nil, want missing environment variable error")
	}
}

func TestResolverDoesNotFetchOrInjectForOtherHost(t *testing.T) {
	backend := &testBackend{value: []byte("secret-value")}
	resolver, err := NewResolver([]config.SecretBinding{
		{Name: "token", Endpoint: config.Endpoint{Value: "api.example.com"}, Ref: "aws-sm://token", Inject: config.SecretInject{Header: "Authorization"}},
	}, map[string]Provider{"aws-sm": backend})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}

	headers, _, err := resolver.Inject(context.Background(), "other.example.com", nil, nil, nil)
	if err != nil {
		t.Fatalf("Inject() error = %v", err)
	}
	if len(headers) != 0 {
		t.Fatalf("headers = %#v, want none", headers)
	}
	if backend.calls != 0 {
		t.Fatalf("backend calls = %d, want 0", backend.calls)
	}
}

func TestResolverPropagatesProviderErrorWithoutSecretValue(t *testing.T) {
	backend := &testBackend{err: errors.New("backend unavailable")}
	resolver, err := NewResolver([]config.SecretBinding{
		{Name: "token", Endpoint: config.Endpoint{Value: "example.com"}, Ref: "aws-sm://token", Inject: config.SecretInject{Header: "Authorization"}},
	}, map[string]Provider{"aws-sm": backend})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	if _, _, err := resolver.Inject(context.Background(), "example.com", nil, nil, nil); err == nil {
		t.Fatal("Inject() error = nil")
	}
}

func TestInjectJSONPathRejectsInvalidBodiesAndPaths(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
		path string
	}{
		{"malformed", []byte(`{`), "token"},
		{"array root", []byte(`[]`), "token"},
		{"invalid path", []byte(`{}`), "items[0].token"},
		{"non-object intermediate", []byte(`{"a":1}`), "a.token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := injectJSONPath(tc.body, tc.path, "value"); err == nil {
				t.Fatal("injectJSONPath() error = nil")
			}
		})
	}
}
