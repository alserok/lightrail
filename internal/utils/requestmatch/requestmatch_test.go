package requestmatch

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/alserok/lightrail/internal/config"
)

func TestMatch(t *testing.T) {
	headers := http.Header{"X-Tenant": []string{"alpha-1"}, "Content-Type": []string{"application/json"}}
	query := url.Values{"page": []string{"1"}, "mode": []string{"fast"}}

	match := &config.RequestMatch{
		Methods: []string{"post"},
		Paths:   []string{"/v1/*", "/admin/health"},
		Headers: map[string]string{"x-tenant": "alpha-*", "content-type": "application/*"},
		Query:   map[string]string{"page": "1"},
	}
	if !Match(match, "POST", "/v1/chat", headers, query) {
		t.Fatal("Match() = false, want true")
	}
	if Match(match, "GET", "/v1/chat", headers, query) {
		t.Fatal("Match(GET) = true, want false")
	}
	if Match(match, "POST", "/v2/chat", headers, query) {
		t.Fatal("Match(wrong path) = true, want false")
	}
	wrongHeader := headers.Clone()
	wrongHeader.Set("X-Tenant", "beta")
	if Match(match, "POST", "/v1/chat", wrongHeader, query) {
		t.Fatal("Match(wrong header) = true, want false")
	}
	if Match(match, "POST", "/v1/chat", headers, url.Values{"page": []string{"2"}}) {
		t.Fatal("Match(wrong query) = true, want false")
	}
	if !Match(nil, "GET", "/anything", nil, nil) {
		t.Fatal("Match(nil) = false, want true")
	}
}

func TestMatchHeaderStarRequiresValue(t *testing.T) {
	m := &config.RequestMatch{Headers: map[string]string{"X-Auth": "*"}}
	if !Match(m, "GET", "/", http.Header{"X-Auth": []string{"anything"}}, nil) {
		t.Fatal("Match with header = false, want true")
	}
	if Match(m, "GET", "/", http.Header{}, nil) {
		t.Fatal("Match without header = true, want false")
	}
}
