package matchers

import "testing"

func TestWildcard(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		host    string
		want    bool
	}{
		{"exact match", "api.example.com", "api.example.com", true},
		{"exact case insensitive", "API.Example.com", "api.example.com", true},
		{"exact mismatch", "api.example.com", "other.example.com", false},
		{"wildcard subdomain", "*.example.com", "api.example.com", true},
		{"wildcard spans dots", "*.example.com", "a.b.example.com", true},
		{"wildcard suffix mismatch", "*.example.com", "example.com", false},
		{"wildcard prefix and suffix", "api.*.com", "api.us.com", true},
		{"wildcard middle missing", "api.*.com", "api.us.org", false},
		{"wildcard middle order", "a*b*c", "a-x-b-y-c", true},
		{"wildcard middle order reversed", "a*b*c", "a-c-b", false},
		{"wildcard only star", "*", "anything.example.com", true},
		{"wildcard trailing star", "api.*", "api.example.com", true},
		{"wildcard leading star", "*.com", "api.example.com", true},
		{"wildcard empty middle", "a**b", "ab", true},
		{"partially matching", "*.example", "api.example.com", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Wildcard(tc.pattern, tc.host); got != tc.want {
				t.Fatalf("Wildcard(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
			}
		})
	}
}
