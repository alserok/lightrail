// Package requestmatch evaluates optional request match constraints shared by
// routing rules and secret bindings.
package requestmatch

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/utils/matchers"
)

// Match reports whether a request satisfies every configured constraint.
func Match(m *config.RequestMatch, method, path string, headers http.Header, query url.Values) bool {
	if m == nil {
		return true
	}
	if len(m.Methods) > 0 {
		matched := false
		for _, want := range m.Methods {
			if strings.EqualFold(strings.TrimSpace(want), method) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(m.Paths) > 0 {
		matched := false
		for _, pattern := range m.Paths {
			if matchers.Wildcard(strings.TrimSpace(pattern), path) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for name, pattern := range m.Headers {
		values := headerValues(headers, name)
		if !valueMatches(values, pattern) {
			return false
		}
	}
	for name, pattern := range m.Query {
		values, ok := query[name]
		if !ok {
			// Query keys are case-sensitive, but try a case-insensitive fallback
			// for hand-written configs.
			for key, candidate := range query {
				if strings.EqualFold(key, name) {
					values, ok = candidate, true
					break
				}
			}
		}
		if !ok || !valueMatches(values, pattern) {
			return false
		}
	}
	return true
}

func headerValues(headers http.Header, name string) []string {
	if headers == nil {
		return nil
	}
	for key, values := range headers {
		if strings.EqualFold(key, name) {
			return values
		}
	}
	return nil
}

func valueMatches(values []string, pattern string) bool {
	if pattern == "*" {
		return len(values) > 0
	}
	for _, value := range values {
		if value == pattern || (strings.Contains(pattern, "*") && matchers.Wildcard(pattern, value)) {
			return true
		}
	}
	return false
}
