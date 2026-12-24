package validator

import (
	"context"
	e "errors"
	"strings"
	"testing"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/utils/matchers"
)

func endpointRule(kind, value string) config.Rule {
	var typ *string
	if kind != "" {
		typ = &kind
	}
	return config.Rule{
		Endpoint: config.Endpoint{Type: typ, Value: value},
		Rule:     &config.TrafficRule{MaxRequestBytes: 1024},
	}
}

func withSchema(rule config.Rule, schema map[string]any) config.Rule {
	if rule.Rule == nil {
		rule.Rule = &config.TrafficRule{}
	}
	rule.Rule.Schema = schema
	return rule
}

func mustValidator(t *testing.T, rules ...config.Rule) *validator {
	t.Helper()
	v, err := NewValidator(context.Background(), rules)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}
	return v
}

func TestMatchExactIsCaseInsensitive(t *testing.T) {
	v := mustValidator(t, endpointRule("exact", "api.example.com"))

	match, err := v.Match(context.Background(), Request{Host: "API.Example.COM.", Port: "443"})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if match.Index != 0 || match.HasSchema {
		t.Fatalf("Match() = %#v", match)
	}
}

func TestMatchNilTypeMeansExact(t *testing.T) {
	v := mustValidator(t, endpointRule("", "api.example.com"))

	if _, err := v.Match(context.Background(), Request{Host: "api.example.com"}); err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if _, err := v.Match(context.Background(), Request{Host: "other.example.com"}); !e.Is(err, errors.ErrNoMatchingRule) {
		t.Fatalf("Match() error = %v, want ErrNoMatchingRule", err)
	}
}

func TestMatchWildcard(t *testing.T) {
	v := mustValidator(t, endpointRule("wildcard", "*.example.com"))

	for _, host := range []string{"api.example.com", "foo.bar.example.com", "API.EXAMPLE.COM"} {
		if _, err := v.Match(context.Background(), Request{Host: host}); err != nil {
			t.Errorf("Match(%q) error = %v", host, err)
		}
	}
	for _, host := range []string{"example.com", "example.com.evil", "notexample.com"} {
		if _, err := v.Match(context.Background(), Request{Host: host}); !e.Is(err, errors.ErrNoMatchingRule) {
			t.Errorf("Match(%q) error = %v, want ErrNoMatchingRule", host, err)
		}
	}
}

func TestMatchRegexp(t *testing.T) {
	v := mustValidator(t, endpointRule("regexp", `^api\.example\.com$`))

	if _, err := v.Match(context.Background(), Request{Host: "API.example.com"}); err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if _, err := v.Match(context.Background(), Request{Host: "api.example.com.evil"}); !e.Is(err, errors.ErrNoMatchingRule) {
		t.Fatalf("Match() error = %v, want ErrNoMatchingRule", err)
	}
}

func TestMatchFirstRuleWins(t *testing.T) {
	rules := []config.Rule{
		endpointRule("exact", "api.example.com"),
		withSchema(endpointRule("wildcard", "*.example.com"), map[string]any{"type": "object"}),
	}
	v := mustValidator(t, rules...)

	match, err := v.Match(context.Background(), Request{Host: "api.example.com"})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if match.Index != 0 || match.HasSchema {
		t.Fatalf("Match() = %#v, want first rule without schema", match)
	}
}

func TestMatchPortInEndpoint(t *testing.T) {
	v := mustValidator(t, endpointRule("exact", "example.com:8443"))

	if _, err := v.Match(context.Background(), Request{Host: "example.com", Port: "8443"}); err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if _, err := v.Match(context.Background(), Request{Host: "example.com", Port: "443"}); !e.Is(err, errors.ErrNoMatchingRule) {
		t.Fatalf("Match() error = %v, want ErrNoMatchingRule", err)
	}
}

func TestMatchHostWithPort(t *testing.T) {
	v := mustValidator(t, endpointRule("exact", "example.com"))

	if _, err := v.Match(context.Background(), Request{Host: "example.com:443"}); err != nil {
		t.Fatalf("Match() error = %v", err)
	}
}

func TestMatchNoRules(t *testing.T) {
	v := mustValidator(t)
	_, err := v.Match(context.Background(), Request{Host: "example.com"})
	if !e.Is(err, errors.ErrNoMatchingRule) {
		t.Fatalf("Match() error = %v, want ErrNoMatchingRule", err)
	}
}

func TestMatchCancelledContext(t *testing.T) {
	v := mustValidator(t, endpointRule("exact", "example.com"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := v.Match(ctx, Request{Host: "example.com"}); !e.Is(err, context.Canceled) {
		t.Fatalf("Match() error = %v, want context.Canceled", err)
	}
}

func TestValidateSchema(t *testing.T) {
	schemaDoc := map[string]any{
		"type":     "object",
		"required": []any{"repo"},
		"properties": map[string]any{
			"repo": map[string]any{"type": "string"},
		},
	}
	v := mustValidator(t, withSchema(endpointRule("exact", "api.example.com"), schemaDoc))

	match, err := v.Match(context.Background(), Request{Host: "api.example.com"})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if !match.HasSchema {
		t.Fatal("Match() HasSchema = false")
	}

	if err := v.Validate(context.Background(), match, Request{Host: "api.example.com", Body: []byte(`{"repo":"acme/api"}`)}); err != nil {
		t.Fatalf("Validate(valid) error = %v", err)
	}

	err = v.Validate(context.Background(), match, Request{Host: "api.example.com", Body: []byte(`{"repo":42}`)})
	var validationErr *ValidationError
	if !e.As(err, &validationErr) {
		t.Fatalf("Validate(invalid) error = %v, want *ValidationError", err)
	}
	if validationErr.RuleIndex != 0 || !strings.Contains(validationErr.Error(), "api.example.com") {
		t.Fatalf("ValidationError = %#v", validationErr)
	}
}

func TestValidateRejectsMalformedJSON(t *testing.T) {
	v := mustValidator(t, withSchema(endpointRule("exact", "api.example.com"), map[string]any{"type": "object"}))
	match, err := v.Match(context.Background(), Request{Host: "api.example.com"})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}

	if err := v.Validate(context.Background(), match, Request{Host: "api.example.com", Body: []byte("not json")}); err == nil {
		t.Fatal("Validate() error = nil")
	}
}

func TestValidateNilSchemaAllowsAnything(t *testing.T) {
	v := mustValidator(t, endpointRule("exact", "api.example.com"))
	match, err := v.Match(context.Background(), Request{Host: "api.example.com"})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}

	if err := v.Validate(context.Background(), match, Request{Host: "api.example.com", Body: []byte("not json")}); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestValidateRejectsTLSWithSchema(t *testing.T) {
	v := mustValidator(t, withSchema(endpointRule("exact", "api.example.com"), map[string]any{"type": "object"}))
	match, err := v.Match(context.Background(), Request{Host: "api.example.com", TLS: true})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}

	err = v.Validate(context.Background(), match, Request{Host: "api.example.com", TLS: true, Body: []byte(`{}`)})
	if !e.Is(err, errors.ErrTLSNotIntercepted) {
		t.Fatalf("Validate() error = %v, want ErrTLSNotIntercepted", err)
	}
}

func TestNewValidatorRejectsInvalidEndpoint(t *testing.T) {
	for name, rule := range map[string]config.Rule{
		"missing value": endpointRule("exact", ""),
		"bad type":      endpointRule("glob", "example.com"),
		"bad regexp":    endpointRule("regexp", "["),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewValidator(context.Background(), []config.Rule{rule}); err == nil {
				t.Fatal("NewValidator() error = nil")
			}
		})
	}
}

func TestNewValidatorRejectsInvalidSchema(t *testing.T) {
	rule := withSchema(endpointRule("exact", "example.com"), map[string]any{"type": "not-a-type"})
	if _, err := NewValidator(context.Background(), []config.Rule{rule}); err == nil {
		t.Fatal("NewValidator() error = nil")
	}
}

func TestNewValidatorNilContext(t *testing.T) {
	v, err := NewValidator(nil, []config.Rule{endpointRule("exact", "example.com")})
	if err != nil {
		t.Fatalf("NewValidator(nil) error = %v", err)
	}
	if _, err := v.Match(context.Background(), Request{Host: "example.com"}); err != nil {
		t.Fatalf("Match() error = %v", err)
	}
}

func TestValidateNilRule(t *testing.T) {
	v := mustValidator(t)
	if err := v.Validate(context.Background(), nil, Request{}); err == nil {
		t.Fatal("Validate(nil) error = nil")
	}
}

func TestWildcardMatch(t *testing.T) {
	tests := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"*", "anything", true},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"api.*.com", "api.example.com", true},
		{"api.*.com", "api.example.org", false},
		{"*example.com", "notexample.com", true},
		{"exact.example.com", "EXACT.EXAMPLE.COM", true},
		{"exact.example.com", "other.example.com", false},
	}
	for _, tc := range tests {
		if got := matchers.Wildcard(tc.pattern, tc.value); got != tc.want {
			t.Errorf("Wildcard(%q, %q) = %v, want %v", tc.pattern, tc.value, got, tc.want)
		}
	}
}

func TestNormalizeRequestIPv6(t *testing.T) {
	host, authority := normalizeRequest(Request{Host: "[2001:db8::1]:8443"})
	if host != "2001:db8::1" {
		t.Fatalf("host = %q", host)
	}
	if authority != "[2001:db8::1]:8443" {
		t.Fatalf("authority = %q", authority)
	}
}
