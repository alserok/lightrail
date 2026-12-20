// Package validator matches outbound requests to configured egress rules and
// validates request bodies against the selected rule's JSON Schema.
package validator

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/schema"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var (
	// ErrNoMatchingRule means egress is denied because no rule matched.
	ErrNoMatchingRule = errors.New("no matching egress rule")
	// ErrTLSNotIntercepted means a schema rule matched TLS traffic, but the
	// encrypted body cannot be validated without TLS interception.
	ErrTLSNotIntercepted = errors.New("TLS request cannot be schema-validated")
	// ErrUnsupportedProtocol means a rule requires schema validation, but the
	// request is not parseable as HTTP.
	ErrUnsupportedProtocol = errors.New("request cannot be schema-validated")
)

// Request is the outbound request information available for matching and
// validation. Host is the HTTP Host header or TLS SNI; Port falls back to the
// original destination port.
type Request struct {
	Host string
	Port string
	TLS  bool
	Body []byte
}

// SelectedRule is the first rule that matched a request.
type SelectedRule struct {
	Index     int
	Traffic   config.TrafficRule
	HasSchema bool

	compiled *jsonschema.Schema
	endpoint string
}

// Validator selects a rule for a request and validates its body.
type Validator interface {
	Match(ctx context.Context, req Request) (*SelectedRule, error)
	Validate(ctx context.Context, rule *SelectedRule, req Request) error
}

// ValidationError reports a request rejected by the selected rule's schema.
type ValidationError struct {
	RuleIndex int
	Host      string
	Err       error
}

// Error implements error.
func (e *ValidationError) Error() string {
	return fmt.Sprintf("schema validation failed for host %q (rules[%d]): %v", e.Host, e.RuleIndex, e.Err)
}

// Unwrap returns the underlying JSON Schema error.
func (e *ValidationError) Unwrap() error {
	return e.Err
}

// NewValidator compiles rule endpoints and JSON Schemas. It returns an error if
// any endpoint or schema is invalid.
func NewValidator(ctx context.Context, rules []config.Rule) (*validator, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	compiled := make([]compiledRule, 0, len(rules))
	for i, rule := range rules {
		matcher, err := newMatcher(rule.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("rules[%d].endpoint: %w", i, err)
		}
		var trafficConfig config.TrafficRule
		if rule.Rule != nil {
			trafficConfig = *rule.Rule
		}
		requestSchema, err := schema.Compile(trafficConfig.Schema)
		if err != nil {
			return nil, fmt.Errorf("rules[%d].traffic.schema: %w", i, err)
		}
		compiled = append(compiled, compiledRule{
			matcher: matcher,
			traffic: trafficConfig,
			schema:  requestSchema,
		})
	}
	return &validator{rules: compiled}, nil
}

type validator struct {
	rules []compiledRule
}

type compiledRule struct {
	matcher matcher
	traffic config.TrafficRule
	schema  *jsonschema.Schema
}

// Match returns the first rule whose endpoint matches req.
func (v *validator) Match(ctx context.Context, req Request) (*SelectedRule, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	for i := range v.rules {
		if !v.rules[i].matcher.matches(req) {
			continue
		}
		return &SelectedRule{
			Index:     i,
			Traffic:   v.rules[i].traffic,
			HasSchema: v.rules[i].schema != nil,
			compiled:  v.rules[i].schema,
			endpoint:  v.rules[i].matcher.source,
		}, nil
	}

	return nil, fmt.Errorf("%w for host %q", ErrNoMatchingRule, req.Host)
}

// Validate applies the selected rule's schema to req. A rule without a schema
// accepts any body.
func (v *validator) Validate(ctx context.Context, rule *SelectedRule, req Request) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if rule == nil {
		return errors.New("validator: nil rule")
	}
	if rule.compiled == nil {
		return nil
	}
	if req.TLS {
		return fmt.Errorf("%w for host %q", ErrTLSNotIntercepted, req.Host)
	}

	if err := schema.Validate(rule.compiled, req.Body); err != nil {
		return &ValidationError{RuleIndex: rule.Index, Host: req.Host, Err: err}
	}
	return nil
}

type endpointKind int

const (
	endpointExact endpointKind = iota
	endpointWildcard
	endpointRegexp
)

type matcher struct {
	kind   endpointKind
	value  string
	re     *regexp.Regexp
	source string
}

func newMatcher(endpoint config.Endpoint) (matcher, error) {
	value := strings.TrimSpace(endpoint.Value)
	if value == "" {
		return matcher{}, errors.New("endpoint.value is required")
	}

	kind := "exact"
	if endpoint.Type != nil && strings.TrimSpace(*endpoint.Type) != "" {
		kind = strings.ToLower(strings.TrimSpace(*endpoint.Type))
	}

	switch kind {
	case "exact":
		return matcher{
			kind:   endpointExact,
			value:  strings.TrimSuffix(strings.ToLower(value), "."),
			source: value,
		}, nil
	case "wildcard":
		return matcher{
			kind:   endpointWildcard,
			value:  strings.TrimSuffix(strings.ToLower(value), "."),
			source: value,
		}, nil
	case "regexp":
		re, err := regexp.Compile("(?i)" + value)
		if err != nil {
			return matcher{}, fmt.Errorf("invalid regular expression: %w", err)
		}
		return matcher{kind: endpointRegexp, re: re, source: value}, nil
	default:
		return matcher{}, fmt.Errorf("unsupported endpoint type %q", kind)
	}
}

func (m matcher) matches(req Request) bool {
	host, authority := normalizeRequest(req)

	candidates := []string{host}
	if authority != "" && authority != host {
		candidates = append(candidates, authority)
	}

	for _, candidate := range candidates {
		switch m.kind {
		case endpointExact:
			if strings.EqualFold(candidate, m.value) {
				return true
			}
		case endpointWildcard:
			if wildcardMatch(m.value, candidate) {
				return true
			}
		case endpointRegexp:
			if m.re.MatchString(candidate) {
				return true
			}
		}
	}
	return false
}

func normalizeRequest(req Request) (host, authority string) {
	host = strings.TrimSpace(req.Host)
	port := strings.TrimSpace(req.Port)

	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if port == "" {
			port = p
		}
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")
	host = strings.Trim(host, "[]")

	if port != "" {
		authority = net.JoinHostPort(host, port)
	}
	return host, authority
}

// wildcardMatch matches only '*' as a wildcard, case-insensitively. '*' spans
// any sequence, including dots.
func wildcardMatch(pattern, value string) bool {
	pattern = strings.ToLower(pattern)
	value = strings.ToLower(value)

	if !strings.Contains(pattern, "*") {
		return pattern == value
	}

	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	value = value[len(parts[0]):]

	for _, part := range parts[1 : len(parts)-1] {
		index := strings.Index(value, part)
		if index < 0 {
			return false
		}
		value = value[index+len(part):]
	}

	return strings.HasSuffix(value, parts[len(parts)-1])
}
