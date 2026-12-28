// Package validator matches outbound requests to configured egress rules and
// validates request bodies against the selected rule's JSON Schema.
package validator

import (
	"context"
	"encoding/json"
	e "errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/utils/matchers"
	"github.com/alserok/lightrail/internal/utils/requestmatch"
	"github.com/alserok/lightrail/internal/utils/schema"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Request is the outbound request information available for matching and
// validation. Host is the HTTP Host header or TLS SNI; Port falls back to the
// original destination port.
type Request struct {
	Host    string
	Port    string
	Method  string
	Path    string
	TLS     bool
	Body    []byte
	Headers http.Header
	Query   url.Values
	// IgnoreMatch is used by the pre-decryption TLS phase, where method/path
	// are not known yet. The decrypted HTTP request is matched again in full.
	IgnoreMatch bool
}

// SelectedRule is the first rule that matched a request.
type SelectedRule struct {
	Index             int
	Traffic           config.TrafficRule
	HasSchema         bool
	HasResponseSchema bool
	Match             *config.RequestMatch

	compiled         *jsonschema.Schema
	responseCompiled *jsonschema.Schema
	endpoint         string
}

// Validator selects a rule for a request and validates request and response
// bodies.
type Validator interface {
	Match(ctx context.Context, req Request) (*SelectedRule, error)
	Validate(ctx context.Context, rule *SelectedRule, req Request) error
	ValidateResponse(ctx context.Context, rule *SelectedRule, req Request) error
	CheckMCPPolicy(rule *SelectedRule, body []byte) error
}

// ResponseValidationError reports an upstream response rejected by the
// selected rule's response_schema.
type ResponseValidationError struct {
	RuleIndex int
	Host      string
	Err       error
}

func (e *ResponseValidationError) Error() string {
	return fmt.Sprintf("response schema validation failed for host %q (rules[%d]): %v", e.Host, e.RuleIndex, e.Err)
}

func (e *ResponseValidationError) Unwrap() error { return e.Err }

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
		responseSchema, err := schema.Compile(trafficConfig.ResponseSchema)
		if err != nil {
			return nil, fmt.Errorf("rules[%d].traffic.response_schema: %w", i, err)
		}
		compiled = append(compiled, compiledRule{
			matcher:        matcher,
			match:          rule.Match,
			traffic:        trafficConfig,
			schema:         requestSchema,
			responseSchema: responseSchema,
		})
	}
	return &validator{rules: compiled}, nil
}

type validator struct {
	rules []compiledRule
}

type compiledRule struct {
	matcher        matcher
	match          *config.RequestMatch
	traffic        config.TrafficRule
	schema         *jsonschema.Schema
	responseSchema *jsonschema.Schema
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
		if !req.IgnoreMatch && !requestmatch.Match(v.rules[i].match, req.Method, req.Path, req.Headers, req.Query) {
			continue
		}
		return &SelectedRule{
			Index:             i,
			Traffic:           v.rules[i].traffic,
			HasSchema:         v.rules[i].schema != nil,
			HasResponseSchema: v.rules[i].responseSchema != nil,
			Match:             v.rules[i].match,
			compiled:          v.rules[i].schema,
			responseCompiled:  v.rules[i].responseSchema,
			endpoint:          v.rules[i].matcher.source,
		}, nil
	}

	return nil, fmt.Errorf("%w for host %q", errors.ErrNoMatchingRule, req.Host)
}

// ValidateResponse applies the selected rule's response_schema to req.Body.
func (v *validator) ValidateResponse(ctx context.Context, rule *SelectedRule, req Request) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if rule == nil {
		return e.New("validator: nil rule")
	}
	if rule.responseCompiled == nil {
		return nil
	}
	if req.TLS {
		return fmt.Errorf("%w for host %q", errors.ErrTLSNotIntercepted, req.Host)
	}
	if err := schema.Validate(rule.responseCompiled, req.Body); err != nil {
		return &ResponseValidationError{RuleIndex: rule.Index, Host: req.Host, Err: err}
	}
	return nil
}

// CheckMCPPolicy applies JSON-RPC/MCP method and tool policy to a request body.
// A nil rule or policy accepts everything.
func (v *validator) CheckMCPPolicy(rule *SelectedRule, body []byte) error {
	if rule == nil || rule.Traffic.MCPPolicy == nil {
		return nil
	}
	policy := rule.Traffic.MCPPolicy
	if len(body) == 0 {
		return fmt.Errorf("%w: empty MCP request body", errors.ErrToolDenied)
	}
	var payload map[string]any
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		return fmt.Errorf("%w: MCP body is not a JSON object: %v", errors.ErrToolDenied, err)
	}
	method, _ := payload["method"].(string)
	if method == "" {
		return fmt.Errorf("%w: MCP body has no method", errors.ErrToolDenied)
	}
	if len(policy.AllowedMethods) > 0 && !containsString(policy.AllowedMethods, method) {
		return fmt.Errorf("%w: method %q is not allowed", errors.ErrToolDenied, method)
	}
	if method == "tools/call" {
		tool := ""
		if params, ok := payload["params"].(map[string]any); ok {
			tool, _ = params["name"].(string)
		}
		if tool == "" {
			return fmt.Errorf("%w: tools/call has no tool name", errors.ErrToolDenied)
		}
		if containsString(policy.DeniedTools, tool) {
			return fmt.Errorf("%w: tool %q is denied", errors.ErrToolDenied, tool)
		}
		if len(policy.AllowedTools) > 0 && !containsString(policy.AllowedTools, tool) {
			return fmt.Errorf("%w: tool %q is not allowed", errors.ErrToolDenied, tool)
		}
	}
	return nil
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == want {
			return true
		}
	}
	return false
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
		return e.New("validator: nil rule")
	}
	if rule.compiled == nil {
		return nil
	}
	if req.TLS {
		return fmt.Errorf("%w for host %q", errors.ErrTLSNotIntercepted, req.Host)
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
		return matcher{}, e.New("endpoint.value is required")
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
			if matchers.Wildcard(m.value, candidate) {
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
