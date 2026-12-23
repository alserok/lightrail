// Package masking redacts or hashes sensitive data in HTTP headers, query
// parameters, JSON paths, and text payloads according to rule configuration.
package masking

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	e "errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/utils/readers"
)

var builtinPIIPatterns = map[string]*regexp.Regexp{
	config.MaskPIIEmail:      regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b`),
	config.MaskPIICreditCard: regexp.MustCompile(`\b(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|\d{4}[ -]?\d{6}[ -]?\d{5})\b`),
	config.MaskPIISSN:        regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
	config.MaskPIIPhone:      regexp.MustCompile(`(?:\+\d{1,3}[\s.\-]?)?\(\d{2,4}\)[\s.\-]?\d{3,4}[\s.\-]?\d{4}|\+\d{1,3}[\s.\-]\d{2,4}[\s.\-]\d{3,4}[\s.\-]\d{3,4}|\b\d{3}[\s.\-]\d{3}[\s.\-]\d{4}\b`),
	config.MaskPIIIPv4:       regexp.MustCompile(`\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b`),
	config.MaskPIIJWT:        regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*\b`),
	config.MaskPIIAPIKey:     regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}|\b(?:sk|pk|rk|ghp|gho|ghu|ghs|ghr|glpat|xox[baprs]|akia)[A-Za-z0-9_\-]{12,}\b`),
}

type compiledMatcher struct {
	re           *regexp.Regexp
	preserveAuth bool // preserves leading "Bearer " prefix when matched by api_key
}

type compiledRule struct {
	direction  string
	headers    []string
	query      []string
	jsonPaths  [][]string
	matchers   []compiledMatcher
	strategy   string
	keepPrefix int
	keepSuffix int
	maskChar   string
	hashPrefix string
	hashLength int
}

// RuleMasker executes compiled masking rules for one TrafficRule.
type RuleMasker struct {
	requestRules        []compiledRule
	responseRules       []compiledRule
	hasRequestJSONPaths bool
	hasRequestBody      bool
	hasResponseBody     bool
}

// Compile validates and compiles a slice of MaskRule configurations.
// If rules is empty, Compile returns (nil, nil).
func Compile(rules []config.MaskRule) (*RuleMasker, error) {
	if len(rules) == 0 {
		return nil, nil
	}

	rm := &RuleMasker{}
	for i, r := range rules {
		cr, err := compileOne(r)
		if err != nil {
			return nil, fmt.Errorf("masking[%d]: %w", i, err)
		}

		if cr.direction == config.MaskDirectionBoth || cr.direction == config.MaskDirectionRequest {
			rm.requestRules = append(rm.requestRules, cr)
			if len(cr.jsonPaths) > 0 {
				rm.hasRequestJSONPaths = true
			}
			if len(cr.jsonPaths) > 0 || len(cr.matchers) > 0 {
				rm.hasRequestBody = true
			}
		}
		if cr.direction == config.MaskDirectionBoth || cr.direction == config.MaskDirectionResponse {
			rm.responseRules = append(rm.responseRules, cr)
			if len(cr.jsonPaths) > 0 || len(cr.matchers) > 0 {
				rm.hasResponseBody = true
			}
		}
	}

	return rm, nil
}

func compileOne(r config.MaskRule) (compiledRule, error) {
	direction := strings.ToLower(strings.TrimSpace(r.Direction))
	if direction == "" {
		direction = config.MaskDirectionBoth
	}
	switch direction {
	case config.MaskDirectionBoth, config.MaskDirectionRequest, config.MaskDirectionResponse:
	default:
		return compiledRule{}, fmt.Errorf("unsupported direction %q", r.Direction)
	}

	strategy := strings.ToLower(strings.TrimSpace(r.Strategy))
	if strategy == "" {
		strategy = config.MaskStrategyPartial
	}
	switch strategy {
	case config.MaskStrategyPartial, config.MaskStrategyHash:
	default:
		return compiledRule{}, fmt.Errorf("unsupported strategy %q", r.Strategy)
	}

	keepSuffix := 4
	if r.KeepSuffix != nil {
		keepSuffix = *r.KeepSuffix
	}
	if r.KeepPrefix < 0 || keepSuffix < 0 {
		return compiledRule{}, e.New("keep_prefix and keep_suffix must be >= 0")
	}

	maskChar := r.MaskChar
	if maskChar == "" {
		maskChar = "*"
	}
	if utf8.RuneCountInString(maskChar) != 1 {
		return compiledRule{}, e.New("mask_char must be a single character")
	}

	hashPrefix := "sha256:"
	if r.HashPrefix != nil {
		hashPrefix = *r.HashPrefix
	}
	hashLength := r.HashLength
	if hashLength == 0 {
		hashLength = 16
	}
	if hashLength < 8 || hashLength > 64 {
		return compiledRule{}, e.New("hash_length must be between 8 and 64")
	}

	cr := compiledRule{
		direction:  direction,
		strategy:   strategy,
		keepPrefix: r.KeepPrefix,
		keepSuffix: keepSuffix,
		maskChar:   maskChar,
		hashPrefix: hashPrefix,
		hashLength: hashLength,
	}

	for _, h := range r.Headers {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			return compiledRule{}, e.New("header name is empty")
		}
		cr.headers = append(cr.headers, trimmed)
	}

	for _, q := range r.Query {
		trimmed := strings.TrimSpace(q)
		if trimmed == "" {
			return compiledRule{}, e.New("query parameter name is empty")
		}
		cr.query = append(cr.query, trimmed)
	}

	for _, path := range r.JSONPaths {
		trimmed := strings.TrimSpace(path)
		if trimmed == "" {
			return compiledRule{}, e.New("json_path is empty")
		}
		parts := strings.Split(trimmed, ".")
		for _, part := range parts {
			if part == "" || strings.ContainsAny(part, "[]") {
				return compiledRule{}, fmt.Errorf("invalid json_path %q", path)
			}
		}
		cr.jsonPaths = append(cr.jsonPaths, parts)
	}

	for _, piiName := range r.PII {
		key := strings.ToLower(strings.TrimSpace(piiName))
		re, ok := builtinPIIPatterns[key]
		if !ok {
			return compiledRule{}, fmt.Errorf("unsupported pii detector %q", piiName)
		}
		cr.matchers = append(cr.matchers, compiledMatcher{
			re:           re,
			preserveAuth: key == config.MaskPIIAPIKey,
		})
	}

	for _, pattern := range r.Patterns {
		if strings.TrimSpace(pattern) == "" {
			return compiledRule{}, e.New("regex pattern is empty")
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return compiledRule{}, fmt.Errorf("compile pattern %q: %w", pattern, err)
		}
		cr.matchers = append(cr.matchers, compiledMatcher{re: re})
	}

	if len(cr.headers)+len(cr.query)+len(cr.jsonPaths)+len(cr.matchers) == 0 {
		return compiledRule{}, e.New("masking rule has no targets or patterns")
	}

	return cr, nil
}

// HasAny reports whether any masking rule is configured.
func (m *RuleMasker) HasAny() bool {
	return m != nil && (len(m.requestRules) > 0 || len(m.responseRules) > 0)
}

// HasRequestMasking reports whether any rule applies to outbound requests.
func (m *RuleMasker) HasRequestMasking() bool {
	return m != nil && len(m.requestRules) > 0
}

// HasRequestBodyMasking reports whether any request rule inspects or modifies
// the HTTP request body. Compressed request bodies must be rejected rather than
// masked in place when this is true.
func (m *RuleMasker) HasRequestBodyMasking() bool {
	return m != nil && m.hasRequestBody
}

// HasResponseMasking reports whether any rule applies to inbound responses.
func (m *RuleMasker) HasResponseMasking() bool {
	return m != nil && len(m.responseRules) > 0
}

// HasResponseBodyMasking reports whether any response rule inspects or modifies
// the HTTP response body.
func (m *RuleMasker) HasResponseBodyMasking() bool {
	return m != nil && m.hasResponseBody
}

// MaskRequest masks configured headers, query parameters, JSON paths, and
// regex/PII patterns on an outbound HTTP request.
func (m *RuleMasker) MaskRequest(headers http.Header, reqURL *url.URL, body []byte) ([]byte, error) {
	if m == nil || len(m.requestRules) == 0 {
		return body, nil
	}

	for i := range m.requestRules {
		rule := &m.requestRules[i]
		rule.maskHeaders(headers)
		if err := rule.maskQuery(reqURL); err != nil {
			return nil, err
		}
	}

	return maskBody(body, m.requestRules, m.hasRequestJSONPaths)
}

// MaskResponse masks configured headers, JSON paths, and regex/PII patterns on
// an inbound HTTP response.
func (m *RuleMasker) MaskResponse(headers http.Header, body []byte) ([]byte, error) {
	if m == nil || len(m.responseRules) == 0 {
		return body, nil
	}

	for i := range m.responseRules {
		m.responseRules[i].maskHeaders(headers)
	}

	// Non-JSON upstream responses (for example plain-text error pages) do not
	// fail when json_paths cannot be traversed; regex/PII rules still run.
	return maskBody(body, m.responseRules, false)
}

func (r *compiledRule) maskValue(val string) string {
	if val == "" {
		return ""
	}

	switch r.strategy {
	case config.MaskStrategyHash:
		sum := sha256.Sum256([]byte(val))
		digest := hex.EncodeToString(sum[:])
		return r.hashPrefix + digest[:r.hashLength]

	default: // partial
		runes := []rune(val)
		mask := strings.Repeat(r.maskChar, 4)
		if len(runes) <= r.keepPrefix+r.keepSuffix {
			return mask
		}
		prefix := string(runes[:r.keepPrefix])
		suffix := string(runes[len(runes)-r.keepSuffix:])
		return prefix + mask + suffix
	}
}

func (r *compiledRule) maskMatchedText(matched string, preserveAuth bool) string {
	if preserveAuth && len(matched) > 7 && strings.EqualFold(matched[:6], "bearer") && unicode.IsSpace(rune(matched[6])) {
		idx := 6
		for idx < len(matched) && unicode.IsSpace(rune(matched[idx])) {
			idx++
		}
		return matched[:idx] + r.maskValue(matched[idx:])
	}
	return r.maskValue(matched)
}

func (r *compiledRule) maskHeaders(headers http.Header) {
	if len(headers) == 0 || len(r.headers) == 0 {
		return
	}
	for _, target := range r.headers {
		for key, values := range headers {
			if !strings.EqualFold(key, target) {
				continue
			}
			masked := make([]string, len(values))
			for i, v := range values {
				masked[i] = r.maskValue(v)
			}
			headers[key] = masked
		}
	}
}

func (r *compiledRule) maskQuery(reqURL *url.URL) error {
	if reqURL == nil || reqURL.RawQuery == "" || len(r.query) == 0 {
		return nil
	}
	values, err := url.ParseQuery(reqURL.RawQuery)
	if err != nil {
		return fmt.Errorf("parse URL query for masking: %w", err)
	}

	changed := false
	for _, key := range r.query {
		existing, ok := values[key]
		if !ok {
			continue
		}
		masked := make([]string, len(existing))
		for i, v := range existing {
			masked[i] = r.maskValue(v)
		}
		values[key] = masked
		changed = true
	}

	if changed {
		reqURL.RawQuery = values.Encode()
	}
	return nil
}

func maskBody(body []byte, rules []compiledRule, requireValidJSON bool) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}

	hasBodyRules := false
	for i := range rules {
		if len(rules[i].jsonPaths) > 0 || len(rules[i].matchers) > 0 {
			hasBodyRules = true
			break
		}
	}
	if !hasBodyRules {
		return body, nil
	}

	if root, ok := decodeStructuredJSON(body); ok {
		changed := false
		for i := range rules {
			rule := &rules[i]
			for _, path := range rule.jsonPaths {
				var c bool
				root, c = applyJSONPath(root, path, rule.maskValue)
				if c {
					changed = true
				}
			}
			if len(rule.matchers) > 0 {
				var c bool
				root, c = applyRegexToJSONStrings(root, rule)
				if c {
					changed = true
				}
			}
		}
		if !changed {
			return body, nil
		}
		encoded, err := json.Marshal(root)
		if err != nil {
			return nil, fmt.Errorf("encode masked JSON body: %w", err)
		}
		return encoded, nil
	}

	if requireValidJSON {
		return nil, errors.ErrInvalidJSON
	}

	// Non-JSON payload: apply regex/PII matchers directly to the byte slice.
	out := body
	for i := range rules {
		rule := &rules[i]
		for _, matcher := range rule.matchers {
			preserve := matcher.preserveAuth
			out = matcher.re.ReplaceAllFunc(out, func(match []byte) []byte {
				return []byte(rule.maskMatchedText(string(match), preserve))
			})
		}
	}
	return out, nil
}

func decodeStructuredJSON(body []byte) (any, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); !e.Is(err, io.EOF) {
		return nil, false
	}
	return root, true
}

func applyJSONPath(node any, segments []string, maskFn func(string) string) (any, bool) {
	if len(segments) == 0 {
		return maskJSONNode(node, maskFn)
	}

	seg, rest := segments[0], segments[1:]
	switch n := node.(type) {
	case map[string]any:
		if seg == "*" {
			anyChanged := false
			for k, child := range n {
				updated, changed := applyJSONPath(child, rest, maskFn)
				if changed {
					n[k] = updated
					anyChanged = true
				}
			}
			return n, anyChanged
		}
		child, ok := n[seg]
		if !ok {
			return node, false
		}
		updated, changed := applyJSONPath(child, rest, maskFn)
		if changed {
			n[seg] = updated
		}
		return n, changed

	case []any:
		if seg == "*" {
			anyChanged := false
			for i, child := range n {
				updated, changed := applyJSONPath(child, rest, maskFn)
				if changed {
					n[i] = updated
					anyChanged = true
				}
			}
			return n, anyChanged
		}
		idx, err := strconv.Atoi(seg)
		if err != nil || idx < 0 || idx >= len(n) {
			return node, false
		}
		updated, changed := applyJSONPath(n[idx], rest, maskFn)
		if changed {
			n[idx] = updated
		}
		return n, changed

	default:
		return node, false
	}
}

func maskJSONNode(node any, maskFn func(string) string) (any, bool) {
	switch v := node.(type) {
	case string:
		if v == "" {
			return v, false
		}
		masked := maskFn(v)
		return masked, masked != v
	case json.Number:
		return maskFn(v.String()), true
	case bool:
		return maskFn(strconv.FormatBool(v)), true
	case map[string]any:
		anyChanged := false
		for k, child := range v {
			updated, changed := maskJSONNode(child, maskFn)
			if changed {
				v[k] = updated
				anyChanged = true
			}
		}
		return v, anyChanged
	case []any:
		anyChanged := false
		for i, child := range v {
			updated, changed := maskJSONNode(child, maskFn)
			if changed {
				v[i] = updated
				anyChanged = true
			}
		}
		return v, anyChanged
	default:
		return node, false
	}
}

func applyRegexToJSONStrings(node any, rule *compiledRule) (any, bool) {
	switch v := node.(type) {
	case string:
		if v == "" {
			return v, false
		}
		current := v
		for _, matcher := range rule.matchers {
			preserve := matcher.preserveAuth
			current = matcher.re.ReplaceAllStringFunc(current, func(m string) string {
				return rule.maskMatchedText(m, preserve)
			})
		}
		return current, current != v

	case map[string]any:
		anyChanged := false
		for k, child := range v {
			updated, changed := applyRegexToJSONStrings(child, rule)
			if changed {
				v[k] = updated
				anyChanged = true
			}
		}
		return v, anyChanged

	case []any:
		anyChanged := false
		for i, child := range v {
			updated, changed := applyRegexToJSONStrings(child, rule)
			if changed {
				v[i] = updated
				anyChanged = true
			}
		}
		return v, anyChanged

	default:
		return node, false
	}
}

// MaskUpstreamResponse applies response masking to an already-read upstream
// response body. Compressed bodies are decompressed first so masking operates
// on plaintext, and Content-Encoding is stripped because the body is then
// forwarded uncompressed. An encoding that cannot be decoded fails closed
// rather than forwarding an unmasked body.
func MaskUpstreamResponse(masker *RuleMasker, resp *http.Response, body []byte, maxBytes int64) ([]byte, error) {
	// Header-only masking, or an empty body: the payload is never inspected or
	// modified, so a compressed response is forwarded untouched.
	if len(body) == 0 || !masker.HasResponseBodyMasking() {
		_, err := masker.MaskResponse(resp.Header, nil)
		return body, err
	}

	var (
		encoding = strings.TrimSpace(resp.Header.Get("Content-Encoding"))
		plain    = body

		decompressed bool
	)

	switch {
	case encoding == "" || strings.EqualFold(encoding, "identity"):
		// Body is already plaintext.

	case strings.EqualFold(encoding, "gzip"):
		decoded, err := readers.ReadGzipLimited(body, maxBytes)
		if err != nil {
			return nil, err
		}
		plain = decoded
		decompressed = true
		// The delivered body is plaintext, so drop the encoding header.
		resp.Header.Del("Content-Encoding")

	default:
		return nil, fmt.Errorf("response masking does not support Content-Encoding %q", encoding)
	}

	masked, err := masker.MaskResponse(resp.Header, plain)
	if err != nil {
		return nil, err
	}
	if decompressed || !bytes.Equal(masked, plain) {
		// The upstream checksum no longer describes the delivered body.
		resp.Header.Del("Content-MD5")
	}
	return masked, nil
}
