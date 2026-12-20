package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/alserok/lightrail/internal/config"
)

var (
	ErrUnsupportedScheme = errors.New("unsupported secret reference scheme")
	ErrProviderMissing   = errors.New("secret provider is not configured")
)

// Resolver resolves configured bindings and injects their values into HTTP
// requests. Secret values are never included in returned errors.
type Resolver struct {
	bindings map[string]config.SecretBinding
	backends map[string]Provider
	cache    map[string]cacheEntry
	mu       sync.Mutex
}

type cacheEntry struct {
	value     []byte
	expiresAt time.Time
}

// HasBindingsForHost reports whether any configured binding applies to host.
func (r *Resolver) HasBindingsForHost(host string) bool {
	if r == nil {
		return false
	}
	for _, binding := range r.bindings {
		if endpointMatches(binding.Endpoint, host) {
			return true
		}
	}
	return false
}

// NewResolver builds a resolver from the configured bindings and backends.
func NewResolver(bindings []config.SecretBinding, backends map[string]Provider) (*Resolver, error) {
	r := &Resolver{
		bindings: make(map[string]config.SecretBinding, len(bindings)),
		backends: make(map[string]Provider, len(backends)),
		cache:    make(map[string]cacheEntry),
	}

	for scheme, backend := range backends {
		if backend == nil {
			return nil, fmt.Errorf("secret provider %q is nil", scheme)
		}
		r.backends[strings.ToLower(scheme)] = backend
	}

	for _, binding := range bindings {
		if strings.TrimSpace(binding.Name) == "" {
			return nil, errors.New("secret binding name is empty")
		}
		if _, exists := r.bindings[binding.Name]; exists {
			return nil, fmt.Errorf("duplicate secret binding %q", binding.Name)
		}
		scheme, _, err := parseReference(binding.Ref)
		if err != nil {
			return nil, fmt.Errorf("binding %q: %w", binding.Name, err)
		}
		if scheme != "env" && r.backends[scheme] == nil {
			return nil, fmt.Errorf("%w: %s", ErrProviderMissing, scheme)
		}
		r.bindings[binding.Name] = binding
	}
	return r, nil
}

// Inject resolves placeholders in request data and applies configured targets.
// Supported placeholders are ${binding-name}; supported targets are HTTP
// headers, query parameters, and JSON body paths. Unsupported target types
// fail closed.
func (r *Resolver) Inject(ctx context.Context, host string, reqURL *url.URL, headers map[string][]string, body []byte) (map[string][]string, []byte, error) {
	if r == nil {
		return headers, body, nil
	}

	matched := make([]config.SecretBinding, 0, len(r.bindings))
	for _, binding := range r.bindings {
		if endpointMatches(binding.Endpoint, host) {
			matched = append(matched, binding)
		}
	}

	resolved := make(map[string][]byte, len(matched))
	for _, binding := range matched {
		name := binding.Name
		value, err := r.resolve(ctx, binding)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve binding %q: %w", name, err)
		}
		resolved[name] = value
	}

	for _, binding := range matched {
		value := resolved[binding.Name]
		switch {
		case binding.Inject.Header != "":
			if headers == nil {
				headers = make(map[string][]string)
			}
			headerName := textproto.CanonicalMIMEHeaderKey(binding.Inject.Header)
			headers[headerName] = []string{binding.Inject.Prefix + string(value)}
		case binding.Inject.Query != "":
			if reqURL == nil {
				return nil, nil, errors.New("query injection requires an HTTP URL")
			}
			query := reqURL.Query()
			query.Set(binding.Inject.Query, binding.Inject.Prefix+string(value))
			reqURL.RawQuery = query.Encode()
		case binding.Inject.Body != "":
			var err error
			body, err = injectJSONPath(body, binding.Inject.Body, binding.Inject.Prefix+string(value))
			if err != nil {
				return nil, nil, fmt.Errorf("inject binding %q into JSON body: %w", binding.Name, err)
			}
		case binding.Inject.Env != "":
			return nil, nil, errors.New("environment injection is not supported for outbound HTTP requests")
		case binding.Inject.Metadata != "":
			return nil, nil, errors.New("metadata injection is not supported for outbound HTTP requests")
		default:
			return nil, nil, fmt.Errorf("binding %q has no supported injection target", binding.Name)
		}
	}
	return headers, body, nil
}

func endpointMatches(endpoint config.Endpoint, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	pattern := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(endpoint.Value)), ".")
	if endpoint.Type == nil || strings.EqualFold(strings.TrimSpace(*endpoint.Type), "exact") {
		return host == pattern
	}
	switch strings.ToLower(strings.TrimSpace(*endpoint.Type)) {
	case "wildcard":
		return wildcardMatch(pattern, host)
	case "regexp":
		matched, err := regexp.MatchString("(?i)"+pattern, host)
		return err == nil && matched
	default:
		return false
	}
}

func wildcardMatch(pattern, host string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == host
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(host, parts[0]) {
		return false
	}
	host = host[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		index := strings.Index(host, part)
		if index < 0 {
			return false
		}
		host = host[index+len(part):]
	}
	return strings.HasSuffix(host, parts[len(parts)-1])
}

func (r *Resolver) resolve(ctx context.Context, binding config.SecretBinding) ([]byte, error) {
	scheme, backendRef, err := parseReference(binding.Ref)
	if err != nil {
		return nil, err
	}
	if scheme == "env" {
		value, ok := os.LookupEnv(backendRef)
		if !ok {
			return nil, fmt.Errorf("environment secret %q is not set", backendRef)
		}
		if value == "" {
			return nil, errors.New("provider returned an empty secret")
		}
		return []byte(value), nil
	}
	cacheKey := binding.Ref
	now := time.Now()
	if scheme != "env" && binding.TTL > 0 {
		r.mu.Lock()
		entry, ok := r.cache[cacheKey]
		if ok && now.Before(entry.expiresAt) {
			value := append([]byte(nil), entry.value...)
			r.mu.Unlock()
			return value, nil
		}
		r.mu.Unlock()
	}

	backend := r.backends[scheme]
	if backend == nil {
		return nil, fmt.Errorf("%w: %s", ErrProviderMissing, scheme)
	}
	value, err := backend.Get(ctx, backendRef)
	if err != nil {
		return nil, fmt.Errorf("fetch from %s: %w", scheme, err)
	}
	if len(value) == 0 {
		return nil, errors.New("provider returned an empty secret")
	}

	value = append([]byte(nil), value...)
	if scheme != "env" && binding.TTL > 0 {
		r.mu.Lock()
		for key, entry := range r.cache {
			if !now.Before(entry.expiresAt) {
				delete(r.cache, key)
			}
		}
		r.cache[cacheKey] = cacheEntry{
			value:     append([]byte(nil), value...),
			expiresAt: now.Add(binding.TTL.Std()),
		}
		r.mu.Unlock()
	}
	return value, nil
}

func parseReference(ref string) (scheme, backendRef string, err error) {
	u, err := url.Parse(strings.TrimSpace(ref))
	if err != nil || u.Scheme == "" {
		return "", "", ErrUnsupportedScheme
	}
	scheme = strings.ToLower(u.Scheme)
	switch scheme {
	case "vault", "aws-sm", "gcp-sm", "azure-kv", "k8s", "file", "env":
	default:
		return "", "", fmt.Errorf("%w: %s", ErrUnsupportedScheme, scheme)
	}
	switch scheme {
	case "vault":
		// Accept vault://path#field, where path is the Vault API path and
		// field selects the key in the KV v2 data object.
		backendRef = strings.TrimPrefix(ref, "vault://")
		if backendRef == "" {
			return "", "", fmt.Errorf("%w: empty Vault path", ErrUnsupportedScheme)
		}
	case "aws-sm":
		backendRef = strings.TrimPrefix(ref, "aws-sm://")
	case "gcp-sm":
		backendRef = strings.TrimPrefix(ref, "gcp-sm://")
	case "azure-kv":
		backendRef = strings.TrimPrefix(ref, "azure-kv://")
	case "k8s":
		backendRef = strings.TrimPrefix(ref, "k8s://")
	case "file", "env":
		backendRef = strings.TrimPrefix(ref, scheme+"://")
	}
	if strings.TrimSpace(backendRef) == "" {
		return "", "", fmt.Errorf("%w: empty reference", ErrUnsupportedScheme)
	}
	return scheme, backendRef, nil
}

func injectJSONPath(body []byte, path, value string) ([]byte, error) {
	if len(body) == 0 {
		return nil, errors.New("JSON body injection requires a non-empty JSON object")
	}
	parts := strings.Split(path, ".")
	for _, part := range parts {
		if part == "" || strings.ContainsAny(part, "[]") {
			return nil, errors.New("body target must be a dotted object path")
		}
	}

	var root any
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return nil, fmt.Errorf("decode JSON body: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		return nil, errors.New("JSON body contains multiple values")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("decode trailing JSON body: %w", err)
	}
	object, ok := root.(map[string]any)
	if !ok {
		return nil, errors.New("JSON body injection requires an object")
	}
	current := object
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part]
		if !ok {
			child := make(map[string]any)
			current[part] = child
			current = child
			continue
		}
		child, ok := next.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("body path component %q is not an object", part)
		}
		current = child
	}
	current[parts[len(parts)-1]] = value
	encoded, err := json.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("encode JSON body: %w", err)
	}
	return encoded, nil
}
