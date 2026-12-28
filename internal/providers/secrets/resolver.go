package secrets

import (
	"context"
	"encoding/json"
	e "errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/logger"
	"github.com/alserok/lightrail/internal/utils/matchers"
	"github.com/alserok/lightrail/internal/utils/requestmatch"
	"go.opentelemetry.io/otel/trace"
)

// Resolver resolves configured bindings and injects their values into HTTP
// requests. Secret values are never included in returned errors.
type Resolver struct {
	bindings map[string]config.SecretBinding
	backends map[string]Provider
	cache    map[string]cacheEntry
	mu       sync.Mutex
	inflight map[string]*fetchCall
	audit    bool
	stop     chan struct{}
	closeMu  sync.Once
	wg       sync.WaitGroup
	leases   map[string]chan struct{}
}

type cacheEntry struct {
	value      []byte
	expiresAt  time.Time
	refreshAt  time.Time
	staleUntil time.Time
	leaseID    string
}

type fetchCall struct {
	done  chan struct{}
	value []byte
	err   error
}

// SetAudit enables structured audit logs naming injected bindings (never
// values), tied to the request's trace/span and route.
func (r *Resolver) SetAudit(enabled bool) {
	if r != nil {
		r.audit = enabled
	}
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
		inflight: make(map[string]*fetchCall),
		stop:     make(chan struct{}),
		leases:   make(map[string]chan struct{}),
	}

	for scheme, backend := range backends {
		if backend == nil {
			return nil, fmt.Errorf("secret provider %q is nil", scheme)
		}
		r.backends[strings.ToLower(scheme)] = backend
	}

	for _, binding := range bindings {
		if strings.TrimSpace(binding.Name) == "" {
			return nil, e.New("secret binding name is empty")
		}
		if _, exists := r.bindings[binding.Name]; exists {
			return nil, fmt.Errorf("duplicate secret binding %q", binding.Name)
		}
		scheme, _, err := parseReference(binding.Ref)
		if err != nil {
			return nil, fmt.Errorf("binding %q: %w", binding.Name, err)
		}
		if scheme != "env" && r.backends[scheme] == nil {
			return nil, fmt.Errorf("%w: %s", errors.ErrProviderMissing, scheme)
		}
		r.bindings[binding.Name] = binding
	}
	return r, nil
}

// Inject resolves bindings for a request identified only by host. It is kept
// for compatibility; HTTP handlers should use InjectRequest so method/path/
// header match constraints and audit metadata are available.
func (r *Resolver) Inject(ctx context.Context, host string, reqURL *url.URL, headers map[string][]string, body []byte) (map[string][]string, []byte, error) {
	h, b, _, err := r.InjectRequest(ctx, host, "", "", reqURL, headers, body)
	return h, b, err
}

// InjectRequest resolves matching bindings and applies their configured
// injection targets. bindings with a match block are evaluated against the
// request method, path, headers and query. It returns the names of injected
// bindings (never their values) for audit logging.
func (r *Resolver) InjectRequest(ctx context.Context, host, method, path string, reqURL *url.URL, headers map[string][]string, body []byte) (map[string][]string, []byte, []string, error) {
	if r == nil {
		return headers, body, nil, nil
	}

	var query url.Values
	if reqURL != nil {
		query = reqURL.Query()
	}
	matched := make([]config.SecretBinding, 0, len(r.bindings))
	for _, binding := range r.bindings {
		if endpointMatches(binding.Endpoint, host) && requestmatch.Match(binding.Match, method, path, http.Header(headers), query) {
			matched = append(matched, binding)
		}
	}

	resolved := make(map[string][]byte, len(matched))
	names := make([]string, 0, len(matched))
	for _, binding := range matched {
		name := binding.Name
		value, err := r.resolve(ctx, binding)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("resolve binding %q: %w", name, err)
		}
		resolved[name] = value
		names = append(names, name)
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
				return nil, nil, nil, e.New("query injection requires an HTTP URL")
			}
			query := reqURL.Query()
			query.Set(binding.Inject.Query, binding.Inject.Prefix+string(value))
			reqURL.RawQuery = query.Encode()
		case binding.Inject.Body != "":
			var err error
			body, err = injectJSONPath(body, binding.Inject.Body, binding.Inject.Prefix+string(value))
			if err != nil {
				return nil, nil, nil, fmt.Errorf("inject binding %q into JSON body: %w", binding.Name, err)
			}
		case binding.Inject.Env != "":
			return nil, nil, nil, e.New("environment injection is not supported for outbound HTTP requests")
		case binding.Inject.Metadata != "":
			return nil, nil, nil, e.New("metadata injection is not supported for outbound HTTP requests")
		default:
			return nil, nil, nil, fmt.Errorf("binding %q has no supported injection target", binding.Name)
		}
	}

	if r.audit && len(names) > 0 {
		sc := trace.SpanContextFromContext(ctx)
		logger.UnwrapContext(ctx).Info("audit secret injected",
			"event", "secret_injected",
			"bindings", names,
			"host", host,
			"method", method,
			"path", path,
			"trace_id", sc.TraceID().String(),
			"span_id", sc.SpanID().String(),
		)
	}
	return headers, body, names, nil
}

func endpointMatches(endpoint config.Endpoint, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	pattern := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(endpoint.Value)), ".")
	if endpoint.Type == nil || strings.EqualFold(strings.TrimSpace(*endpoint.Type), "exact") {
		return host == pattern
	}
	switch strings.ToLower(strings.TrimSpace(*endpoint.Type)) {
	case "wildcard":
		return matchers.Wildcard(pattern, host)
	case "regexp":
		matched, err := regexp.MatchString("(?i)"+pattern, host)
		return err == nil && matched
	default:
		return false
	}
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
			return nil, e.New("provider returned an empty secret")
		}
		return []byte(value), nil
	}

	cacheKey := binding.Ref
	now := time.Now()
	var stale []byte
	var staleOK bool
	if binding.TTL > 0 {
		r.mu.Lock()
		entry, ok := r.cache[cacheKey]
		if ok {
			if now.Before(entry.refreshAt) {
				value := append([]byte(nil), entry.value...)
				r.mu.Unlock()
				return value, nil
			}
			if now.Before(entry.staleUntil) {
				stale = append([]byte(nil), entry.value...)
				staleOK = true
			}
		}
		r.mu.Unlock()
	}

	value, err := r.fetch(ctx, scheme, backendRef, cacheKey, binding, now)
	if err != nil {
		if staleOK {
			return stale, nil
		}
		return nil, err
	}
	return value, nil
}

func (r *Resolver) fetch(ctx context.Context, scheme, backendRef, cacheKey string, binding config.SecretBinding, now time.Time) ([]byte, error) {
	// Collapse concurrent refreshes of the same reference into one provider
	// call so lease rotation does not thundering-herd the backend.
	r.mu.Lock()
	if call, ok := r.inflight[cacheKey]; ok {
		r.mu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.err
			}
			return append([]byte(nil), call.value...), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &fetchCall{done: make(chan struct{})}
	r.inflight[cacheKey] = call
	r.mu.Unlock()

	backend := r.backends[scheme]
	var (
		value      []byte
		leaseID    string
		leaseDur   time.Duration
		leaseRenew bool
		err        error
	)
	if backend == nil {
		err = fmt.Errorf("%w: %s", errors.ErrProviderMissing, scheme)
	} else if lp, ok := backend.(LeaseProvider); ok {
		var sec Secret
		sec, err = lp.GetWithLease(ctx, backendRef)
		value = sec.Value
		leaseID = sec.LeaseID
		leaseDur = sec.LeaseDuration
		leaseRenew = sec.Renewable
		if err == nil && len(value) == 0 {
			err = e.New("provider returned an empty secret")
		}
		if err != nil {
			err = fmt.Errorf("fetch from %s: %w", scheme, err)
		}
	} else {
		value, err = backend.Get(ctx, backendRef)
		if err == nil && len(value) == 0 {
			err = e.New("provider returned an empty secret")
		}
		if err != nil {
			err = fmt.Errorf("fetch from %s: %w", scheme, err)
		}
	}
	value = append([]byte(nil), value...)

	r.mu.Lock()
	delete(r.inflight, cacheKey)
	call.value = append([]byte(nil), value...)
	call.err = err
	close(call.done)
	startLease := false
	if err == nil && binding.TTL > 0 {
		ttl := binding.TTL.Std()
		if leaseRenew && leaseDur > 0 {
			// A renewable dynamic lease is authoritative for lifetime; rotate
			// before its expiry even when the binding TTL is longer.
			if leaseDur < ttl {
				ttl = leaseDur
			}
		}
		expires := now.Add(ttl)
		refreshAt := expires.Add(-binding.RefreshBefore.Std())
		if refreshAt.After(expires) {
			refreshAt = expires
		}
		if binding.RefreshBefore.Std() != 0 && refreshAt.Before(now) {
			refreshAt = now
		}
		staleUntil := expires.Add(binding.StaleTTL.Std())
		r.cache[cacheKey] = cacheEntry{
			value:      append([]byte(nil), value...),
			expiresAt:  expires,
			refreshAt:  refreshAt,
			staleUntil: staleUntil,
			leaseID:    leaseID,
		}
		for key, entry := range r.cache {
			if !now.Before(entry.staleUntil) {
				delete(r.cache, key)
			}
		}
		if leaseID != "" && leaseRenew && leaseDur > 0 {
			if _, ok := backend.(LeaseRenewer); ok {
				startLease = true
			}
		}
	}
	r.mu.Unlock()

	if startLease {
		r.startLeaseRenewal(cacheKey, backend.(LeaseRenewer), leaseID, leaseDur, binding, now)
	}
	if err != nil {
		return nil, err
	}
	return value, nil
}

// Close stops background lease renewals. It is safe to call more than once.
func (r *Resolver) Close() error {
	if r == nil {
		return nil
	}
	r.closeMu.Do(func() {
		close(r.stop)
		r.mu.Lock()
		for key, ch := range r.leases {
			close(ch)
			delete(r.leases, key)
		}
		r.mu.Unlock()
		r.wg.Wait()
	})
	return nil
}

func (r *Resolver) startLeaseRenewal(cacheKey string, renewer LeaseRenewer, leaseID string, leaseDur time.Duration, binding config.SecretBinding, fetchedAt time.Time) {
	interval := leaseDur / 2
	if interval <= 0 {
		return
	}
	cancel := make(chan struct{})
	r.mu.Lock()
	if old, ok := r.leases[cacheKey]; ok {
		close(old)
	}
	r.leases[cacheKey] = cancel
	r.mu.Unlock()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-cancel:
				return
			case <-timer.C:
				ctx, cancelFn := context.WithTimeout(context.Background(), 10*time.Second)
				newDur, err := renewer.RenewLease(ctx, leaseID, leaseDur)
				cancelFn()
				if err != nil || newDur <= 0 {
					// Drop cached value so the next request fetches a fresh
					// credential (subject to stale_ttl) instead of using a
					// lease that may no longer be valid.
					r.mu.Lock()
					if entry, ok := r.cache[cacheKey]; ok && entry.leaseID == leaseID {
						if !time.Now().Before(entry.staleUntil) {
							delete(r.cache, cacheKey)
						} else {
							entry.expiresAt = entry.staleUntil
							entry.refreshAt = time.Now()
							r.cache[cacheKey] = entry
						}
					}
					r.mu.Unlock()
					timer.Reset(time.Second)
					continue
				}
				leaseDur = newDur
				now := time.Now()
				r.mu.Lock()
				if entry, ok := r.cache[cacheKey]; ok && entry.leaseID == leaseID {
					entry.expiresAt = now.Add(newDur)
					entry.refreshAt = entry.expiresAt.Add(-binding.RefreshBefore.Std())
					entry.staleUntil = entry.expiresAt.Add(binding.StaleTTL.Std())
					r.cache[cacheKey] = entry
				}
				r.mu.Unlock()
				timer.Reset(newDur / 2)
			}
		}
	}()
}

func parseReference(ref string) (scheme, backendRef string, err error) {
	u, err := url.Parse(strings.TrimSpace(ref))
	if err != nil || u.Scheme == "" {
		return "", "", errors.ErrUnsupportedScheme
	}
	scheme = strings.ToLower(u.Scheme)
	switch scheme {
	case "vault", "aws-sm", "gcp-sm", "azure-kv", "k8s", "file", "env":
	default:
		return "", "", fmt.Errorf("%w: %s", errors.ErrUnsupportedScheme, scheme)
	}
	switch scheme {
	case "vault":
		// Accept vault://path#field, where path is the Vault API path and
		// field selects the key in the KV v2 data object.
		backendRef = strings.TrimPrefix(ref, "vault://")
		if backendRef == "" {
			return "", "", fmt.Errorf("%w: empty Vault path", errors.ErrUnsupportedScheme)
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
		return "", "", fmt.Errorf("%w: empty reference", errors.ErrUnsupportedScheme)
	}
	return scheme, backendRef, nil
}

func injectJSONPath(body []byte, path, value string) ([]byte, error) {
	if len(body) == 0 {
		return nil, e.New("JSON body injection requires a non-empty JSON object")
	}
	parts := strings.Split(path, ".")
	for _, part := range parts {
		if part == "" || strings.ContainsAny(part, "[]") {
			return nil, e.New("body target must be a dotted object path")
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
		return nil, e.New("JSON body contains multiple values")
	} else if !e.Is(err, io.EOF) {
		return nil, fmt.Errorf("decode trailing JSON body: %w", err)
	}

	object, ok := root.(map[string]any)
	if !ok {
		return nil, e.New("JSON body injection requires an object")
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
