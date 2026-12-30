package config

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validConfig = `
port: 16001
log_level: debug
throughput:
  max_concurrent_connections: 64
rules:
  - endpoint:
      type: wildcard
      value: "*.example.com"
    rule:
      redirect_port: 16001
      mark: 2000
      mitm_hosts: ["api.github.com", "*.openai.com"]
      mitm_ca_cert: /tmp/lightrail-test-ca.crt
      mitm_ca_key: /tmp/lightrail-test-ca.key
      exclude_cidrs: ["127.0.0.0/8", "169.254.169.254/32"]
      upstream_timeout: 5s
      max_request_bytes: 1024
      max_response_bytes: 2048
      cache_ttl: 10s
      masking:
        - name: redact-pii
          direction: both
          headers: ["X-User-SSN"]
          query: ["ssn"]
          json_paths: ["params.ssn", "result.items.*.email"]
          patterns: ['\bEMP-\d{6}\b']
          pii: [email, credit_card, ssn]
          strategy: partial
          keep_prefix: 0
          keep_suffix: 4
          mask_char: "*"
        - name: hash-ids
          direction: response
          json_paths: ["result.user_id"]
          strategy: hash
          hash_prefix: "sha256:"
          hash_length: 16
      schema:
        type: object
        required: [jsonrpc, method]
        properties:
          jsonrpc: { const: "2.0" }
          method: { type: string }
  - endpoint:
      value: api.github.com
    rule:
      redirect_port: 16001
      mark: 1337
      upstream_timeout: 30s
  - endpoint:
      value: example.com
    rule:
secrets_provider:
  - provider:
      vault:
        address: https://vault.internal
        namespace: corp
        auth:
          method: kubernetes
          role: lightrail
    bindings:
      - name: github-token
        endpoint: { type: exact, value: api.github.com }
        ref: "vault://secret/data/agents/github#token"
        inject: { header: Authorization, prefix: "Bearer " }
        ttl: 5m
  - provider:
      aws:
        region: us-east-1
    bindings:
      - name: local-key
        endpoint: { type: exact, value: api.github.com }
        ref: "env://LOCAL_KEY"
        inject: { header: X-Local-Key }
  - provider:
      gcp:
        project: corp-prod
  - provider:
      azure:
        vault_url: https://corp.vault.azure.net
  - provider:
      kubernetes:
        namespace: agents
  - provider:
      file:
        path: /var/lib/lightrail/secrets.enc
        key_env: LIGHTRAIL_MASTER_KEY
tracing:
  service_name: lightrail-test
  otlp_endpoint: "otel-collector:4317"
  insecure: true
  headers:
    x-tenant: test
  sample_ratio: 0.5
`

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return path
}

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validConfig))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	if cfg.Port != 16001 || cfg.LogLevel != LogLevelDebug {
		t.Fatalf("root = %#v", cfg)
	}
	if cfg.Throughput.MaxConcurrentConnections != 64 {
		t.Fatalf("max_concurrent_connections = %d, want 64", cfg.Throughput.MaxConcurrentConnections)
	}
	if len(cfg.Rules) != 3 {
		t.Fatalf("rules = %#v, want 3", cfg.Rules)
	}

	first := cfg.Rules[0]
	if first.Endpoint.Type == nil || *first.Endpoint.Type != "wildcard" || first.Endpoint.Value != "*.example.com" {
		t.Fatalf("endpoint = %#v", first.Endpoint)
	}
	if first.Rule == nil || first.Rule.RedirectPort != 16001 || first.Rule.Mark != 2000 {
		t.Fatalf("traffic = %#v", first.Rule)
	}
	if first.Rule.UpstreamTimeout.Std() != 5*time.Second {
		t.Fatalf("upstream_timeout = %v, want 5s", first.Rule.UpstreamTimeout.Std())
	}
	if first.Rule.MaxRequestBytes != 1024 || first.Rule.MaxResponseBytes != 2048 {
		t.Fatalf("traffic limits = %#v", first.Rule)
	}

	secrets := cfg.SecretsProvider[0]
	if secrets.Provider.Vault == nil || secrets.Provider.Vault.Auth.Role != "lightrail" {
		t.Fatalf("vault provider = %#v", secrets.Provider.Vault)
	}
	if len(secrets.Bindings) != 1 {
		t.Fatalf("bindings = %#v", secrets.Bindings)
	}
	if secrets.Bindings[0].TTL.Std() != 5*time.Minute {
		t.Fatalf("binding ttl = %v, want 5m", secrets.Bindings[0].TTL.Std())
	}
	if secrets.Bindings[0].Inject.Header != "Authorization" {
		t.Fatalf("binding inject = %#v", secrets.Bindings[0].Inject)
	}
	if got := secrets.Bindings[0].Endpoint.Value; got != "api.github.com" {
		t.Fatalf("binding endpoint = %q", got)
	}

	tracing := cfg.Tracing
	if tracing == nil || tracing.ServiceName != "lightrail-test" || tracing.OTLPEndpoint != "otel-collector:4317" {
		t.Fatalf("tracing = %#v", tracing)
	}
	if tracing.SampleRatio != 0.5 || !tracing.Insecure || tracing.Headers["x-tenant"] != "test" {
		t.Fatalf("tracing = %#v", tracing)
	}

	second := cfg.Rules[1]
	if second.Endpoint.Type != nil || second.Endpoint.Value != "api.github.com" {
		t.Fatalf("second endpoint = %#v", second.Endpoint)
	}
	if second.Rule == nil || second.Rule.RedirectPort != 16001 || second.Rule.Mark != 1337 {
		t.Fatalf("second traffic defaults = %#v", second.Rule)
	}
	if second.Rule.UpstreamTimeout.Std() != 30*time.Second {
		t.Fatalf("second upstream_timeout = %v, want 30s", second.Rule.UpstreamTimeout.Std())
	}
	if second.Rule.MaxRequestBytes != 1<<20 || second.Rule.MaxResponseBytes != 8<<20 {
		t.Fatalf("second traffic limits = %#v", second.Rule)
	}

	third := cfg.Rules[2]
	if third.Endpoint.Value != "example.com" {
		t.Fatalf("third endpoint = %#v", third.Endpoint)
	}
	if third.Rule == nil || third.Rule.RedirectPort != 16001 || third.Rule.Mark != 1337 {
		t.Fatalf("third traffic defaults = %#v", third.Rule)
	}
	if third.Rule.UpstreamTimeout.Std() != 30*time.Second {
		t.Fatalf("third upstream_timeout = %v, want 30s", third.Rule.UpstreamTimeout.Std())
	}
	if third.Rule.MaxRequestBytes != 1<<20 || third.Rule.MaxResponseBytes != 8<<20 {
		t.Fatalf("third traffic limits = %#v", third.Rule)
	}
}

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]byte("{}\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	if cfg.Port != 15001 || cfg.LogLevel != LogLevelInfo {
		t.Fatalf("root defaults = %#v", cfg)
	}
	if cfg.Throughput.MaxConcurrentConnections != 1024 {
		t.Fatalf("throughput default = %d", cfg.Throughput.MaxConcurrentConnections)
	}
	if len(cfg.Rules) != 0 {
		t.Fatalf("rules = %#v, want none", cfg.Rules)
	}
	if cfg.Cache.Backend != CacheBackendInmem {
		t.Fatalf("cache.backend = %q, want %q", cfg.Cache.Backend, CacheBackendInmem)
	}
}

func TestParseCacheBackends(t *testing.T) {
	tests := []struct {
		name    string
		doc     string
		want    string
		backend string
	}{
		{
			name:    "redis",
			doc:     "cache: { backend: redis, redis: { addr: \"redis:6379\", db: 2, prefix: \"lr:\", tls: true } }\n",
			backend: CacheBackendRedis,
		},
		{
			name:    "pebble",
			doc:     "cache: { backend: pebble, pebble: { path: /var/lib/lightrail/cache } }\n",
			backend: CacheBackendPebble,
		},
		{
			name:    "rocks alias",
			doc:     "cache: { backend: rocks, pebble: { path: /var/lib/lightrail/cache } }\n",
			backend: CacheBackendPebble,
		},
		{
			name:    "case and whitespace",
			doc:     "cache: { backend: \" Redis \", redis: { addr: \"redis:6379\" } }\n",
			backend: CacheBackendRedis,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.doc))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if cfg.Cache.Backend != tc.backend {
				t.Fatalf("cache.backend = %q, want %q", cfg.Cache.Backend, tc.backend)
			}
		})
	}
}

func TestMetricsDisabledByDefault(t *testing.T) {
	cfg, err := Parse([]byte("rules:\n  - endpoint: { value: example.com }\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Metrics != nil {
		t.Fatalf("metrics should be disabled when omitted, got %#v", cfg.Metrics)
	}
}

func TestMetricsOTLPDefaults(t *testing.T) {
	cfg, err := Parse([]byte("metrics: { otlp_endpoint: \"collector:4317\" }\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Metrics == nil {
		t.Fatal("metrics block was dropped")
	}
	if cfg.Metrics.ServiceName != "lightrail" {
		t.Errorf("service_name = %q; want lightrail", cfg.Metrics.ServiceName)
	}
	if cfg.Metrics.Interval.Std() != 15*time.Second {
		t.Errorf("interval = %v; want 15s", cfg.Metrics.Interval.Std())
	}
	if !cfg.Metrics.RuntimeEnabled() {
		t.Error("runtime metrics should default to enabled")
	}
	if cfg.Metrics.PrometheusEnabled() {
		t.Error("prometheus should be disabled unless prometheus_port is set")
	}
}

func TestMetricsPrometheusOnly(t *testing.T) {
	// A scrape endpoint alone is a valid configuration: no collector needed.
	cfg, err := Parse([]byte("metrics: { prometheus_port: 9090 }\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if !cfg.Metrics.PrometheusEnabled() {
		t.Fatal("prometheus should be enabled")
	}
	if cfg.Metrics.PrometheusPath != "/metrics" {
		t.Errorf("prometheus_path = %q; want /metrics", cfg.Metrics.PrometheusPath)
	}
}

func TestMetricsBothExporters(t *testing.T) {
	cfg, err := Parse([]byte("metrics: { otlp_endpoint: \"collector:4317\", prometheus_port: 9090, insecure: true, interval: \"5s\" }\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Metrics.OTLPEndpoint != "collector:4317" || !cfg.Metrics.PrometheusEnabled() {
		t.Fatalf("metrics = %#v", cfg.Metrics)
	}
	if !cfg.Metrics.Insecure {
		t.Error("insecure should be true")
	}
	if cfg.Metrics.Interval.Std() != 5*time.Second {
		t.Errorf("interval = %v; want 5s", cfg.Metrics.Interval.Std())
	}
}

func TestMetricsPrometheusPathNormalization(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{"leading slash added", "metrics: { prometheus_port: 9090, prometheus_path: \"prom\" }\n", "/prom"},
		{"whitespace trimmed", "metrics: { prometheus_port: 9090, prometheus_path: \"  /m  \" }\n", "/m"},
		{"explicit path kept", "metrics: { prometheus_port: 9090, prometheus_path: \"/internal/m\" }\n", "/internal/m"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.doc))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if cfg.Metrics.PrometheusPath != tc.want {
				t.Fatalf("prometheus_path = %q; want %q", cfg.Metrics.PrometheusPath, tc.want)
			}
		})
	}
}

func TestMetricsRuntimeOptOut(t *testing.T) {
	cfg, err := Parse([]byte("metrics: { prometheus_port: 9090, include_runtime: false }\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Metrics.RuntimeEnabled() {
		t.Error("include_runtime: false should disable runtime metrics")
	}
}

func TestMetricsInvalidValues(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{
			name: "no exporter configured",
			doc:  "metrics: {}\n",
			want: "requires otlp_endpoint or prometheus_port",
		},
		{
			name: "prometheus port collides with egress listener",
			doc:  "port: 15001\nmetrics: { prometheus_port: 15001 }\n",
			want: "must differ from port",
		},
		{
			name: "prometheus port out of range",
			doc:  "metrics: { prometheus_port: 70000 }\n",
			want: "metrics.prometheus_port must be between 1 and 65535",
		},
		{
			name: "negative prometheus port",
			doc:  "metrics: { prometheus_port: -1 }\n",
			want: "metrics.prometheus_port must be between 1 and 65535",
		},
		{
			name: "path with query",
			doc:  "metrics: { prometheus_port: 9090, prometheus_path: \"/m?x=1\" }\n",
			want: "must not contain whitespace",
		},
		{
			name: "path with fragment",
			doc:  "metrics: { prometheus_port: 9090, prometheus_path: \"/m#frag\" }\n",
			want: "must not contain whitespace",
		},
		{
			name: "non-positive interval",
			doc:  "metrics: { prometheus_port: 9090, interval: \"-5s\" }\n",
			want: "interval must be > 0",
		},
		{
			name: "malformed otlp endpoint",
			doc:  "metrics: { otlp_endpoint: \"http://not a host\" }\n",
			want: "otlp_endpoint",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			if err == nil {
				t.Fatalf("Parse() accepted invalid config: %s", tc.doc)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse() error = %v; want substring %q", err, tc.want)
			}
		})
	}
}

func TestMetricsCustomServiceNameAndHeaders(t *testing.T) {
	doc := "metrics:\n  service_name: lr-prod\n  otlp_endpoint: \"collector:4317\"\n  headers:\n    x-tenant: production\n"
	cfg, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Metrics.ServiceName != "lr-prod" {
		t.Errorf("service_name = %q; want lr-prod", cfg.Metrics.ServiceName)
	}
	if cfg.Metrics.Headers["x-tenant"] != "production" {
		t.Errorf("headers = %#v", cfg.Metrics.Headers)
	}
}

func TestRuleDefaults(t *testing.T) {
	cfg, err := Parse([]byte("rules:\n  - endpoint: { value: example.com }\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(cfg.Rules) != 1 {
		t.Fatalf("rules = %#v", cfg.Rules)
	}

	if cfg.Rules[0].Rule == nil {
		t.Fatal("omitted rule was not normalized to defaults")
	}
	if cfg.Rules[0].Rule.RedirectPort != 15001 || cfg.Rules[0].Rule.Mark != 1337 {
		t.Fatalf("traffic defaults = %#v", cfg.Rules[0].Rule)
	}
	if cfg.Rules[0].Rule.UpstreamTimeout.Std() != 30*time.Second {
		t.Fatalf("upstream_timeout = %v, want 30s", cfg.Rules[0].Rule.UpstreamTimeout.Std())
	}
	if cfg.Rules[0].Rule.MaxRequestBytes != 1<<20 || cfg.Rules[0].Rule.MaxResponseBytes != 8<<20 {
		t.Fatalf("traffic limits = %#v", cfg.Rules[0].Rule)
	}
}

func TestParseRedirectPortFollowsListener(t *testing.T) {
	cfg, err := Parse([]byte("port: 17001\nrules:\n  - endpoint: { value: example.com }\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Rules[0].Rule == nil || cfg.Rules[0].Rule.RedirectPort != 17001 {
		t.Fatalf("redirect_port = %d, want 17001", cfg.Rules[0].Rule.RedirectPort)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	docs := map[string]string{
		"root":     "bogus: true\n",
		"rule":     "rules:\n  - bogus: 1\n",
		"endpoint": "rules:\n  - endpoint:\n      bogus: 1\n",
		"tracing":  "tracing:\n  bogus: 1\n",
		"cache":    "cache:\n  bogus: 1\n",
		"masking":  "rules:\n  - endpoint: { value: example.com }\n    rule:\n      masking:\n        - pii: [email]\n          bogus: 1\n",
		"binding":  "secrets_provider:\n  - provider: {}\n    bindings:\n      - name: x\n        endpoint: { value: example.com }\n        ref: env://X\n        inject: { header: X }\n        bogus: 1\n",
	}
	for name, doc := range docs {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(doc))
			if err == nil || !strings.Contains(err.Error(), "field bogus not found") {
				t.Fatalf("Parse() error = %v, want unknown field", err)
			}
		})
	}
}

func TestParseRejectsEmptyAndMultipleDocuments(t *testing.T) {
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("Parse(nil) error = %v, want empty", err)
	}
	if _, err := Parse([]byte("port: 15001\n---\nport: 15002\n")); err == nil || !strings.Contains(err.Error(), "multiple YAML documents") {
		t.Fatalf("Parse() error = %v, want multiple documents", err)
	}
}

func TestParseInvalidValues(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{"port", "port: 70000\n", "port must be between"},
		{"log level", "log_level: verbose\n", "log_level must be"},
		{"throughput", "throughput: { max_concurrent_connections: 0 }\n", "max_concurrent_connections must be > 0"},
		{"endpoint value", "rules:\n  - endpoint: { value: \"\" }\n", "value is required"},
		{"endpoint type", "rules:\n  - endpoint: { type: glob, value: example.com }\n", "type must be exact"},
		{"endpoint exact wildcard", "rules:\n  - endpoint: { type: exact, value: \"*.example.com\" }\n", "contains a wildcard"},
		{"endpoint regexp", "rules:\n  - endpoint: { type: regexp, value: \"[\" }\n", "not a valid regular expression"},
		{"redirect mismatch", "port: 15001\nrules:\n  - endpoint: { value: example.com }\n    rule:\n      redirect_port: 15002\n", "must match port"},
		{"mark", "rules:\n  - endpoint: { value: example.com }\n    rule:\n      mark: -1\n", "mark must be between"},
		{"cidr", "rules:\n  - endpoint: { value: example.com }\n    rule:\n      exclude_cidrs: [not-a-cidr]\n", "not a valid CIDR"},
		{"mitm broad", "rules:\n  - endpoint: { value: example.com }\n    rule:\n      mitm_hosts: [\"*\"]\n", "too broad"},
		{"timeout", "rules:\n  - endpoint: { value: example.com }\n    rule:\n      upstream_timeout: -1s\n", "upstream_timeout must be > 0"},
		{"request bytes", "rules:\n  - endpoint: { value: example.com }\n    rule:\n      max_request_bytes: -1\n", "max_request_bytes must be > 0"},
		{"duplicate binding", `
secrets_provider:
  - provider: {}
    bindings:
      - name: token
        endpoint: { value: example.com }
        ref: env://A
        inject: { header: A }
      - name: token
        endpoint: { value: example.com }
        ref: env://B
        inject: { header: B }
`, "duplicated"},
		{"two inject targets", `
secrets_provider:
  - provider: {}
    bindings:
      - name: token
        endpoint: { value: example.com }
        ref: env://A
        inject: { header: A, query: b }
`, "exactly one of"},
		{"unsupported scheme", `
secrets_provider:
  - provider: {}
    bindings:
      - name: token
        endpoint: { value: example.com }
        ref: "s3://bucket/key"
        inject: { header: A }
`, "unsupported scheme"},
		{"provider missing", `
secrets_provider:
  - provider: {}
    bindings:
      - name: token
        endpoint: { value: example.com }
        ref: "vault://secret/data/x#token"
        inject: { header: A }
`, "provider is not configured"},
		{"sample ratio", "tracing: { service_name: test, sample_ratio: 1.5 }\n", "sample_ratio must be between"},
		{"tracing endpoint", "tracing: { service_name: test, otlp_endpoint: \"bad endpoint\" }\n", "host:port"},
		{"vault address", `
secrets_provider:
  - provider:
      vault:
        address: not-a-url
        auth: { method: token }
`, "must be an absolute URL"},
		{"vault role", `
secrets_provider:
  - provider:
      vault:
        address: https://vault.internal
        auth: { method: kubernetes }
`, "auth.role is required"},
		{"file key", `
secrets_provider:
  - provider:
      file: { path: /tmp/secrets.enc }
`, "requires key_env or key_file"},
		{"unsupported injection", `
secrets_provider:
  - provider: {}
    bindings:
      - name: token
        endpoint: { value: example.com }
        ref: env://TOKEN
        inject: { env: TOKEN }
`, "unsupported for outbound HTTP"},
		{"azure https", `
secrets_provider:
  - provider:
      azure: { vault_url: "http://vault.azure.net" }
`, "must use https"},
		{"cache backend", "cache: { backend: memcached }\n", "cache.backend must be"},
		{"cache redis block", "cache: { backend: redis }\n", "cache.redis is required"},
		{"cache redis addr", "cache: { backend: redis, redis: {} }\n", "cache.redis.addr is required"},
		{"cache redis db", "cache: { backend: redis, redis: { addr: \"localhost:6379\", db: -1 } }\n", "cache.redis.db must be >= 0"},
		{"cache pebble block", "cache: { backend: pebble }\n", "cache.pebble is required"},
		{"cache pebble path", "cache: { backend: pebble, pebble: {} }\n", "cache.pebble.path is required"},
		{"cache stale redis block", "cache: { backend: inmem, redis: { addr: \"localhost:6379\" } }\n", "cache.redis is set but cache.backend"},
		{"cache stale pebble block", "cache: { backend: inmem, pebble: { path: /tmp/c } }\n", "cache.pebble is set but cache.backend"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			if err == nil {
				t.Fatal("Parse() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse() error = %q, want substring %q", err, tc.want)
			}
		})
	}
}

func TestLoadAndMustLoad(t *testing.T) {
	path := writeConfig(t, validConfig)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Port != 16001 {
		t.Fatalf("Port = %d, want 16001", cfg.Port)
	}

	if err := flag.Set("config", path); err != nil {
		t.Fatalf("flag.Set(config) error = %v", err)
	}
	must := MustLoad()
	if must == nil || must.Port != 16001 || must.ConfigPath != path {
		t.Fatalf("MustLoad() = %#v", must)
	}
}

func TestMustLoadPanicsOnError(t *testing.T) {
	path := writeConfig(t, "port: 70000\n")
	if err := flag.Set("config", path); err != nil {
		t.Fatalf("flag.Set(config) error = %v", err)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("MustLoad() did not panic")
		}
	}()
	_ = MustLoad()
}

func TestMustLoadPanicsOnMissingFile(t *testing.T) {
	if err := flag.Set("config", filepath.Join(t.TempDir(), "missing.yaml")); err != nil {
		t.Fatalf("flag.Set(config) error = %v", err)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("MustLoad() did not panic")
		}
	}()
	_ = MustLoad()
}

func TestDurationRoundTrip(t *testing.T) {
	cfg, err := Parse([]byte("rules:\n  - endpoint: { value: example.com }\n    rule:\n      upstream_timeout: 250ms\n"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Rules[0].Rule.UpstreamTimeout.Std() != 250*time.Millisecond {
		t.Fatalf("upstream_timeout = %v, want 250ms", cfg.Rules[0].Rule.UpstreamTimeout.Std())
	}
	value, err := cfg.Rules[0].Rule.UpstreamTimeout.MarshalYAML()
	if err != nil {
		t.Fatalf("MarshalYAML() error = %v", err)
	}
	if value != "250ms" {
		t.Fatalf("MarshalYAML() = %v, want 250ms", value)
	}
}

func TestDurationRejectsNonString(t *testing.T) {
	_, err := Parse([]byte("rules:\n  - endpoint: { value: example.com }\n    rule:\n      upstream_timeout: 30\n"))
	if err == nil || !strings.Contains(err.Error(), "must be a string") {
		t.Fatalf("Parse() error = %v, want string requirement", err)
	}
}
