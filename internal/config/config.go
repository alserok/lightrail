// Package config defines Lightrail's configuration schema and loader.
//
// Configuration contains secret references only, never secret values.
package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alserok/lightrail/internal/logger"
	"github.com/alserok/lightrail/internal/utils/schema"
	"gopkg.in/yaml.v3"
)

// Supported log levels.
const (
	LogLevelDebug = "debug"
	LogLevelInfo  = "info"
	LogLevelWarn  = "warn"
	LogLevelError = "error"
)

// Baseline values applied to root fields and to every rule that omits them.
const (
	defaultPort                     = 15001
	defaultMaxConcurrentConnections = 1024
	defaultMark                     = 1337
	defaultServiceName              = "lightrail"
	defaultMetricsPath              = "/metrics"
	defaultConfigPath               = "/etc/lightrail/config.yaml"
)

var (
	configPathFlag      = flag.String("config", defaultConfigPath, "path to the configuration file")
	installRedirectFlag = flag.Bool("install-redirect", false, "install the transparent netfilter redirect rules in the current network namespace and exit (Linux, requires root/CAP_NET_ADMIN)")
)

var defaultMetricsInterval = 15 * time.Second

var (
	defaultUpstreamTimeout  = 30 * time.Second
	defaultMaxRequestBytes  = int64(1 << 20)
	defaultMaxResponseBytes = int64(8 << 20)
)

// Config is the root Lightrail configuration document.
type Config struct {
	ConfigPath      string            `yaml:"config_path,omitempty"`
	InstallRedirect bool              `yaml:"install_redirect,omitempty"`
	Port            int               `yaml:"port"`
	LogLevel        string            `yaml:"log_level"`
	Throughput      Throughput        `yaml:"throughput"`
	Rules           []Rule            `yaml:"rules"`
	SecretsProvider []SecretsProvider `yaml:"secrets_provider"`
	Tracing         *TracingProvider  `yaml:"tracing"`
	Cache           CacheConfig       `yaml:"cache"`
	Metrics         *MetricsConfig    `yaml:"metrics"`
	DNS             *DNSConfig        `yaml:"dns,omitempty"`
	Audit           *AuditConfig      `yaml:"audit,omitempty"`
}

// MetricsConfig configures OpenTelemetry metric export. It is disabled when
// omitted. Metrics are pushed over OTLP/gRPC like traces; a Prometheus
// exposition endpoint can additionally be enabled for pull-based scraping.
type MetricsConfig struct {
	// ServiceName identifies this sidecar in exported metrics. Defaults to
	// "lightrail", matching the tracing provider.
	ServiceName string `yaml:"service_name,omitempty"`
	// OTLPEndpoint is the OTLP/gRPC collector address, e.g. "collector:4317".
	// Required unless prometheus_port is set.
	OTLPEndpoint string `yaml:"otlp_endpoint,omitempty"`
	// Insecure disables TLS on the OTLP connection.
	Insecure bool `yaml:"insecure,omitempty"`
	// Headers are attached to every OTLP export request.
	Headers map[string]string `yaml:"headers,omitempty"`
	// Interval is how often metrics are pushed. Defaults to 15s.
	Interval Duration `yaml:"interval,omitempty"`
	// PrometheusPort additionally serves a /metrics endpoint for scraping.
	// Zero (the default) disables it. Must differ from the egress listener port.
	PrometheusPort int `yaml:"prometheus_port,omitempty"`
	// PrometheusPath defaults to /metrics.
	PrometheusPath string `yaml:"prometheus_path,omitempty"`
	// IncludeRuntime exports Go runtime metrics (goroutines, GC, memory).
	// Enabled by default.
	IncludeRuntime *bool `yaml:"include_runtime,omitempty"`
}

// RuntimeEnabled reports whether Go runtime metrics are wanted.
func (m MetricsConfig) RuntimeEnabled() bool {
	return m.IncludeRuntime == nil || *m.IncludeRuntime
}

// PrometheusEnabled reports whether a scrape endpoint was requested.
func (m MetricsConfig) PrometheusEnabled() bool {
	return m.PrometheusPort != 0
}

// Supported response cache backends.
const (
	CacheBackendInmem  = "inmem"  // process-local, lost on restart
	CacheBackendRedis  = "redis"  // shared across sidecar instances
	CacheBackendPebble = "pebble" // embedded on-disk, survives restarts
)

// CacheConfig selects where upstream responses are cached. Caching only
// happens for rules that opt in with cache_ttl; the backend is shared by all
// of them. Backend failures at runtime are treated as cache misses, so a
// broken cache never blocks egress.
type CacheConfig struct {
	Backend string       `yaml:"backend,omitempty"` // inmem (default), redis, pebble
	Redis   *RedisCache  `yaml:"redis,omitempty"`
	Pebble  *PebbleCache `yaml:"pebble,omitempty"`
}

// RedisCache configures the Redis response cache backend.
type RedisCache struct {
	Addr     string `yaml:"addr"`
	Username string `yaml:"username,omitempty"`
	// PasswordEnv names an environment variable holding the password, keeping
	// secret values out of the configuration file.
	PasswordEnv string `yaml:"password_env,omitempty"`
	DB          int    `yaml:"db,omitempty"`
	Prefix      string `yaml:"prefix,omitempty"`
	TLS         bool   `yaml:"tls,omitempty"`
}

// PebbleCache configures the embedded on-disk response cache backend.
type PebbleCache struct {
	Path string `yaml:"path"`
}

// Throughput bounds how many connections the data plane handles concurrently.
type Throughput struct {
	MaxConcurrentConnections int `yaml:"max_concurrent_connections"`
}

// Rule binds an endpoint match to traffic, secret, and tracing behavior.
type Rule struct {
	Endpoint Endpoint      `yaml:"endpoint"`
	Match    *RequestMatch `yaml:"match,omitempty"`
	Rule     *TrafficRule  `yaml:"rule"`
}

// Endpoint selects the egress requests a rule applies to.
type Endpoint struct {
	Type  *string `yaml:"type"` // exact, regexp, wildcard; nil means exact
	Value string  `yaml:"value"`
}

// Supported masking directions, strategies, and built-in PII detectors.
const (
	MaskDirectionBoth     = "both"
	MaskDirectionRequest  = "request"
	MaskDirectionResponse = "response"

	MaskStrategyPartial = "partial"
	MaskStrategyHash    = "hash"

	MaskPIIEmail      = "email"
	MaskPIICreditCard = "credit_card"
	MaskPIISSN        = "ssn"
	MaskPIIPhone      = "phone"
	MaskPIIIPv4       = "ipv4"
	MaskPIIJWT        = "jwt"
	MaskPIIAPIKey     = "api_key"

	defaultMaskChar   = "*"
	defaultKeepSuffix = 4
	defaultHashPrefix = "sha256:"
	defaultHashLength = 16
)

// TrafficRule configures transparent interception and request limits.
type TrafficRule struct {
	RedirectPort      int                `yaml:"redirect_port"`
	Mark              int                `yaml:"mark"`
	MITMHosts         []string           `yaml:"mitm_hosts,omitempty"`
	MITMCACert        string             `yaml:"mitm_ca_cert,omitempty"`
	MITMCACKey        string             `yaml:"mitm_ca_key,omitempty"`
	ExcludeCIDRs      []string           `yaml:"exclude_cidrs,omitempty"`
	UpstreamTimeout   Duration           `yaml:"upstream_timeout"`
	MaxRequestBytes   int64              `yaml:"max_request_bytes"`
	MaxResponseBytes  int64              `yaml:"max_response_bytes"`
	CacheTTL          Duration           `yaml:"cache_ttl,omitempty"`
	Masking           []MaskRule         `yaml:"masking,omitempty"`
	Schema            any                `yaml:"schema"`
	ResponseSchema    any                `yaml:"response_schema,omitempty"`
	DestinationPolicy *DestinationPolicy `yaml:"destination_policy,omitempty"`
	UpstreamTLS       *UpstreamTLS       `yaml:"upstream_tls,omitempty"`
	MCPPolicy         *MCPPolicy         `yaml:"mcp_policy,omitempty"`
	RateLimit         *RateLimit         `yaml:"rate_limit,omitempty"`
}

// MaskRule configures sensitive data masking on HTTP requests and/or responses
// matched by a TrafficRule.
type MaskRule struct {
	Name       string   `yaml:"name,omitempty"`
	Direction  string   `yaml:"direction,omitempty"`   // both (default), request, response
	Headers    []string `yaml:"headers,omitempty"`     // HTTP header names to mask
	Query      []string `yaml:"query,omitempty"`       // URL query parameter names to mask (requests)
	JSONPaths  []string `yaml:"json_paths,omitempty"`  // dotted JSON paths (supports '*' wildcard segment)
	Patterns   []string `yaml:"patterns,omitempty"`    // custom regular expressions
	PII        []string `yaml:"pii,omitempty"`         // built-in PII detectors
	Strategy   string   `yaml:"strategy,omitempty"`    // partial (default) or hash
	KeepPrefix int      `yaml:"keep_prefix,omitempty"` // leading characters preserved in partial mode
	KeepSuffix *int     `yaml:"keep_suffix,omitempty"` // trailing characters preserved in partial mode (default 4)
	MaskChar   string   `yaml:"mask_char,omitempty"`   // single character for partial mask (default "*")
	HashPrefix *string  `yaml:"hash_prefix,omitempty"` // prefix for hash mode (default "sha256:")
	HashLength int      `yaml:"hash_length,omitempty"` // hex digest length in hash mode, 8..64 (default 16)
}

// SecretsProvider configures secret providers and the bindings that inject values
// into egress traffic.
type SecretsProvider struct {
	Provider Provider        `yaml:"provider"`
	Bindings []SecretBinding `yaml:"bindings,omitempty"`
}

type Provider struct {
	Vault      *VaultProvider      `yaml:"vault,omitempty"`
	AWS        *AWSProvider        `yaml:"aws,omitempty"`
	GCP        *GCPProvider        `yaml:"gcp,omitempty"`
	Azure      *AzureProvider      `yaml:"azure,omitempty"`
	Kubernetes *KubernetesProvider `yaml:"kubernetes,omitempty"`
	File       *FileProvider       `yaml:"file,omitempty"`
}

// VaultProvider configures HashiCorp Vault.
type VaultProvider struct {
	Address   string    `yaml:"address"`
	Namespace string    `yaml:"namespace,omitempty"`
	Auth      VaultAuth `yaml:"auth"`
}

// VaultAuth selects a Vault authentication method.
type VaultAuth struct {
	Method   string `yaml:"method"`
	Role     string `yaml:"role,omitempty"`
	Mount    string `yaml:"mount,omitempty"`
	TokenEnv string `yaml:"token_env,omitempty"`
	// TokenFile provides a path to a Vault token file.
	TokenFile string `yaml:"token_file,omitempty"`
	// JWTEnv names an environment variable containing a JWT for the jwt auth method.
	JWTEnv string `yaml:"jwt_env,omitempty"`
}

// AWSProvider configures AWS Secrets Manager.
type AWSProvider struct {
	Region   string `yaml:"region"`
	Endpoint string `yaml:"endpoint,omitempty"`
}

// GCPProvider configures Google Secret Manager.
type GCPProvider struct {
	Project string `yaml:"project"`
}

// AzureProvider configures Azure Key Vault.
type AzureProvider struct {
	VaultURL string `yaml:"vault_url"`
}

// KubernetesProvider configures Kubernetes Secrets.
type KubernetesProvider struct {
	Namespace string `yaml:"namespace"`
}

// FileProvider configures the encrypted local secret file.
type FileProvider struct {
	Path    string `yaml:"path"`
	KeyEnv  string `yaml:"key_env,omitempty"`
	KeyFile string `yaml:"key_file,omitempty"`
}

// SecretBinding maps a secret reference to one injection target.
type SecretBinding struct {
	Name          string        `yaml:"name"`
	Endpoint      Endpoint      `yaml:"endpoint"`
	Match         *RequestMatch `yaml:"match,omitempty"`
	Ref           string        `yaml:"ref"`
	Inject        SecretInject  `yaml:"inject"`
	TTL           Duration      `yaml:"ttl,omitempty"`
	RefreshBefore Duration      `yaml:"refresh_before,omitempty"`
	StaleTTL      Duration      `yaml:"stale_ttl,omitempty"`
}

// SecretInject selects exactly one place where a resolved secret is written.
type SecretInject struct {
	Header   string `yaml:"header,omitempty"`
	Query    string `yaml:"query,omitempty"`
	Body     string `yaml:"body,omitempty"`
	Metadata string `yaml:"metadata,omitempty"`
	Env      string `yaml:"env,omitempty"`
	Prefix   string `yaml:"prefix,omitempty"`
}

// TracingProvider configures OpenTelemetry trace export.
type TracingProvider struct {
	ServiceName  string            `yaml:"service_name"`
	OTLPEndpoint string            `yaml:"otlp_endpoint,omitempty"`
	Insecure     bool              `yaml:"insecure,omitempty"`
	Headers      map[string]string `yaml:"headers,omitempty"`
	SampleRatio  float64           `yaml:"sample_ratio"`
}

// Duration is a YAML-friendly time.Duration that accepts strings such as
// "5ms" and "30s".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return errors.New(`duration must be a string such as "30s"`)
	}
	parsed, err := time.ParseDuration(node.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", node.Value, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// Std returns the standard library duration.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// Default returns the production-safe baseline configuration. With no rules,
// egress is denied by default.
func Default() *Config {
	return &Config{
		Port:     defaultPort,
		LogLevel: LogLevelInfo,
		Throughput: Throughput{
			MaxConcurrentConnections: defaultMaxConcurrentConnections,
		},
		Cache: CacheConfig{Backend: CacheBackendInmem},
	}
}

// MustLoad parses flags, loads configuration from the config flag and panics
// on error. Flag values overwrite values parsed from the configuration file.
func MustLoad() *Config {
	flag.Parse()

	cfg, err := Load(*configPathFlag)
	if err != nil {
		panic(err)
	}

	cfg.ConfigPath = *configPathFlag
	cfg.InstallRedirect = *installRedirectFlag
	return cfg
}

// Load reads, parses, and validates a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates a configuration document. Fields that are absent
// keep their Default value.
func Parse(data []byte) (*Config, error) {
	cfg := Default()

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("configuration is empty")
		}
		return nil, fmt.Errorf("decode config: %w", err)
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("multiple YAML documents are not supported")
		}
		return nil, fmt.Errorf("decode config: %w", err)
	}

	cfg.normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) normalize() {
	c.Cache.Backend = strings.ToLower(strings.TrimSpace(c.Cache.Backend))
	if c.Cache.Backend == "" {
		c.Cache.Backend = CacheBackendInmem
	}
	// "rocks" is an accepted alias for the Pebble backend.
	if c.Cache.Backend == "rocks" {
		c.Cache.Backend = CacheBackendPebble
	}

	if c.Metrics != nil {
		c.Metrics.ServiceName = strings.TrimSpace(c.Metrics.ServiceName)
		if c.Metrics.ServiceName == "" {
			c.Metrics.ServiceName = defaultServiceName
		}
		c.Metrics.OTLPEndpoint = strings.TrimSpace(c.Metrics.OTLPEndpoint)
		if c.Metrics.Interval == 0 {
			c.Metrics.Interval = Duration(defaultMetricsInterval)
		}
		c.Metrics.PrometheusPath = strings.TrimSpace(c.Metrics.PrometheusPath)
		if c.Metrics.PrometheusPath == "" {
			c.Metrics.PrometheusPath = defaultMetricsPath
		}
		if !strings.HasPrefix(c.Metrics.PrometheusPath, "/") {
			c.Metrics.PrometheusPath = "/" + c.Metrics.PrometheusPath
		}
	}

	for i := range c.Rules {
		rule := &c.Rules[i]
		if rule.Rule == nil {
			rule.Rule = &TrafficRule{}
		}

		// An omitted redirect port follows the listener port.
		if rule.Rule.RedirectPort == 0 {
			rule.Rule.RedirectPort = c.Port
		}
		if rule.Rule.Mark == 0 {
			rule.Rule.Mark = defaultMark
		}
		if rule.Rule.UpstreamTimeout == 0 {
			rule.Rule.UpstreamTimeout = Duration(defaultUpstreamTimeout)
		}
		if rule.Rule.MaxRequestBytes == 0 {
			rule.Rule.MaxRequestBytes = defaultMaxRequestBytes
		}
		if rule.Rule.MaxResponseBytes == 0 {
			rule.Rule.MaxResponseBytes = defaultMaxResponseBytes
		}
		// Parsed configurations are fail-closed: destination binding and
		// upstream certificate verification are on unless explicitly disabled.
		if rule.Rule.DestinationPolicy == nil {
			rule.Rule.DestinationPolicy = &DestinationPolicy{}
		}
		if rule.Rule.UpstreamTLS == nil {
			rule.Rule.UpstreamTLS = &UpstreamTLS{}
		}
		if rule.Rule.RateLimit != nil && rule.Rule.RateLimit.Burst == 0 {
			burst := int(math.Ceil(rule.Rule.RateLimit.RequestsPerSecond))
			if burst < 1 {
				burst = 1
			}
			rule.Rule.RateLimit.Burst = burst
		}
		for j := range rule.Rule.Masking {
			rule.Rule.Masking[j].normalize()
		}
	}
}

func (c *Config) Watch(ctx context.Context, path string, current *Config, apply ...func(*Config) error) {
	l := logger.UnwrapContext(ctx)

	fileHash := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			return ""
		}

		sum := sha256.Sum256(data)

		return string(sum[:])
	}

	hash := fileHash(path)

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			nextHash := fileHash(path)
			if nextHash == "" || nextHash == hash {
				continue
			}

			cfg, err := Load(path)
			if err != nil {
				l.Error("config reload rejected", "path", path, "error", err)
				hash = nextHash
				continue
			}

			if cfg.Port != current.Port || cfg.Throughput.MaxConcurrentConnections != current.Throughput.MaxConcurrentConnections {
				l.Error("config reload requires restart for listener/throughput changes", "path", path)
				hash = nextHash
				continue
			}

			if len(apply) > 0 && apply[0] != nil {
				if err := apply[0](cfg); err != nil {
					l.Error("config reload rejected", "path", path, "error", err)
					hash = nextHash
					continue
				}
			}
			current = cfg
			hash = nextHash

			l.Info("configuration hot-reloaded", "path", path)
		}
	}
}

func (m *MaskRule) normalize() {
	m.Direction = strings.ToLower(strings.TrimSpace(m.Direction))
	if m.Direction == "" {
		m.Direction = MaskDirectionBoth
	}
	m.Strategy = strings.ToLower(strings.TrimSpace(m.Strategy))
	if m.Strategy == "" {
		m.Strategy = MaskStrategyPartial
	}
	if m.MaskChar == "" {
		m.MaskChar = defaultMaskChar
	}
	if m.KeepSuffix == nil {
		keep := defaultKeepSuffix
		m.KeepSuffix = &keep
	}
	if m.HashPrefix == nil {
		prefix := defaultHashPrefix
		m.HashPrefix = &prefix
	}
	if m.HashLength == 0 {
		m.HashLength = defaultHashLength
	}
}

// ValidationError reports every problem found in one pass.
type ValidationError struct {
	Problems []string
}

// Error implements error.
func (e *ValidationError) Error() string {
	if len(e.Problems) == 0 {
		return "invalid configuration"
	}
	return "invalid configuration:\n  - " + strings.Join(e.Problems, "\n  - ")
}

func (e *ValidationError) add(format string, args ...any) {
	e.Problems = append(e.Problems, fmt.Sprintf(format, args...))
}

// Validate checks the configuration for internal consistency.
func (c *Config) Validate() error {
	v := &ValidationError{}

	validatePort(v, "port", c.Port)
	switch c.LogLevel {
	case LogLevelDebug, LogLevelInfo, LogLevelWarn, LogLevelError:
	default:
		v.add("log_level must be debug, info, warn, or error")
	}
	if c.Throughput.MaxConcurrentConnections <= 0 {
		v.add("throughput.max_concurrent_connections must be > 0")
	}

	for i := range c.Rules {
		c.Rules[i].validate(v, i, c.Port)
	}
	for i := range c.SecretsProvider {
		c.SecretsProvider[i].validate(v, fmt.Sprintf("secrets_provider[%d]", i))
	}
	if c.Tracing != nil {
		c.Tracing.validate(v, "tracing")
	}
	c.Cache.validate(v)
	if c.Metrics != nil {
		c.Metrics.validate(v, "metrics", c.Port)
	}
	c.DNS.validate(v, "dns", c.Port)

	if len(v.Problems) > 0 {
		return v
	}
	return nil
}

func (r Rule) validate(v *ValidationError, index, listenerPort int) {
	prefix := fmt.Sprintf("rules[%d]", index)
	r.Endpoint.validate(v, prefix+".endpoint")
	r.Match.validate(v, prefix+".match")

	// TrafficRule validation (may be nil if no rule-level traffic config)
	if r.Rule != nil {
		tr := r.Rule
		tr.validate(v, prefix+".rule", listenerPort)
		if tr.Schema != nil {
			if _, err := schema.Compile(tr.Schema); err != nil {
				v.add("%s.rule.schema: %v", prefix, err)
			}
		}
		if tr.ResponseSchema != nil {
			if _, err := schema.Compile(tr.ResponseSchema); err != nil {
				v.add("%s.rule.response_schema: %v", prefix, err)
			}
		}
	}
}

func (e Endpoint) validate(v *ValidationError, prefix string) {
	if strings.TrimSpace(e.Value) == "" {
		v.add("%s.value is required", prefix)
		return
	}

	kind := "exact"
	if e.Type != nil && strings.TrimSpace(*e.Type) != "" {
		kind = strings.ToLower(strings.TrimSpace(*e.Type))
	}

	switch kind {
	case "exact":
		if strings.Contains(e.Value, "*") {
			v.add("%s.value contains a wildcard but type is exact", prefix)
		}
	case "wildcard":
		// Any non-empty wildcard is accepted; a bare "*" is an explicit catch-all.
	case "regexp":
		if _, err := regexp.Compile(e.Value); err != nil {
			v.add("%s.value is not a valid regular expression: %v", prefix, err)
		}
	default:
		v.add("%s.type must be exact, regexp, or wildcard", prefix)
	}
}

func (r TrafficRule) validate(v *ValidationError, prefix string, listenerPort int) {
	validatePort(v, prefix+".redirect_port", r.RedirectPort)
	if r.RedirectPort != listenerPort {
		v.add("%s.redirect_port %d must match port %d", prefix, r.RedirectPort, listenerPort)
	}
	if r.Mark < 1 || r.Mark > math.MaxInt32 {
		v.add("%s.mark must be between 1 and %d", prefix, math.MaxInt32)
	}
	for i, cidr := range r.ExcludeCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			v.add("%s.exclude_cidrs[%d] %q is not a valid CIDR", prefix, i, cidr)
		}
	}
	if len(r.MITMHosts) > 0 {
		if strings.TrimSpace(r.MITMCACert) == "" {
			v.add("%s.mitm_ca_cert is required when mitm_hosts is configured", prefix)
		}
		if strings.TrimSpace(r.MITMCACKey) == "" {
			v.add("%s.mitm_ca_key is required when mitm_hosts is configured", prefix)
		}
	}
	for i, host := range r.MITMHosts {
		host = strings.TrimSpace(host)
		switch {
		case host == "":
			v.add("%s.mitm_hosts[%d] is empty", prefix, i)
		case strings.ContainsAny(host, " \t/"):
			v.add("%s.mitm_hosts[%d] %q must be a hostname or wildcard", prefix, i, host)
		case host == "*" || strings.Contains(host, "*.*"):
			v.add("%s.mitm_hosts[%d] %q is too broad", prefix, i, host)
		}
	}
	if r.UpstreamTimeout <= 0 {
		v.add("%s.upstream_timeout must be > 0", prefix)
	}
	if r.MaxRequestBytes <= 0 {
		v.add("%s.max_request_bytes must be > 0", prefix)
	}
	if r.MaxResponseBytes <= 0 {
		v.add("%s.max_response_bytes must be > 0", prefix)
	}
	if r.CacheTTL < 0 {
		v.add("%s.cache_ttl must be >= 0", prefix)
	}
	for i := range r.Masking {
		r.Masking[i].validate(v, fmt.Sprintf("%s.masking[%d]", prefix, i))
	}
	r.DestinationPolicy.validate(v, prefix+".destination_policy")
	r.UpstreamTLS.validate(v, prefix+".upstream_tls")
	r.MCPPolicy.validate(v, prefix+".mcp_policy")
	r.RateLimit.validate(v, prefix+".rate_limit")
}

func (m MaskRule) validate(v *ValidationError, prefix string) {
	direction := strings.ToLower(strings.TrimSpace(m.Direction))
	if direction == "" {
		direction = MaskDirectionBoth
	}
	switch direction {
	case MaskDirectionBoth, MaskDirectionRequest, MaskDirectionResponse:
	default:
		v.add("%s.direction must be both, request, or response", prefix)
	}

	totalTargets := len(m.Headers) + len(m.Query) + len(m.JSONPaths) + len(m.Patterns) + len(m.PII)
	if totalTargets == 0 {
		v.add("%s must configure at least one of headers, query, json_paths, patterns, or pii", prefix)
	}

	if direction == MaskDirectionResponse && len(m.Query) > 0 {
		v.add("%s.query cannot be used when direction is response", prefix)
	}

	for i, h := range m.Headers {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			v.add("%s.headers[%d] is empty", prefix, i)
		} else if strings.ContainsAny(trimmed, " \t\r\n:") {
			v.add("%s.headers[%d] %q is not a valid HTTP header name", prefix, i, h)
		}
	}

	for i, q := range m.Query {
		if strings.TrimSpace(q) == "" {
			v.add("%s.query[%d] is empty", prefix, i)
		}
	}

	for i, path := range m.JSONPaths {
		trimmed := strings.TrimSpace(path)
		if trimmed == "" {
			v.add("%s.json_paths[%d] is empty", prefix, i)
			continue
		}
		for _, part := range strings.Split(trimmed, ".") {
			if part == "" || strings.ContainsAny(part, "[]") {
				v.add("%s.json_paths[%d] %q must be a dotted JSON path (wildcards use '*')", prefix, i, path)
				break
			}
		}
	}

	for i, pattern := range m.Patterns {
		if strings.TrimSpace(pattern) == "" {
			v.add("%s.patterns[%d] is empty", prefix, i)
			continue
		}
		if _, err := regexp.Compile(pattern); err != nil {
			v.add("%s.patterns[%d] is not a valid regular expression: %v", prefix, i, err)
		}
	}

	for i, pii := range m.PII {
		switch strings.ToLower(strings.TrimSpace(pii)) {
		case MaskPIIEmail, MaskPIICreditCard, MaskPIISSN, MaskPIIPhone, MaskPIIIPv4, MaskPIIJWT, MaskPIIAPIKey:
		default:
			v.add("%s.pii[%d] %q must be one of email, credit_card, ssn, phone, ipv4, jwt, api_key", prefix, i, pii)
		}
	}

	strategy := strings.ToLower(strings.TrimSpace(m.Strategy))
	if strategy == "" {
		strategy = MaskStrategyPartial
	}
	switch strategy {
	case MaskStrategyPartial, MaskStrategyHash:
	default:
		v.add("%s.strategy must be partial or hash", prefix)
	}

	if m.KeepPrefix < 0 {
		v.add("%s.keep_prefix must be >= 0", prefix)
	}
	if m.KeepSuffix != nil && *m.KeepSuffix < 0 {
		v.add("%s.keep_suffix must be >= 0", prefix)
	}

	maskChar := m.MaskChar
	if maskChar == "" {
		maskChar = defaultMaskChar
	}
	if utf8.RuneCountInString(maskChar) != 1 {
		v.add("%s.mask_char must be a single character", prefix)
	}

	hashLength := m.HashLength
	if hashLength == 0 {
		hashLength = defaultHashLength
	}
	if hashLength < 8 || hashLength > 64 {
		v.add("%s.hash_length must be between 8 and 64", prefix)
	}
}

func (r SecretsProvider) validate(v *ValidationError, prefix string) {
	p := r.Provider
	providerCount := 0
	for _, configured := range []bool{p.Vault != nil, p.AWS != nil, p.GCP != nil, p.Azure != nil, p.Kubernetes != nil, p.File != nil} {
		if configured {
			providerCount++
		}
	}
	if providerCount > 1 {
		v.add("%s.provider must configure at most one backend", prefix)
	}

	if p.Vault != nil {
		validateHTTPURL(v, prefix+".providers.vault.address", p.Vault.Address)
		switch p.Vault.Auth.Method {
		case "kubernetes", "approle", "jwt", "token":
		default:
			v.add("%s.providers.vault.auth.method must be kubernetes, approle, jwt, or token", prefix)
		}
		if p.Vault.Auth.Method != "" && p.Vault.Auth.Method != "token" && strings.TrimSpace(p.Vault.Auth.Role) == "" {
			v.add("%s.providers.vault.auth.role is required for %s authentication", prefix, p.Vault.Auth.Method)
		}
		if p.Vault.Auth.Method == "jwt" && p.Vault.Auth.JWTEnv == "" {
			v.add("%s.providers.vault.auth.jwt_env is required for jwt authentication", prefix)
		}
		if p.Vault.Auth.TokenEnv != "" && p.Vault.Auth.TokenFile != "" {
			v.add("%s.providers.vault.auth must set only one of token_env or token_file", prefix)
		}
	}
	if p.AWS != nil {
		if strings.TrimSpace(p.AWS.Region) == "" {
			v.add("%s.providers.aws.region is required", prefix)
		}
		if p.AWS.Endpoint != "" {
			validateHTTPURL(v, prefix+".providers.aws.endpoint", p.AWS.Endpoint)
		}
	}
	if p.GCP != nil && strings.TrimSpace(p.GCP.Project) == "" {
		v.add("%s.providers.gcp.project is required", prefix)
	}
	if p.Azure != nil {
		validateHTTPURL(v, prefix+".providers.azure.vault_url", p.Azure.VaultURL)
		if p.Azure.VaultURL != "" && !strings.HasPrefix(p.Azure.VaultURL, "https://") {
			v.add("%s.providers.azure.vault_url must use https", prefix)
		}
	}
	if p.Kubernetes != nil && strings.TrimSpace(p.Kubernetes.Namespace) == "" {
		v.add("%s.providers.kubernetes.namespace is required", prefix)
	}
	if p.File != nil {
		if strings.TrimSpace(p.File.Path) == "" {
			v.add("%s.providers.file.path is required", prefix)
		}
		if strings.TrimSpace(p.File.KeyEnv) == "" && strings.TrimSpace(p.File.KeyFile) == "" {
			v.add("%s.providers.file requires key_env or key_file", prefix)
		}
	}

	seen := make(map[string]struct{}, len(r.Bindings))
	for i, b := range r.Bindings {
		bindingPrefix := fmt.Sprintf("%s.bindings[%d]", prefix, i)

		if strings.TrimSpace(b.Name) == "" {
			v.add("%s.name is required", bindingPrefix)
		}
		b.Endpoint.validate(v, bindingPrefix+".endpoint")
		b.Match.validate(v, bindingPrefix+".match")
		if _, ok := seen[b.Name]; ok && b.Name != "" {
			v.add("%s.name %q is duplicated", bindingPrefix, b.Name)
		}
		seen[b.Name] = struct{}{}

		if strings.TrimSpace(b.Ref) == "" {
			v.add("%s.ref is required", bindingPrefix)
		} else {
			scheme := refScheme(b.Ref)
			switch scheme {
			case "vault", "aws-sm", "gcp-sm", "azure-kv", "k8s", "file", "env":
				if scheme != "env" && !r.hasProvider(scheme) {
					v.add("%s.ref uses %s but that provider is not configured", bindingPrefix, scheme)
				}
			default:
				v.add("%s.ref uses unsupported scheme %q", bindingPrefix, scheme)
			}
		}

		targets := 0
		for _, value := range []string{b.Inject.Header, b.Inject.Query, b.Inject.Body, b.Inject.Metadata, b.Inject.Env} {
			if strings.TrimSpace(value) != "" {
				targets++
			}
		}
		if targets != 1 {
			v.add("%s.inject must set exactly one of header, query, body, metadata, env", bindingPrefix)
		}
		if b.Inject.Env != "" || b.Inject.Metadata != "" {
			v.add("%s.inject.env and inject.metadata are unsupported for outbound HTTP", bindingPrefix)
		}
		if b.Inject.Body != "" {
			for _, part := range strings.Split(b.Inject.Body, ".") {
				if part == "" || strings.ContainsAny(part, "[]") {
					v.add("%s.inject.body must be a dotted JSON object path", bindingPrefix)
					break
				}
			}
		}
		if b.TTL < 0 {
			v.add("%s.ttl must be >= 0", bindingPrefix)
		}
		if b.RefreshBefore < 0 {
			v.add("%s.refresh_before must be >= 0", bindingPrefix)
		}
		if b.StaleTTL < 0 {
			v.add("%s.stale_ttl must be >= 0", bindingPrefix)
		}
		if b.TTL > 0 && b.RefreshBefore >= b.TTL {
			v.add("%s.refresh_before must be less than ttl", bindingPrefix)
		}
	}
}

func (r SecretsProvider) hasProvider(scheme string) bool {
	switch scheme {
	case "vault":
		return r.Provider.Vault != nil
	case "aws-sm":
		return r.Provider.AWS != nil
	case "gcp-sm":
		return r.Provider.GCP != nil
	case "azure-kv":
		return r.Provider.Azure != nil
	case "k8s":
		return r.Provider.Kubernetes != nil
	case "file":
		return r.Provider.File != nil
	case "env":
		return true
	default:
		return false
	}
}

func (r TracingProvider) validate(v *ValidationError, prefix string) {
	if strings.TrimSpace(r.ServiceName) == "" {
		v.add("%s.service_name is required", prefix)
	}
	if r.OTLPEndpoint != "" {
		validateEndpoint(v, prefix+".otlp_endpoint", r.OTLPEndpoint)
	}
	if math.IsNaN(r.SampleRatio) || math.IsInf(r.SampleRatio, 0) ||
		r.SampleRatio < 0 || r.SampleRatio > 1 {
		v.add("%s.sample_ratio must be between 0 and 1", prefix)
	}
	for key := range r.Headers {
		if strings.TrimSpace(key) == "" {
			v.add("%s.headers contains an empty key", prefix)
		}
	}
}

// validate checks the selected cache backend and its settings.
func (c CacheConfig) validate(v *ValidationError) {
	backend := strings.ToLower(strings.TrimSpace(c.Backend))
	if backend == "" {
		backend = CacheBackendInmem
	}

	switch backend {
	case CacheBackendInmem:
		if c.Redis != nil {
			v.add("cache.redis is set but cache.backend is %q", backend)
		}
		if c.Pebble != nil {
			v.add("cache.pebble is set but cache.backend is %q", backend)
		}
	case CacheBackendRedis:
		if c.Redis == nil {
			v.add("cache.redis is required when cache.backend is redis")
			return
		}
		if strings.TrimSpace(c.Redis.Addr) == "" {
			v.add("cache.redis.addr is required")
		}
		if c.Redis.DB < 0 {
			v.add("cache.redis.db must be >= 0")
		}
	case CacheBackendPebble:
		if c.Pebble == nil {
			v.add("cache.pebble is required when cache.backend is pebble")
			return
		}
		if strings.TrimSpace(c.Pebble.Path) == "" {
			v.add("cache.pebble.path is required")
		}
	default:
		v.add("cache.backend must be inmem, redis, or pebble (rocks)")
	}
}

func (m MetricsConfig) validate(v *ValidationError, prefix string, listenerPort int) {
	if strings.TrimSpace(m.ServiceName) == "" {
		v.add("%s.service_name is required", prefix)
	}

	// At least one export path must exist, otherwise the block is inert and the
	// operator's intent to monitor is silently unfulfilled.
	if m.OTLPEndpoint == "" && !m.PrometheusEnabled() {
		v.add("%s requires otlp_endpoint or prometheus_port", prefix)
	}
	if m.OTLPEndpoint != "" {
		validateEndpoint(v, prefix+".otlp_endpoint", m.OTLPEndpoint)
	}

	if m.Interval.Std() <= 0 {
		v.add("%s.interval must be > 0", prefix)
	}

	if m.PrometheusEnabled() {
		validatePort(v, prefix+".prometheus_port", m.PrometheusPort)

		// The egress listener speaks raw TCP; serving HTTP on it would corrupt
		// the data path, so the two ports must be distinct.
		if m.PrometheusPort == listenerPort {
			v.add("%s.prometheus_port must differ from port (%d): the egress listener is not an HTTP server", prefix, listenerPort)
		}

		if !strings.HasPrefix(m.PrometheusPath, "/") {
			v.add("%s.prometheus_path must start with '/'", prefix)
		}
		if strings.ContainsAny(m.PrometheusPath, " \t\r\n?#") {
			v.add("%s.prometheus_path must not contain whitespace, '?' or '#'", prefix)
		}
	}
}

func validatePort(v *ValidationError, field string, port int) {
	if port < 1 || port > 65535 {
		v.add("%s must be between 1 and 65535", field)
	}
}

func validateHTTPURL(v *ValidationError, field, value string) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" {
		v.add("%s must be an absolute URL", field)
		return
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		v.add("%s must use http or https", field)
	}
}

func validateEndpoint(v *ValidationError, field, value string) {
	if strings.Contains(value, "://") {
		validateHTTPURL(v, field, value)
		return
	}
	_, port, err := net.SplitHostPort(value)
	if err != nil {
		v.add("%s must be a host:port address", field)
		return
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		v.add("%s has an invalid port %q", field, port)
	}
}

func refScheme(ref string) string {
	u, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return u.Scheme
}
