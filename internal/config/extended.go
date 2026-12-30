package config

import (
	"math"
	"net"
	"strings"
)

// RequestMatch narrows a rule or secret binding beyond the endpoint host.
// Every configured field must match. Paths and header values support '*'
// wildcards; header and query names are case-insensitive for headers.
type RequestMatch struct {
	Methods []string          `yaml:"methods,omitempty"`
	Paths   []string          `yaml:"paths,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty"`
	Query   map[string]string `yaml:"query,omitempty"`
}

// DestinationPolicy controls SSRF and DNS-rebinding protection for matched
// traffic. When present, Lightrail verifies the original destination address
// against the resolved addresses of the policy host and applies CIDR rules.
type DestinationPolicy struct {
	Enforce              *bool    `yaml:"enforce,omitempty"`
	ResolveHostname      *bool    `yaml:"resolve_hostname,omitempty"`
	AllowPrivateNetworks bool     `yaml:"allow_private_networks,omitempty"`
	AllowLoopback        bool     `yaml:"allow_loopback,omitempty"`
	AllowLinkLocal       bool     `yaml:"allow_link_local,omitempty"`
	AllowedCIDRs         []string `yaml:"allowed_cidrs,omitempty"`
	DeniedCIDRs          []string `yaml:"denied_cidrs,omitempty"`
}

// EnforceBinding reports whether destination checks are enabled.
func (p *DestinationPolicy) EnforceBinding() bool {
	return p == nil || p.Enforce == nil || *p.Enforce
}

// ResolveHostnameEnabled reports whether the policy host must resolve to the
// original destination address.
func (p *DestinationPolicy) ResolveHostnameEnabled() bool {
	return p != nil && (p.ResolveHostname == nil || *p.ResolveHostname)
}

// UpstreamTLS configures certificate verification and client authentication
// for intercepted TLS upstream connections. Verify defaults to true.
type UpstreamTLS struct {
	Verify     *bool  `yaml:"verify,omitempty"`
	CACert     string `yaml:"ca_cert,omitempty"`
	ClientCert string `yaml:"client_cert,omitempty"`
	ClientKey  string `yaml:"client_key,omitempty"`
	ServerName string `yaml:"server_name,omitempty"`
	MinVersion string `yaml:"min_version,omitempty"` // 1.2 (default) or 1.3
}

// VerifyEnabled reports whether upstream certificates must verify.
func (u *UpstreamTLS) VerifyEnabled() bool {
	return u == nil || u.Verify == nil || *u.Verify
}

// MCPPolicy applies semantic policy to JSON-RPC/MCP requests in addition to
// JSON Schema validation.
type MCPPolicy struct {
	AllowedMethods []string `yaml:"allowed_methods,omitempty"`
	AllowedTools   []string `yaml:"allowed_tools,omitempty"`
	DeniedTools    []string `yaml:"denied_tools,omitempty"`
}

// RateLimit configures a per-rule token bucket. IdentityHeader optionally
// partitions buckets by a request header, which lets tenants share a rule
// without sharing quota.
type RateLimit struct {
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	Burst             int     `yaml:"burst,omitempty"`
	IdentityHeader    string  `yaml:"identity_header,omitempty"`
}

// AuditConfig enables structured per-request audit logs.
type AuditConfig struct {
	Enabled bool `yaml:"enabled,omitempty"`
}

// DNSConfig configures DNS policy for destination binding and an optional
// policy-aware DNS proxy for clients whose port 53 traffic is redirected.
type DNSConfig struct {
	AllowedDomains      []string  `yaml:"allowed_domains,omitempty"`
	DeniedDomains       []string  `yaml:"denied_domains,omitempty"`
	BlockInternalNames  *bool     `yaml:"block_internal_names,omitempty"`
	BlockPrivateAnswers *bool     `yaml:"block_private_answers,omitempty"`
	LogQueries          bool      `yaml:"log_queries,omitempty"`
	Proxy               *DNSProxy `yaml:"proxy,omitempty"`
}

// DNSProxy configures the optional UDP/TCP DNS interception server.
type DNSProxy struct {
	Enabled                bool     `yaml:"enabled,omitempty"`
	ListenPort             int      `yaml:"listen_port,omitempty"`
	Nameservers            []string `yaml:"nameservers,omitempty"`
	MaxQueriesPerMinute    int      `yaml:"max_queries_per_minute,omitempty"`
	MaxTXTQueriesPerMinute int      `yaml:"max_txt_queries_per_minute,omitempty"`
	MaxLabelLength         int      `yaml:"max_label_length,omitempty"`
}

// BlockInternalNamesEnabled defaults to true for configured DNS policy.
func (d *DNSConfig) BlockInternalNamesEnabled() bool {
	return d != nil && (d.BlockInternalNames == nil || *d.BlockInternalNames)
}

// BlockPrivateAnswersEnabled defaults to true for configured DNS policy.
func (d *DNSConfig) BlockPrivateAnswersEnabled() bool {
	return d != nil && (d.BlockPrivateAnswers == nil || *d.BlockPrivateAnswers)
}

func (m *RequestMatch) validate(v *ValidationError, prefix string) {
	if m == nil {
		return
	}
	for i, method := range m.Methods {
		method = strings.TrimSpace(method)
		if method == "" || strings.ContainsAny(method, " \t\r\n") {
			v.add("%s.methods[%d] must be a non-empty HTTP method", prefix, i)
		}
	}
	for i, path := range m.Paths {
		path = strings.TrimSpace(path)
		if path == "" || !strings.HasPrefix(path, "/") {
			v.add("%s.paths[%d] must start with '/'", prefix, i)
		}
	}
	for name := range m.Headers {
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, " \t\r\n:") {
			v.add("%s.headers contains invalid header name %q", prefix, name)
		}
	}
	for name := range m.Query {
		if strings.TrimSpace(name) == "" {
			v.add("%s.query contains empty parameter name", prefix)
		}
	}
}

func (p *DestinationPolicy) validate(v *ValidationError, prefix string) {
	if p == nil {
		return
	}
	for i, cidr := range p.AllowedCIDRs {
		if _, err := parsePrefix(cidr); err != nil {
			v.add("%s.allowed_cidrs[%d] %q is not a valid CIDR", prefix, i, cidr)
		}
	}
	for i, cidr := range p.DeniedCIDRs {
		if _, err := parsePrefix(cidr); err != nil {
			v.add("%s.denied_cidrs[%d] %q is not a valid CIDR", prefix, i, cidr)
		}
	}
}

func parsePrefix(value string) (net.IPNet, error) {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil {
		return net.IPNet{}, err
	}
	network.IP = ip
	return *network, nil
}

func (u *UpstreamTLS) validate(v *ValidationError, prefix string) {
	if u == nil {
		return
	}
	if (strings.TrimSpace(u.ClientCert) == "") != (strings.TrimSpace(u.ClientKey) == "") {
		v.add("%s.client_cert and client_key must be set together", prefix)
	}
	switch strings.TrimSpace(u.MinVersion) {
	case "", "1.2", "1.3", "tls1.2", "tls1.3":
	default:
		v.add("%s.min_version must be 1.2 or 1.3", prefix)
	}
	if strings.TrimSpace(u.ServerName) != "" && strings.ContainsAny(u.ServerName, " \t/\r\n") {
		v.add("%s.server_name must be a hostname", prefix)
	}
}

func (p *MCPPolicy) validate(v *ValidationError, prefix string) {
	if p == nil {
		return
	}
	for i, m := range p.AllowedMethods {
		if strings.TrimSpace(m) == "" {
			v.add("%s.allowed_methods[%d] is empty", prefix, i)
		}
	}
	for i, t := range p.AllowedTools {
		if strings.TrimSpace(t) == "" {
			v.add("%s.allowed_tools[%d] is empty", prefix, i)
		}
	}
	for i, t := range p.DeniedTools {
		if strings.TrimSpace(t) == "" {
			v.add("%s.denied_tools[%d] is empty", prefix, i)
		}
	}
}

func (r *RateLimit) validate(v *ValidationError, prefix string) {
	if r == nil {
		return
	}
	if math.IsNaN(r.RequestsPerSecond) || math.IsInf(r.RequestsPerSecond, 0) || r.RequestsPerSecond <= 0 {
		v.add("%s.requests_per_second must be > 0", prefix)
	}
	if r.Burst < 0 {
		v.add("%s.burst must be >= 0", prefix)
	}
	if strings.TrimSpace(r.IdentityHeader) != "" && strings.ContainsAny(r.IdentityHeader, " \t\r\n:") {
		v.add("%s.identity_header is not a valid HTTP header name", prefix)
	}
}

func (d *DNSConfig) validate(v *ValidationError, prefix string, listenerPort int) {
	if d == nil {
		return
	}
	for _, list := range [][]string{d.AllowedDomains, d.DeniedDomains} {
		for i, domain := range list {
			if strings.TrimSpace(domain) == "" {
				v.add("%s domain list entry %d is empty", prefix, i)
			}
		}
	}
	if d.Proxy == nil {
		return
	}
	p := d.Proxy
	if !p.Enabled {
		return
	}
	if p.ListenPort != 0 {
		validatePort(v, prefix+".proxy.listen_port", p.ListenPort)
		if p.ListenPort == listenerPort {
			v.add("%s.proxy.listen_port must differ from port (%d)", prefix, listenerPort)
		}
	}
	for i, server := range p.Nameservers {
		if _, _, err := net.SplitHostPort(strings.TrimSpace(server)); err != nil {
			v.add("%s.proxy.nameservers[%d] must be host:port", prefix, i)
		}
	}
	if p.MaxQueriesPerMinute < 0 {
		v.add("%s.proxy.max_queries_per_minute must be >= 0", prefix)
	}
	if p.MaxTXTQueriesPerMinute < 0 {
		v.add("%s.proxy.max_txt_queries_per_minute must be >= 0", prefix)
	}
	if p.MaxLabelLength < 0 {
		v.add("%s.proxy.max_label_length must be >= 0", prefix)
	}
}
