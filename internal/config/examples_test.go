package config

import (
	"path/filepath"
	"testing"
)

func TestExampleConfigsLoadAndValidate(t *testing.T) {
	paths := []string{
		"../../examples/agent-docker/lightrail/config.yaml",
		"../../examples/agent-k8s/lightrail/config.yaml",
		"../../examples/configs/config.yaml",
		"../../examples/configs/deny-all.yaml",
		"../../examples/configs/simulate.yaml",
	}
	for _, path := range paths {
		path := filepath.FromSlash(path)
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load(%s) error = %v", path, err)
		}
		if cfg == nil {
			t.Fatalf("Load(%s) = nil", path)
		}
	}
}

func TestParsedRulesDefaultToFailClosedPolicies(t *testing.T) {
	cfg, err := Load(filepath.FromSlash("../../examples/agent-docker/lightrail/config.yaml"))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DNS == nil || cfg.DNS.Proxy == nil || !cfg.DNS.Proxy.Enabled {
		t.Fatalf("DNS = %+v, want enabled DNS policy/proxy in Docker demo", cfg.DNS)
	}
	for i, rule := range cfg.Rules {
		if rule.Rule == nil || rule.Rule.DestinationPolicy == nil {
			t.Fatalf("rules[%d] destination policy = nil, want fail-closed default", i)
		}
		if rule.Rule.UpstreamTLS == nil || !rule.Rule.UpstreamTLS.VerifyEnabled() {
			t.Fatalf("rules[%d] upstream TLS verify = false/nil, want verification by default", i)
		}
	}
}
