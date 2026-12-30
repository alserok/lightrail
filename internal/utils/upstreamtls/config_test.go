package upstreamtls

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"

	"github.com/alserok/lightrail/internal/config"
)

func TestCompileDefaultsToVerification(t *testing.T) {
	cfg, err := Compile(&config.UpstreamTLS{})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify = true, want false (verify defaults on)")
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS 1.2", cfg.MinVersion)
	}
	hostCfg := ForHost(cfg, "api.example.com", []string{"http/1.1"})
	if hostCfg.ServerName != "api.example.com" {
		t.Fatalf("ServerName = %q", hostCfg.ServerName)
	}
	if cfg.ServerName != "" {
		t.Fatal("ForHost mutated the base config")
	}
	if hostCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("ForHost MinVersion = %x", hostCfg.MinVersion)
	}
}

func TestCompileMinVersionAndInvalidCA(t *testing.T) {
	cfg, err := Compile(&config.UpstreamTLS{MinVersion: "1.3"})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %x, want TLS 1.3", cfg.MinVersion)
	}
	if _, err := Compile(&config.UpstreamTLS{MinVersion: "1.1"}); err == nil {
		t.Fatal("Compile(min 1.1) error = nil, want unsupported version")
	}
	if _, err := Compile(&config.UpstreamTLS{CACert: filepath.Join(t.TempDir(), "missing.pem")}); err == nil {
		t.Fatal("Compile(missing CA) error = nil")
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(&config.UpstreamTLS{CACert: bad}); err == nil {
		t.Fatal("Compile(invalid CA pem) error = nil")
	}
}

func TestCompileRequiresClientCertAndKeyTogether(t *testing.T) {
	if _, err := Compile(&config.UpstreamTLS{ClientCert: "cert.pem"}); err == nil {
		t.Fatal("Compile(cert without key) error = nil")
	}
	if _, err := Compile(&config.UpstreamTLS{ClientKey: "key.pem"}); err == nil {
		t.Fatal("Compile(key without cert) error = nil")
	}
}

func TestForHostNilPreservesLegacyBehavior(t *testing.T) {
	cfg := ForHost(nil, "legacy.example.com", []string{"h2"})
	if !cfg.InsecureSkipVerify || cfg.ServerName != "legacy.example.com" {
		t.Fatalf("ForHost(nil) = %+v", cfg)
	}
}
