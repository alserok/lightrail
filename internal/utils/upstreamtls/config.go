// Package upstreamtls compiles upstream TLS verification and mTLS settings.
package upstreamtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/alserok/lightrail/internal/config"
)

// Compile builds a base tls.Config from cfg. A nil cfg returns (nil, nil),
// which preserves the legacy passthrough-compatible behavior for programmatic
// configurations that predate UpstreamTLS. Parsed YAML always provides cfg.
func Compile(cfg *config.UpstreamTLS) (*tls.Config, error) {
	if cfg == nil {
		return nil, nil
	}
	out := &tls.Config{
		InsecureSkipVerify: !cfg.VerifyEnabled(), //nolint:gosec // explicit config opt-out
		MinVersion:         tls.VersionTLS12,
		ServerName:         strings.TrimSpace(cfg.ServerName),
	}
	switch strings.ToLower(strings.TrimSpace(cfg.MinVersion)) {
	case "1.3", "tls1.3":
		out.MinVersion = tls.VersionTLS13
	case "1.2", "tls1.2", "":
	default:
		return nil, fmt.Errorf("unsupported upstream TLS min_version %q", cfg.MinVersion)
	}

	if caPath := strings.TrimSpace(cfg.CACert); caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read upstream CA certificate: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("upstream CA certificate contains no valid certificates")
		}
		out.RootCAs = pool
	}

	certPath := strings.TrimSpace(cfg.ClientCert)
	keyPath := strings.TrimSpace(cfg.ClientKey)
	if certPath != "" || keyPath != "" {
		if certPath == "" || keyPath == "" {
			return nil, errors.New("upstream client_cert and client_key must be set together")
		}
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load upstream client certificate: %w", err)
		}
		out.Certificates = []tls.Certificate{cert}
	}
	return out, nil
}

// ForHost returns a clone suitable for one upstream connection. If base is nil
// it preserves the historical insecure behavior for legacy programmatic rules.
func ForHost(base *tls.Config, host string, nextProtos []string) *tls.Config {
	if base == nil {
		return &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // legacy programmatic config only
			ServerName:         host,
			NextProtos:         nextProtos,
		}
	}
	cfg := base.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	cfg.NextProtos = nextProtos
	return cfg
}
