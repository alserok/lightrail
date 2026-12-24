package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/alserok/lightrail/internal/app"
	"github.com/alserok/lightrail/internal/config"
	fileprovider "github.com/alserok/lightrail/internal/providers/secrets/file"
	"github.com/alserok/lightrail/internal/redirect"
	"github.com/alserok/lightrail/internal/utils/readers"
	"github.com/alserok/lightrail/internal/version"
)

// Lightrail ships as a single binary: it runs as the transparent egress
// sidecar by default, and carries the offline operations as flags so no
// second tool is needed:
//
//	lightrail-sidecar --config /etc/lightrail/config.yaml
//	lightrail-sidecar --install-redirect --config /etc/lightrail/config.yaml
//	lightrail-sidecar --validate --config config.yaml
//	lightrail-sidecar --seal --key-env LIGHTRAIL_FILE_KEY [--output f] < plaintext.json
//	lightrail-sidecar --version
func main() {
	configPath := flag.String("config", "/etc/lightrail/config.yaml", "path to the configuration file")
	installRedirect := flag.Bool("install-redirect", false, "install the transparent netfilter redirect rules in the current network namespace and exit (Linux, requires root/CAP_NET_ADMIN)")
	validate := flag.Bool("validate", false, "validate the configuration file and exit")
	sealMode := flag.Bool("seal", false, "read plaintext secrets as a JSON object from stdin and write them encrypted (requires --key-env or --key-file)")
	keyEnv := flag.String("key-env", "", "environment variable holding the encryption key (for --seal)")
	keyFile := flag.String("key-file", "", "path to a file containing the encryption key (for --seal)")
	output := flag.String("output", "", "output file path for --seal (default: stdout)")
	showVersion := flag.Bool("version", false, "print the build version and exit")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Printf("lightrail %s\n", version.Version)
	case *sealMode:
		seal(*keyEnv, *keyFile, *output)
	case *installRedirect:
		installRedirectRules(*configPath)
	case *validate:
		validateConfig(*configPath)
	default:
		app.MustStart(config.MustLoad(*configPath))
	}
}

// validateConfig parses and validates the configuration exactly as startup
// does, without binding the listener. Intended for CI pipelines and local
// checks: an invalid file exits 1 with the same errors startup would print.
func validateConfig(path string) {
	if _, err := config.Load(path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("configuration is valid")
}

// installRedirectRules programs the transparent netfilter rules that steer
// outbound TCP into Lightrail's listener and reject non-DNS UDP so QUIC
// clients fall back to TCP. Intended as a one-shot privileged step (init
// container, Compose one-shot service) in the network namespace the sidecar
// and workload share: it exits after installing the rules, so the sidecar
// itself keeps running as the unprivileged nonroot user. The listener port
// comes from the same config file the sidecar serves with.
func installRedirectRules(path string) {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := redirect.Install(redirect.Config{Port: cfg.Port, ExemptUID: redirect.DefaultUID}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("lightrail redirect rules installed (listener port %d)\n", cfg.Port)
}

// seal reads plaintext secrets from stdin as a JSON object
// {"name":"value",...} and writes encrypted secrets to stdout in the
// format {"name":"base64(nonce||ciphertext)",...}. The encryption key comes
// from the --key-env or --key-file flags; the plaintext never touches a
// file and the key never appears on the command line.
func seal(keyEnv, keyFile, output string) {
	plaintext, err := readPlaintext()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	encrypted, err := fileprovider.Seal(plaintext, keyEnv, keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if output != "" {
		if err := os.WriteFile(output, encrypted, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	fmt.Print(string(encrypted))
}

func readPlaintext() (map[string]string, error) {
	data, err := readers.ReadLimited(os.Stdin, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("read plaintext from stdin: %w", err)
	}
	var plaintext map[string]string
	if err := json.Unmarshal(data, &plaintext); err != nil {
		return nil, fmt.Errorf("parse plaintext JSON: %w", err)
	}
	return plaintext, nil
}
