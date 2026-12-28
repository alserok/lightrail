package main

import (
	"context"
	"flag"
	"os/signal"
	"syscall"

	"github.com/alserok/lightrail/internal/app"
	"github.com/alserok/lightrail/internal/config"
	redirect2 "github.com/alserok/lightrail/internal/init"
	"github.com/alserok/lightrail/internal/interceptor/redirect"
)

func main() {
	configPath := flag.String("config", "/etc/lightrail/config.yaml", "path to the configuration file")
	installRedirect := flag.Bool("install-redirect", false, "install the transparent netfilter redirect rules in the current network namespace and exit (Linux, requires root/CAP_NET_ADMIN)")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg := config.MustLoad(*configPath)

	switch {
	case *installRedirect:
		// installRedirectRules programs the transparent netfilter rules that steer
		// outbound TCP into Lightrail's listener and reject non-DNS UDP so QUIC
		// clients fall back to TCP. Intended as a one-shot privileged step (init
		// container, Compose one-shot service) in the network namespace the sidecar
		// and workload share: it exits after installing the rules, so the sidecar
		// itself keeps running as the unprivileged nonroot user. The listener port
		// comes from the same config file the sidecar serves with.
		redirect.Install(redirect2.Config{Port: cfg.Port, ExemptUID: redirect2.DefaultUID, DNSPort: cfg.DNS.Proxy.ListenPort})
	default:
		go cfg.Watch(ctx, *configPath, cfg)
		app.MustStart(ctx, cfg)
	}
}
