package main

import (
	"context"
	"os/signal"
	"syscall"

	"github.com/alserok/lightrail/internal/app"
	"github.com/alserok/lightrail/internal/config"
	initcontainer "github.com/alserok/lightrail/internal/init"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg := config.MustLoad()

	switch {
	case cfg.InstallRedirect:
		// installRedirectRules programs the transparent netfilter rules that steer
		// outbound TCP into Lightrail's listener and reject non-DNS UDP so QUIC
		// clients fall back to TCP. Intended as a one-shot privileged step (init
		// container, Compose one-shot service) in the network namespace the sidecar
		// and workload share: it exits after installing the rules, so the sidecar
		// itself keeps running as the unprivileged nonroot user. The listener port
		// comes from the same config file the sidecar serves with.
		initcontainer.MustInstall(initcontainer.Config{Port: cfg.Port, ExemptUID: initcontainer.DefaultUID, DNSPort: cfg.DNS.Proxy.ListenPort})
	default:
		app.MustStart(ctx, cfg)
	}
}
