package app

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/interceptor"
	"github.com/alserok/lightrail/internal/logger"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/providers/tracing/otel"
)

// version is overridden at build time with -ldflags "-X ...app.version=v1.2.3".
var version = "dev"

func MustStart(cfg *config.Config) {
	logo()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	l, err := logger.New(os.Stdout, cfg.LogLevel)
	if err != nil {
		panic(err)
	}

	ctx = logger.WrapContext(ctx, l)

	if cfg.Tracing != nil {
		shutdown, err := otel.InitTracing(ctx, *cfg.Tracing)
		if err != nil {
			panic(err)
		}

		defer func() {
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer shutdownCancel()

			if err = shutdown(shutdownCtx); err != nil {
				l.Error("shutdown tracing", "error", err)
			}
		}()
	}

	secretRegistry, err := secretproviders.NewRegistry(ctx, cfg.SecretsProvider)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := secretRegistry.Close(); err != nil {
			l.Error("close secret providers", "error", err)
		}
	}()

	intr, err := interceptor.NewInterceptor(ctx, cfg)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err = intr.Close(); err != nil {
			l.Error("close interceptor", "error", err)
		}
	}()

	intr.SetSecretResolver(secretRegistry.Resolver())

	if cfg.Metrics != nil {
		shutdown, err := metricsotel.InitMetrics(ctx, *cfg.Metrics)
		if err != nil {
			panic(err)
		}
		defer func() {
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer shutdownCancel()

			if err := shutdown(shutdownCtx); err != nil {
				l.Error("shutdown metrics", "error", err)
			}
		}()

		recorder, err := metricsotel.NewRecorder(version)
		if err != nil {
			panic(err)
		}
		intr.SetMetrics(recorder)

		l.Info("metrics enabled",
			"otlp_endpoint", cfg.Metrics.OTLPEndpoint,
			"prometheus", metricsotel.ScrapeAddr(),
			"interval", cfg.Metrics.Interval.Std())
	}

	l.Info("starting lightrail sidecar", "port", cfg.Port)

	if err = intr.Run(ctx); err != nil {
		panic(err)
	}
}

func logo() {
	fmt.Print(`
 mmmm         ##               mm                                         ##     mmmm     
 ""##         ""               ##          ##                             ""     ""##     
   ##       ####      m###m##  ##m####m  #######    ##m####   m#####m   ####       ##     
   ##         ##     ##"  "##  ##"   ##    ##       ##"       " mmm##     ##       ##     
   ##         ##     ##    ##  ##    ##    ##       ##       m##"""##     ##       ##     
   ##mmm   mmm##mmm  "##mm###  ##    ##    ##mmm    ##       ##mmm###  mmm##mmm    ##mmm  
    """"   """"""""   m""" ##  ""    ""     """"    ""        """" ""  """"""""     """"  
                      "####""                                                             
`)
}
