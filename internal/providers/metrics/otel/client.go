// Package otel exports Lightrail's data-path metrics through OpenTelemetry.
//
// Metrics are pushed over OTLP/gRPC to a collector, mirroring the tracing
// provider. A Prometheus exposition endpoint can be enabled alongside for
// pull-based scraping; both read from the same MeterProvider, so the numbers
// agree regardless of how they are collected.
package otel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/alserok/lightrail/internal/config"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	promexporter "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/sdk/metric"
	sdkresource "go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
)

// Shutdown flushes pending metrics and releases the exporter and any scrape
// listener. It mirrors the signature returned by InitTracing.
type Shutdown func(context.Context) error

// InitMetrics installs a global MeterProvider exporting according to cfg. The
// returned function flushes and shuts everything down.
func InitMetrics(ctx context.Context, cfg config.MetricsConfig) (Shutdown, error) {
	if cfg.OTLPEndpoint == "" && !cfg.PrometheusEnabled() {
		return nil, errors.New("metrics requires otlp_endpoint or prometheus_port")
	}

	res, err := sdkresource.New(
		ctx,
		sdkresource.WithAttributes(semconv.ServiceName(cfg.ServiceName)),
	)
	if err != nil {
		return nil, fmt.Errorf("build metrics resource: %w", err)
	}

	var opts []metric.Option
	opts = append(opts, metric.WithResource(res))

	var shutdowns []Shutdown

	if cfg.OTLPEndpoint != "" {
		exporterOpts := []otlpmetricgrpc.Option{
			otlpmetricgrpc.WithEndpoint(cfg.OTLPEndpoint),
		}
		if cfg.Insecure {
			exporterOpts = append(exporterOpts, otlpmetricgrpc.WithInsecure())
		}
		if len(cfg.Headers) > 0 {
			exporterOpts = append(exporterOpts, otlpmetricgrpc.WithHeaders(cfg.Headers))
		}

		exporter, err := otlpmetricgrpc.New(ctx, exporterOpts...)
		if err != nil {
			return nil, fmt.Errorf("create OTLP metrics exporter: %w", err)
		}

		interval := cfg.Interval.Std()
		if interval <= 0 {
			interval = 15 * time.Second
		}
		opts = append(opts, metric.WithReader(
			metric.NewPeriodicReader(exporter, metric.WithInterval(interval)),
		))
		shutdowns = append(shutdowns, exporter.Shutdown)
	}

	var scrape *http.Server
	var scrapeListener net.Listener

	if cfg.PrometheusEnabled() {
		// The Prometheus exporter is itself a Reader: it gathers from the SDK
		// on scrape rather than pushing, so both export paths share one
		// pipeline and report identical values. It registers its collector
		// into the registry we own, which is what the handler serves.
		reg := prometheus.NewRegistry()
		exporter, err := promexporter.New(
			promexporter.WithRegisterer(reg),
			promexporter.WithoutScopeInfo(),
		)
		if err != nil {
			return nil, fmt.Errorf("create Prometheus exporter: %w", err)
		}
		opts = append(opts, metric.WithReader(exporter))

		addr := net.JoinHostPort("", strconv.Itoa(cfg.PrometheusPort))
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("listen for metrics on %s: %w", addr, err)
		}
		scrapeListener = listener

		path := cfg.PrometheusPath
		if path == "" {
			path = "/metrics"
		}
		mux := http.NewServeMux()
		mux.Handle(path, promhttp.HandlerFor(reg, promhttp.HandlerOpts{
			ErrorHandling: promhttp.ContinueOnError,
		}))

		scrape = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		setScrapeAddr(listener.Addr().String())
		go func() {
			_ = scrape.Serve(listener)
		}()
	}

	provider := metric.NewMeterProvider(opts...)

	if cfg.RuntimeEnabled() {
		if err := startRuntimeMetrics(provider); err != nil {
			_ = provider.Shutdown(ctx)
			return nil, fmt.Errorf("start runtime metrics: %w", err)
		}
	}
	otel.SetMeterProvider(provider)
	shutdowns = append(shutdowns, provider.Shutdown)

	return func(ctx context.Context) error {
		if scrape != nil {
			_ = scrape.Shutdown(ctx)
		}
		if scrapeListener != nil {
			_ = scrapeListener.Close()
		}

		var firstErr error
		for _, shutdown := range shutdowns {
			if err := shutdown(ctx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}, nil
}

var (
	scrapeMu   sync.Mutex
	scrapeAddr string
)

func setScrapeAddr(addr string) {
	scrapeMu.Lock()
	defer scrapeMu.Unlock()
	scrapeAddr = addr
}

// ScrapeAddr reports the bound Prometheus address, or "" when no scrape
// endpoint is active. Useful for logging and for tests using an ephemeral port.
func ScrapeAddr() string {
	scrapeMu.Lock()
	defer scrapeMu.Unlock()
	return scrapeAddr
}
