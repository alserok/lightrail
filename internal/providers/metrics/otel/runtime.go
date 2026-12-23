package otel

import (
	"go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel/sdk/metric"
)

// startRuntimeMetrics registers Go runtime observations (goroutines, heap, GC
// pauses) on the provider. The contrib package produces them as asynchronous
// instruments, so they are collected on each export rather than polled here.
func startRuntimeMetrics(provider *metric.MeterProvider) error {
	return runtime.Start(
		runtime.WithMeterProvider(provider),
		runtime.WithMinimumReadMemStatsInterval(0),
	)
}
