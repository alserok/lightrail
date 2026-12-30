// Package interceptor implements the transparent TCP egress data path.
package interceptor

import (
	"bufio"
	"context"
	e "errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/config"
	destinationpkg "github.com/alserok/lightrail/internal/interceptor/destination"
	"github.com/alserok/lightrail/internal/interceptor/handlers"
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/handlers/http1"
	"github.com/alserok/lightrail/internal/interceptor/handlers/http2"
	"github.com/alserok/lightrail/internal/interceptor/handlers/raw"
	"github.com/alserok/lightrail/internal/interceptor/handlers/tls"
	"github.com/alserok/lightrail/internal/interceptor/policies"
	"github.com/alserok/lightrail/internal/interceptor/protocols"
	interceptortls "github.com/alserok/lightrail/internal/interceptor/tls"
	"github.com/alserok/lightrail/internal/logger"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/providers/tracing/otel"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
	"go.opentelemetry.io/otel/attribute"
)

const (
	peekTimeout = 10 * time.Second
)

// TODO: support databases, queues, gRPC, etc.

// Interceptor accepts redirected egress connections.
type Interceptor interface {
	Run(ctx context.Context) error
}

// Per-protocol handler shapes needed by the interceptor to attach optional
// collaborators (secret resolver, metrics) after construction.
type httpProtocolHandler interface {
	handlers.Handler
	SetSecretResolver(*secretproviders.Resolver)
	SetMetrics(*metricsotel.Recorder)
}

type tlsProtocolHandler interface {
	handlers.Handler
	SetSecretResolver(*secretproviders.Resolver)
	SetMetrics(*metricsotel.Recorder)
}

type rawProtocolHandler interface {
	handlers.Handler
	SetMetrics(*metricsotel.Recorder)
}

// dataPlane is the immutable, swappable set of compiled handlers and cache for
// one configuration generation.
type dataPlane struct {
	tlsHandler   tlsProtocolHandler
	http1Handler httpProtocolHandler
	http2Handler httpProtocolHandler
	rawHandler   rawProtocolHandler
	cache        cache.Cache
	audit        bool
}

// NewInterceptor builds an interceptor and compiles the configured rules.
func NewInterceptor(ctx context.Context, cfg *config.Config) (*interceptor, error) {
	maxConns := max(1, cfg.Throughput.MaxConcurrentConnections)

	relayPool := workerpool.New(ctx, maxConns*2)

	dp, err := compileDataPlane(ctx, cfg, relayPool)
	if err != nil {
		return nil, err
	}

	i := &interceptor{
		l:                        logger.UnwrapContext(ctx),
		port:                     cfg.Port,
		maxConcurrentConnections: maxConns,
		connectionPool:           workerpool.New(ctx, maxConns),
		relayPool:                relayPool,
		cache:                    dp.cache,
		tlsHandler:               dp.tlsHandler,
		http1Handler:             dp.http1Handler,
		http2Handler:             dp.http2Handler,
		rawHandler:               dp.rawHandler,
		audit:                    dp.audit,
	}
	return i, nil
}

type interceptor struct {
	l logger.Logger

	port                     int
	maxConcurrentConnections int

	// connectionPool bounds how many connections are handled at once.
	connectionPool workerpool.Pool
	relayPool      workerpool.Pool

	mu           sync.RWMutex
	cache        cache.Cache
	retiredCache []cache.Cache

	tlsHandler   tlsProtocolHandler
	http1Handler httpProtocolHandler
	http2Handler httpProtocolHandler
	rawHandler   rawProtocolHandler

	secretResolver *secretproviders.Resolver
	audit          bool

	// metrics records what the data path did through OpenTelemetry. It is nil
	// when monitoring is disabled; every method on it is nil-safe, so call
	// sites need no guards.
	metrics *metricsotel.Recorder
	closed  bool
}

// Reload atomically replaces the compiled data plane with cfg. Listener port,
// concurrency limits, DNS proxy and secret provider configuration require a
// process restart and are rejected or ignored here.
func (i *interceptor) Reload(ctx context.Context, cfg *config.Config) error {
	if cfg.Port != i.port {
		return fmt.Errorf("reload: port change %d -> %d requires restart", i.port, cfg.Port)
	}

	if cfg.Throughput.MaxConcurrentConnections > 0 && cfg.Throughput.MaxConcurrentConnections != i.maxConcurrentConnections {
		return fmt.Errorf("reload: throughput change %d -> %d requires restart", i.maxConcurrentConnections, cfg.Throughput.MaxConcurrentConnections)
	}

	dp, err := compileDataPlane(ctx, cfg, i.relayPool)
	if err != nil {
		return err
	}

	i.mu.Lock()
	defer i.mu.Unlock()

	if i.closed {
		_ = dp.cache.Close()
		return fmt.Errorf("reload: interceptor is closed")
	}

	if i.metrics != nil {
		dp.tlsHandler.SetMetrics(i.metrics)
		dp.http1Handler.SetMetrics(i.metrics)
		dp.http2Handler.SetMetrics(i.metrics)
		dp.rawHandler.SetMetrics(i.metrics)
	}
	if i.secretResolver != nil {
		i.secretResolver.SetAudit(dp.audit)
		dp.tlsHandler.SetSecretResolver(i.secretResolver)
		dp.http1Handler.SetSecretResolver(i.secretResolver)
		dp.http2Handler.SetSecretResolver(i.secretResolver)
	}

	if i.cache != nil {
		i.retiredCache = append(i.retiredCache, i.cache)
	}

	i.cache = dp.cache
	i.tlsHandler = dp.tlsHandler
	i.http1Handler = dp.http1Handler
	i.http2Handler = dp.http2Handler
	i.rawHandler = dp.rawHandler
	i.audit = dp.audit

	return nil
}

// SetMetrics attaches an OpenTelemetry recorder. Passing nil disables recording.
func (i *interceptor) SetMetrics(m *metricsotel.Recorder) {
	if i == nil {
		return
	}

	i.mu.Lock()
	defer i.mu.Unlock()

	i.metrics = m
	i.tlsHandler.SetMetrics(m)
	i.http1Handler.SetMetrics(m)
	i.http2Handler.SetMetrics(m)
	i.rawHandler.SetMetrics(m)
}

// SetSecretResolver attaches the configured secret resolver.
func (i *interceptor) SetSecretResolver(resolver *secretproviders.Resolver) {
	if i == nil {
		return
	}

	i.mu.Lock()
	defer i.mu.Unlock()

	if resolver != nil {
		resolver.SetAudit(i.audit)
	}

	i.secretResolver = resolver
	i.tlsHandler.SetSecretResolver(resolver)
	i.http1Handler.SetSecretResolver(resolver)
	i.http2Handler.SetSecretResolver(resolver)
}

// Close releases the resources held by the interceptor, including caches kept
// alive by hot reload generations. It is safe to call more than once.
func (i *interceptor) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.closed {
		return nil
	}

	i.closed = true

	var first error
	for _, c := range append(i.retiredCache, i.cache) {
		if c == nil {
			continue
		}
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}

	i.retiredCache = nil
	i.cache = nil

	return first
}

// Run accepts connections until ctx is cancelled.
func (i *interceptor) Run(ctx context.Context) error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", i.port))
	if err != nil {
		return err
	}
	defer listener.Close()

	// Unblock Accept when the process is shutting down.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-stop:
		}
	}()

	for {
		client, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			i.l.Warn("accept failed", "error", err)
			continue
		}

		i.l.Info("accepted connection", "remote", client.RemoteAddr().String())

		// Add enqueues without waiting, so the accept loop keeps serving while
		// connectionPool workers handle connections concurrently. The span must
		// live inside the task: it ends when the connection finishes.
		err = i.connectionPool.Add(ctx, func() error {
			spanCtx, span := otel.Tracer.Start(ctx, "lightrail.proxy")
			defer span.End()

			i.metrics.ConnectionAccepted()
			defer i.metrics.ConnectionFinished()

			span.SetAttributes(attribute.String("network.peer.address", client.RemoteAddr().String()))

			if err = i.handleConnection(spanCtx, client); err != nil {
				span.RecordError(err)
				i.l.Debug("connection closed", "error", err)
			}

			return nil
		})
		if err != nil {
			_ = client.Close()
			if ctx.Err() != nil {
				return nil
			}
			i.l.Warn("reject connection", "error", err)
		}
	}
}

func (i *interceptor) handleConnection(
	ctx context.Context,
	client net.Conn,
) error {
	defer client.Close()

	tcpClient, ok := client.(*net.TCPConn)
	if !ok {
		return e.New("connection is not TCP")
	}

	destination, err := destinationpkg.GetOriginalDestination(tcpClient)
	if err != nil {
		return fmt.Errorf("get original destination: %w", err)
	}

	if err = client.SetReadDeadline(time.Now().Add(peekTimeout)); err != nil {
		return fmt.Errorf("set peek deadline: %w", err)
	}

	reader := bufio.NewReaderSize(client, common.ReadBufSize)

	// The peek deadline must not constrain the rest
	// of the connection lifetime.
	if err = client.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear peek deadline: %w", err)
	}

	protocol, prefix, err := protocols.DetectProtocol(ctx, reader)
	if err != nil {
		return fmt.Errorf("detect protocol: %w", err)
	}

	i.metrics.ProtocolDetected(protocol.String())

	i.mu.RLock()
	tlsHandler, http1Handler, http2Handler, rawHandler := i.tlsHandler, i.http1Handler, i.http2Handler, i.rawHandler
	i.mu.RUnlock()

	switch *protocol {
	case protocols.TLS:
		return tlsHandler.Handle(ctx, client, reader, destination, prefix)
	case protocols.HTTP1:
		return http1Handler.Handle(ctx, client, reader, destination)
	case protocols.HTTP2:
		return http2Handler.Handle(ctx, client, reader, destination)
	default:
		return rawHandler.Handle(ctx, client, reader, destination)
	}
}

func compileDataPlane(ctx context.Context, cfg *config.Config, relayPool workerpool.Pool) (*dataPlane, error) {
	v, err := validator.NewValidator(ctx, cfg.Rules)
	if err != nil {
		return nil, fmt.Errorf("build validator: %w", err)
	}

	maskers := make(map[int]*masking.RuleMasker)
	mitmTerminators := make(map[int]*interceptortls.MITMTerminator)

	for idx, rule := range cfg.Rules {
		traffic := rule.Rule
		if traffic != nil && len(traffic.MITMHosts) > 0 {
			terminator, err := interceptortls.NewMITMTerminator(traffic.MITMCACert, traffic.MITMCACKey)
			if err != nil {
				return nil, fmt.Errorf("rules[%d].mitm: %w", idx, err)
			}
			mitmTerminators[idx] = terminator
		}
		if traffic != nil && len(traffic.Masking) > 0 {
			ruleMasker, err := masking.Compile(traffic.Masking)
			if err != nil {
				return nil, fmt.Errorf("rules[%d].masking: %w", idx, err)
			}
			maskers[idx] = ruleMasker
		}
	}

	cacheStore, err := cache.NewCache(cfg.Cache)
	if err != nil {
		return nil, fmt.Errorf("cache: %w", err)
	}

	compiledPolicies, err := policies.Compile(cfg)
	if err != nil {
		_ = cacheStore.Close()
		return nil, fmt.Errorf("compile policy: %w", err)
	}

	dp := &dataPlane{
		cache: cacheStore,
		audit: compiledPolicies.Audit,
	}

	dp.tlsHandler = tls.NewHandler(v, maskers, mitmTerminators, cacheStore, relayPool)
	dp.http1Handler = http1.NewHandler(v, maskers, cacheStore)
	dp.http2Handler = http2.NewHandler(v, maskers, cacheStore)
	dp.rawHandler = raw.NewHandler(v, maskers, relayPool)

	for _, h := range []any{dp.tlsHandler, dp.http1Handler, dp.http2Handler, dp.rawHandler} {
		if setter, ok := h.(interface{ SetPolicies(*policies.Set) }); ok {
			setter.SetPolicies(compiledPolicies)
		}
	}

	return dp, nil
}
