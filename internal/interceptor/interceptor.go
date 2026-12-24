// Package interceptor implements the transparent TCP egress data path.
package interceptor

import (
	"bufio"
	"context"
	e "errors"
	"fmt"
	"net"
	"time"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/interceptor/handlers"
	"github.com/alserok/lightrail/internal/interceptor/handlers/common"
	"github.com/alserok/lightrail/internal/interceptor/handlers/http"
	"github.com/alserok/lightrail/internal/interceptor/handlers/raw"
	"github.com/alserok/lightrail/internal/interceptor/handlers/tls"
	"github.com/alserok/lightrail/internal/interceptor/protocols"
	"github.com/alserok/lightrail/internal/interceptor/remote"
	interceptortls "github.com/alserok/lightrail/internal/interceptor/tls"
	"github.com/alserok/lightrail/internal/logger"
	"github.com/alserok/lightrail/internal/masking"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/providers/tracing/otel"
	"github.com/alserok/lightrail/internal/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
	"go.opentelemetry.io/otel/attribute"
)

const (
	peekTimeout = 10 * time.Second
)

// TODO:
// 1. support databases, queues, grpc etc.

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

// NewInterceptor builds an interceptor and compiles the configured rules.
func NewInterceptor(ctx context.Context, cfg *config.Config) (*interceptor, error) {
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

	cacheStore, err := newCacheStore(cfg.Cache)
	if err != nil {
		return nil, fmt.Errorf("cache: %w", err)
	}

	maxConns := max(1, cfg.Throughput.MaxConcurrentConnections)
	relayPool := workerpool.New(ctx, maxConns*2)

	i := &interceptor{
		l:                        logger.UnwrapContext(ctx),
		port:                     cfg.Port,
		maxConcurrentConnections: maxConns,
		connectionPool:           workerpool.New(ctx, maxConns),
		cacheStore:               cacheStore,
	}

	i.tlsHandler = tls.NewHandler(v, maskers, mitmTerminators, cacheStore, relayPool)
	i.httpHandler = http.NewHandler(v, maskers, cacheStore)
	i.rawHandler = raw.NewHandler(v, maskers, relayPool)

	return i, nil
}

type interceptor struct {
	l logger.Logger

	port                     int
	maxConcurrentConnections int

	// connectionPool bounds how many connections are handled at once.
	connectionPool workerpool.Pool

	// cacheStore is shared by the HTTP and TLS handlers for rules that
	// configure cache_ttl and is closed once when the interceptor closes.
	cacheStore *cache.Store

	tlsHandler  tlsProtocolHandler
	httpHandler httpProtocolHandler
	rawHandler  rawProtocolHandler

	secretResolver *secretproviders.Resolver

	// metrics records what the data path did through OpenTelemetry. It is nil
	// when monitoring is disabled; every method on it is nil-safe, so call
	// sites need no guards.
	metrics *metricsotel.Recorder
}

// SetMetrics attaches an OpenTelemetry recorder. Passing nil disables recording.
func (i *interceptor) SetMetrics(m *metricsotel.Recorder) {
	if i == nil {
		return
	}
	i.metrics = m
	i.tlsHandler.SetMetrics(m)
	i.httpHandler.SetMetrics(m)
	i.rawHandler.SetMetrics(m)
}

// SetSecretResolver attaches the configured secret resolver.
func (i *interceptor) SetSecretResolver(resolver *secretproviders.Resolver) {
	if i == nil {
		return
	}
	i.secretResolver = resolver
	i.tlsHandler.SetSecretResolver(resolver)
	i.httpHandler.SetSecretResolver(resolver)
}

// Close releases the resources held by the interceptor, currently the shared
// cache backend. It is safe to call more than once.
func (i *interceptor) Close() error {
	if i == nil {
		return nil
	}
	return i.cacheStore.Close()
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

	destination, err := remote.GetOriginalDestination(tcpClient)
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

	switch *protocol {
	case protocols.TLS:
		return i.tlsHandler.Handle(ctx, client, reader, destination, prefix)
	case protocols.HTTP:
		return i.httpHandler.Handle(ctx, client, reader, destination)
	default:
		return i.rawHandler.Handle(ctx, client, reader, destination)
	}
}
