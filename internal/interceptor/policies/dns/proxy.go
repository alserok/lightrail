package dnspolicy

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/logger"
)

const (
	defaultDNSPort     = 1053
	defaultUDPBuffer   = 4096
	defaultQueryLimit  = 600
	defaultTXTPerMin   = 60
	defaultLabelLength = 40
)

// Proxy is a small policy-aware DNS forwarder. It enforces domain allow/deny
// lists, internal-name blocking, answer address checks (rebinding protection),
// per-client query rate limits and TXT tunneling heuristics.
type Proxy struct {
	policy     *Policy
	cfg        config.DNSProxy
	log        logger.Logger
	logQueries bool

	mu        sync.Mutex
	clients   map[string]*clientState
	upstreams []string
}

type clientState struct {
	windowStart time.Time
	count       int
	txtCount    int
}

// NewProxy builds a DNS proxy from cfg. policy may be nil (no static policy),
// in which case only the proxy's own limits/heuristics apply.
func NewProxy(cfg *config.DNSConfig, policy *Policy, log logger.Logger) *Proxy {
	proxyCfg := config.DNSProxy{}
	if cfg != nil && cfg.Proxy != nil {
		proxyCfg = *cfg.Proxy
	}

	logQuery := cfg != nil && cfg.LogQueries
	if log == nil {
		log = logger.UnwrapContext(context.Background())
	}

	p := &Proxy{
		policy:     policy,
		cfg:        proxyCfg,
		log:        log,
		logQueries: logQuery,
		clients:    make(map[string]*clientState),
	}

	for _, ns := range proxyCfg.Nameservers {
		ns = strings.TrimSpace(ns)
		if ns != "" {
			p.upstreams = append(p.upstreams, ns)
		}
	}

	if len(p.upstreams) == 0 {
		p.upstreams = readResolvers()
	}

	if len(p.upstreams) == 0 {
		p.upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}

	return p
}

// Port returns the configured listen port, defaulting to 1053.
func (p *Proxy) Port() int {
	if p == nil || p.cfg.ListenPort == 0 {
		return defaultDNSPort
	}
	return p.cfg.ListenPort
}

// Run serves UDP and TCP DNS until ctx is cancelled.
func (p *Proxy) Run(ctx context.Context) error {
	addr := fmt.Sprintf(":%d", p.Port())
	udpConn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("listen DNS UDP %s: %w", addr, err)
	}

	tcpListener, err := net.Listen("tcp", addr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("listen DNS TCP %s: %w", addr, err)
	}

	go func() {
		<-ctx.Done()
		_ = udpConn.Close()
		_ = tcpListener.Close()
	}()

	var wg sync.WaitGroup

	wg.Add(2)

	go func() {
		defer wg.Done()
		p.serveUDP(ctx, udpConn)
	}()

	go func() {
		defer wg.Done()
		p.serveTCP(ctx, tcpListener)
	}()

	wg.Wait()

	return nil
}

func (p *Proxy) serveUDP(ctx context.Context, conn net.PacketConn) {
	buf := make([]byte, defaultUDPBuffer)

	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}

		query := append([]byte(nil), buf[:n]...)

		go func() {
			resp, err := p.handle(ctx, query, addr.String())
			if err != nil || len(resp) == 0 {
				return
			}
			_, _ = conn.WriteTo(resp, addr)
		}()
	}
}

func (p *Proxy) serveTCP(ctx context.Context, listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}

		go func(conn net.Conn) {
			defer conn.Close()

			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

			reader := bufio.NewReader(conn)

			var lenBuf [2]byte
			if _, err := io.ReadFull(reader, lenBuf[:]); err != nil {
				return
			}

			size := int(binary.BigEndian.Uint16(lenBuf[:]))
			if size <= 0 || size > 65535 {
				return
			}

			query := make([]byte, size)
			if _, err = io.ReadFull(reader, query); err != nil {
				return
			}

			resp, err := p.handle(ctx, query, conn.RemoteAddr().String())
			if err != nil || len(resp) == 0 {
				return
			}

			out := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
			copy(out[2:], resp)

			_, _ = conn.Write(out)
		}(conn)
	}
}

func (p *Proxy) handle(ctx context.Context, query []byte, client string) ([]byte, error) {
	req, err := ParseRequest(query)
	if err != nil {
		return nil, err
	}

	if len(req.Questions) == 0 {
		return ErrorResponse(req, 1), nil
	}

	q := req.Questions[0]
	host, _, _ := net.SplitHostPort(client)

	allowed := p.allowClient(host, q.Type)
	if !allowed {
		p.emitQuery("rate_limited", host, q.Name, q.Type, "client query limit exceeded")
		return ErrorResponse(req, 5), nil
	}

	p.emitQuery("query", host, q.Name, q.Type, "")

	if p.policy != nil {
		if err := p.policy.CheckName(q.Name); err != nil {
			p.emitQuery("blocked", host, q.Name, q.Type, err.Error())
			return ErrorResponse(req, 3), nil
		}
	}

	maxLabel := p.cfg.MaxLabelLength
	if maxLabel <= 0 {
		maxLabel = defaultLabelLength
	}

	if SuspiciousQueryName(q.Name, maxLabel) || (q.Type == TypeTXT && strings.Count(q.Name, ".") > 6) {
		p.emitQuery("tunneling_suspected", host, q.Name, q.Type, "suspicious query name")
		return ErrorResponse(req, 5), nil
	}

	resp, err := p.forward(ctx, query)
	if err != nil {
		p.emitQuery("upstream_error", host, q.Name, q.Type, err.Error())
		return ErrorResponse(req, 2), nil // SERVFAIL
	}

	if p.policy != nil && p.policy.BlockPrivateAnswers() {
		answers, parseErr := ParseAnswerAddresses(resp)
		if parseErr == nil {
			if answerErr := p.policy.CheckAnswers(q.Name, answers); answerErr != nil {
				p.emitQuery("rebinding_blocked", host, q.Name, q.Type, answerErr.Error())
				return ErrorResponse(req, 3), nil
			}
		}
	}

	p.emitQuery("allowed", host, q.Name, q.Type, "")
	return resp, nil
}

func (p *Proxy) forward(ctx context.Context, query []byte) ([]byte, error) {
	var lastErr error
	for _, ns := range p.upstreams {
		d := net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, "udp", ns)
		if err != nil {
			lastErr = err
			continue
		}

		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = conn.Write(query); err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}

		resp := make([]byte, defaultUDPBuffer)

		n, err := conn.Read(resp)
		_ = conn.Close()
		if err != nil {
			lastErr = err
			continue
		}

		return resp[:n], nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream nameservers")
	}

	return nil, lastErr
}

func (p *Proxy) allowClient(client string, qtype uint16) bool {
	maxQueries := p.cfg.MaxQueriesPerMinute
	if maxQueries <= 0 {
		maxQueries = defaultQueryLimit
	}
	maxTXT := p.cfg.MaxTXTQueriesPerMinute
	if maxTXT <= 0 {
		maxTXT = defaultTXTPerMin
	}

	now := time.Now()

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.clients) > 4096 {
		cutoff := now.Add(-2 * time.Minute)
		for k, st := range p.clients {
			if st.windowStart.Before(cutoff) {
				delete(p.clients, k)
			}
		}
	}

	st, ok := p.clients[client]
	if !ok || now.Sub(st.windowStart) >= time.Minute {
		st = &clientState{windowStart: now}
		p.clients[client] = st
	}

	st.count++

	if st.count > maxQueries {
		return false
	}

	if qtype == TypeTXT {
		st.txtCount++
		if st.txtCount > maxTXT {
			return false
		}
	}

	return true
}

func (p *Proxy) emitQuery(event, client, name string, qtype uint16, reason string) {
	if !p.logQueries && event != "tunneling_suspected" && event != "rebinding_blocked" {
		return
	}
	attrs := []any{
		"event", "dns_query",
		"dns_outcome", event,
		"client", client,
		"name", name,
		"type", typeName(qtype),
	}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
	p.log.Info("dns query", attrs...)
}

func typeName(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeAAAA:
		return "AAAA"
	case TypeTXT:
		return "TXT"
	case TypeMX:
		return "MX"
	case TypeSRV:
		return "SRV"
	case TypeCNAME:
		return "CNAME"
	case TypeNS:
		return "NS"
	case TypePTR:
		return "PTR"
	case TypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func readResolvers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []string
	scanner := bufio.NewScanner(f)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		fields := strings.Fields(line)

		if len(fields) >= 2 && fields[0] == "nameserver" {
			ns := fields[1]
			if !strings.Contains(ns, ":") {
				ns = net.JoinHostPort(ns, "53")
			}
			out = append(out, ns)
		}
	}

	return out
}
