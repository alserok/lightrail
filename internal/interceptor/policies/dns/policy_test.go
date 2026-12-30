package dnspolicy

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/alserok/lightrail/internal/config"
)

func TestPolicyCheckName(t *testing.T) {
	deny := false
	policy, err := NewPolicy(&config.DNSConfig{
		AllowedDomains:     []string{"example.com", "*.allowed.test"},
		DeniedDomains:      []string{"evil.example.com"},
		BlockInternalNames: &deny,
	})
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	for _, name := range []string{"example.com", "api.example.com", "x.allowed.test", "a.b.allowed.test"} {
		if err := policy.CheckName(name); err != nil {
			t.Fatalf("CheckName(%q) error = %v, want nil", name, err)
		}
	}
	for _, name := range []string{"evil.example.com", "other.test"} {
		if err := policy.CheckName(name); err == nil {
			t.Fatalf("CheckName(%q) error = nil, want denied", name)
		}
	}

	internal, err := NewPolicy(&config.DNSConfig{})
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	for _, name := range []string{"metadata", "metadata.google.internal", "redis.default.svc.cluster.local"} {
		if err := internal.CheckName(name); err == nil {
			t.Fatalf("CheckName(%q) error = nil, want internal name denied", name)
		}
	}
}

func TestPolicyCheckAnswersAndMetadata(t *testing.T) {
	policy, err := NewPolicy(&config.DNSConfig{})
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	addrs := func(ss ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	if err := policy.CheckAnswers("example.com", addrs("10.0.0.1")); err == nil {
		t.Fatal("CheckAnswers(private) error = nil, want denied")
	}
	if err := policy.CheckAnswers("example.com", addrs("127.0.0.1")); err == nil {
		t.Fatal("CheckAnswers(loopback) error = nil, want denied")
	}
	if err := policy.CheckAnswers("example.com", addrs("93.184.216.34")); err != nil {
		t.Fatalf("CheckAnswers(public) error = %v", err)
	}
	if !IsMetadataAddress(netip.MustParseAddr("169.254.169.254")) {
		t.Fatal("IsMetadataAddress(169.254.169.254) = false")
	}
}

func TestSuspiciousQueryName(t *testing.T) {
	if SuspiciousQueryName("api.example.com", 40) {
		t.Fatal("normal name flagged suspicious")
	}
	if !SuspiciousQueryName("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com", 40) {
		t.Fatal("long label not flagged")
	}
	if !SuspiciousQueryName("aX9zQ2mK7pL4vR8tW1yB6nC3dF5hJ0sE.example.com", 63) {
		t.Fatal("high-entropy label not flagged")
	}
	if !SuspiciousQueryName("a.b.c.d.e.f.g.h.i.j.k.example.com", 40) {
		t.Fatal("too many labels not flagged")
	}
}

func TestParseRequestAndErrorResponse(t *testing.T) {
	query := buildQuery(0x1234, "api.example.com", TypeA)
	req, err := ParseRequest(query)
	if err != nil {
		t.Fatalf("ParseRequest() error = %v", err)
	}
	if len(req.Questions) != 1 || req.Questions[0].Name != "api.example.com" || req.Questions[0].Type != TypeA {
		t.Fatalf("questions = %+v", req.Questions)
	}
	resp := ErrorResponse(req, 3)
	parsed, err := ParseRequest(resp)
	if err != nil {
		t.Fatalf("ParseRequest(error response) error = %v", err)
	}
	if parsed.ID != 0x1234 || parsed.Flags&0xf != 3 || parsed.Flags&0x8000 == 0 {
		t.Fatalf("error response header = %+v", parsed)
	}
	if _, err := ParseRequest([]byte{1, 2, 3}); err == nil {
		t.Fatal("ParseRequest(short) error = nil")
	}
}

func TestParseAnswerAddresses(t *testing.T) {
	query := buildQuery(1, "example.com", TypeA)
	resp := appendAnswer(query, "93.184.216.34")
	addrs, err := ParseAnswerAddresses(resp)
	if err != nil {
		t.Fatalf("ParseAnswerAddresses() error = %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "93.184.216.34" {
		t.Fatalf("addrs = %v", addrs)
	}
}

func TestProxyBlocksRebindingAndDeniedNames(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket() error = %v", err)
	}
	defer upstream.Close()
	var answerIP atomic.Value
	answerIP.Store("93.184.216.34")
	var queries atomic.Int64
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := upstream.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			resp := appendAnswer(buf[:n], answerIP.Load().(string))
			_, _ = upstream.WriteTo(resp, addr)
		}
	}()

	cfg := &config.DNSConfig{
		DeniedDomains: []string{"blocked.example.com"},
		Proxy:         &config.DNSProxy{Nameservers: []string{upstream.LocalAddr().String()}},
	}
	policy, err := NewPolicy(cfg)
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	proxy := NewProxy(cfg, policy, nil)

	// Private answer from upstream is treated as rebinding and refused.
	answerIP.Store("10.0.0.7")
	resp, err := proxy.handle(context.Background(), buildQuery(7, "rebind.example.com", TypeA), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("handle(rebind) error = %v", err)
	}
	if rcodeOf(resp) != 3 {
		t.Fatalf("rebind rcode = %d, want 3 (NXDOMAIN)", rcodeOf(resp))
	}

	// Denied names never reach upstream.
	before := queries.Load()
	resp, err = proxy.handle(context.Background(), buildQuery(8, "blocked.example.com", TypeA), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("handle(denied) error = %v", err)
	}
	if rcodeOf(resp) != 3 || queries.Load() != before {
		t.Fatalf("denied rcode = %d, upstream queries delta = %d", rcodeOf(resp), queries.Load()-before)
	}

	// Public answer is forwarded.
	answerIP.Store("93.184.216.34")
	resp, err = proxy.handle(context.Background(), buildQuery(9, "example.com", TypeA), "127.0.0.1:5000")
	if err != nil {
		t.Fatalf("handle(allowed) error = %v", err)
	}
	if rcodeOf(resp) != 0 {
		t.Fatalf("allowed rcode = %d, want 0", rcodeOf(resp))
	}
	addrs, err := ParseAnswerAddresses(resp)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "93.184.216.34" {
		t.Fatalf("allowed addrs = %v, err = %v", addrs, err)
	}
}

func rcodeOf(msg []byte) uint16 {
	if len(msg) < 4 {
		return 255
	}
	return binary.BigEndian.Uint16(msg[2:4]) & 0xf
}

func buildQuery(id uint16, name string, qtype uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:6], 1)
	msg = appendName(msg, name)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	return msg
}

func appendAnswer(query []byte, ip string) []byte {
	resp := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR, RD, RA, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT
	resp = append(resp, 0xc0, 0x0c)               // pointer to question name
	resp = binary.BigEndian.AppendUint16(resp, TypeA)
	resp = binary.BigEndian.AppendUint16(resp, 1) // IN
	resp = binary.BigEndian.AppendUint32(resp, 60)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, net.ParseIP(ip).To4()...)
	return resp
}
