package raw

import (
	"bufio"
	"context"
	e "errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
)

func newRawHandler(t *testing.T, rules []config.Rule, maskers map[int]*masking.RuleMasker) *handler {
	t.Helper()
	v, err := validator.NewValidator(t.Context(), rules)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}
	return NewHandler(v, maskers, workerpool.New(t.Context(), 4))
}

func rawRule(host string, configure func(*config.TrafficRule)) config.Rule {
	traffic := &config.TrafficRule{
		MaxRequestBytes: 1024,
		UpstreamTimeout: config.Duration(5 * time.Second),
	}
	if configure != nil {
		configure(traffic)
	}
	return config.Rule{
		Endpoint: config.Endpoint{Value: host},
		Rule:     traffic,
	}
}

func TestHandleRawRejectsSchemaRule(t *testing.T) {
	h := newRawHandler(t, []config.Rule{
		rawRule("db.example.com", func(traffic *config.TrafficRule) {
			traffic.Schema = map[string]any{"type": "object"}
		}),
	}, nil)

	err := h.Handle(t.Context(), nil, nil, "db.example.com:5432")
	if !e.Is(err, errors.ErrUnsupportedProtocol) {
		t.Fatalf("Handle() error = %v, want ErrUnsupportedProtocol", err)
	}
}

func TestHandleRawRejectsMaskingRule(t *testing.T) {
	masker, err := masking.Compile([]config.MaskRule{{Headers: []string{"X-Secret"}}})
	if err != nil {
		t.Fatalf("masking.Compile() error = %v", err)
	}
	h := newRawHandler(t, []config.Rule{
		rawRule("api.example.com", nil),
	}, map[int]*masking.RuleMasker{0: masker})

	err = h.Handle(t.Context(), nil, nil, "api.example.com:443")
	if !e.Is(err, errors.ErrMaskingUnsupportedProtocol) {
		t.Fatalf("Handle() error = %v, want ErrMaskingUnsupportedProtocol", err)
	}
}

func TestHandleRawRejectsNoMatchingRule(t *testing.T) {
	h := newRawHandler(t, []config.Rule{
		rawRule("allowed.example.com", nil),
	}, nil)

	err := h.Handle(t.Context(), nil, nil, "denied.example.com:443")
	if !e.Is(err, errors.ErrNoMatchingRule) {
		t.Fatalf("Handle() error = %v, want ErrNoMatchingRule", err)
	}
}

func TestHandleRawRelaysBytes(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer upstream.Close()

	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	h := newRawHandler(t, []config.Rule{rawRule("127.0.0.1", nil)}, nil)

	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()

	done := make(chan error, 1)
	go func() {
		done <- h.Handle(t.Context(), client, bufio.NewReader(client), upstream.Addr().String())
	}()

	payload := []byte("not http at all")
	if _, err := peer.Write(payload); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(peer, echo); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	if string(echo) != string(payload) {
		t.Fatalf("echo = %q, want %q", echo, payload)
	}

	_ = peer.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Handle() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle() did not finish")
	}
}

func TestHandleRawRejectsTLSClientHelloWithSchema(t *testing.T) {
	h := newRawHandler(t, []config.Rule{
		rawRule("db.example.com", func(traffic *config.TrafficRule) {
			traffic.Schema = map[string]any{"type": "object"}
		}),
	}, nil)

	err := h.Handle(context.Background(), nil, nil, "db.example.com:5432")
	if err == nil || !strings.Contains(err.Error(), "not HTTP") {
		t.Fatalf("Handle() error = %v, want unsupported protocol message", err)
	}
}
