package tls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	e "errors"
	"fmt"
	"io"
	"math/big"
	"net"
	nethttp "net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alserok/lightrail/internal/cache/inmem"
	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/interceptor/protocols"
	interceptortls "github.com/alserok/lightrail/internal/interceptor/tls"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
	"github.com/alserok/lightrail/internal/utils/workerpool"
)

func clientHello(serverName string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, bytes.Repeat([]byte{0x01}, 32)...)
	body = append(body, 0x00)
	body = appendUint16(body, 2)
	body = append(body, 0x13, 0x01)
	body = append(body, 1)
	body = append(body, 0)

	var extensions []byte
	if serverName != "" {
		name := []byte(serverName)
		var serverNameList []byte
		serverNameList = appendUint16(serverNameList, uint16(1+2+len(name)))
		serverNameList = append(serverNameList, 0)
		serverNameList = appendUint16(serverNameList, uint16(len(name)))
		serverNameList = append(serverNameList, name...)
		extensions = appendUint16(extensions, 0)
		extensions = appendUint16(extensions, uint16(len(serverNameList)))
		extensions = append(extensions, serverNameList...)
	}
	body = appendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)

	handshake := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{0x16, 0x03, 0x01}
	record = appendUint16(record, uint16(len(handshake)))
	record = append(record, handshake...)
	return record
}

func appendUint16(dst []byte, value uint16) []byte {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], value)
	return append(dst, buf[:]...)
}

func newTestHandler(t *testing.T, rules []config.Rule, maskers map[int]*masking.RuleMasker, terminators map[int]*interceptortls.MITMTerminator) *handler {
	t.Helper()
	v, err := validator.NewValidator(t.Context(), rules)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}
	return NewHandler(v, maskers, terminators, inmem.New(), workerpool.New(t.Context(), 4))
}

func ruleWith(host string, configure func(*config.TrafficRule)) config.Rule {
	traffic := &config.TrafficRule{
		MaxRequestBytes: 4096,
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

func TestHandleTLSRejectsSchemaRule(t *testing.T) {
	h := newTestHandler(t, []config.Rule{
		ruleWith("api.example.com", func(traffic *config.TrafficRule) {
			traffic.Schema = map[string]any{"type": "object"}
		}),
	}, nil, nil)

	err := h.Handle(t.Context(), nil, nil, "127.0.0.1:443", clientHello("api.example.com"))
	if !e.Is(err, errors.ErrTLSNotIntercepted) {
		t.Fatalf("Handle() error = %v, want ErrTLSNotIntercepted", err)
	}
}

func TestHandleTLSMatchesOnSNI(t *testing.T) {
	h := newTestHandler(t, []config.Rule{
		ruleWith("api.example.com", func(traffic *config.TrafficRule) {
			traffic.Schema = map[string]any{"type": "object"}
		}),
	}, nil, nil)

	err := h.Handle(t.Context(), nil, nil, "127.0.0.1:443", clientHello("api.example.com"))
	if !e.Is(err, errors.ErrTLSNotIntercepted) {
		t.Fatalf("Handle() error = %v, want schema rule matched via SNI", err)
	}
}

func TestHandleTLSRejectsMaskingRule(t *testing.T) {
	masker, err := masking.Compile([]config.MaskRule{{Headers: []string{"X-Secret"}}})
	if err != nil {
		t.Fatalf("masking.Compile() error = %v", err)
	}
	h := newTestHandler(t, []config.Rule{
		ruleWith("api.example.com", nil),
	}, map[int]*masking.RuleMasker{0: masker}, nil)

	err = h.Handle(t.Context(), nil, nil, "api.example.com:443", clientHello("api.example.com"))
	if !e.Is(err, errors.ErrTLSNotMasked) {
		t.Fatalf("Handle() error = %v, want ErrTLSNotMasked", err)
	}
}

type staticBackend struct {
	value []byte
}

func (b staticBackend) Get(context.Context, string) ([]byte, error) {
	return append([]byte(nil), b.value...), nil
}

func TestHandleTLSRejectsSecretInjectionWithoutMITM(t *testing.T) {
	h := newTestHandler(t, []config.Rule{ruleWith("api.example.com", nil)}, nil, nil)
	resolver, err := secretproviders.NewResolver([]config.SecretBinding{{
		Name:     "token",
		Endpoint: config.Endpoint{Value: "api.example.com"},
		Ref:      "aws-sm://token",
		Inject:   config.SecretInject{Header: "Authorization"},
	}}, map[string]secretproviders.Provider{
		"aws-sm": staticBackend{value: []byte("secret-value")},
	})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	h.SetSecretResolver(resolver)

	err = h.Handle(t.Context(), nil, nil, "api.example.com:443", clientHello("api.example.com"))
	if err == nil || !strings.Contains(err.Error(), "without TLS interception") {
		t.Fatalf("Handle() error = %v, want secret injection rejection", err)
	}
}

func TestHandleTLSRejectsNoMatchingRule(t *testing.T) {
	h := newTestHandler(t, []config.Rule{ruleWith("allowed.example.com", nil)}, nil, nil)

	err := h.Handle(t.Context(), nil, nil, "api.example.com:443", clientHello("api.example.com"))
	if !e.Is(err, errors.ErrNoMatchingRule) {
		t.Fatalf("Handle() error = %v, want ErrNoMatchingRule", err)
	}
}

func TestIsMITMHost(t *testing.T) {
	h := &handler{}
	match := &validator.SelectedRule{Traffic: config.TrafficRule{
		MITMHosts: []string{"api.example.com", "*.internal.example.com", ""},
	}}
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"api.example.com", true},
		{"API.EXAMPLE.COM", true},
		{"service.internal.example.com", true},
		{"deep.service.internal.example.com", true},
		{"internal.example.com", false},
		{"other.example.com", false},
	} {
		if got := h.isMITMHost(match, tc.host); got != tc.want {
			t.Errorf("isMITMHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func generateCA(t *testing.T) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Lightrail Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey() error = %v", err)
	}

	dir := t.TempDir()
	certPath = filepath.Join(dir, "ca.crt")
	keyPath = filepath.Join(dir, "ca.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(cert) error = %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}
	pool = x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("AppendCertsFromPEM() failed")
	}
	return certPath, keyPath, pool
}

func TestHandleTLSTMITMInspectsHTTPAndReencryptsUpstream(t *testing.T) {
	certPath, keyPath, pool := generateCA(t)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair() error = %v", err)
	}

	// TLS upstream that records the inspected request and returns JSON to mask.
	type upstreamRequest struct {
		authorization string
		body          string
	}
	received := make(chan upstreamRequest, 1)
	upstream, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = upstream.Close() })
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := nethttp.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		body, _ := io.ReadAll(req.Body)
		received <- upstreamRequest{authorization: req.Header.Get("Authorization"), body: string(body)}
		payload := `{"user":{"id":"user-1234"}}`
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(payload), payload)
	}()

	terminator, err := interceptortls.NewMITMTerminator(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewMITMTerminator() error = %v", err)
	}
	masker, err := masking.Compile([]config.MaskRule{{
		Direction: config.MaskDirectionResponse,
		JSONPaths: []string{"user.id"},
	}})
	if err != nil {
		t.Fatalf("masking.Compile() error = %v", err)
	}

	rule := ruleWith("api.example.com", func(traffic *config.TrafficRule) {
		traffic.MITMHosts = []string{"api.example.com"}
		traffic.MITMCACert = certPath
		traffic.MITMCACKey = keyPath
		traffic.Masking = []config.MaskRule{{
			Direction: config.MaskDirectionResponse,
			JSONPaths: []string{"user.id"},
		}}
		traffic.Schema = map[string]any{
			"type":     "object",
			"required": []any{"repo"},
			"properties": map[string]any{
				"repo": map[string]any{"type": "string"},
			},
		}
	})
	h := newTestHandler(t, []config.Rule{rule}, map[int]*masking.RuleMasker{0: masker}, map[int]*interceptortls.MITMTerminator{0: terminator})
	resolver, err := secretproviders.NewResolver([]config.SecretBinding{{
		Name:     "token",
		Endpoint: config.Endpoint{Value: "api.example.com", Type: strPtr("exact")},
		Ref:      "aws-sm://token",
		Inject:   config.SecretInject{Header: "Authorization", Prefix: "Bearer "},
	}}, map[string]secretproviders.Provider{
		"aws-sm": staticBackend{value: []byte("secret-value")},
	})
	if err != nil {
		t.Fatalf("NewResolver() error = %v", err)
	}
	h.SetSecretResolver(resolver)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	handlerDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			handlerDone <- err
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, prefix, err := protocols.DetectProtocol(t.Context(), reader)
		if err != nil {
			handlerDone <- err
			return
		}
		handlerDone <- h.Handle(t.Context(), conn, reader, upstream.Addr().String(), prefix)
	}()

	clientTLS, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		RootCAs:    pool,
		ServerName: "api.example.com",
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls.Dial() error = %v", err)
	}
	defer clientTLS.Close()
	if got := clientTLS.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("ALPN = %q, want http/1.1", got)
	}

	body := `{"repo":"acme"}`
	req := fmt.Sprintf("POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	if _, err := io.WriteString(clientTLS, req); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := clientTLS.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	resp, err := nethttp.ReadResponse(bufio.NewReader(clientTLS), nil)
	if err != nil {
		t.Fatalf("ReadResponse() error = %v", err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if resp.StatusCode != nethttp.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", resp.StatusCode, responseBody)
	}
	if !strings.Contains(string(responseBody), `"id":"****1234"`) {
		t.Fatalf("response body = %q, want masked id", responseBody)
	}

	select {
	case got := <-received:
		if got.authorization != "Bearer secret-value" {
			t.Fatalf("upstream Authorization = %q, want injected secret", got.authorization)
		}
		if got.body != body {
			t.Fatalf("upstream body = %q, want %q", got.body, body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive the MITM request")
	}

	select {
	case err := <-handlerDone:
		if err != nil {
			t.Fatalf("Handle() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle() did not finish")
	}
}

func strPtr(s string) *string { return &s }

type mitmHTTP2UpstreamRequest struct {
	protoMajor    int
	authorization string
	body          string
}

func TestHandleTLSTMITMHTTP2UpstreamNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name              string
		enableHTTP2       bool
		wantUpstreamMajor int
	}{
		{name: "upstream http2", enableHTTP2: true, wantUpstreamMajor: 2},
		{name: "upstream http1 fallback", enableHTTP2: false, wantUpstreamMajor: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certPath, keyPath, pool := generateCA(t)
			terminator, err := interceptortls.NewMITMTerminator(certPath, keyPath)
			if err != nil {
				t.Fatalf("NewMITMTerminator() error = %v", err)
			}

			received := make(chan mitmHTTP2UpstreamRequest, 1)
			upstream := httptest.NewUnstartedServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
				body, _ := io.ReadAll(r.Body)
				received <- mitmHTTP2UpstreamRequest{
					protoMajor:    r.ProtoMajor,
					authorization: r.Header.Get("Authorization"),
					body:          string(body),
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"user":{"id":"user-1234"}}`)
			}))
			upstream.EnableHTTP2 = tc.enableHTTP2
			upstream.StartTLS()
			t.Cleanup(upstream.Close)

			masker, err := masking.Compile([]config.MaskRule{{
				Direction: config.MaskDirectionResponse,
				JSONPaths: []string{"user.id"},
			}})
			if err != nil {
				t.Fatalf("masking.Compile() error = %v", err)
			}
			rule := ruleWith("api.example.com", func(traffic *config.TrafficRule) {
				traffic.MITMHosts = []string{"api.example.com"}
				traffic.MITMCACert = certPath
				traffic.MITMCACKey = keyPath
				traffic.Masking = []config.MaskRule{{
					Direction: config.MaskDirectionResponse,
					JSONPaths: []string{"user.id"},
				}}
				traffic.Schema = map[string]any{
					"type":     "object",
					"required": []any{"repo"},
					"properties": map[string]any{
						"repo": map[string]any{"type": "string"},
					},
				}
			})
			h := newTestHandler(t, []config.Rule{rule}, map[int]*masking.RuleMasker{0: masker}, map[int]*interceptortls.MITMTerminator{0: terminator})
			resolver, err := secretproviders.NewResolver([]config.SecretBinding{{
				Name:     "token",
				Endpoint: config.Endpoint{Value: "api.example.com", Type: strPtr("exact")},
				Ref:      "aws-sm://token",
				Inject:   config.SecretInject{Header: "Authorization", Prefix: "Bearer "},
			}}, map[string]secretproviders.Provider{
				"aws-sm": staticBackend{value: []byte("secret-value")},
			})
			if err != nil {
				t.Fatalf("NewResolver() error = %v", err)
			}
			h.SetSecretResolver(resolver)

			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("Listen() error = %v", err)
			}
			t.Cleanup(func() { _ = listener.Close() })

			handlerDone := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					handlerDone <- err
					return
				}
				defer conn.Close()
				reader := bufio.NewReader(conn)
				_, prefix, err := protocols.DetectProtocol(t.Context(), reader)
				if err != nil {
					handlerDone <- err
					return
				}
				handlerDone <- h.Handle(t.Context(), conn, reader, upstream.Listener.Addr().String(), prefix)
			}()

			protocols := new(nethttp.Protocols)
			protocols.SetHTTP2(true)
			transport := &nethttp.Transport{
				Protocols: protocols,
				TLSClientConfig: &tls.Config{
					RootCAs:    pool,
					ServerName: "api.example.com",
					NextProtos: []string{"h2"},
				},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
				},
			}
			t.Cleanup(transport.CloseIdleConnections)
			client := &nethttp.Client{Transport: transport}

			body := `{"repo":"acme"}`
			resp, err := client.Post("https://api.example.com/v1", "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatalf("Post() error = %v", err)
			}
			responseBody, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("ReadAll() error = %v", err)
			}
			if resp.ProtoMajor != 2 {
				t.Fatalf("client response protocol = %s, want HTTP/2", resp.Proto)
			}
			if resp.StatusCode != nethttp.StatusOK {
				t.Fatalf("status = %d, body %q", resp.StatusCode, responseBody)
			}
			if !strings.Contains(string(responseBody), `"id":"****1234"`) {
				t.Fatalf("response body = %q, want masked id", responseBody)
			}

			select {
			case got := <-received:
				if got.protoMajor != tc.wantUpstreamMajor {
					t.Fatalf("upstream protocol major = %d, want %d", got.protoMajor, tc.wantUpstreamMajor)
				}
				if got.authorization != "Bearer secret-value" {
					t.Fatalf("upstream Authorization = %q, want injected secret", got.authorization)
				}
				if got.body != body {
					t.Fatalf("upstream body = %q, want %q", got.body, body)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("upstream did not receive the MITM request")
			}

			client.CloseIdleConnections()
			select {
			case err := <-handlerDone:
				if err != nil {
					t.Fatalf("Handle() error = %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Handle() did not finish")
			}
		})
	}
}
