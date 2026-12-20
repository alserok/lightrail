package interceptor

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/alserok/lightrail/internal/interceptor/tls"
)

func TestParseClientHelloSNI(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
		ok   bool
	}{
		{"host name", clientHello("api.example.com"), "api.example.com", true},
		{"no server name extension", clientHello(""), "", false},
		{"truncated", truncate(clientHello("api.example.com")), "", false},
		{"not a client hello", clientHelloWithType(0x02, "api.example.com"), "", false},
		{"garbage", []byte("GET / HTTP/1.1\r\n"), "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tls.ParseClientHelloSNI(tc.data)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("parseClientHelloSNI() = %q, %v; want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestPeekPrefixTLS(t *testing.T) {
	hello := clientHello("api.example.com")
	reader := bufio.NewReaderSize(bytes.NewReader(hello), readBufSize)

	prefix, err := peekPrefix(reader)
	if err != nil {
		t.Fatalf("peekPrefix() error = %v", err)
	}
	if !bytes.Equal(prefix, hello) {
		t.Fatalf("peekPrefix() returned %d bytes, want %d", len(prefix), len(hello))
	}
}

func TestPeekPrefixHTTP(t *testing.T) {
	request := "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n{}"
	reader := bufio.NewReaderSize(strings.NewReader(request), readBufSize)

	prefix, err := peekPrefix(reader)
	if err != nil {
		t.Fatalf("peekPrefix() error = %v", err)
	}
	if string(prefix) != request[:8] {
		t.Fatalf("peekPrefix() = %q, want %q", prefix, request[:8])
	}
}

func TestIsTLSHello(t *testing.T) {
	if !isTLSHello([]byte{0x16, 0x03, 0x01}) {
		t.Fatal("isTLSHello() = false for a TLS handshake")
	}
	if isTLSHello([]byte("GET ")) {
		t.Fatal("isTLSHello() = true for HTTP")
	}
}

func TestHasHTTPMethod(t *testing.T) {
	for _, prefix := range []string{"GET /", "POST /", "PUT /", "PATCH /", "DELETE /", "HEAD /", "OPTIONS /", "CONNECT ", "TRACE /"} {
		if !isHTTP([]byte(prefix)) {
			t.Errorf("hasHTTPMethod(%q) = false", prefix)
		}
	}
	for _, prefix := range []string{"PRI * HTTP/2.0", "get /", "garbage", ""} {
		if isHTTP([]byte(prefix)) {
			t.Errorf("hasHTTPMethod(%q) = true", prefix)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	tests := []struct {
		input string
		host  string
		port  string
	}{
		{"1.2.3.4:443", "1.2.3.4", "443"},
		{"example.com:8443", "example.com", "8443"},
		{"example.com", "example.com", ""},
		{"", "", ""},
		{"[2001:db8::1]:443", "2001:db8::1", "443"},
	}
	for _, tc := range tests {
		host, port := splitHostPort(tc.input)
		if host != tc.host || port != tc.port {
			t.Errorf("splitHostPort(%q) = %q, %q; want %q, %q", tc.input, host, port, tc.host, tc.port)
		}
	}
}

func TestReadLimited(t *testing.T) {
	if data, err := readLimited(nil, 10); err != nil || data != nil {
		t.Fatalf("readLimited(nil) = %v, %v", data, err)
	}
	if data, err := readLimited(strings.NewReader("hello"), 5); err != nil || string(data) != "hello" {
		t.Fatalf("readLimited() = %q, %v", data, err)
	}
	if _, err := readLimited(strings.NewReader("hello"), 4); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("readLimited(too large) error = %v", err)
	}
}

func TestWriteJSONError(t *testing.T) {
	var buf bytes.Buffer
	writeJSONError(&buf, http.StatusForbidden, "egress_denied", "no matching egress rule")

	out := buf.String()
	for _, want := range []string{
		"HTTP/1.1 403 Forbidden",
		"Content-Type: application/json",
		`"code":"egress_denied"`,
		`"message":"no matching egress rule"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("writeJSONError() = %q, want %q", out, want)
		}
	}
}

func TestWriteJSONErrorIgnoresWriterFailure(t *testing.T) {
	writeJSONError(failingWriter{}, http.StatusForbidden, "code", "message")
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func truncate(data []byte) []byte {
	return data[:len(data)-1]
}

func clientHello(serverName string) []byte {
	return clientHelloWithType(0x01, serverName)
}

func clientHelloWithType(handshakeType byte, serverName string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)                        // legacy_version
	body = append(body, bytes.Repeat([]byte{0x01}, 32)...) // random
	body = append(body, 0x00)                              // session_id length

	body = appendUint16(body, 2) // cipher_suites length
	body = append(body, 0x13, 0x01)

	body = append(body, 1) // compression_methods length
	body = append(body, 0)

	var extensions []byte
	if serverName != "" {
		name := []byte(serverName)

		var serverNameList []byte
		serverNameList = appendUint16(serverNameList, uint16(1+2+len(name))) // list length
		serverNameList = append(serverNameList, 0)                           // host_name type
		serverNameList = appendUint16(serverNameList, uint16(len(name)))
		serverNameList = append(serverNameList, name...)

		extensions = appendUint16(extensions, 0) // server_name extension
		extensions = appendUint16(extensions, uint16(len(serverNameList)))
		extensions = append(extensions, serverNameList...)
	}

	body = appendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)

	handshake := []byte{handshakeType, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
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
