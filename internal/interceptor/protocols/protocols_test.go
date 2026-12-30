package protocols

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"
)

// testBufSize mirrors the read buffer the interceptor hands DetectProtocol.
const testBufSize = 64 * 1024

// clientHello builds a minimal TLS ClientHello record carrying serverName as
// the SNI — the same shape the interceptor sees from real clients.
func clientHello(serverName string) []byte {
	var body []byte
	body = append(body, 0x03, 0x03)                        // legacy_version
	body = append(body, bytes.Repeat([]byte{0x01}, 32)...) // random
	body = append(body, 0x00)                              // session_id length
	body = appendUint16(body, 2)                           // cipher_suites length
	body = append(body, 0x13, 0x01)
	body = append(body, 1) // compression_methods length
	body = append(body, 0)

	name := []byte(serverName)
	var serverNameList []byte
	serverNameList = appendUint16(serverNameList, uint16(1+2+len(name))) // list length
	serverNameList = append(serverNameList, 0)                           // host_name type
	serverNameList = appendUint16(serverNameList, uint16(len(name)))
	serverNameList = append(serverNameList, name...)

	var extensions []byte
	extensions = appendUint16(extensions, 0) // server_name extension type
	extensions = appendUint16(extensions, uint16(len(serverNameList)))
	extensions = append(extensions, serverNameList...)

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
	return append(dst, byte(value>>8), byte(value))
}

func TestDetectProtocolTLS(t *testing.T) {
	hello := clientHello("api.example.com")
	reader := bufio.NewReaderSize(bytes.NewReader(hello), testBufSize)

	proto, prefix, err := DetectProtocol(context.Background(), reader)
	if err != nil {
		t.Fatalf("DetectProtocol() error = %v", err)
	}
	if *proto != TLS {
		t.Fatalf("DetectProtocol() = %v; want TLS", *proto)
	}
	// The whole ClientHello must be peeked so the TLS handshake can replay it.
	if !bytes.Equal(prefix, hello) {
		t.Fatalf("prefix = %d bytes; want the full ClientHello (%d bytes)", len(prefix), len(hello))
	}
}

func TestDetectProtocolHTTP(t *testing.T) {
	request := "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n{}"
	reader := bufio.NewReaderSize(strings.NewReader(request), testBufSize)

	proto, prefix, err := DetectProtocol(context.Background(), reader)
	if err != nil {
		t.Fatalf("DetectProtocol() error = %v", err)
	}
	if *proto != HTTP1 {
		t.Fatalf("DetectProtocol() = %v; want HTTP", *proto)
	}
	if string(prefix) != request[:8] {
		t.Fatalf("prefix = %q; want %q", prefix, request[:8])
	}
}

func TestDetectProtocolUnsupported(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader("garbage\r\n\r\n"), testBufSize)

	_, _, err := DetectProtocol(context.Background(), reader)
	if err == nil || !strings.Contains(err.Error(), "protocol not supported") {
		t.Fatalf("DetectProtocol() error = %v; want protocol not supported", err)
	}
}

func TestDetectProtocolEmptyInput(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader(""), testBufSize)

	if _, _, err := DetectProtocol(context.Background(), reader); err == nil {
		t.Fatal("DetectProtocol() on empty input: error = nil")
	}
}

func TestPeekPrefixTLS(t *testing.T) {
	hello := clientHello("api.example.com")
	reader := bufio.NewReaderSize(bytes.NewReader(hello), testBufSize)

	prefix, err := peekPrefix(context.Background(), reader)
	if err != nil {
		t.Fatalf("peekPrefix() error = %v", err)
	}
	if !bytes.Equal(prefix, hello) {
		t.Fatalf("peekPrefix() returned %d bytes, want %d", len(prefix), len(hello))
	}
}

func TestPeekPrefixHTTP(t *testing.T) {
	request := "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n{}"
	reader := bufio.NewReaderSize(strings.NewReader(request), testBufSize)

	prefix, err := peekPrefix(context.Background(), reader)
	if err != nil {
		t.Fatalf("peekPrefix() error = %v", err)
	}
	if string(prefix) != request[:8] {
		t.Fatalf("peekPrefix() = %q, want %q", prefix, request[:8])
	}
}

func TestPeekPrefixRejectsZeroRecordLength(t *testing.T) {
	hello := clientHello("api.example.com")
	hello[3], hello[4] = 0, 0 // claim a zero-length TLS record

	reader := bufio.NewReaderSize(bytes.NewReader(hello), testBufSize)
	if _, err := peekPrefix(context.Background(), reader); err == nil || !strings.Contains(err.Error(), "invalid TLS record length") {
		t.Fatalf("peekPrefix() error = %v; want invalid TLS record length", err)
	}
}

func TestIsTLSHello(t *testing.T) {
	if !isTLSHello([]byte{0x16, 0x03, 0x01}) {
		t.Fatal("isTLSHello() = false for a TLS handshake")
	}
	for _, prefix := range []string{"GET ", "garbage", ""} {
		if isTLSHello([]byte(prefix)) {
			t.Errorf("isTLSHello(%q) = true", prefix)
		}
	}
}

func TestIsHTTP(t *testing.T) {
	for _, prefix := range []string{"GET /", "POST /", "PUT /", "PATCH /", "DELETE /", "HEAD /", "OPTIONS /", "CONNECT ", "TRACE /"} {
		if !isHTTP([]byte(prefix)) {
			t.Errorf("isHTTP(%q) = false", prefix)
		}
	}
	for _, prefix := range []string{"PRI * HTTP/2.0", "get /", "garbage", ""} {
		if isHTTP([]byte(prefix)) {
			t.Errorf("isHTTP(%q) = true", prefix)
		}
	}
}

func TestDetectProtocolH2C(t *testing.T) {
	preface := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	reader := bufio.NewReaderSize(strings.NewReader(preface+"frames"), testBufSize)

	proto, prefix, err := DetectProtocol(context.Background(), reader)
	if err != nil {
		t.Fatalf("DetectProtocol() error = %v", err)
	}
	if *proto != HTTP2 {
		t.Fatalf("DetectProtocol() = %v; want H2C", proto)
	}
	if string(prefix) != preface {
		t.Fatalf("prefix = %q; want the full HTTP/2 client preface", prefix)
	}
	if proto.String() != "http2" {
		t.Fatalf("H2C.String() = %q; want http2", proto.String())
	}
}

func TestDetectProtocolRejectsInvalidH2CPreface(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{name: "truncated preface", raw: "PRI * HTTP/2.0\r\n"},
		{name: "wrong method line", raw: "PRI * HTTP/1.1\r\n\r\nGET / "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := bufio.NewReaderSize(strings.NewReader(tc.raw), testBufSize)
			if _, _, err := DetectProtocol(context.Background(), reader); err == nil {
				t.Fatalf("DetectProtocol() error = nil; want rejection for %q", tc.raw)
			}
		})
	}
}
