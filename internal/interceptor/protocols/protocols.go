package protocols

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
)

const (
	maxTLSRecord = 64 * 1024
)

type Protocol uint

func (p Protocol) String() string {
	switch p {
	case TLS:
		return "tls"
	case HTTP1:
		return "http"
	case HTTP2:
		return "http2"
	default:
		return "raw"
	}
}

const (
	TLS Protocol = iota
	HTTP1
	HTTP2
)

// h2ClientPreface is the connection preface a client sends for HTTP1/2 with
// prior knowledge (RFC 9113 section 3.4). Plaintext HTTP1/2 clears its
// connection-specific headers and is detected before HTTP1/1.x methods.
var h2ClientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

func DetectProtocol(ctx context.Context, reader *bufio.Reader) (*Protocol, []byte, error) {
	prefix, err := peekPrefix(ctx, reader)
	if err != nil {
		return nil, nil, err
	}

	if isTLSHello(prefix) {
		return new(TLS), prefix, nil
	}

	if isH2C(prefix) {
		preface, err := reader.Peek(len(h2ClientPreface))
		if err != nil {
			return nil, nil, err
		}
		if bytes.Equal(preface, h2ClientPreface) {
			return new(HTTP2), preface, nil
		}
		return nil, nil, fmt.Errorf("protocol not supported")
	}

	if isHTTP(prefix) {
		return new(HTTP1), prefix, nil
	}

	return nil, nil, fmt.Errorf("protocol not supported")
}

func peekPrefix(ctx context.Context, reader *bufio.Reader) ([]byte, error) {
	prefix, err := reader.Peek(8)
	if err != nil {
		return nil, err
	}

	if isTLSHello(prefix) {
		length := int(binary.BigEndian.Uint16(prefix[3:5]))
		if length <= 0 || length > maxTLSRecord {
			return nil, fmt.Errorf("invalid TLS record length %d", length)
		}
		return reader.Peek(5 + length)
	}

	return prefix, nil
}

func isTLSHello(prefix []byte) bool {
	return len(prefix) >= 3 && prefix[0] == 0x16 && prefix[1] == 0x03
}

var methods = []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE "}

func isHTTP(prefix []byte) bool {
	for _, method := range methods {
		if bytes.HasPrefix(prefix, []byte(method)) {
			return true
		}
	}

	return false
}

// isH2C reports whether prefix could be the start of the HTTP1/2 prior-knowledge
// client preface. Callers must confirm the full preface before accepting it.
func isH2C(prefix []byte) bool {
	return bytes.HasPrefix(h2ClientPreface, prefix) && len(prefix) >= 8
}
