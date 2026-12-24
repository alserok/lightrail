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
	case HTTP:
		return "http"
	default:
		return "raw"
	}
}

const (
	TLS Protocol = iota
	HTTP
)

func DetectProtocol(ctx context.Context, reader *bufio.Reader) (*Protocol, []byte, error) {
	prefix, err := peekPrefix(ctx, reader)
	if err != nil {
		return nil, nil, err
	}

	if isTLSHello(prefix) {
		return new(TLS), prefix, nil
	}

	if isHTTP(prefix) {
		return new(HTTP), prefix, nil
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
