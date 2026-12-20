package interceptor

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

func peekPrefix(reader *bufio.Reader) ([]byte, error) {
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

func isHTTP(prefix []byte) bool {
	for _, method := range []string{
		"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE ",
	} {
		if bytes.HasPrefix(prefix, []byte(method)) {
			return true
		}
	}
	return false
}

func splitDestination(destination string) (host, port string) {
	return splitHostPort(destination)
}

func splitHostPort(authority string) (host, port string) {
	if authority == "" {
		return "", ""
	}
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return authority, ""
	}
	return h, p
}

var errBodyTooLarge = errors.New("request body too large")

func readLimited(r io.Reader, max int64) ([]byte, error) {
	if max <= 0 {
		max = 1 << 20
	}
	if r == nil {
		return nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}

	if int64(len(body)) > max {
		return nil, errBodyTooLarge
	}

	return body, nil
}

func writeJSONError(w io.Writer, status int, code, message string) {
	body := fmt.Sprintf("{\"error\":{\"code\":%q,\"message\":%q}}\n", code, message)
	_, _ = fmt.Fprintf(
		w,
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body,
	)
}

// wildcardMatch matches a host against a pattern that may contain '*'.
// '*' spans any sequence of characters, including dots. Matching is
// case-insensitive.
func wildcardMatch(pattern, host string) bool {
	pattern = strings.ToLower(pattern)
	host = strings.ToLower(host)

	if !strings.Contains(pattern, "*") {
		return pattern == host
	}

	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(host, parts[0]) {
		return false
	}
	host = host[len(parts[0]):]

	for _, part := range parts[1 : len(parts)-1] {
		index := strings.Index(host, part)
		if index < 0 {
			return false
		}
		host = host[index+len(part):]
	}

	return strings.HasSuffix(host, parts[len(parts)-1])
}
