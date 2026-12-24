// Package handlers defines the per-protocol handlers used by the interceptor
// after the connection protocol has been detected.
package handlers

import (
	"bufio"
	"context"
	"net"
)

// Handler processes one connection whose first bytes identified its protocol.
type Handler interface {
	Handle(ctx context.Context, client net.Conn, reader *bufio.Reader, destination string, prefix ...[]byte) error
}
