//go:build !linux

package destination

import (
	"errors"
	"net"
)

// GetOriginalDestination is not supported on non-Linux platforms.
func GetOriginalDestination(conn *net.TCPConn) (string, error) {
	return "", errors.New("transparent interception is only supported on Linux")
}
