//go:build !linux

package remote

import (
	"errors"
	"net"
)

// GetOriginalDestination is not supported on non-Linux platforms.
func GetOriginalDestination(conn *net.TCPConn) (string, error) {
	return "", errors.New("transparent interception is only supported on Linux")

}
