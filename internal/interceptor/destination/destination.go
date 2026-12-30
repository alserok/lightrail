//go:build linux

package destination

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// soOriginalDst is SO_ORIGINAL_DST (netfilter_ipv4.h). The IPv6 option
	// IP6T_SO_ORIGINAL_DST has the same numeric value.
	soOriginalDst = 80
	// sockaddrStorageLen covers both sockaddr_in (16) and sockaddr_in6 (28).
	sockaddrStorageLen = 128
)

// GetOriginalDestination reads the pre-redirect destination from the socket
// with SO_ORIGINAL_DST. Both IPv4 and IPv6 redirected sockets are supported:
// IPv4 uses the SOL_IP socket option, IPv6 uses SOL_IPV6 (which returns a
// sockaddr_in6 on kernels that redirect IPv6 via ip6tables).
func GetOriginalDestination(conn *net.TCPConn) (string, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return "", err
	}

	var (
		destination string
		controlErr  error
	)

	err = rawConn.Control(func(fd uintptr) {
		levels := []int{unix.SOL_IP, unix.SOL_IPV6}
		var lastErr error

		for _, level := range levels {
			var sockaddr [sockaddrStorageLen]byte
			size := uint32(len(sockaddr))

			_, _, errno := unix.Syscall6(
				unix.SYS_GETSOCKOPT,
				fd,
				uintptr(level),
				uintptr(soOriginalDst),
				uintptr(unsafe.Pointer(&sockaddr[0])),
				uintptr(unsafe.Pointer(&size)),
				0,
			)
			if errno != 0 {
				lastErr = errno
				continue
			}

			parsed, parseErr := FormatOriginalDestination(sockaddr[:size])
			if parseErr != nil {
				lastErr = parseErr
				continue
			}
			destination = parsed
			return
		}

		controlErr = lastErr
		if controlErr == nil {
			controlErr = fmt.Errorf("no original destination available")
		}
	})
	if err != nil {
		return "", err
	}
	if controlErr != nil {
		return "", controlErr
	}
	if destination == "" {
		return "", fmt.Errorf("empty original destination")
	}
	return destination, nil
}
