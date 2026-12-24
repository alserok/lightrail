//go:build linux

package remote

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// originalDestination reads the pre-redirect destination from the socket with
// SO_ORIGINAL_DST. Only IPv4 sockaddr_in values are currently supported.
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
		var sockaddr [16]byte // sizeof(struct sockaddr_in)
		size := uint32(len(sockaddr))

		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			uintptr(unix.SOL_IP),
			uintptr(unix.SO_ORIGINAL_DST),
			uintptr(unsafe.Pointer(&sockaddr[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			controlErr = errno
			return
		}
		if size < 8 {
			controlErr = fmt.Errorf("short sockaddr length %d", size)
			return
		}

		// sin_family is a host-byte-order field (unlike sin_port and the
		// address), so it must be read with the native endianness: reading it
		// big-endian turns AF_INET (2) into 0x0200 = 512 on little-endian
		// machines and rejects every redirected connection.
		family := binary.NativeEndian.Uint16(sockaddr[0:2])
		if family != unix.AF_INET {
			controlErr = fmt.Errorf("unsupported address family %d", family)
			return
		}

		port := binary.BigEndian.Uint16(sockaddr[2:4])
		ip := net.IPv4(sockaddr[4], sockaddr[5], sockaddr[6], sockaddr[7])
		destination = net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	})
	if err != nil {
		return "", err
	}
	if controlErr != nil {
		return "", controlErr
	}
	if destination == "" {
		return "", errors.New("empty original destination")
	}
	return destination, nil
}
