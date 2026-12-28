package destination

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
)

// SplitDestination splits an "host:port" authority into its parts. The port
// is empty when the authority carries none, and an unparseable authority is
// returned unchanged as the host so callers can still match on it.
func SplitDestination(authority string) (host, port string) {
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return authority, ""
	}

	return h, p
}

// FormatOriginalDestination converts the raw sockaddr returned by
// SO_ORIGINAL_DST into a host:port string. It is separated from the socket
// call so both address families can be tested without a redirected socket.
func FormatOriginalDestination(sockaddr []byte) (string, error) {
	if len(sockaddr) < 2 {
		return "", fmt.Errorf("short sockaddr length %d", len(sockaddr))
	}

	// sin_family is a host-byte-order field (unlike sin_port and the
	// address), so it must be read with the native endianness: reading it
	// big-endian breaks on little-endian hosts, which is every Linux target
	// Lightrail runs on.
	family := binary.NativeEndian.Uint16(sockaddr[0:2])

	switch family {
	case 2: // AF_INET
		if len(sockaddr) < 8 {
			return "", fmt.Errorf("short IPv4 sockaddr length %d", len(sockaddr))
		}
		port := binary.BigEndian.Uint16(sockaddr[2:4])
		host := net.IP(sockaddr[4:8]).String()
		return net.JoinHostPort(host, strconv.Itoa(int(port))), nil

	case 10: // AF_INET6
		if len(sockaddr) < 24 {
			return "", fmt.Errorf("short IPv6 sockaddr length %d", len(sockaddr))
		}
		port := binary.BigEndian.Uint16(sockaddr[2:4])
		host := net.IP(sockaddr[8:24]).String()
		return net.JoinHostPort(host, strconv.Itoa(int(port))), nil

	default:
		return "", fmt.Errorf("unsupported address family %d", family)
	}
}
