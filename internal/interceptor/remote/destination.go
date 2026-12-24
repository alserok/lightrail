package remote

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
// call so both address families can be tested on every platform.
func FormatOriginalDestination(sockaddr []byte) (string, error) {
	if len(sockaddr) < 2 {
		return "", fmt.Errorf("short sockaddr length %d", len(sockaddr))
	}

	// sin_family is a host-byte-order field (unlike sin_port and the
	// address), so it must be read with the native endianness: reading it
	// big-endian turns AF_INET (2) into 0x0200 = 512 on little-endian
	// machines and rejects every redirected connection.
	family := binary.NativeEndian.Uint16(sockaddr[0:2])

	switch family {
	case 2: // AF_INET
		if len(sockaddr) < 8 {
			return "", fmt.Errorf("short IPv4 sockaddr length %d", len(sockaddr))
		}
		port := binary.BigEndian.Uint16(sockaddr[2:4])
		ip := net.IPv4(sockaddr[4], sockaddr[5], sockaddr[6], sockaddr[7])
		return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil

	case 10: // AF_INET6
		if len(sockaddr) < 24 {
			return "", fmt.Errorf("short IPv6 sockaddr length %d", len(sockaddr))
		}
		port := binary.BigEndian.Uint16(sockaddr[2:4])
		// bytes 4:8 are sin6_flowinfo; bytes 24:28 (if present) are scope id.
		ip := net.IP(append([]byte(nil), sockaddr[8:24]...))
		return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil

	default:
		return "", fmt.Errorf("unsupported address family %d", family)
	}
}
