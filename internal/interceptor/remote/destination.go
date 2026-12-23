package remote

import "net"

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
