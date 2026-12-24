package matchers

import "strings"

// Wildcard matches a host against a pattern that may contain '*'.
// '*' spans any sequence of characters, including dots. Matching is
// case-insensitive.
func Wildcard(pattern, host string) bool {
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
