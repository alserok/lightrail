package remote

import "testing"

func TestSplitDestination(t *testing.T) {
	tests := []struct {
		input string
		host  string
		port  string
	}{
		{"1.2.3.4:443", "1.2.3.4", "443"},
		{"example.com:8443", "example.com", "8443"},
		{"example.com", "example.com", ""},
		{"", "", ""},
		{"[2001:db8::1]:443", "2001:db8::1", "443"},
	}

	for _, tc := range tests {
		host, port := SplitDestination(tc.input)
		if host != tc.host || port != tc.port {
			t.Errorf("SplitDestination(%q) = %q, %q; want %q, %q", tc.input, host, port, tc.host, tc.port)
		}
	}
}
