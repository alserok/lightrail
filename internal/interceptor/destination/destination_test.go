package destination

import (
	"encoding/binary"
	"testing"
)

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

func TestFormatOriginalDestinationIPv4(t *testing.T) {
	var sockaddr [16]byte
	binary.NativeEndian.PutUint16(sockaddr[0:2], 2) // AF_INET
	binary.BigEndian.PutUint16(sockaddr[2:4], 8443)
	copy(sockaddr[4:8], []byte{93, 184, 216, 34})

	got, err := FormatOriginalDestination(sockaddr[:])
	if err != nil {
		t.Fatalf("FormatOriginalDestination() error = %v", err)
	}
	if want := "93.184.216.34:8443"; got != want {
		t.Fatalf("FormatOriginalDestination() = %q; want %q", got, want)
	}
}

func TestFormatOriginalDestinationIPv6(t *testing.T) {
	var sockaddr [28]byte
	binary.NativeEndian.PutUint16(sockaddr[0:2], 10) // AF_INET6
	binary.BigEndian.PutUint16(sockaddr[2:4], 443)
	// bytes 4:8 are flowinfo; address starts at byte 8.
	copy(sockaddr[8:24], []byte{
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 1,
	})

	got, err := FormatOriginalDestination(sockaddr[:])
	if err != nil {
		t.Fatalf("FormatOriginalDestination() error = %v", err)
	}
	if want := "[2001:db8::1]:443"; got != want {
		t.Fatalf("FormatOriginalDestination() = %q; want %q", got, want)
	}
}

func TestFormatOriginalDestinationRejectsBadValues(t *testing.T) {
	tests := []struct {
		name     string
		sockaddr []byte
	}{
		{"empty", nil},
		{"short family", []byte{2}},
		{"short ipv4", []byte{2, 0, 0, 0}},
		{"short ipv6", make([]byte, 16)},
		{"unsupported family", []byte{99, 0, 0, 0, 0, 0, 0, 0}},
	}
	// Give the short IPv6 case the right family so it fails on length.
	binary.NativeEndian.PutUint16(tests[3].sockaddr[0:2], 10)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := FormatOriginalDestination(tc.sockaddr); err == nil {
				t.Fatalf("FormatOriginalDestination() = %q, nil; want error", got)
			}
		})
	}
}
