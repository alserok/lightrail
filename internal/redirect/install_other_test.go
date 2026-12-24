//go:build !linux

package redirect

import (
	"errors"
	"testing"
)

func TestInstallUnsupportedPlatform(t *testing.T) {
	err := Install(Config{Port: 15001, ExemptUID: DefaultUID})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Install() error = %v, want ErrUnsupported", err)
	}
}
