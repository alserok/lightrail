package readers

import (
	"bytes"
	"compress/gzip"
	e "errors"
	"io"
	"strings"
	"testing"

	"github.com/alserok/lightrail/internal/errors"
)

func gzipBytes(t *testing.T, data string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(data)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestReadLimited(t *testing.T) {
	if got, err := ReadLimited(nil, 10); err != nil || got != nil {
		t.Fatalf("ReadLimited(nil) = %q, %v; want nil, nil", got, err)
	}
	if got, err := ReadLimited(strings.NewReader("hello"), 5); err != nil || string(got) != "hello" {
		t.Fatalf("ReadLimited(under limit) = %q, %v", got, err)
	}
	if got, err := ReadLimited(strings.NewReader("hello"), 5); err != nil || len(got) != 5 {
		t.Fatalf("ReadLimited(at limit) = %d bytes, %v; want 5", len(got), err)
	}
	if _, err := ReadLimited(strings.NewReader("hello"), 4); !e.Is(err, errors.ErrBodyTooLarge) {
		t.Fatalf("ReadLimited(over limit) error = %v; want ErrBodyTooLarge", err)
	}
}

func TestReadLimitedZeroMaxFallsBackToDefault(t *testing.T) {
	// max <= 0 falls back to 1 MiB: small payloads pass...
	if got, err := ReadLimited(strings.NewReader("hello"), 0); err != nil || string(got) != "hello" {
		t.Fatalf("ReadLimited(max=0) = %q, %v", got, err)
	}
	// ...and anything beyond the default cap is still rejected.
	big := strings.Repeat("x", 1<<20+1)
	if _, err := ReadLimited(strings.NewReader(big), 0); !e.Is(err, errors.ErrBodyTooLarge) {
		t.Fatalf("ReadLimited(max=0, 1MiB+1) error = %v; want ErrBodyTooLarge", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestReadLimitedPropagatesReadError(t *testing.T) {
	if _, err := ReadLimited(failingReader{}, 10); !e.Is(err, io.ErrClosedPipe) {
		t.Fatalf("ReadLimited(read error) = %v; want io.ErrClosedPipe", err)
	}
}

func TestReadGzipLimited(t *testing.T) {
	got, err := ReadGzipLimited(gzipBytes(t, "hello"), 16)
	if err != nil || string(got) != "hello" {
		t.Fatalf("ReadGzipLimited(valid) = %q, %v", got, err)
	}
}

func TestReadGzipLimitedRejectsDecompressionBomb(t *testing.T) {
	// A tiny compressed payload that expands past the cap: the limit must
	// apply to the decompressed size, not the compressed size.
	compressed := gzipBytes(t, strings.Repeat("x", 4096))
	if _, err := ReadGzipLimited(compressed, 64); !e.Is(err, errors.ErrBodyTooLarge) {
		t.Fatalf("ReadGzipLimited(expansion over cap) error = %v; want ErrBodyTooLarge", err)
	}
}

func TestReadGzipLimitedInvalidInput(t *testing.T) {
	for name, input := range map[string][]byte{
		"not gzip":  []byte("not gzip at all"),
		"empty":     nil,
		"truncated": gzipBytes(t, "hello")[:6],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadGzipLimited(input, 64)
			if err == nil {
				t.Fatal("ReadGzipLimited() error = nil; want error")
			}
		})
	}
}
