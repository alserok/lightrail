package readers

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	stderrors "errors"
	"io"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/alserok/lightrail/internal/errors"
)

func gzipEncoded(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zlibEncoded(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func rawDeflateEncoded(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func brotliEncoded(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := brotli.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zstdEncoded(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeLimitedSupportsEncodings(t *testing.T) {
	payload := []byte(`{"message":"hello compressed world"}`)
	cases := []struct {
		encoding string
		body     []byte
	}{
		{"identity", payload},
		{"gzip", gzipEncoded(t, payload)},
		{"x-gzip", gzipEncoded(t, payload)},
		{"deflate", zlibEncoded(t, payload)},
		{"deflate", rawDeflateEncoded(t, payload)},
		{"br", brotliEncoded(t, payload)},
		{"zstd", zstdEncoded(t, payload)},
		// Content-Encoding lists are decoded in reverse order.
		{"gzip, br", brotliEncoded(t, gzipEncoded(t, payload))},
	}
	for _, tc := range cases {
		got, err := DecodeLimited(tc.encoding, tc.body, 4096)
		if err != nil {
			t.Fatalf("DecodeLimited(%q) error = %v", tc.encoding, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("DecodeLimited(%q) = %q, want %q", tc.encoding, got, payload)
		}
	}
}

func TestDecodeLimitedRejectsCorruptOversizedAndUnknown(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), 2048)
	if _, err := DecodeLimited("gzip", gzipEncoded(t, payload), 100); !stderrors.Is(err, errors.ErrBodyTooLarge) {
		t.Fatalf("oversized error = %v, want ErrBodyTooLarge", err)
	}
	if _, err := DecodeLimited("gzip", []byte("not gzip"), 100); err == nil {
		t.Fatal("corrupt gzip error = nil")
	}
	if _, err := DecodeLimited("snappy", []byte("x"), 100); err == nil {
		t.Fatal("unknown encoding error = nil")
	}
}

func TestNewDecodingReaderStreams(t *testing.T) {
	payload := []byte(`{"stream":true}`)
	for _, tc := range []struct {
		encoding string
		body     []byte
	}{
		{"gzip", gzipEncoded(t, payload)},
		{"br", brotliEncoded(t, payload)},
		{"zstd", zstdEncoded(t, payload)},
	} {
		rc, err := NewDecodingReader(tc.encoding, io.NopCloser(bytes.NewReader(tc.body)))
		if err != nil {
			t.Fatalf("NewDecodingReader(%q) error = %v", tc.encoding, err)
		}
		got, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("ReadAll(%q) error = %v", tc.encoding, err)
		}
		if err := rc.Close(); err != nil {
			t.Fatalf("Close(%q) error = %v", tc.encoding, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("decoded %q = %q, want %q", tc.encoding, got, payload)
		}
	}
	if _, err := NewDecodingReader("snappy", io.NopCloser(bytes.NewReader(nil))); err == nil {
		t.Fatal("NewDecodingReader(unknown) error = nil")
	}
}
