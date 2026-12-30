package readers

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	e "errors"
	"fmt"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/alserok/lightrail/internal/errors"
)

// DecodeLimited decodes an HTTP Content-Encoding (or Content-Encoding list)
// from body, returning at most maxBytes of plaintext. Supported encodings are
// gzip, x-gzip, deflate (zlib or raw), br, zstd, and identity.
func DecodeLimited(encoding string, body []byte, maxBytes int64) ([]byte, error) {
	encodings := parseEncodings(encoding)
	var err error
	decoded := body
	for i := len(encodings) - 1; i >= 0; i-- {
		decoded, err = decodeOne(encodings[i], decoded, maxBytes)
		if err != nil {
			return nil, err
		}
	}
	return decoded, nil
}

// NewDecodingReader wraps r with a streaming decoder for encoding. The caller
// closes the returned reader. identity or empty encoding returns r unchanged.
func NewDecodingReader(encoding string, r io.Reader) (io.ReadCloser, error) {
	encodings := parseEncodings(encoding)
	var err error
	var out io.ReadCloser = io.NopCloser(r)
	for i := len(encodings) - 1; i >= 0; i-- {
		out, err = decodeReader(encodings[i], out)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseEncodings(encoding string) []string {
	var out []string
	for _, part := range strings.Split(encoding, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" || part == "identity" {
			continue
		}
		out = append(out, part)
	}
	return out
}

func decodeOne(encoding string, body []byte, maxBytes int64) ([]byte, error) {
	var reader io.Reader
	switch encoding {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("open gzip body: %w", err)
		}
		defer zr.Close()
		reader = zr
	case "deflate":
		// HTTP deflate is zlib-wrapped, but some servers send raw deflate.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			reader = zr
		} else {
			reader = flate.NewReader(bytes.NewReader(body))
		}
	case "br":
		reader = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("open zstd body: %w", err)
		}
		defer zr.Close()
		reader = zr
	default:
		return nil, fmt.Errorf("unsupported content encoding %q", encoding)
	}
	decoded, err := ReadLimited(reader, maxBytes)
	if err != nil {
		if e.Is(err, errors.ErrBodyTooLarge) {
			return nil, err
		}
		return nil, fmt.Errorf("decompress %s body: %w", encoding, err)
	}
	return decoded, nil
}

func decodeReader(encoding string, r io.ReadCloser) (io.ReadCloser, error) {
	switch encoding {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open gzip stream: %w", err)
		}
		return &multiCloser{Reader: zr, closers: []func() error{zr.Close, r.Close}}, nil
	case "deflate":
		zr, err := zlib.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open deflate stream: %w", err)
		}
		return &multiCloser{Reader: zr, closers: []func() error{zr.Close, r.Close}}, nil
	case "br":
		return &multiCloser{Reader: brotli.NewReader(r), closers: []func() error{r.Close}}, nil
	case "zstd":
		zr, err := zstd.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open zstd stream: %w", err)
		}
		return &multiCloser{Reader: zr, closers: []func() error{func() error { zr.Close(); return nil }, r.Close}}, nil
	default:
		return nil, fmt.Errorf("unsupported content encoding %q", encoding)
	}
}

type multiCloser struct {
	io.Reader
	closers []func() error
}

func (m *multiCloser) Close() error {
	var first error
	for _, closeFn := range m.closers {
		if err := closeFn(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
