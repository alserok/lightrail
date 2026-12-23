package readers

import (
	"bytes"
	"compress/gzip"
	e "errors"
	"fmt"
	"io"

	"github.com/alserok/lightrail/internal/errors"
)

func ReadLimited(r io.Reader, max int64) ([]byte, error) {
	if max <= 0 {
		max = 1 << 20
	}
	if r == nil {
		return nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}

	if int64(len(body)) > max {
		return nil, errors.ErrBodyTooLarge
	}

	return body, nil
}

// readGzipLimited decompresses body, refusing to return more than maxBytes so
// a small compressed payload cannot expand past the configured response limit.
func ReadGzipLimited(body []byte, maxBytes int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("open gzip response body: %w", err)
	}
	defer zr.Close()

	decoded, err := ReadLimited(zr, maxBytes)
	if err != nil {
		if e.Is(err, errors.ErrBodyTooLarge) {
			return nil, err
		}
		return nil, fmt.Errorf("decompress gzip response body: %w", err)
	}

	return decoded, nil
}
