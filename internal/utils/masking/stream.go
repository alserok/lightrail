package masking

import (
	"bytes"
	"io"
	"net/http"
)

// StreamMasker incrementally masks a line-oriented streaming response (SSE,
// NDJSON, JSON lines). Complete lines are masked as soon as their terminating
// newline arrives, so LLM tokens are not buffered for the whole stream. It
// never emits a partially masked line.
type StreamMasker struct {
	src      io.Reader
	masker   *RuleMasker
	eventSSE bool
	pending  []byte
	out      []byte
	eof      bool
}

// NewStreamMasker builds a streaming masker for the response media type.
func NewStreamMasker(src io.Reader, masker *RuleMasker, mediaType string) *StreamMasker {
	return &StreamMasker{
		src:      src,
		masker:   masker,
		eventSSE: responseMediaType(http.Header{"Content-Type": []string{mediaType}}) == "text/event-stream",
	}
}

// Read fills p with masked bytes, reading one line at a time from src.
func (s *StreamMasker) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.eof {
			return 0, io.EOF
		}
		buf := make([]byte, 32*1024)
		n, err := s.src.Read(buf)
		if n > 0 {
			s.pending = append(s.pending, buf[:n]...)
			// Process every complete line currently buffered.
			for {
				idx := bytes.IndexByte(s.pending, '\n')
				if idx < 0 {
					break
				}
				line := append([]byte(nil), s.pending[:idx+1]...)
				s.pending = s.pending[idx+1:]
				masked, maskErr := s.maskLine(line)
				if maskErr != nil {
					return 0, maskErr
				}
				s.out = append(s.out, masked...)
			}
		}
		if err != nil {
			if err == io.EOF {
				if len(s.pending) > 0 {
					masked, maskErr := s.maskLine(s.pending)
					if maskErr != nil {
						return 0, maskErr
					}
					s.out = append(s.out, masked...)
					s.pending = nil
				}
				s.eof = true
				if len(s.out) == 0 {
					return 0, io.EOF
				}
				break
			}
			return 0, err
		}
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

func (s *StreamMasker) maskLine(line []byte) ([]byte, error) {
	if s.eventSSE {
		return maskEventStream(s.masker, line)
	}
	return maskLineJSON(s.masker, line)
}
