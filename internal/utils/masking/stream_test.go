package masking

import (
	"io"
	"strings"
	"testing"

	"github.com/alserok/lightrail/internal/config"
)

type chunkReader struct {
	chunks [][]byte
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	chunk := c.chunks[0]
	c.chunks = c.chunks[1:]
	return copy(p, chunk), nil
}

func TestStreamMaskerMasksNDJSONIncrementally(t *testing.T) {
	masker, err := Compile([]config.MaskRule{{PII: []string{config.MaskPIIEmail}}})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	src := &chunkReader{chunks: [][]byte{
		[]byte(`{"message":"alice@example.com"}` + "\n" + `{"message":"bob@example`),
		[]byte(`.com"}` + "\n"),
	}}
	sm := NewStreamMasker(src, masker, "application/x-ndjson")

	buf := make([]byte, 4096)
	// The first complete line must be emitted without waiting for later chunks.
	n, err := sm.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	first := string(buf[:n])
	if !strings.HasSuffix(first, "\n") || strings.Count(first, "\n") != 1 {
		t.Fatalf("first Read() = %q, want exactly one complete line", first)
	}
	if strings.Contains(first, "alice@example.com") || !strings.Contains(first, "****.com") {
		t.Fatalf("first line not masked correctly: %q", first)
	}

	rest, err := io.ReadAll(sm)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	all := first + string(rest)
	if strings.Contains(all, "alice@example.com") || strings.Contains(all, "bob@example.com") {
		t.Fatalf("stream output leaked email: %q", all)
	}
	if lines := strings.Count(strings.TrimSpace(all), "\n") + 1; lines != 2 {
		t.Fatalf("line count = %d, want 2: %q", lines, all)
	}
}

func TestStreamMaskerMasksSSEDataLinesOnly(t *testing.T) {
	masker, err := Compile([]config.MaskRule{{PII: []string{config.MaskPIIEmail}}})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	input := "event: token\n" +
		"data: {\"delta\":{\"content\":\"alice@example.com\"}}\n" +
		"\n" +
		"data: [DONE]\n" +
		"data: {\"delta\":{\"content\":\"tail\"}}"
	sm := NewStreamMasker(strings.NewReader(input), masker, "text/event-stream; charset=utf-8")
	out, err := io.ReadAll(sm)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	got := string(out)
	if strings.Contains(got, "alice@example.com") {
		t.Fatalf("SSE output leaked email: %q", got)
	}
	for _, want := range []string{"event: token\n", "data: {\"delta\":{\"content\":\"", "data: [DONE]\n", `"tail"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("SSE output missing %q: %q", want, got)
		}
	}
	if strings.HasSuffix(got, "\n") {
		t.Fatalf("output added a trailing newline that was not in the stream: %q", got)
	}
}

func TestStreamMaskerPropagatesSourceErrors(t *testing.T) {
	masker, err := Compile([]config.MaskRule{{PII: []string{config.MaskPIIEmail}}})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	sm := NewStreamMasker(errReader{}, masker, "application/x-ndjson")
	if _, err := io.ReadAll(sm); err == nil {
		t.Fatal("ReadAll() error = nil, want source error")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
