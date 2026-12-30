package http1

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"

	"github.com/alserok/lightrail/internal/errors"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
)

func NewResponseWriter(conn net.Conn) *responseWriter {
	return &responseWriter{conn: conn}
}

// responseWriter writes raw HTTP/1.x responses to the client connection.
type responseWriter struct {
	conn net.Conn
}

func (w *responseWriter) WriteJSONError(status int, code, message string) {
	errors.WriteHTTP1JSONError(w.conn, status, code, message)
}

func (w *responseWriter) WriteContinue() error {
	_, err := io.WriteString(w.conn, "HTTP/1.1 100 Continue\r\n\r\n")
	if err != nil {
		return fmt.Errorf("write 100-continue: %w", err)
	}
	return nil
}

func (w *responseWriter) WriteResponse(resp *http.Response, body []byte) error {
	// ForwardHTTP and the cache hit path have already replaced resp.Body and
	// ContentLength with the final (masked) body; writing the response closes
	// this one-shot connection.
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Close = true
	return resp.Write(w.conn)
}

func (w *responseWriter) WriteStreamingResponse(
	ctx context.Context,
	resp *http.Response,
	host string,
	maxResp int64,
	observer metricsotel.RequestObserver,
	metrics *metricsotel.Recorder,
) error {
	return streamHTTP1Response(ctx, w.conn, resp, host, maxResp, observer, metrics)
}

// streamHTTP1Response forwards a streaming upstream response to the client as
// HTTP/1.1 chunked encoding, writing every chunk as soon as it arrives so LLM
// token streams are not buffered. The connection is closed after the stream
// ends. The body is still bounded by max_response_bytes.
func streamHTTP1Response(
	ctx context.Context,
	client net.Conn,
	resp *http.Response,
	host string,
	maxResp int64,
	observer metricsotel.RequestObserver,
	metrics *metricsotel.Recorder,
) error {
	if maxResp <= 0 {
		maxResp = 8 << 20
	}

	for _, header := range []string{
		"Transfer-Encoding", "Content-Length", "Connection", "Keep-Alive",
		"Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection",
		"Te", "Trailer", "Upgrade",
	} {
		resp.Header.Del(header)
	}
	resp.Header.Set("Transfer-Encoding", "chunked")
	resp.Header.Set("Connection", "close")

	status := resp.StatusCode
	if _, err := fmt.Fprintf(client, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status)); err != nil {
		observer.Fail(err)
		return fmt.Errorf("write streaming response status: %w", err)
	}
	if err := resp.Header.Write(client); err != nil {
		observer.Fail(err)
		return fmt.Errorf("write streaming response headers: %w", err)
	}
	if _, err := io.WriteString(client, "\r\n"); err != nil {
		observer.Fail(err)
		return fmt.Errorf("write streaming response header terminator: %w", err)
	}

	chunked := httputil.NewChunkedWriter(client)
	buf := make([]byte, 32*1024)
	var total int64

	for {
		if err := ctx.Err(); err != nil {
			observer.Fail(err)
			return err
		}

		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxResp {
				// Do not terminate the chunked stream: closing mid-stream lets
				// the client detect a truncated response instead of treating it
				// as a complete one.
				observer.Fail(errors.ErrBodyTooLarge)
				return errors.ErrBodyTooLarge
			}
			if _, writeErr := chunked.Write(buf[:n]); writeErr != nil {
				observer.Fail(writeErr)
				return fmt.Errorf("write streaming response body: %w", writeErr)
			}
		}

		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			observer.Fail(readErr)
			return fmt.Errorf("read streaming upstream response: %w", readErr)
		}
	}

	if err := chunked.Close(); err != nil {
		observer.Fail(err)
		return fmt.Errorf("terminate streaming response: %w", err)
	}
	// ChunkedWriter.Close writes only the terminating "0\r\n"; the final CRLF
	// that ends the (trailer-free) chunked body must follow it.
	if _, err := io.WriteString(client, "\r\n"); err != nil {
		observer.Fail(err)
		return fmt.Errorf("terminate streaming response: %w", err)
	}

	metrics.ObserveResponseBody(host, int(total))
	observer.Succeed(metricsotel.ResultAllowed)
	return nil
}
