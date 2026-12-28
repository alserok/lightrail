package http2

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/alserok/lightrail/internal/errors"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
)

func NewResponseWriter(w http.ResponseWriter) *responseWriter {
	return &responseWriter{w: w}
}

type responseWriter struct {
	w http.ResponseWriter
}

func (w *responseWriter) WriteJSONError(status int, code, message string) {
	errors.WriteHTTP2JSONError(w.w, status, code, message)
}

func (w *responseWriter) WriteContinue() error {
	return nil
}

func (w *responseWriter) WriteResponse(resp *http.Response, body []byte) error {
	trimHopByHop(resp.Header)

	// 1xx/204/304 responses must not carry a body or Content-Length.
	noBody := resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified ||
		(resp.StatusCode >= 100 && resp.StatusCode < 200)

	header := w.w.Header()
	for key, values := range resp.Header {
		header[key] = append([]string(nil), values...)
	}
	if noBody {
		header.Del("Content-Length")
		body = nil
	} else {
		header.Set("Content-Length", strconv.Itoa(len(body)))
	}

	w.w.WriteHeader(resp.StatusCode)
	if len(body) == 0 {
		return nil
	}
	_, err := w.w.Write(body)
	return err
}

func (w *responseWriter) WriteStreamingResponse(
	ctx context.Context,
	resp *http.Response,
	host string,
	maxResp int64,
	observer metricsotel.RequestObserver,
	metrics *metricsotel.Recorder,
) error {
	if maxResp <= 0 {
		maxResp = 8 << 20
	}

	trimHopByHop(resp.Header)
	header := w.w.Header()
	for key, values := range resp.Header {
		header[key] = append([]string(nil), values...)
	}
	// The stream length is unknown until it ends; go without Content-Length so
	// the server sends DATA frames as they are flushed.
	header.Del("Content-Length")

	w.w.WriteHeader(resp.StatusCode)
	controller := http.NewResponseController(w.w)
	if err := controller.Flush(); err != nil {
		observer.Fail(err)
		return fmt.Errorf("flush streaming response headers: %w", err)
	}

	chunk := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			observer.Fail(err)
			// Headers and part of the stream are already on the wire.
			// Resetting the stream (instead of returning normally) makes the
			// client see a truncated response, matching the HTTP/1.x behavior
			// of closing mid-chunked-body.
			panic(http.ErrAbortHandler)
		}

		n, readErr := resp.Body.Read(chunk)
		if n > 0 {
			total += int64(n)
			if total > maxResp {
				observer.Fail(errors.ErrBodyTooLarge)
				panic(http.ErrAbortHandler)
			}
			if _, writeErr := w.w.Write(chunk[:n]); writeErr != nil {
				observer.Fail(writeErr)
				panic(http.ErrAbortHandler)
			}
			if flushErr := controller.Flush(); flushErr != nil {
				observer.Fail(flushErr)
				panic(http.ErrAbortHandler)
			}
		}

		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			observer.Fail(readErr)
			panic(http.ErrAbortHandler)
		}
	}

	metrics.ObserveResponseBody(host, int(total))
	observer.Succeed(metricsotel.ResultAllowed)
	return nil
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// trimHopByHop removes HTTP/1.x connection-specific headers and any headers
// they nominate via Connection before a response is written over HTTP/2.
func trimHopByHop(header http.Header) {
	// Escape header names listed in Connection before deleting Connection.
	for _, value := range header.Values("Connection") {
		for _, field := range strings.Split(value, ",") {
			if field = strings.TrimSpace(field); field != "" {
				header.Del(field)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		header.Del(name)
	}
}
