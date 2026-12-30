package common

import (
	"bufio"
	"context"
	"crypto/tls"
	e "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/alserok/lightrail/internal/errors"
	"github.com/alserok/lightrail/internal/utils/upstreamtls"
)

// roundTripFunc sends a prepared request upstream and returns the response.
// The caller closes resp.Body.
type roundTripFunc func(context.Context, *http.Request) (*http.Response, error)

// rawRoundTripper dials the original destination and speaks HTTP/1.1 over
// either plain TCP or TLS. It preserves the transparent proxy's original
// one-connection-per-request upstream behavior.
func rawRoundTripper(host, destination string, tlsUpstream bool, tlsBase *tls.Config, timeout time.Duration) roundTripFunc {
	return func(ctx context.Context, req *http.Request) (*http.Response, error) {
		if timeout <= 0 {
			timeout = 30 * time.Second
		}

		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		var (
			upstream net.Conn
			err      error
		)
		if tlsUpstream {
			rawConn, dialErr := (&net.Dialer{}).DialContext(dialCtx, "tcp", destination)
			if dialErr != nil {
				return nil, fmt.Errorf("%w: %v", errors.ErrUpstreamDial, dialErr)
			}
			// SNI must carry the hostname the client asked for, not the dialed
			// IP: CDN and virtual-hosted APIs select their certificate and route
			// on it. Upstream certificate verification and mTLS come from the
			// rule's upstream_tls block.
			tlsConn := tls.Client(rawConn, upstreamtls.ForHost(tlsBase, host, []string{"http/1.1"}))
			if handshakeErr := tlsConn.HandshakeContext(dialCtx); handshakeErr != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("%w: %v", errors.ErrUpstreamTLS, handshakeErr)
			}
			upstream = tlsConn
		} else {
			upstream, err = (&net.Dialer{}).DialContext(dialCtx, "tcp", destination)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", errors.ErrUpstreamDial, err)
			}
		}

		req.Close = true
		req.Header.Set("Connection", "close")

		if err = req.Write(upstream); err != nil {
			_ = upstream.Close()
			return nil, fmt.Errorf("%w: %v", errors.ErrUpstreamWrite, err)
		}

		resp, err := http.ReadResponse(bufio.NewReaderSize(upstream, ReadBufSize), req)
		if err != nil {
			_ = upstream.Close()
			return nil, fmt.Errorf("%w: %v", errors.ErrUpstreamResponse, err)
		}
		resp.Body = &upstreamResponseBody{ReadCloser: resp.Body, conn: upstream}
		return resp, nil
	}
}

// upstreamResponseBody closes the one-shot upstream connection once the
// response body has been consumed or closed.
type upstreamResponseBody struct {
	io.ReadCloser
	conn net.Conn
}

func (b *upstreamResponseBody) Close() error {
	err := b.ReadCloser.Close()
	closeErr := b.conn.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// transportRoundTripper sends the request through net/http's transport so a
// TLS upstream can negotiate HTTP/2 via ALPN while falling back to HTTP/1.1
// when the upstream does not select h2. It still dials the original
// destination address and sends the client's host as SNI.
func transportRoundTripper(host, destination string, tlsUpstream bool, tlsBase *tls.Config, timeout time.Duration) roundTripFunc {
	return func(ctx context.Context, req *http.Request) (*http.Response, error) {
		if timeout <= 0 {
			timeout = 30 * time.Second
		}

		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(tlsUpstream)

		transport := &http.Transport{
			DisableKeepAlives:  true,
			DisableCompression: true,
			Protocols:          protocols,
		}
		dialer := &net.Dialer{}

		if tlsUpstream {
			transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				dialCtx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()

				rawConn, err := dialer.DialContext(dialCtx, "tcp", destination)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", errors.ErrUpstreamDial, err)
				}

				tlsConn := tls.Client(rawConn, upstreamtls.ForHost(tlsBase, host, []string{"h2", "http/1.1"}))
				if err = tlsConn.HandshakeContext(dialCtx); err != nil {
					_ = rawConn.Close()
					return nil, fmt.Errorf("%w: tls handshake: %v", errors.ErrUpstreamTLS, err)
				}
				return tlsConn, nil
			}
		} else {
			transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				dialCtx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()

				rawConn, err := dialer.DialContext(dialCtx, "tcp", destination)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", errors.ErrUpstreamDial, err)
				}
				return rawConn, nil
			}
		}

		out := req.Clone(ctx)
		out.RequestURI = ""
		out.Close = false
		trimHopByHopRequest(out.Header)
		// ContentLength is authoritative; a stale header from the inbound
		// protocol would conflict with the masked or injected body length.
		out.Header.Del("Content-Length")
		out.URL.Scheme = "http"
		if tlsUpstream {
			out.URL.Scheme = "https"
		}
		out.URL.Host = host

		resp, err := transport.RoundTrip(out)
		if err != nil {
			transport.CloseIdleConnections()
			if e.Is(err, errors.ErrUpstreamDial) || e.Is(err, errors.ErrUpstreamWrite) || e.Is(err, errors.ErrUpstreamTLS) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", errors.ErrUpstreamResponse, err)
		}
		resp.Body = &transportResponseBody{
			ReadCloser:     resp.Body,
			releaseRequest: transport.CloseIdleConnections,
		}
		return resp, nil
	}
}

// transportResponseBody releases the per-request transport once the response
// body is closed so upstream HTTP/2 connections do not linger.
type transportResponseBody struct {
	io.ReadCloser
	releaseRequest func()
}

func (b *transportResponseBody) Close() error {
	err := b.ReadCloser.Close()
	b.releaseRequest()
	return err
}

// trimHopByHopRequest removes HTTP/1.x connection-specific headers and any
// headers they nominate before a request is written over HTTP/2.
func trimHopByHopRequest(header http.Header) {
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
