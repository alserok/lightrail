package http2

import (
	"net"
	"sync"
)

// singleConnListener hands an already-accepted connection to http.Server.Serve
// once. After the connection closes, Accept returns net.ErrClosed so Serve
// returns instead of waiting for another connection that will never arrive.
type singleConnListener struct {
	conn *trackedConn

	mu        sync.Mutex
	accepted  bool
	closeOnce sync.Once
	closed    chan struct{}
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{
		conn:   &trackedConn{Conn: conn, closed: make(chan struct{})},
		closed: make(chan struct{}),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.accepted {
		l.accepted = true
		conn := l.conn
		l.mu.Unlock()
		return conn, nil
	}
	l.mu.Unlock()

	select {
	case <-l.conn.closed:
	case <-l.closed:
	}
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

// CloseConn closes the wrapped connection, unblocking any read or write in the
// server's connection goroutine (for example when the interceptor shuts down).
func (l *singleConnListener) CloseConn() error {
	return l.conn.Close()
}

// trackedConn signals when the server closes the connection so the listener
// can stop waiting in Accept.
type trackedConn struct {
	net.Conn
	closeOnce sync.Once
	closed    chan struct{}
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { close(c.closed) })
	return err
}
