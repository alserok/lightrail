package common

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/alserok/lightrail/internal/utils/workerpool"
)

// Passthrough relays bytes between client and destination without HTTP
// inspection. pool runs the two copy directions so a connection never blocks
// the reader side on a single goroutine; callers should size it at two workers
// per concurrent connection slot.
func Passthrough(
	ctx context.Context,
	client net.Conn,
	reader *bufio.Reader,
	destination string,
	timeout time.Duration,
	pool workerpool.Pool,
) error {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	upstream, err := (&net.Dialer{}).DialContext(
		dialCtx,
		"tcp",
		destination,
	)
	if err != nil {
		return fmt.Errorf(
			"dial upstream %s: %w",
			destination,
			err,
		)
	}
	defer upstream.Close()

	if err = client.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear client deadline: %w", err)
	}

	if err = relay(ctx, client, upstream, reader, pool); err != nil {
		return fmt.Errorf("relay %s: %w", destination, err)
	}

	return nil
}

// relay copies both directions concurrently on pool workers and waits for both
// to finish.
func relay(
	ctx context.Context,
	client net.Conn,
	upstream net.Conn,
	reader io.Reader,
	pool workerpool.Pool,
) error {
	errors := make(chan error, 2)

	copyDirection := func(dst net.Conn, src io.Reader) {
		_, err := io.Copy(dst, src)

		if tcp, ok := dst.(*net.TCPConn); ok {
			if closeErr := tcp.CloseWrite(); err == nil {
				// CloseWrite is best-effort here.
				_ = closeErr
			}
		}

		select {
		case errors <- err:
		case <-ctx.Done():
		}
	}

	wg := &sync.WaitGroup{}

	submit := func(fn func()) error {
		wg.Add(1)

		err := pool.Add(ctx, func() error {
			defer wg.Done()
			fn()
			return nil
		})
		if err != nil {
			select {
			case errors <- err:
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		return nil
	}

	if err := submit(func() { copyDirection(upstream, reader) }); err != nil {
		return err
	}
	if err := submit(func() { copyDirection(client, upstream) }); err != nil {
		return err
	}

	go func() {
		wg.Wait()
		close(errors)
	}()

	for {
		select {
		case <-ctx.Done():
			_ = client.Close()
			_ = upstream.Close()
			return ctx.Err()
		case err, ok := <-errors:
			if !ok {
				return nil
			}
			if err == nil {
				// One direction reached a clean EOF; half-close was already
				// signalled so keep waiting for the other direction to drain.
				continue
			}
			_ = client.Close()
			_ = upstream.Close()
			return fmt.Errorf("copy connection data: %w", err)
		}
	}
}
