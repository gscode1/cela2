package sandboxd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/runtime"
)

const (
	dialTimeout         = 5 * time.Second
	maxDialErrorMessage = 4 << 10
)

// DialError is a dial refused by sandboxd: 404 for an unknown sandbox, 409 when
// it declares no port, 502 when the guest is unreachable.
type DialError struct {
	StatusCode int
	Message    string
}

func (e *DialError) Error() string {
	return fmt.Sprintf("sandboxd dial: HTTP %d: %s", e.StatusCode, e.Message)
}

// DialHandler turns a CONNECT request into a raw stream to the sandbox's port.
func DialHandler(dial func(ctx context.Context, name string) (net.Conn, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if err := model.ValidateName(name); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Dial before hijacking so failures are still ordinary HTTP responses.
		guest, err := dial(r.Context(), name)
		if err != nil {
			status := http.StatusBadGateway
			switch {
			case errors.Is(err, runtime.ErrBoxNotFound):
				status = http.StatusNotFound
			case errors.Is(err, runtime.ErrNoPort):
				status = http.StatusConflict
			}
			http.Error(w, err.Error(), status)
			return
		}
		clientConn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			_ = guest.Close()
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, err = brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if err == nil {
			err = brw.Flush()
		}
		if err != nil {
			_ = clientConn.Close()
			_ = guest.Close()
			return
		}
		relayUntilEitherCloses(clientConn, brw.Reader, guest)
	}
}

// relayUntilEitherCloses closes both conns as soon as one direction ends. An idle
// guest never notices a half-close, so waiting for both would leak the stream.
// clientReader may hold bytes the HTTP server already buffered from client.
func relayUntilEitherCloses(client net.Conn, clientReader io.Reader, guest net.Conn) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = client.Close()
			_ = guest.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		defer closeBoth()
		_, _ = io.Copy(guest, clientReader)
	})
	wg.Go(func() {
		defer closeBoth()
		_, _ = io.Copy(client, guest)
	})
	wg.Wait()
}

// Dial opens a raw stream to the sandbox's declared port. A refusal by sandboxd
// is returned as *DialError. ctx covers only the handshake, not the stream.
func (c *Client) Dial(ctx context.Context, name string) (net.Conn, error) {
	if err := model.ValidateName(name); err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(dialTimeout)
	ctxDeadline, ok := ctx.Deadline()
	ctxBound := ok && ctxDeadline.Before(deadline)
	if ctxBound {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	// Cancellation has no deadline to trip, so close conn to unblock the read.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })

	br := bufio.NewReader(conn)
	resp, err := connectHandshake(conn, br, name)
	stop()
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		// The conn deadline can fire just before ctx's own timer.
		if ctxBound && errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, fmt.Errorf("sandboxd dial: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, maxDialErrorMessage))
		_ = conn.Close()
		_ = resp.Body.Close()
		return nil, &DialError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(msg))}
	}
	// On 200, resp.Body is the stream itself: closing it would drain guest bytes.
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

func connectHandshake(conn net.Conn, br *bufio.Reader, name string) (*http.Response, error) {
	if _, err := fmt.Fprintf(conn, "CONNECT /v1/dial/%s HTTP/1.1\r\nHost: sandboxd\r\n\r\n", url.PathEscape(name)); err != nil {
		return nil, err
	}
	return http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
}

// bufferedConn reads through r, which may hold guest bytes that arrived together
// with the 200 response.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
