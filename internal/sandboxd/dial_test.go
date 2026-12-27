package sandboxd_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/sandboxd"
)

const waitTimeout = 3 * time.Second

type dialFunc func(ctx context.Context, name string) (net.Conn, error)

// serve runs DialHandler on a real Unix socket. The returned channel gets a value
// each time a handler returns.
func serve(t *testing.T, dial dialFunc) (string, <-chan struct{}) {
	t.Helper()
	// t.TempDir is too long for the 104-byte sun_path limit on macOS.
	dir, err := os.MkdirTemp("/tmp", "c2sd-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	returned := make(chan struct{}, 8)
	h := sandboxd.DialHandler(dial)
	mux := http.NewServeMux()
	mux.HandleFunc("CONNECT /v1/dial/{name}", func(w http.ResponseWriter, r *http.Request) {
		h(w, r)
		returned <- struct{}{}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock, returned
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(waitTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), waitTimeout)
	t.Cleanup(cancel)
	return ctx
}

func TestDialEcho(t *testing.T) {
	const greeting = "hello from guest\n"
	sock, returned := serve(t, func(_ context.Context, name string) (net.Conn, error) {
		if name != "web" {
			return nil, fmt.Errorf("unexpected name %q", name)
		}
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			_, _ = io.WriteString(far, greeting)
			_, _ = io.Copy(far, far)
		}()
		return near, nil
	})
	conn, err := sandboxd.NewClient(sock).Dial(testContext(t), "web")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(waitTimeout))

	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	want := greeting + "ping\n"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	_ = conn.Close()
	waitFor(t, returned, "handler to return")
}

// The 200 and the first guest bytes arrive in one write, so they are certain to
// land in the client's read buffer together.
func TestDialKeepsBytesBufferedWithResponse(t *testing.T) {
	const early = "early guest bytes"
	dir, err := os.MkdirTemp("/tmp", "c2sd-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"+early)
	}()

	conn, err := sandboxd.NewClient(sock).Dial(testContext(t), "web")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(waitTimeout))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != early {
		t.Fatalf("got %q, want %q", got, early)
	}
}

func TestDialErrorsKeepHTTPStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"not found", fmt.Errorf("wrapped: %w", runtime.ErrBoxNotFound), http.StatusNotFound},
		{"no port", runtime.ErrNoPort, http.StatusConflict},
		{"unreachable", errors.New("connection refused"), http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock, _ := serve(t, func(context.Context, string) (net.Conn, error) { return nil, tc.err })
			_, err := sandboxd.NewClient(sock).Dial(testContext(t), "web")
			var de *sandboxd.DialError
			if !errors.As(err, &de) {
				t.Fatalf("got %v, want *DialError", err)
			}
			if de.StatusCode != tc.want || de.Message != tc.err.Error() {
				t.Fatalf("got %d %q, want %d %q", de.StatusCode, de.Message, tc.want, tc.err)
			}
		})
	}
}

func TestDialInvalidName(t *testing.T) {
	sock, _ := serve(t, func(context.Context, string) (net.Conn, error) {
		t.Error("dial must not be called for an invalid name")
		return nil, errors.New("unexpected dial")
	})
	if _, err := sandboxd.NewClient(sock).Dial(testContext(t), "Bad_Name"); err == nil {
		t.Fatal("client accepted an invalid name")
	}

	// The client rejects the name itself, so reach the handler with a raw request.
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial socket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(waitTimeout))
	if _, err := io.WriteString(conn, "CONNECT /v1/dial/Bad_Name HTTP/1.1\r\nHost: sandboxd\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if body, _ := io.ReadAll(resp.Body); !strings.Contains(string(body), "invalid name") {
		t.Fatalf("body = %q", body)
	}
}

func TestClientCloseClosesIdleGuest(t *testing.T) {
	guestClosed := make(chan struct{}, 1)
	sock, returned := serve(t, func(context.Context, string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			// An idle guest: never writes, returns only once its conn is closed.
			_, _ = io.Copy(io.Discard, far)
			guestClosed <- struct{}{}
		}()
		return near, nil
	})
	conn, err := sandboxd.NewClient(sock).Dial(testContext(t), "web")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	select {
	case <-returned:
		t.Fatal("handler returned while the stream was open")
	case <-time.After(50 * time.Millisecond):
	}
	_ = conn.Close()
	waitFor(t, guestClosed, "guest conn to close")
	// The handler waits for both relay goroutines, so its return proves they ended.
	waitFor(t, returned, "handler to return")
}

func TestDialContextEndsSlowDial(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  func(started <-chan struct{}) (context.Context, context.CancelFunc)
		want error
	}{
		{"cancel", func(started <-chan struct{}) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				<-started
				cancel()
			}()
			return ctx, cancel
		}, context.Canceled},
		{"deadline", func(<-chan struct{}) (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 100*time.Millisecond)
		}, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{})
			sock, returned := serve(t, func(ctx context.Context, _ string) (net.Conn, error) {
				close(started)
				<-ctx.Done()
				return nil, ctx.Err()
			})
			ctx, cancel := tc.ctx(started)
			defer cancel()
			begin := time.Now()
			_, err := sandboxd.NewClient(sock).Dial(ctx, "web")
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if d := time.Since(begin); d > 2*time.Second {
				t.Fatalf("Dial took %v after its context ended", d)
			}
			// Closing the client conn must also cancel the server-side dial.
			waitFor(t, returned, "handler to return")
		})
	}
}
