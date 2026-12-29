//go:build linux && cgo

package sandboxd

import (
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// flakyListener fails the first accepts the way a process out of file descriptors does.
type flakyListener struct {
	net.Listener
	failures int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

func TestServeBridgeSurvivesAcceptErrors(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "proxy.sock")
	proxy, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		c, err := proxy.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Reply only after the client's EOF, so the test also covers half-close.
		req, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("re: "), req...))
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		serveBridge(&flakyListener{Listener: ln, failures: 2}, sock)
		close(done)
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	if got, err := io.ReadAll(c); err != nil || string(got) != "re: ping" {
		t.Errorf("reply = %q, %v", got, err)
	}

	ln.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("bridge kept running after its listener closed")
	}
}

func TestServeBridgeLimitClosesExcessConnections(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "proxy.sock")
	proxy, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		for {
			c, err := proxy.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const limit = 2
	go serveBridgeLimit(ln, sock, limit)

	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return c
	}
	echo := func(c net.Conn) error {
		if _, err := io.WriteString(c, "ping"); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, 4))
		return err
	}

	var open []net.Conn
	for range limit {
		c := dial()
		if err := echo(c); err != nil {
			t.Fatalf("connection within the limit: %v", err)
		}
		open = append(open, c)
	}

	_, err = dial().Read(make([]byte, 1))
	var netErr net.Error
	if err == nil || errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("connection over the limit was not closed: %v", err)
	}
	if err := echo(open[1]); err != nil {
		t.Errorf("open connection broke at the limit: %v", err)
	}

	// The slot is freed shortly after the close, once the relay has ended.
	open[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := echo(dial())
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no connection accepted after a slot was freed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNonLoopbackUp(t *testing.T) {
	got := nonLoopbackUp([]net.Interface{
		{Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Name: "tunl0"},
		{Name: "sit0", Flags: net.FlagPointToPoint},
		{Name: "eth0", Flags: net.FlagUp | net.FlagBroadcast},
	})
	if want := []string{"eth0"}; !slices.Equal(got, want) {
		t.Errorf("nonLoopbackUp = %q, want %q", got, want)
	}
}

// tcpPair returns both ends of a loopback connection.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

func TestRelayHalfCloseTimeoutIsIdle(t *testing.T) {
	const idle = 300 * time.Millisecond
	client, relayClient := tcpPair(t)
	server, relayServer := tcpPair(t)
	done := make(chan struct{})
	go func() {
		relay(relayClient, relayServer, idle)
		close(done)
	}()

	// The client ends its request, then downloads for three times the timeout.
	_ = client.CloseWrite()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	const chunks = 30
	go func() {
		for range chunks {
			time.Sleep(idle / 10)
			_, _ = server.Write([]byte("x"))
		}
		// The connection now stays open but idle, so only the timeout can end it.
	}()
	got, err := io.ReadAll(client)
	if err != nil || len(got) != chunks {
		t.Errorf("downloaded %d of %d bytes, %v", len(got), chunks, err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("idle half-closed connection was never closed")
	}
}
