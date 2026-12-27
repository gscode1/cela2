//go:build linux && cgo

package sandboxd

import (
	"io"
	"net"
	"path/filepath"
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
