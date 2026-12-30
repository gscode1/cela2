package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

var errSNIPeeked = errors.New("sni peeked")

const maxClientHelloPeekBytes = 16 << 10

type peekConn struct {
	net.Conn
	r io.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }
func (p *peekConn) Write([]byte) (int, error)  { return 0, errSNIPeeked }

// peekClientHelloSNI reads the guest's TLS ClientHello without writing anything back,
// returning the normalized SNI and the raw bytes to replay upstream.
func peekClientHelloSNI(conn net.Conn, r io.Reader, timeout time.Duration) (sni string, replay []byte, err error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}
	var buf bytes.Buffer
	tr := io.TeeReader(io.LimitReader(r, maxClientHelloPeekBytes), &buf)
	var gotSNI string
	tc := tls.Server(&peekConn{Conn: conn, r: tr}, &tls.Config{
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			gotSNI = hi.ServerName
			return nil, errSNIPeeked
		},
	})
	hsCtx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		hsCtx, cancel = context.WithTimeout(hsCtx, timeout)
		defer cancel()
	}
	herr := tc.HandshakeContext(hsCtx)
	if errors.Is(herr, errSNIPeeked) {
		return model.NormalizeHost(gotSNI), buf.Bytes(), nil
	}
	if herr == nil {
		return "", nil, errors.New("unexpected TLS handshake completion")
	}
	return "", nil, herr
}
