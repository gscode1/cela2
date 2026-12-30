package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
)

type testEnv struct {
	proxy      *Proxy
	proxyURL   *url.URL
	caPool     *x509.CertPool
	apiSrv     *httptest.Server
	streamSrv  *httptest.Server
	eventsMu   sync.Mutex
	events     []model.Event
	clientPool *x509.CertPool
	hang       chan string // "started" and "canceled" from each /v1/hang request
}

func newTestEnv(t *testing.T, tweaks ...func(*Options)) *testEnv {
	t.Helper()
	b, err := pki.EnsurePKI(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("EnsurePKI: %v", err)
	}
	upPKI, err := pki.EnsurePKI(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("EnsurePKI upstream: %v", err)
	}
	upMinter := pki.NewCertMinter(upPKI.CACert, upPKI.CAKey)
	apiLeaf, err := upMinter.CertFor("api.anthropic.com")
	if err != nil {
		t.Fatalf("CertFor api.anthropic.com: %v", err)
	}
	env := &testEnv{hang: make(chan string, 8)}

	env.apiSrv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/messages":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"x_api_key":     r.Header.Values("x-api-key"),
				"api_key":       r.Header.Values("Api-Key"),
				"proxy_auth":    r.Header.Values("Proxy-Authorization"),
				"authorization": r.Header.Values("Authorization"),
				"cookie":        r.Header.Values("Cookie"),
			})
		case "/v1/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			for i := 0; i < 200; i++ {
				fmt.Fprintf(w, "data: tick-%d\n\n", i)
				fl.Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
			}
		case "/v1/chunked":
			// Flushing before the end forces a response without Content-Length.
			w.(http.Flusher).Flush()
			if r.Method != http.MethodHead {
				_, _ = io.WriteString(w, "chunked-ok")
			}
		case "/v1/hang":
			_, _ = io.Copy(io.Discard, r.Body)
			env.hang <- "started"
			select {
			case <-r.Context().Done():
				env.hang <- "canceled"
			case <-time.After(10 * time.Second): // let the server close if the proxy never cancels
			}
		case "/v1/echo":
			body, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "expect=%q body=%s", r.Header.Get("Expect"), body)
		case "/v1/early":
			// Answer without reading the body or closing the connection, which
			// net/http itself would not do.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly")
			_, _ = io.Copy(io.Discard, conn)
		}
	}))
	env.apiSrv.TLS = &tls.Config{Certificates: []tls.Certificate{*apiLeaf}}
	env.apiSrv.StartTLS()
	t.Cleanup(env.apiSrv.Close)

	env.streamSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl, _ := w.(http.Flusher)
		for i := 0; i < 200; i++ {
			fmt.Fprintf(w, "tick-%d\n", i)
			fl.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}))
	t.Cleanup(env.streamSrv.Close)

	upstreamPool := x509.NewCertPool()
	upstreamPool.AppendCertsFromPEM(upPKI.CACertPEM)
	upstreamPool.AddCert(env.streamSrv.Certificate())

	apiAddr := strings.TrimPrefix(env.apiSrv.URL, "https://")
	streamAddr := strings.TrimPrefix(env.streamSrv.URL, "https://")

	opts := Options{
		Minter: pki.NewCertMinter(b.CACert, b.CAKey),
		OnEvent: func(ev model.Event) {
			env.eventsMu.Lock()
			env.events = append(env.events, ev)
			env.eventsMu.Unlock()
		},
		TestUpstreams: map[string]string{
			"api.anthropic.com:443": apiAddr,
			"stream.example:443":    streamAddr,
		},
		TestUpstreamCAs: upstreamPool,
	}
	for _, tweak := range tweaks {
		tweak(&opts)
	}
	p, err := New(opts)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	env.proxy = p
	p.RegisterSandbox("researcher", "tok-123")

	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	env.proxyURL, _ = url.Parse("http://x:tok-123@" + strings.TrimPrefix(ps.URL, "http://"))

	env.clientPool = x509.NewCertPool()
	env.clientPool.AppendCertsFromPEM(b.CACertPEM)
	env.clientPool.AddCert(env.streamSrv.Certificate())
	env.caPool = upstreamPool
	return env
}

func (e *testEnv) client(verify bool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(e.proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs:            e.clientPool,
				InsecureSkipVerify: !verify,
			},
		},
		Timeout: 5 * time.Second,
	}
}

func (e *testEnv) hasEvent(typ, host string) bool {
	e.eventsMu.Lock()
	defer e.eventsMu.Unlock()
	for _, ev := range e.events {
		if ev.Type == typ && ev.Host == host {
			return true
		}
	}
	return false
}

func TestProxyBlockAndDirectIP(t *testing.T) {
	env := newTestEnv(t)
	c := env.client(true)

	if _, err := c.Get("https://example.org/"); err == nil {
		t.Fatal("expected blocked host to fail")
	}
	if !env.hasEvent(model.EventEgressBlocked, "example.org") {
		t.Fatal("expected egress.blocked event for example.org")
	}
	if _, err := c.Get("https://1.1.1.1/"); err == nil {
		t.Fatal("expected direct IP via proxy to fail")
	}
	if !env.hasEvent(model.EventEgressBlocked, "1.1.1.1") {
		t.Fatal("expected egress.blocked event for 1.1.1.1")
	}
}

func TestProxyMITMSecretOverwriteAndPassThrough(t *testing.T) {
	env := newTestEnv(t)
	env.proxy.UpdatePolicy(
		[]model.Grant{
			{Sandbox: "researcher", Host: "api.anthropic.com", Port: 443, Secret: "anthropic-key"},
			{Sandbox: "researcher", Host: "stream.example", Port: 443},
		},
		[]model.Secret{
			{Name: "anthropic-key", Host: "api.anthropic.com", Header: "x-api-key", Value: "sk-real-999"},
		},
	)

	// MITM request overwrites dummy key and strips Proxy-Authorization.
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", nil)
	req.Header.Set("x-api-key", "dummy-placeholder")
	resp, err := env.client(true).Do(req)
	if err != nil {
		t.Fatalf("MITM request failed: %v", err)
	}
	defer resp.Body.Close()
	var echoed struct {
		XAPIKey   []string `json:"x_api_key"`
		ProxyAuth []string `json:"proxy_auth"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&echoed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(echoed.XAPIKey) != 1 || echoed.XAPIKey[0] != "sk-real-999" {
		t.Fatalf("unexpected x-api-key values: %#v", echoed.XAPIKey)
	}
	if len(echoed.ProxyAuth) != 0 {
		t.Fatalf("Proxy-Authorization leaked: %#v", echoed.ProxyAuth)
	}

	// Pass-through request must show origin's cert (NOT Cela CA).
	passResp, err := env.client(false).Get("https://stream.example/")
	if err != nil {
		t.Fatalf("pass-through request failed: %v", err)
	}
	defer passResp.Body.Close()
	if passResp.TLS == nil || len(passResp.TLS.PeerCertificates) == 0 {
		t.Fatal("missing TLS peer certificate")
	}
	if !passResp.TLS.PeerCertificates[0].Equal(env.streamSrv.Certificate()) {
		t.Fatalf("pass-through traffic was MITM'd: issuer=%q", passResp.TLS.PeerCertificates[0].Issuer.CommonName)
	}
}

func TestProxyLiveRevocationPassThroughAndMITM(t *testing.T) {
	env := newTestEnv(t)
	env.proxy.UpdatePolicy(
		[]model.Grant{
			{Sandbox: "researcher", Host: "api.anthropic.com", Port: 443, Secret: "anthropic-key"},
			{Sandbox: "researcher", Host: "stream.example", Port: 443},
		},
		[]model.Secret{
			{Name: "anthropic-key", Host: "api.anthropic.com", Header: "x-api-key", Value: "sk-real-999"},
		},
	)

	// 1) Open pass-through stream closes immediately when grant is removed.
	passResp, err := env.client(false).Get("https://stream.example/stream")
	if err != nil {
		t.Fatalf("open pass-through stream: %v", err)
	}
	defer passResp.Body.Close()
	line, err := bufio.NewReader(passResp.Body).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "tick-") {
		t.Fatalf("expected tick on pass-through stream, got %q err=%v", line, err)
	}
	passDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, passResp.Body)
		passDone <- err
	}()
	env.proxy.UpdatePolicy(
		[]model.Grant{{Sandbox: "researcher", Host: "api.anthropic.com", Port: 443, Secret: "anthropic-key"}},
		[]model.Secret{{Name: "anthropic-key", Host: "api.anthropic.com", Header: "x-api-key", Value: "sk-real-999"}},
	)
	select {
	case <-passDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("pass-through stream stayed open after grant removal")
	}
	if !env.hasEvent(model.EventEgressRevoked, "stream.example") {
		t.Fatal("expected egress.revoked for stream.example")
	}

	// 2) Open MITM SSE stream closes immediately when grant is removed.
	mitmResp, err := env.client(true).Get("https://api.anthropic.com/v1/stream")
	if err != nil {
		t.Fatalf("open MITM stream: %v", err)
	}
	defer mitmResp.Body.Close()
	line, err = bufio.NewReader(mitmResp.Body).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "data: tick-") {
		t.Fatalf("expected SSE tick on MITM stream, got %q err=%v", line, err)
	}
	mitmDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, mitmResp.Body)
		mitmDone <- err
	}()
	env.proxy.UpdatePolicy(nil, nil)
	select {
	case <-mitmDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("MITM stream stayed open after grant removal")
	}
	if !env.hasEvent(model.EventEgressRevoked, "api.anthropic.com") {
		t.Fatal("expected egress.revoked for api.anthropic.com")
	}
}

func TestProxyRejectsSecretHostMismatch(t *testing.T) {
	env := newTestEnv(t)
	env.proxy.UpdatePolicy(
		[]model.Grant{{Sandbox: "researcher", Host: "stream.example", Port: 443, Secret: "anthropic-key"}},
		[]model.Secret{{Name: "anthropic-key", Host: "api.anthropic.com", Header: "x-api-key", Value: "sk-real-999"}},
	)
	if _, err := env.client(false).Get("https://stream.example/"); err == nil {
		t.Fatal("expected secret host mismatch to be refused")
	}
	if !env.hasEvent(model.EventEgressBlocked, "stream.example") {
		t.Fatal("expected egress.blocked event")
	}
}

func TestAllowPrivateLANOptInAndAlwaysBlocked(t *testing.T) {
	// Default blocks RFC1918/ULA; AllowPrivate allows them; loopback/IMDS always blocked.
	for _, s := range []string{"192.168.7.100", "10.0.0.5", "172.16.1.2", "100.64.0.1", "fd00::1"} {
		addr := netip.MustParseAddr(s)
		if err := checkAddr(addr, false); err == nil {
			t.Fatalf("expected %s blocked when allowPrivate=false", s)
		}
		if err := checkAddr(addr, true); err != nil {
			t.Fatalf("expected %s allowed when allowPrivate=true, got %v", s, err)
		}
		if err := model.ValidateHostForGrant(s, false); err == nil {
			t.Fatalf("expected literal %s rejected when allowPrivate=false", s)
		}
		if err := model.ValidateHostForGrant(s, true); err != nil {
			t.Fatalf("expected literal %s allowed when allowPrivate=true, got %v", s, err)
		}
	}
	for _, s := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "fd00:ec2::254", "0.0.0.0"} {
		addr := netip.MustParseAddr(s)
		if err := checkAddr(addr, true); err == nil {
			t.Fatalf("expected %s ALWAYS blocked even with allowPrivate=true", s)
		}
		if err := model.ValidateHostForGrant(s, true); err == nil {
			t.Fatalf("expected literal %s ALWAYS rejected even with allowPrivate=true", s)
		}
	}
	// Public IP literals remain rejected even with AllowPrivate=true.
	if err := model.ValidateHostForGrant("1.1.1.1", true); err == nil {
		t.Fatal("expected public IP literal rejected even with allowPrivate=true")
	}

	// End-to-end proxy test: private upstream server allowed via grant.AllowPrivate=true and revoked cleanly.
	env := newTestEnv(t)
	lanPKI, err := pki.EnsurePKI(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	lanLeaf, err := pki.NewCertMinter(lanPKI.CACert, lanPKI.CAKey).CertFor("192.168.7.100")
	if err != nil {
		t.Fatalf("CertFor 192.168.7.100: %v", err)
	}
	lanSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("lan-ok"))
	}))
	lanSrv.TLS = &tls.Config{Certificates: []tls.Certificate{*lanLeaf}}
	lanSrv.StartTLS()
	defer lanSrv.Close()
	lanAddr := strings.TrimPrefix(lanSrv.URL, "https://")
	env.clientPool.AppendCertsFromPEM(lanPKI.CACertPEM)
	env.proxy.opts.TestUpstreams["192.168.7.100:443"] = lanAddr

	// Without grant -> blocked.
	if _, err := env.client(true).Get("https://192.168.7.100/"); err == nil {
		t.Fatal("expected 192.168.7.100 blocked without grant")
	}
	// Grant with AllowPrivate=false -> blocked.
	env.proxy.UpdatePolicy([]model.Grant{{Sandbox: "researcher", Host: "192.168.7.100", Port: 443, AllowPrivate: false}}, nil)
	if _, err := env.client(true).Get("https://192.168.7.100/"); err == nil {
		t.Fatal("expected 192.168.7.100 blocked with AllowPrivate=false")
	}
	// Grant with AllowPrivate=true -> allowed.
	env.proxy.UpdatePolicy([]model.Grant{{Sandbox: "researcher", Host: "192.168.7.100", Port: 443, AllowPrivate: true}}, nil)
	resp, err := env.client(true).Get("https://192.168.7.100/")
	if err != nil {
		t.Fatalf("expected 192.168.7.100 allowed with AllowPrivate=true, got %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "lan-ok" {
		t.Fatalf("unexpected body: %q", body)
	}
	// IMDS remains blocked even with AllowPrivate=true grant.
	env.proxy.UpdatePolicy([]model.Grant{{Sandbox: "researcher", Host: "169.254.169.254", Port: 443, AllowPrivate: true}}, nil)
	if _, err := env.client(true).Get("https://169.254.169.254/"); err == nil {
		t.Fatal("expected IMDS 169.254.169.254 blocked even with AllowPrivate=true")
	}
}

const secretHost = "api.anthropic.com"

func (e *testEnv) allowAll() {
	e.proxy.UpdatePolicy(
		[]model.Grant{
			{Sandbox: "researcher", Host: secretHost, Port: 443, Secret: "anthropic-key"},
			{Sandbox: "researcher", Host: "stream.example", Port: 443},
			{Sandbox: "researcher", Host: "silent.example", Port: 443, TCP: true},
		},
		[]model.Secret{{Name: "anthropic-key", Host: secretHost, Header: "x-api-key", Value: "sk-real-999"}},
	)
}

// connect sends a raw CONNECT and returns the connection and the proxy's status code.
func (e *testEnv) connect(t *testing.T, target string) (net.Conn, int) {
	t.Helper()
	conn, err := net.Dial("tcp", e.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := &http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Host: target}, Header: http.Header{}}
	probe := http.Request{Header: http.Header{}}
	probe.SetBasicAuth("x", "tok-123")
	req.Header.Set("Proxy-Authorization", probe.Header.Get("Authorization"))
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("CONNECT response: %v", err)
	}
	return conn, resp.StatusCode
}

func (e *testEnv) connectMITM(t *testing.T) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	conn, status := e.connect(t, secretHost+":443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: e.clientPool, ServerName: secretHost})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc, bufio.NewReader(tc)
}

func TestProxyOversizedHost(t *testing.T) {
	env := newTestEnv(t)
	for _, target := range []string{
		strings.Repeat("a", 200_000) + ":443",
		strings.Repeat("a", maxHostLen+1) + ":443",
	} {
		if _, status := env.connect(t, target); status != http.StatusBadRequest {
			t.Fatalf("%d byte target: status = %d, want 400", len(target), status)
		}
	}
	env.proxy.emit(model.Event{Host: strings.Repeat("h", 1000), Detail: strings.Repeat("d", 1000)})

	env.eventsMu.Lock()
	defer env.eventsMu.Unlock()
	if len(env.events) != 3 {
		t.Fatalf("got %d events, want 3", len(env.events))
	}
	for _, ev := range env.events {
		if len(ev.Host) > maxHostLen || len(ev.Detail) > maxEventDetailLen {
			t.Fatalf("event not clamped: host=%d detail=%d bytes", len(ev.Host), len(ev.Detail))
		}
	}
}

func TestMITMHeadKeepsConnectionUsable(t *testing.T) {
	env := newTestEnv(t)
	env.allowAll()
	conn, br := env.connectMITM(t)

	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req, _ := http.NewRequest(method, "https://"+secretHost+"/v1/chunked", nil)
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status=%d err=%v", method, resp.StatusCode, err)
		}
		if method == http.MethodGet && string(body) != "chunked-ok" {
			t.Fatalf("GET body = %q", body)
		}
	}
}

func TestMITMEarlyResponseClosesConnection(t *testing.T) {
	env := newTestEnv(t)
	env.allowAll()
	conn, br := env.connectMITM(t)

	// Only part of the declared body is sent, so the transport keeps reading it.
	if _, err := fmt.Fprintf(conn, "POST /v1/early HTTP/1.1\r\nHost: %s\r\nContent-Length: 1048576\r\n\r\npartial", secretHost); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "early" {
		t.Fatalf("body = %q err=%v", body, err)
	}
	if !resp.Close {
		t.Fatal("expected Connection: close after an early response")
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("expected connection to be closed, got %v", err)
	}
}

func TestMITMKeepAliveAfterFullBody(t *testing.T) {
	env := newTestEnv(t)
	env.allowAll()
	conn, br := env.connectMITM(t)
	for range 2 {
		req, _ := http.NewRequest(http.MethodPost, "https://"+secretHost+"/v1/messages", strings.NewReader(strings.Repeat("x", 100_000)))
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
	}
}

func TestProxyConnectionCap(t *testing.T) {
	env := newTestEnv(t, func(o *Options) { o.MaxConnsPerSandbox = 1 })
	env.allowAll()

	first, status := env.connect(t, "stream.example:443")
	if status != http.StatusOK {
		t.Fatalf("first CONNECT status = %d", status)
	}
	for _, target := range []string{"stream.example:443", secretHost + ":443"} {
		if _, status := env.connect(t, target); status != http.StatusTooManyRequests {
			t.Fatalf("%s at cap: status = %d, want 429", target, status)
		}
	}

	// Closing the first connection frees its slot.
	first.Close()
	env.waitForSlot(t)
}

// waitForSlot waits until the proxy accepts another connection.
func (e *testEnv) waitForSlot(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, status := e.connect(t, "stream.example:443"); status == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("slot was not released")
		}
	}
}

func TestMITMHandshakeTimeout(t *testing.T) {
	env := newTestEnv(t, func(o *Options) { o.HandshakeTimeout = 50 * time.Millisecond })
	env.allowAll()
	conn, status := env.connect(t, secretHost+":443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	// Send no ClientHello; the proxy must hang up before the client's 5s deadline.
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected EOF after handshake timeout, got %v", err)
	}
}

func TestTunnelHalfCloseTimeout(t *testing.T) {
	// This upstream reads until EOF but never answers or closes its side.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
		<-stop
	}()

	env := newTestEnv(t, func(o *Options) {
		o.HalfCloseTimeout = 50 * time.Millisecond
		o.TestUpstreams["silent.example:443"] = ln.Addr().String()
	})
	env.allowAll()
	conn, status := env.connect(t, "silent.example:443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected EOF after half-close timeout, got %v", err)
	}
}

func TestMITMAbandonedRequestCancelsUpstream(t *testing.T) {
	for name, body := range map[string]string{
		"no body":        "\r\n",
		"content length": "Content-Length: 4\r\n\r\nbody",
		"chunked":        "Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t, func(o *Options) { o.MaxConnsPerSandbox = 1 })
			env.allowAll()
			conn, _ := env.connectMITM(t)
			if _, err := fmt.Fprintf(conn, "POST /v1/hang HTTP/1.1\r\nHost: %s\r\n%s", secretHost, body); err != nil {
				t.Fatal(err)
			}
			wantHang := func(want string) {
				t.Helper()
				select {
				case got := <-env.hang:
					if got != want {
						t.Fatalf("upstream request %s, want %s", got, want)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("upstream request not %s", want)
				}
			}
			wantHang("started")
			_ = conn.Close()
			wantHang("canceled")
			env.waitForSlot(t)
		})
	}
}

func TestMITMHeaderLimit(t *testing.T) {
	env := newTestEnv(t)
	env.allowAll()
	conn, br := env.connectMITM(t)
	send := func(headerBytes int, end string) *http.Response {
		t.Helper()
		start := fmt.Sprintf("GET /v1/echo HTTP/1.1\r\nHost: %s\r\nX-Pad: ", secretHost)
		if _, err := io.WriteString(conn, start+strings.Repeat("a", headerBytes-len(start)-len(end))+end); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp
	}
	// The limit applies to each request, not to the connection.
	for range 3 {
		if resp := send(maxMITMHeaderBytes, "\r\n\r\n"); resp.StatusCode != http.StatusOK {
			t.Fatalf("header at the limit: status = %d", resp.StatusCode)
		}
	}
	if resp := send(maxMITMHeaderBytes+100, ""); resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("endless header: status = %d, want 431", resp.StatusCode)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("expected the connection to be closed, got %v", err)
	}
}

func TestMITMExpectContinue(t *testing.T) {
	env := newTestEnv(t)
	env.allowAll()
	conn, br := env.connectMITM(t)
	if _, err := fmt.Fprintf(conn, "POST /v1/echo HTTP/1.1\r\nHost: %s\r\nExpect: 100-Continue\r\nContent-Length: 4\r\n\r\n", secretHost); err != nil {
		t.Fatal(err)
	}
	// The body is held back until the interim response arrives.
	for _, want := range []string{"HTTP/1.1 100 Continue\r\n", "\r\n"} {
		if line, err := br.ReadString('\n'); err != nil || line != want {
			t.Fatalf("got %q, %v; want %q", line, err, want)
		}
	}
	if _, err := io.WriteString(conn, "body"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := io.ReadAll(resp.Body); string(body) != `expect="" body=body` {
		t.Fatalf("upstream saw %s", body)
	}
}

func TestMITMHTTP10IsNotChunked(t *testing.T) {
	env := newTestEnv(t)
	env.allowAll()
	conn, br := env.connectMITM(t)
	if _, err := fmt.Fprintf(conn, "GET /v1/chunked HTTP/1.0\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", secretHost); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	head, body, _ := strings.Cut(string(raw), "\r\n\r\n")
	if strings.Contains(head, "Transfer-Encoding") || !strings.Contains(head, "Connection: close") || body != "chunked-ok" {
		t.Fatalf("response = %q", raw)
	}
}

func TestMITMUpstreamHandshakeTimeout(t *testing.T) {
	// This upstream accepts connections but never answers the ClientHello.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	env := newTestEnv(t, func(o *Options) {
		o.HandshakeTimeout = time.Second
		o.TestUpstreams[secretHost+":443"] = ln.Addr().String()
	})
	env.allowAll()
	conn, br := env.connectMITM(t)
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", secretHost); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
}

func TestTunnelActiveTransferOutlivesHalfCloseTimeout(t *testing.T) {
	const ticks = 20
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // until the client's half-close
		for range ticks {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	// The download takes about 1 s.
	env := newTestEnv(t, func(o *Options) {
		o.HalfCloseTimeout = 400 * time.Millisecond
		o.TestUpstreams["silent.example:443"] = ln.Addr().String()
	})
	env.allowAll()
	conn, status := env.connect(t, "silent.example:443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(conn); err != nil || len(got) != ticks {
		t.Fatalf("received %d of %d bytes, err=%v", len(got), ticks, err)
	}
}

// Keep unused imports guard happy across build configs.
var _ = os.ErrNotExist
var _ = filepath.Separator

func TestProxyRejectionsCloseConnection(t *testing.T) {
	env := newTestEnv(t, func(o *Options) { o.MaxConnsPerSandbox = 1 })
	env.allowAll()
	if _, status := env.connect(t, "stream.example:443"); status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	probe := http.Request{Header: http.Header{}}
	probe.SetBasicAuth("x", "tok-123")
	auth := "Proxy-Authorization: " + probe.Header.Get("Authorization") + "\r\n"

	for _, tc := range []struct {
		name, request string
		status        int
	}{
		{"no token", "CONNECT stream.example:443 HTTP/1.1\r\nHost: stream.example:443\r\n", 407},
		{"no grant", "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n" + auth, 403},
		{"plain HTTP", "GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n" + auth, 403},
		{"bad port", "CONNECT example.org:0 HTTP/1.1\r\nHost: example.org:0\r\n" + auth, 400},
		{"at the cap", "CONNECT stream.example:443 HTTP/1.1\r\nHost: stream.example:443\r\n" + auth, 429},
	} {
		conn, err := net.Dial("tcp", env.proxyURL.Host)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, tc.request+"\r\n"); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if resp.StatusCode != tc.status || !resp.Close {
			t.Errorf("%s: status = %d, close = %v, want %d and close", tc.name, resp.StatusCode, resp.Close, tc.status)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		if _, err := br.ReadByte(); err != io.EOF {
			t.Errorf("%s: expected the connection to be closed, got %v", tc.name, err)
		}
	}
}

func TestMITMRejectsTraceAndConnect(t *testing.T) {
	env := newTestEnv(t)
	env.allowAll()
	for _, line := range []string{"TRACE /v1/messages", "trace /v1/messages", "CONNECT " + secretHost + ":443"} {
		conn, br := env.connectMITM(t)
		if _, err := fmt.Fprintf(conn, "%s HTTP/1.1\r\nHost: %s\r\n\r\n", line, secretHost); err != nil {
			t.Fatal(err)
		}
		// ReadAll returns only once the proxy has closed the connection.
		raw, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if got := string(raw); !strings.HasPrefix(got, "HTTP/1.1 405 ") || !strings.Contains(got, "Connection: close\r\n") ||
			strings.Contains(got, "sk-real-999") {
			t.Errorf("%s: response = %q, want 405 with Connection: close and no secret", line, got)
		}
	}
	// The proxy emits this for every upstream response.
	if env.hasEvent(model.EventEgressAllowed, secretHost) {
		t.Error("a rejected request reached the upstream")
	}
	if !env.hasEvent(model.EventEgressBlocked, secretHost) {
		t.Error("expected an egress.blocked event")
	}
}

func TestSpecialRangesAlwaysBlocked(t *testing.T) {
	for _, s := range []string{
		"fec0::1", "100::1", "192.88.99.1", "3fff::1", "5f00::1", "168.63.129.16",
		"::ffff:168.63.129.16", "64:ff9b::a83f:8110", // 168.63.129.16 again
	} {
		if err := checkAddr(netip.MustParseAddr(s), true); err == nil {
			t.Errorf("%s is not blocked", s)
		}
	}
	for _, s := range []string{"168.63.129.17", "192.88.98.1", "2606:4700::1111"} {
		if err := checkAddr(netip.MustParseAddr(s), false); err != nil {
			t.Errorf("public address %s: %v", s, err)
		}
	}
}

func TestTunnelSNIAndTCPOptOut(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	env := newTestEnv(t, func(o *Options) {
		o.TestUpstreams["raw.example:443"] = echoLn.Addr().String()
	})
	env.proxy.UpdatePolicy([]model.Grant{
		{Sandbox: "researcher", Host: "stream.example", Port: 443},
		{Sandbox: "researcher", Host: "raw.example", Port: 443},
	}, nil)

	// Matching SNI succeeds (env.streamSrv uses Go's example.com test cert).
	conn, status := env.connect(t, "stream.example:443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "stream.example"})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("matching SNI handshake failed: %v", err)
	}
	_ = tc.Close()

	// Mismatched SNI is rejected and logged.
	conn, status = env.connect(t, "stream.example:443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	bad := tls.Client(conn, &tls.Config{RootCAs: env.clientPool, ServerName: "evil.example"})
	if err := bad.Handshake(); err == nil {
		_ = bad.Close()
		t.Fatal("mismatched SNI handshake succeeded, want rejected")
	}

	// Non-TLS plaintext is blocked without tcp: true.
	conn, status = env.connect(t, "raw.example:443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	_, _ = io.WriteString(conn, "PING\n")
	if got, err := io.ReadAll(conn); err != nil || len(got) != 0 {
		t.Fatalf("non-TLS without tcp grant echoed %q err=%v, want closed empty", got, err)
	}

	// With tcp: true, plaintext raw TCP succeeds.
	env.proxy.UpdatePolicy([]model.Grant{
		{Sandbox: "researcher", Host: "raw.example", Port: 443, TCP: true},
	}, nil)
	conn, status = env.connect(t, "raw.example:443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d", status)
	}
	_, _ = io.WriteString(conn, "PING\n")
	_ = conn.(*net.TCPConn).CloseWrite()
	if got, err := io.ReadAll(conn); err != nil || string(got) != "PING\n" {
		t.Fatalf("non-TLS with tcp grant got %q err=%v, want PING", got, err)
	}
	if !env.hasEvent(model.EventEgressBlocked, "stream.example") || !env.hasEvent(model.EventEgressBlocked, "raw.example") {
		t.Fatal("expected egress.blocked events for SNI mismatch and non-TLS traffic")
	}
}

func TestMITMSecretScopeAndCredentialHeaderStripping(t *testing.T) {
	env := newTestEnv(t)
	env.proxy.UpdatePolicy(
		[]model.Grant{{Sandbox: "researcher", Host: secretHost, Port: 443, Secret: "scoped"}},
		[]model.Secret{{
			Name:       "scoped",
			Host:       secretHost,
			Header:     "x-api-key",
			Value:      "sk-real-999",
			Methods:    []string{"POST"},
			PathPrefix: "/v1/",
		}},
	)

	// Allowed method and path strips other credential headers and injects secret header.
	conn, _ := env.connectMITM(t)
	_, err := fmt.Fprintf(conn,
		"POST /v1/messages HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer leak\r\nApi-Key: leak2\r\nCookie: sid=leak3\r\nx-api-key: dummy\r\nConnection: close\r\n\r\n",
		secretHost)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		conn.Close()
		t.Fatalf("allowed scoped request: resp=%v err=%v", resp, err)
	}
	var echoed struct {
		XAPIKey       []string `json:"x_api_key"`
		APIKey        []string `json:"api_key"`
		Authorization []string `json:"authorization"`
		Cookie        []string `json:"cookie"`
		ProxyAuth     []string `json:"proxy_auth"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&echoed); err != nil {
		resp.Body.Close()
		conn.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	conn.Close()
	if len(echoed.XAPIKey) != 1 || echoed.XAPIKey[0] != "sk-real-999" {
		t.Fatalf("x-api-key = %#v", echoed.XAPIKey)
	}
	if len(echoed.Authorization) != 0 || len(echoed.APIKey) != 0 || len(echoed.Cookie) != 0 || len(echoed.ProxyAuth) != 0 {
		t.Fatalf("credential headers leaked: %+v", echoed)
	}

	// Wrong method, wrong path, and traversal are rejected with 403.
	for _, reqLine := range []string{
		"GET /v1/messages HTTP/1.1",
		"POST /v2/messages HTTP/1.1",
		"POST /v1/../admin HTTP/1.1",
	} {
		conn, _ = env.connectMITM(t)
		_, _ = fmt.Fprintf(conn, "%s\r\nHost: %s\r\nConnection: close\r\n\r\n", reqLine, secretHost)
		raw, _ := io.ReadAll(conn)
		conn.Close()
		if !strings.HasPrefix(string(raw), "HTTP/1.1 403 ") || strings.Contains(string(raw), "sk-real-999") {
			t.Errorf("%s: got %q, want 403 without secret", reqLine, raw)
		}
	}
}
