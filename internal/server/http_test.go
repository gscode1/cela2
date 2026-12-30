package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/clock"
	"github.com/gscode1/cela2/internal/model"
)

const (
	testPort      = 3000
	streamTimeout = 3 * time.Second
)

// serveNode exposes a node over TLS configured like the API listener in Run.
func serveNode(t *testing.T, s *Server) *httptest.Server {
	t.Helper()
	return serveAsNode(t, s, s.routes())
}

// serveAsNode exposes any handler with the certificates of a node in the cluster of s.
func serveAsNode(t *testing.T, s *Server, handler http.Handler) *httptest.Server {
	t.Helper()
	caPool := x509.NewCertPool()
	caPool.AddCert(s.pki.CACert)
	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{s.pki.ServerCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()
	ts.Client().Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool}}
	t.Cleanup(ts.Close)
	return ts
}

// addPeer joins a second node to h's cluster, with its own sandboxd.
func addPeer(t *testing.T, h *testServerHarness, name string) (*Server, *fakeSandboxd) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "c2peer-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "sd.sock")
	fake := startFakeSandboxd(t, sock)
	cfg := h.srv.cfg
	cfg.Name = name
	cfg.DataDir = t.TempDir()
	return newTestNode(t, cfg, h.srv.pki, h.srv.store, sock), fake
}

func applySandbox(t *testing.T, s *Server, name string, port int) model.Sandbox {
	t.Helper()
	sb, _, err := model.ManifestToModel(model.SandboxManifest{Sandbox: name, Image: "alpine:3.21", Port: port}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	sb, err = s.store.ApplySandbox(context.Background(), sb, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

func claimStarting(t *testing.T, s *Server, name string, port int) model.Claim {
	t.Helper()
	sb := applySandbox(t, s, name, port)
	claim, err := s.store.AcquireClaim(context.Background(), name, s.cfg.Name, 25)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	t.Cleanup(runCancel)
	s.setOwnedStarting(name, claim, clock.BootNow(), sb.Generation, port, runCtx, runCancel)
	return claim
}

func runSandbox(t *testing.T, s *Server, name string, port int) model.Claim {
	t.Helper()
	claim := claimStarting(t, s, name, port)
	stateDone := make(chan struct{})
	close(stateDone)
	if !s.markOwnedStarted(name, claim.Revision, "box-"+name, make(chan struct{}), stateDone) {
		t.Fatal("markOwnedStarted failed")
	}
	return claim
}

func startApp(t *testing.T, f *fakeSandboxd, name string, h http.Handler) {
	t.Helper()
	app := httptest.NewServer(h)
	t.Cleanup(app.Close)
	f.setTarget(name, app.Listener.Addr().String())
}

func newRequest(t *testing.T, s *Server, method, url string, body io.Reader) *http.Request {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*streamTimeout)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.pki.AdminKey)
	return req
}

// do never follows redirects.
func do(t *testing.T, ts *httptest.Server, req *http.Request) *http.Response {
	t.Helper()
	resp, err := (&http.Client{
		Transport:     ts.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func wantStatus(t *testing.T, resp *http.Response, status int) {
	t.Helper()
	if resp.StatusCode != status {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, status, body)
	}
	if got := resp.Header.Get("Retry-After"); (status == http.StatusServiceUnavailable) != (got == "1") {
		t.Fatalf("status %d has Retry-After %q", status, got)
	}
}

// --- minimal RFC 6455 WebSocket: single text frames under 126 bytes ---

func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func wsWrite(w io.Writer, msg string, masked bool) error {
	frame := []byte{0x81, byte(len(msg))}
	payload := []byte(msg)
	if masked {
		mask := []byte{1, 2, 3, 4}
		frame[1] |= 0x80
		frame = append(frame, mask...)
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	_, err := w.Write(append(frame, payload...))
	return err
}

func wsRead(r io.Reader) (string, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return "", err
	}
	if hdr[0] != 0x81 || hdr[1]&0x7f > 125 {
		return "", fmt.Errorf("unsupported frame header %x", hdr)
	}
	mask := make([]byte, 4)
	if hdr[1]&0x80 != 0 {
		if _, err := io.ReadFull(r, mask); err != nil {
			return "", err
		}
	}
	payload := make([]byte, hdr[1]&0x7f)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return string(payload), nil
}

func wsEcho(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "not a websocket request", http.StatusBadRequest)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		wsAccept(r.Header.Get("Sec-WebSocket-Key")))
	for {
		msg, err := wsRead(brw)
		if err != nil || wsWrite(conn, msg, false) != nil {
			return
		}
	}
}

type wsClient struct {
	conn net.Conn
	br   *bufio.Reader
}

func dialWS(t *testing.T, ts *httptest.Server, s *Server, path string) *wsClient {
	t.Helper()
	return dialWSRequest(t, ts, newRequest(t, s, http.MethodGet, ts.URL+path, nil))
}

func dialWSRequest(t *testing.T, ts *httptest.Server, req *http.Request) *wsClient {
	t.Helper()
	conn, err := tls.Dial("tcp", ts.Listener.Addr().String(), ts.Client().Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(streamTimeout))
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	key := base64.StdEncoding.EncodeToString(raw)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) {
		t.Fatalf("bad handshake: %s %v", resp.Status, resp.Header)
	}
	return &wsClient{conn: conn, br: br}
}

func (c *wsClient) echo(t *testing.T, msg string) {
	t.Helper()
	_ = c.conn.SetDeadline(time.Now().Add(streamTimeout))
	if err := wsWrite(c.conn, msg, true); err != nil {
		t.Fatal(err)
	}
	got, err := wsRead(c.br)
	if err != nil || got != msg {
		t.Fatalf("echo = %q, %v; want %q", got, err, msg)
	}
}

func (c *wsClient) wantCut(t *testing.T) {
	t.Helper()
	_ = c.conn.SetDeadline(time.Now().Add(streamTimeout))
	if msg, err := wsRead(c.br); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WebSocket not cut: msg=%q err=%v", msg, err)
	}
}

// sseHold sends one event and then stays open until the connection is dropped.
func sseHold(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(w, "data: "+r.Header.Get("X-Forwarded-For")+"\n\n")
	_ = http.NewResponseController(w).Flush()
	<-r.Context().Done()
}

type sseClient struct {
	br    *bufio.Reader
	first string
}

// openSSE returns only once the first event arrived on the still open stream.
func openSSE(t *testing.T, ts *httptest.Server, s *Server, path string) *sseClient {
	t.Helper()
	return openSSERequest(t, ts, newRequest(t, s, http.MethodGet, ts.URL+path, nil))
}

func openSSERequest(t *testing.T, ts *httptest.Server, req *http.Request) *sseClient {
	t.Helper()
	resp := do(t, ts, req)
	wantStatus(t, resp, http.StatusOK)
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("first event = %q, %v", line, err)
	}
	_, _ = br.ReadString('\n')
	return &sseClient{br: br, first: strings.TrimSpace(strings.TrimPrefix(line, "data: "))}
}

func (c *sseClient) wantCut(t *testing.T) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := c.br.ReadByte()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("SSE stream delivered data after the cut")
		}
	case <-time.After(streamTimeout):
		t.Fatal("SSE stream not cut")
	}
}

func streamingApp() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", sseHold)
	mux.HandleFunc("/ws", wsEcho)
	return mux
}

func TestHTTPProxyRewrite(t *testing.T) {
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	runSandbox(t, h.srv, "web", testPort)
	seen := make(chan *http.Request, 1)
	startApp(t, h.fake, "web", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		seen <- r
	}))
	const prefix = "/v1/sandboxes/web/http"

	for _, uri := range []string{"/", "/a%2Fb/c%20d?a=1&raw=%ZZ", "/q?x=1;y=2", "/dir/"} {
		req := newRequest(t, h.srv, http.MethodPost, ts.URL+prefix+uri, strings.NewReader("payload"))
		req.Header.Set("X-Cela-Forwarded", "1")
		req.Header.Set("x-cela-other", "secret")
		req.Header.Set("X-Forwarded-For", "6.6.6.6")
		req.Header.Set("X-Forwarded-Host", "spoofed")
		req.Header.Set("X-App", "kept")
		wantStatus(t, do(t, ts, req), http.StatusOK)

		got := <-seen
		if got.RequestURI != uri || got.Method != http.MethodPost {
			t.Errorf("guest got %s %q, want POST %q", got.Method, got.RequestURI, uri)
		}
		if body, _ := io.ReadAll(got.Body); string(body) != "payload" {
			t.Errorf("guest body = %q", body)
		}
		if want := fmt.Sprintf("localhost:%d", testPort); got.Host != want {
			t.Errorf("guest Host = %q, want %q", got.Host, want)
		}
		for k, want := range map[string]string{
			"X-Forwarded-Host":   ts.Listener.Addr().String(),
			"X-Forwarded-Prefix": prefix,
			"X-Forwarded-Proto":  "https",
			"X-Forwarded-For":    "127.0.0.1", // no client certificate, so the spoofed value is dropped
			"X-App":              "kept",
		} {
			if v := got.Header.Get(k); v != want {
				t.Errorf("guest %s = %q, want %q", k, v, want)
			}
		}
		for k := range got.Header {
			if lk := strings.ToLower(k); lk == "authorization" || strings.HasPrefix(lk, "x-cela-") {
				t.Errorf("header %s leaked to the guest", k)
			}
		}
	}

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		resp := do(t, ts, newRequest(t, h.srv, method, ts.URL+prefix+"?a=1&raw=%ZZ", nil))
		wantStatus(t, resp, http.StatusTemporaryRedirect)
		if loc := resp.Header.Get("Location"); loc != prefix+"/?a=1&raw=%ZZ" {
			t.Errorf("%s redirect Location = %q", method, loc)
		}
		req := newRequest(t, h.srv, method, ts.URL+prefix, nil)
		req.Header.Del("Authorization")
		wantStatus(t, do(t, ts, req), http.StatusUnauthorized)
	}
	wantStatus(t, do(t, ts, newRequest(t, h.srv, http.MethodGet, ts.URL+"/v1/sandboxes/BAD/http", nil)), http.StatusBadRequest)
	wantStatus(t, do(t, ts, newRequest(t, h.srv, http.MethodGet, ts.URL+"/v1/sandboxes/BAD/http/", nil)), http.StatusBadRequest)
}

func TestHTTPProxyLocation(t *testing.T) {
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	runSandbox(t, h.srv, "web", testPort)
	startApp(t, h.fake, "web", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.Header.Get("X-Want-Location"))
		w.WriteHeader(http.StatusFound)
	}))
	const prefix = "/v1/sandboxes/web/http"
	api := ts.Listener.Addr().String()

	for loc, want := range map[string]string{
		"/v1/sandboxes/victim":           prefix + "/v1/sandboxes/victim",
		"next":                           prefix + "/a/next",
		"../up?x=1#frag":                 prefix + "/up?x=1#frag",
		"../../../../../v1/secrets":      prefix + "/v1/secrets",
		"?page=2":                        "?page=2",
		"http://localhost:3000/dash":     prefix + "/dash",
		"http://localhost:3000":          prefix + "/",
		"http://127.0.0.1:3000/dash":     prefix + "/dash",
		"http://[::1]:3000/dash":         prefix + "/dash",
		"https://" + api + "/v1/secrets": prefix + "/v1/secrets",
		"//" + api + "/v1/secrets":       prefix + "/v1/secrets",
		prefix + "/done?x=1":             prefix + "/done?x=1",
		prefix:                           prefix,
		prefix + "/../../../secrets":     prefix + "/v1/secrets",
		"/%2e%2e/%2E%2e/v1/secrets":      prefix + "/v1/secrets",
		"/a%2Fb":                         prefix + "/a%2Fb",
		"https:/v1/secrets":              prefix + "/v1/secrets",
		"https://" + api + "//x/y":       prefix + "//x/y",
		"https://example.com/oauth":      "https://example.com/oauth",
		"//example.com/oauth":            "//example.com/oauth",
		"http://localhost:9999/other":    "http://localhost:9999/other",
		"myapp://callback":               "myapp://callback",
		"https://" + api + "/%zz":        "", // unparsable: dropped
	} {
		req := newRequest(t, h.srv, http.MethodGet, ts.URL+prefix+"/a/b", nil)
		req.Header.Set("X-Want-Location", loc)
		resp := do(t, ts, req)
		wantStatus(t, resp, http.StatusFound)
		if got := resp.Header.Get("Location"); got != want {
			t.Errorf("Location %q -> %q, want %q", loc, got, want)
		}
	}

	for _, tc := range []struct {
		loc, apiHost, reqPath, want string
		port                        int
	}{
		{"https://cela.example/x", "cela.example:443", "/", prefix + "/x", testPort},
		{"https://CELA.example:443/x", "cela.example", "/", prefix + "/x", testPort},
		{"https://cela.example:8443/x", "cela.example", "/", "https://cela.example:8443/x", testPort},
		{"http://localhost/x", "cela.example", "/", prefix + "/x", 80},
		{"http://localhost/x", "cela.example", "/", "http://localhost/x", testPort},
		{"next", "cela.example", "/a%2Fb", prefix + "/next", testPort},
	} {
		if got := rewriteLocation(tc.loc, tc.apiHost, prefix, tc.port, tc.reqPath); got != tc.want {
			t.Errorf("rewriteLocation(%q, %q, port %d, %q) = %q, want %q", tc.loc, tc.apiHost, tc.port, tc.reqPath, got, tc.want)
		}
	}
}

func TestScopeSetCookie(t *testing.T) {
	const prefix = "/v1/sandboxes/web/http"
	for raw, want := range map[string]string{
		"a=1":                              "a=1; Path=" + prefix + "/",
		"a=1; Path=/":                      "a=1; Path=" + prefix + "/",
		"a=1; path=/app; Secure; HttpOnly": "a=1; Secure; HttpOnly; Path=" + prefix + "/app",
		"a=1; Domain=cela.example; Max-Age=5; DOMAIN = x":   "a=1; Max-Age=5; Path=" + prefix + "/",
		"a=1; Path=" + prefix:                               "a=1; Path=" + prefix + "/",
		"a=1; Path=" + prefix + "/app":                      "a=1; Path=" + prefix + "/app",
		"a=1; Path=/v1/sandboxes/victim/http/":              "a=1; Path=" + prefix + "/v1/sandboxes/victim/http/",
		"a=1; Path=" + prefix + "x":                         "a=1; Path=" + prefix + prefix + "x",
		"a=1; Path=relative":                                "a=1; Path=" + prefix + "/",
		"a=1; Path=" + prefix + "/x; Path=/; SameSite=Lax;": "a=1; SameSite=Lax; Path=" + prefix + "/",
	} {
		if got := scopeSetCookie(raw, prefix); got != want {
			t.Errorf("scopeSetCookie(%q) = %q, want %q", raw, got, want)
		}
	}

	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	runSandbox(t, h.srv, "web", testPort)
	startApp(t, h.fake, "web", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "a=1; Domain=localhost")
		w.Header().Add("Set-Cookie", "b=2; Path=/app")
	}))
	resp := do(t, ts, newRequest(t, h.srv, http.MethodGet, ts.URL+prefix+"/", nil))
	want := []string{"a=1; Path=" + prefix + "/", "b=2; Path=" + prefix + "/app"}
	if got := resp.Header.Values("Set-Cookie"); !slices.Equal(got, want) {
		t.Errorf("Set-Cookie = %q, want %q", got, want)
	}
}

func TestLogsRouting(t *testing.T) {
	h := newTestServer(t, true)
	edge := serveNode(t, h.srv)
	owner, ownerFake := addPeer(t, h, "node-2")
	ownerTS := serveNode(t, owner)
	if err := h.srv.store.PutNode(context.Background(), model.NodeRecord{Name: "node-2", APIURL: ownerTS.URL}); err != nil {
		t.Fatal(err)
	}
	runSandbox(t, owner, "web", 0)
	h.fake.setLogs("web", "stale")
	ownerFake.setLogs("web", "current")

	get := func(name, forwarded string, status int, want string) {
		t.Helper()
		req := newRequest(t, h.srv, http.MethodGet, edge.URL+"/v1/sandboxes/"+name+"/logs", nil)
		if forwarded != "" {
			req.Header.Set("X-Cela-Forwarded", forwarded)
		}
		resp := do(t, edge, req)
		wantStatus(t, resp, status)
		if body, _ := io.ReadAll(resp.Body); want != "" && string(body) != want {
			t.Errorf("%s logs = %q, want %q", name, body, want)
		}
	}
	get("web", "", http.StatusOK, "current")
	get("web", "1", http.StatusOK, "stale") // loop guard: a forwarded request is served locally

	// Owned here, but sandboxd does not know the box.
	runSandbox(t, h.srv, "gone", 0)
	get("gone", "", http.StatusNotFound, "")
}

func TestHTTPProxyStreaming(t *testing.T) {
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	runSandbox(t, h.srv, "web", testPort)
	startApp(t, h.fake, "web", streamingApp())

	openSSE(t, ts, h.srv, "/v1/sandboxes/web/http/sse")
	ws := dialWS(t, ts, h.srv, "/v1/sandboxes/web/http/ws")
	ws.echo(t, "one")
	ws.echo(t, "two")
}

func TestHTTPProxyFenceCutsStreams(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *Server, *httptest.Server, model.Claim){
		"fence": func(_ *testing.T, s *Server, _ *httptest.Server, claim model.Claim) {
			s.fenceSandbox("web", claim.Revision, "test")
		},
		"delete": func(t *testing.T, s *Server, ts *httptest.Server, _ model.Claim) {
			wantStatus(t, do(t, ts, newRequest(t, s, http.MethodDelete, ts.URL+"/v1/sandboxes/web", nil)), http.StatusNoContent)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestServer(t, true)
			ts := serveNode(t, h.srv)
			claim := runSandbox(t, h.srv, "web", testPort)
			waiting := make(chan struct{})
			mux := http.NewServeMux()
			mux.Handle("/", streamingApp())
			mux.HandleFunc("/slow", func(_ http.ResponseWriter, r *http.Request) {
				close(waiting)
				<-r.Context().Done()
			})
			startApp(t, h.fake, "web", mux)

			const base = "/v1/sandboxes/web/http"
			sse := openSSE(t, ts, h.srv, base+"/sse")
			ws := dialWS(t, ts, h.srv, base+"/ws")
			ws.echo(t, "alive")
			// A request still waiting for response headers must get a retryable error.
			slowReq := newRequest(t, h.srv, http.MethodGet, ts.URL+base+"/slow", nil)
			type result struct {
				resp *http.Response
				err  error
			}
			slow := make(chan result, 1)
			go func() {
				resp, err := ts.Client().Do(slowReq)
				slow <- result{resp, err}
			}()
			<-waiting

			end(t, h.srv, ts, claim)
			sse.wantCut(t)
			ws.wantCut(t)
			res := <-slow
			if res.err != nil {
				t.Fatal(res.err)
			}
			defer res.resp.Body.Close()
			wantStatus(t, res.resp, http.StatusServiceUnavailable)
		})
	}
}

func TestHTTPProxyForward(t *testing.T) {
	h := newTestServer(t, true)
	edge := serveNode(t, h.srv)
	owner, ownerFake := addPeer(t, h, "node-2")
	ownerTS := serveNode(t, owner)
	if err := h.srv.store.PutNode(context.Background(), model.NodeRecord{Name: "node-2", APIURL: ownerTS.URL}); err != nil {
		t.Fatal(err)
	}
	claim := runSandbox(t, owner, "web", testPort)
	app := http.NewServeMux()
	app.Handle("/", streamingApp())
	app.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://"+r.Header.Get("X-Forwarded-Host")+"/v1/secrets")
		w.Header().Set("X-Saw-Uri", r.RequestURI)
		w.WriteHeader(http.StatusFound)
	})
	startApp(t, ownerFake, "web", app)
	const base = "/v1/sandboxes/web/http"

	resp := do(t, edge, newRequest(t, h.srv, http.MethodGet, edge.URL+base+"/login?raw=%ZZ;x", nil))
	wantStatus(t, resp, http.StatusFound)
	if loc := resp.Header.Get("Location"); loc != base+"/v1/secrets" {
		t.Errorf("Location = %q", loc)
	}
	if uri := resp.Header.Get("X-Saw-Uri"); uri != "/login?raw=%ZZ;x" {
		t.Errorf("guest URI = %q", uri)
	}

	sse := openSSE(t, edge, h.srv, base+"/sse")
	if sse.first != "127.0.0.1, 127.0.0.1" {
		t.Errorf("guest X-Forwarded-For = %q, want client and edge node", sse.first)
	}
	ws := dialWS(t, edge, h.srv, base+"/ws")
	ws.echo(t, "over two hops")

	owner.fenceSandbox("web", claim.Revision, "test")
	sse.wantCut(t)
	ws.wantCut(t)

	// Loop guard: a request that was already forwarded never leaves this node again.
	req := newRequest(t, h.srv, http.MethodGet, edge.URL+base+"/", nil)
	req.Header.Set("X-Cela-Forwarded", "1")
	wantStatus(t, do(t, edge, req), http.StatusServiceUnavailable)
}

func TestHTTPProxyStatusCodes(t *testing.T) {
	ctx := context.Background()
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	owner, _ := addPeer(t, h, "node-2")
	ownerTS := serveNode(t, owner)
	putNode := func(name, url string) {
		t.Helper()
		if err := h.srv.store.PutNode(ctx, model.NodeRecord{Name: name, APIURL: url}); err != nil {
			t.Fatal(err)
		}
	}
	putNode("node-2", ownerTS.URL)

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()
	putNode("node-down", "https://"+closedAddr)

	eof, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eof.Close() })
	go func() {
		for {
			c, err := eof.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	runSandbox(t, h.srv, "noport", 0)
	runSandbox(t, owner, "noport-remote", 0)
	runSandbox(t, h.srv, "refused", testPort)
	h.fake.setTarget("refused", closedAddr)
	runSandbox(t, h.srv, "eof", testPort)
	h.fake.setTarget("eof", eof.Addr().String())
	runSandbox(t, h.srv, "vanished", testPort) // no dial target: sandboxd answers 404

	finished := applySandbox(t, h.srv, "finished", testPort)
	finished.DesiredState = model.DesiredFinished
	if err := h.srv.store.PutSandbox(ctx, finished); err != nil {
		t.Fatal(err)
	}
	// A former owner left in Sandbox.Node must not be used without a claim.
	pending := applySandbox(t, h.srv, "pending", testPort)
	pending.Node = "node-2"
	if err := h.srv.store.PutSandbox(ctx, pending); err != nil {
		t.Fatal(err)
	}
	claimStarting(t, h.srv, "starting", testPort)
	claimStarting(t, owner, "starting-remote", testPort)
	runSandbox(t, h.srv, "expired", testPort)
	runSandbox(t, h.srv, "fencing", testPort)
	h.srv.mu.Lock()
	h.srv.owned["expired"].fenceAt = clock.BootNow()
	h.srv.owned["fencing"].fencing = true
	h.srv.mu.Unlock()
	for sandbox, node := range map[string]string{"owner-down": "node-down", "owner-unknown": "node-missing"} {
		applySandbox(t, h.srv, sandbox, testPort)
		if _, err := h.srv.store.AcquireClaim(ctx, sandbox, node, 25); err != nil {
			t.Fatal(err)
		}
	}

	for _, auth := range []string{"", "Bearer wrong"} {
		req := newRequest(t, h.srv, http.MethodGet, ts.URL+"/v1/sandboxes/refused/http/", nil)
		req.Header.Set("Authorization", auth)
		wantStatus(t, do(t, ts, req), http.StatusUnauthorized)
	}
	for _, tc := range []struct {
		sandbox string
		status  int
	}{
		{"unknown", http.StatusNotFound},
		{"noport", http.StatusConflict},
		{"noport-remote", http.StatusConflict},
		{"finished", http.StatusConflict},
		{"pending", http.StatusServiceUnavailable},
		{"starting", http.StatusServiceUnavailable},
		{"starting-remote", http.StatusServiceUnavailable},
		{"expired", http.StatusServiceUnavailable},
		{"fencing", http.StatusServiceUnavailable},
		{"refused", http.StatusBadGateway},
		{"eof", http.StatusBadGateway},
		{"vanished", http.StatusBadGateway},
		{"owner-down", http.StatusServiceUnavailable},
		{"owner-unknown", http.StatusServiceUnavailable},
	} {
		t.Run(tc.sandbox, func(t *testing.T) {
			wantStatus(t, do(t, ts, newRequest(t, h.srv, http.MethodGet, ts.URL+"/v1/sandboxes/"+tc.sandbox+"/http/", nil)), tc.status)
		})
	}
}

func TestExecRejectsExpiredClaim(t *testing.T) {
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	runSandbox(t, h.srv, "web", 0)
	exec := func() *http.Response {
		return do(t, ts, newRequest(t, h.srv, http.MethodPost, ts.URL+"/v1/sandboxes/web/exec", strings.NewReader(`{"cmd":"true"}`)))
	}
	wantStatus(t, exec(), http.StatusOK)

	// Expired, but the watchdog has not fenced it yet.
	h.srv.mu.Lock()
	h.srv.owned["web"].fenceAt = clock.BootNow()
	h.srv.mu.Unlock()
	wantStatus(t, exec(), http.StatusNotFound)
}

func createToken(t *testing.T, ts *httptest.Server, s *Server, sandbox string) string {
	t.Helper()
	resp := do(t, ts, newRequest(t, s, http.MethodPost, ts.URL+"/v1/sandboxes/"+sandbox+"/token", nil))
	wantStatus(t, resp, http.StatusOK)
	var out struct{ Sandbox, Token string }
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Sandbox != sandbox || !strings.HasPrefix(out.Token, inboundTokenPrefix) || len(out.Token) != len(inboundTokenPrefix)+64 {
		t.Fatalf("bad token response for sandbox %q", out.Sandbox)
	}
	return out.Token
}

func tokenRequest(t *testing.T, s *Server, token, method, url string) *http.Request {
	t.Helper()
	req := newRequest(t, s, method, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

func TestInboundScopedToken(t *testing.T) {
	for _, mode := range []string{"direct", "forwarded"} {
		t.Run(mode, func(t *testing.T) {
			h := newTestServer(t, true)
			ts := serveNode(t, h.srv)
			owner, fake := h.srv, h.fake
			ownerTS := ts
			if mode == "forwarded" {
				owner, fake = addPeer(t, h, "node-2")
				ownerTS = serveNode(t, owner)
				if err := h.srv.store.PutNode(context.Background(), model.NodeRecord{Name: "node-2", APIURL: ownerTS.URL}); err != nil {
					t.Fatal(err)
				}
			}
			runSandbox(t, owner, "web", testPort)
			runSandbox(t, owner, "other", testPort)
			waiting := make(chan struct{}, 1)
			app := http.NewServeMux()
			app.Handle("/", streamingApp())
			app.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, r.Header.Get("Authorization"))
			})
			app.HandleFunc("/slow", func(_ http.ResponseWriter, r *http.Request) {
				waiting <- struct{}{}
				<-r.Context().Done()
			})
			startApp(t, fake, "web", app)
			startApp(t, fake, "other", app)

			const web = "/v1/sandboxes/web"
			status := func(token, method, path string, want int) {
				t.Helper()
				wantStatus(t, do(t, ts, tokenRequest(t, h.srv, token, method, ts.URL+path)), want)
			}
			// openStreams returns a check that both streams were cut.
			openStreams := func(token string) func() {
				t.Helper()
				sse := openSSERequest(t, ts, tokenRequest(t, h.srv, token, http.MethodGet, ts.URL+web+"/http/sse"))
				ws := dialWSRequest(t, ts, tokenRequest(t, h.srv, token, http.MethodGet, ts.URL+web+"/http/ws"))
				ws.echo(t, "alive")
				return func() {
					t.Helper()
					sse.wantCut(t)
					ws.wantCut(t)
				}
			}
			admin := h.srv.pki.AdminKey

			status(admin, http.MethodPost, "/v1/sandboxes/BAD/token", http.StatusBadRequest)
			status(admin, http.MethodDelete, "/v1/sandboxes/BAD/token", http.StatusBadRequest)
			status(admin, http.MethodPost, "/v1/sandboxes/missing/token", http.StatusNotFound)

			first := createToken(t, ts, h.srv, "web")
			resp := do(t, ts, tokenRequest(t, h.srv, first, http.MethodGet, ts.URL+web+"/http/headers"))
			wantStatus(t, resp, http.StatusOK)
			if body, _ := io.ReadAll(resp.Body); len(body) != 0 {
				t.Error("Authorization leaked to the guest")
			}
			status(first, http.MethodGet, web+"/http", http.StatusTemporaryRedirect)
			// No node runs its watch here, so the owner only learns the token by reloading on a miss.
			wantStatus(t, do(t, ownerTS, tokenRequest(t, h.srv, first, http.MethodGet, ownerTS.URL+web+"/http/headers")), http.StatusOK)

			for _, denied := range []struct{ method, path string }{
				{http.MethodGet, "/v1/sandboxes/other/http/headers"},
				{http.MethodGet, "/v1/sandboxes/other/http"},
				{http.MethodGet, "/v1/sandboxes/BAD/http/"},
				{http.MethodGet, "/v1/sandboxes"},
				{http.MethodGet, "/v1/secrets"},
				{http.MethodPost, web + "/exec"},
				{http.MethodPost, web + "/token"},
				{http.MethodDelete, web + "/token"},
				{http.MethodDelete, web},
			} {
				status(first, denied.method, denied.path, http.StatusUnauthorized)
			}

			// Rotate.
			wantCut := openStreams(first)
			second := createToken(t, ts, h.srv, "web")
			wantCut()
			status(first, http.MethodGet, web+"/http/headers", http.StatusUnauthorized)
			status(second, http.MethodGet, web+"/http/headers", http.StatusOK)

			// Revoke, also with a request that has no response headers yet.
			wantCut = openStreams(second)
			slowReq := tokenRequest(t, h.srv, second, http.MethodGet, ts.URL+web+"/http/slow")
			slow := make(chan int, 1)
			go func() {
				resp, err := ts.Client().Do(slowReq)
				if err != nil {
					slow <- 0
					return
				}
				_ = resp.Body.Close()
				slow <- resp.StatusCode
			}()
			<-waiting
			status(admin, http.MethodDelete, web+"/token", http.StatusNoContent)
			status(admin, http.MethodDelete, web+"/token", http.StatusNotFound)
			wantCut()
			if got := <-slow; got != http.StatusUnauthorized {
				t.Errorf("pending request ended with status %d, want 401", got)
			}
			status(second, http.MethodGet, web+"/http/headers", http.StatusUnauthorized)
			status(admin, http.MethodGet, web+"/http/headers", http.StatusOK)

			// Delete; a sandbox re-created under the same name must not accept the old token.
			third := createToken(t, ts, h.srv, "web")
			wantCut = openStreams(third)
			status(admin, http.MethodDelete, web, http.StatusNoContent)
			wantCut()
			applySandbox(t, h.srv, "web", testPort)
			status(third, http.MethodGet, web+"/http/headers", http.StatusUnauthorized)
		})
	}
}

// A revoke handled by another node reaches this one through its watch.
func TestInboundTokenRevokedOnPeerCutsStream(t *testing.T) {
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	peer, _ := addPeer(t, h, "node-2")
	peerTS := serveNode(t, peer)
	runSandbox(t, h.srv, "web", testPort)
	startApp(t, h.fake, "web", streamingApp())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.srv.watchPolicy(ctx)

	token := createToken(t, peerTS, peer, "web")
	sse := openSSERequest(t, ts, tokenRequest(t, h.srv, token, http.MethodGet, ts.URL+"/v1/sandboxes/web/http/sse"))
	wantStatus(t, do(t, peerTS, newRequest(t, peer, http.MethodDelete, peerTS.URL+"/v1/sandboxes/web/token", nil)), http.StatusNoContent)
	sse.wantCut(t)
}

func TestBadTokenReloadIsRateLimited(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	applySandbox(t, h.srv, "web", testPort)
	reloads := func() uint64 {
		h.srv.tokenMu.Lock()
		defer h.srv.tokenMu.Unlock()
		return h.srv.tokenReloadSeq
	}
	start := time.Now()
	for range 50 {
		if h.srv.matchInboundToken(ctx, "web", inboundTokenPrefix+"bad") != nil {
			t.Fatal("bad token accepted")
		}
	}
	if got, limit := reloads(), 1+uint64(time.Since(start)/time.Second); got < 1 || got > limit {
		t.Fatalf("%d reloads for 50 bad tokens, want 1 to %d", got, limit)
	}

	// Once the second has passed, a token created on another node is found again.
	const token = inboundTokenPrefix + "good"
	sum := sha256.Sum256([]byte(token))
	if err := h.srv.store.PutInboundTokenHash(ctx, "web", hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	h.srv.tokenMissMu.Lock()
	h.srv.tokenMissReload = time.Now().Add(-time.Second)
	h.srv.tokenMissMu.Unlock()
	if h.srv.matchInboundToken(ctx, "web", token) == nil {
		t.Fatal("new token not found after the limit expired")
	}
}

func TestMatchInboundTokenConcurrentNewToken(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	applySandbox(t, h.srv, "web", testPort)
	const token = inboundTokenPrefix + "concurrent"
	sum := sha256.Sum256([]byte(token))
	if err := h.srv.store.PutInboundTokenHash(ctx, "web", hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}

	const n = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var ok atomic.Int32
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if h.srv.matchInboundToken(ctx, "web", token) != nil {
				ok.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := ok.Load(); got != n {
		t.Fatalf("%d of %d concurrent lookups accepted new token, want %d", got, n, n)
	}
	h.srv.tokenMu.Lock()
	reloads := h.srv.tokenReloadSeq
	h.srv.tokenMu.Unlock()
	if reloads != 1 {
		t.Fatalf("got %d reloads for concurrent new-token lookups, want 1", reloads)
	}
}
