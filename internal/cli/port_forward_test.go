package cli

import (
	"bufio"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testPrefix = "/v1/sandboxes/box/http"

// startForward runs a TLS cluster API with the given handler and a port-forward to
// sandbox "box" in front of it. Extra endpoints are tried before the API.
func startForward(t *testing.T, api http.HandlerFunc, endpointsBefore ...string) (local, apiURL string) {
	t.Helper()
	apiSrv := httptest.NewUnstartedServer(api)
	// Offer HTTP/2 like the real API, so that the tests prove the client stays on HTTP/1.1.
	apiSrv.EnableHTTP2 = true
	apiSrv.StartTLS()
	t.Cleanup(apiSrv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(apiSrv.Certificate())
	c := &apiClient{
		endpoints: append(endpointsBefore, apiSrv.URL),
		adminKey:  "test-admin-key",
		tlsCfg:    &tls.Config{RootCAs: pool},
	}
	fwd := httptest.NewUnstartedServer(nil)
	h, err := newPortForwardHandler(c, "box", fwd.Listener.Addr())
	if err != nil {
		t.Fatal(err)
	}
	fwd.Config.Handler = h
	fwd.Start()
	t.Cleanup(fwd.Close)
	return fwd.URL, apiSrv.URL
}

func do(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func newRequest(t *testing.T, method, url, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPortForwardRequest(t *testing.T) {
	local, _ := startForward(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s?%s %s %s", r.Proto, r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), body)
	})
	for _, tc := range []struct{ method, target, body string }{
		{"GET", "/", ""},
		{"GET", "/a%2Fb/c?x=1;y=%zz&z=%2F", ""},
		{"POST", "/a%2Fb?q=1", "payload"},
	} {
		req := newRequest(t, tc.method, local+tc.target, tc.body)
		req.Header.Set("Authorization", "Bearer from-client")
		path, query, _ := strings.Cut(tc.target, "?")
		want := fmt.Sprintf("HTTP/1.1 %s %s%s?%s Bearer test-admin-key %s", tc.method, testPrefix, path, query, tc.body)
		if got := readBody(t, do(t, req)); got != want {
			t.Errorf("%s %s:\n got %q\nwant %q", tc.method, tc.target, got, want)
		}
	}
}

func TestPortForwardSSE(t *testing.T) {
	release := make(chan struct{})
	local, _ := startForward(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		fmt.Fprint(w, "data: two\n\n")
	})
	// Also release on failure, or closing the API server would wait for the handler.
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()

	resp := do(t, newRequest(t, "GET", local+"/events", ""))
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "data: one\n" {
		t.Fatalf("first chunk = %q, %v", line, err)
	}
	close(release)
	released = true
	rest, err := io.ReadAll(br)
	if err != nil || !strings.Contains(string(rest), "data: two") {
		t.Fatalf("rest = %q, %v", rest, err)
	}
}

func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// readWSText reads one RFC 6455 text frame with a payload under 126 bytes.
func readWSText(r io.Reader) (string, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", err
	}
	if head[0] != 0x81 {
		return "", fmt.Errorf("not a final text frame: %#x", head[0])
	}
	var mask [4]byte
	if head[1]&0x80 != 0 {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return "", err
		}
	}
	payload := make([]byte, head[1]&0x7f)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return string(payload), nil
}

func TestPortForwardWebSocket(t *testing.T) {
	local, _ := startForward(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != testPrefix+"/ws" || r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "not a websocket request", http.StatusBadRequest)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsAccept(r.Header.Get("Sec-WebSocket-Key")))
		rw.Flush()
		msg, err := readWSText(rw)
		if err != nil {
			t.Errorf("server read: %v", err)
			return
		}
		rw.Write([]byte{0x81, byte(len(msg))})
		rw.WriteString(msg)
		rw.Flush()
	})

	host := strings.TrimPrefix(local, "http://")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", host, local, key)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) {
		t.Fatalf("handshake = %s %v", resp.Status, resp.Header)
	}

	mask := []byte{1, 2, 3, 4}
	payload := []byte("hello")
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	frame := append([]byte{0x81, 0x80 | byte(len(payload))}, mask...)
	if _, err := conn.Write(append(frame, payload...)); err != nil {
		t.Fatal(err)
	}
	if got, err := readWSText(br); err != nil || got != "hello" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func TestPortForwardLocation(t *testing.T) {
	local, api := startForward(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("to"))
		w.WriteHeader(http.StatusFound)
	})
	for in, want := range map[string]string{
		testPrefix + "/foo":                      "/foo",
		testPrefix + "/a%2Fb?x=1#frag":           "/a%2Fb?x=1#frag",
		testPrefix:                               "/",
		testPrefix + "?x=1":                      "/?x=1",
		api + testPrefix + "/bar?x=1":            "/bar?x=1",
		local + testPrefix + "/bar":              "/bar",
		testPrefix + "//foo/bar":                 "/foo/bar",
		testPrefix + "///evil.example":           "/evil.example",
		testPrefix + `/\evil.example`:            "/evil.example",
		testPrefix + "-other/foo":                testPrefix + "-other/foo",
		"/login":                                 "/login",
		"next":                                   "next",
		"https://example.com/x":                  "https://example.com/x",
		"https://example.com" + testPrefix + "/": "https://example.com" + testPrefix + "/",
	} {
		resp := do(t, newRequest(t, "GET", local+"/?to="+url.QueryEscape(in), ""))
		if got := resp.Header.Get("Location"); got != want {
			t.Errorf("Location %q -> %q, want %q", in, got, want)
		}
	}
}

func TestPortForwardRejectsForeignHostAndOrigin(t *testing.T) {
	local, _ := startForward(t, func(http.ResponseWriter, *http.Request) {})
	host := strings.TrimPrefix(local, "http://")
	_, port, _ := net.SplitHostPort(host)

	for _, tc := range []struct {
		host, origin string
		want         int
	}{
		{host, "", 200},
		{"LOCALHOST:" + port, "", 200},
		{"[::1]:" + port, "", 200},
		{"evil.example:" + port, "", 403},
		{"127.0.0.1.evil.example:" + port, "", 403},
		{"127.0.0.1", "", 403},
		{"127.0.0.1:1", "", 403},

		{host, "http://127.0.0.1:" + port, 200},
		{host, "http://LocalHost:" + port, 200},
		{host, "http://[::1]:" + port, 200},
		{host, "https://127.0.0.1:" + port, 403},
		{host, "http://127.0.0.1:1", 403},
		{host, "http://127.0.0.1", 403},
		{host, "http://evil.example:" + port, 403},
		{host, "http://127.0.0.1:" + port + "@evil.example", 403},
		{host, "https://evil.example", 403},
		{host, "null", 403},
	} {
		req := newRequest(t, "GET", local, "")
		req.Host = tc.host
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if got := do(t, req).StatusCode; got != tc.want {
			t.Errorf("Host %q, Origin %q: status %d, want %d", tc.host, tc.origin, got, tc.want)
		}
	}
}

func TestPortForwardRejectsCrossSiteSubresources(t *testing.T) {
	local, _ := startForward(t, func(http.ResponseWriter, *http.Request) {})
	for _, tc := range []struct {
		site, mode, dest string
		want             int
	}{
		{"cross-site", "no-cors", "image", 403},
		{"cross-site", "no-cors", "script", 403},
		{"Cross-Site", "cors", "empty", 403},
		{"cross-site", "", "", 403},
		{"cross-site", "navigate", "document", 200},
		{"same-site", "no-cors", "image", 403},
		{"Same-Site", "cors", "empty", 403},
		{"same-site", "", "", 403},
		{"same-site", "navigate", "document", 200},
		{"same-origin", "cors", "empty", 200},
		{"same-origin", "no-cors", "image", 200},
		{"none", "navigate", "document", 200},
	} {
		req := newRequest(t, "GET", local, "")
		req.Header.Set("Sec-Fetch-Site", tc.site)
		req.Header.Set("Sec-Fetch-Mode", tc.mode)
		req.Header.Set("Sec-Fetch-Dest", tc.dest)
		if got := do(t, req).StatusCode; got != tc.want {
			t.Errorf("site %q, mode %q, dest %q: status %d, want %d", tc.site, tc.mode, tc.dest, got, tc.want)
		}
	}
}

func TestPortForwardFailover(t *testing.T) {
	local, _ := startForward(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}, deadEndpoint(t))
	for range 2 {
		resp := do(t, newRequest(t, "POST", local, "payload"))
		if got := readBody(t, resp); resp.StatusCode != 200 || got != "payload" {
			t.Fatalf("response = %d %q", resp.StatusCode, got)
		}
	}
}

func TestFailoverTransportHungTLSHandshake(t *testing.T) {
	var hits atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(w, r.Body)
	}))
	defer api.Close()
	base := api.Client().Transport.(*http.Transport)
	base.TLSHandshakeTimeout = 100 * time.Millisecond
	transport := &failoverTransport{base: base}
	for _, ep := range []string{hungEndpoint(t), api.URL} {
		u, err := url.Parse(ep)
		if err != nil {
			t.Fatal(err)
		}
		transport.endpoints = append(transport.endpoints, u)
	}
	resp, err := transport.RoundTrip(newRequest(t, "POST", "http://box/", "payload"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := readBody(t, resp); got != "payload" || hits.Load() != 1 {
		t.Errorf("body = %q after %d requests", got, hits.Load())
	}
}

func TestPortForwardNoFailoverAfterConnecting(t *testing.T) {
	var hits atomic.Int32
	dropping := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		hits.Add(1)
		panic(http.ErrAbortHandler) // closes the connection without a response
	}))
	defer dropping.Close()
	// httptest servers share one certificate, so the client trusts both.
	local, _ := startForward(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) }, dropping.URL)
	if resp := do(t, newRequest(t, "POST", local, "payload")); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	if hits.Load() != 1 {
		t.Errorf("request sent %d times, want once", hits.Load())
	}
}

func TestPortForwardCookies(t *testing.T) {
	local, _ := startForward(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testPrefix + "/login":
			// The API scopes guest cookies like this.
			w.Header().Add("Set-Cookie", "session=s1; HttpOnly; Path="+testPrefix+"/")
			w.Header().Add("Set-Cookie", "app=a1; path="+testPrefix+"/app; SameSite=Lax")
		default:
			fmt.Fprint(w, r.Header.Get("Cookie"))
		}
	})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	get := func(path string) string {
		resp, err := client.Get(local + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return readBody(t, resp)
	}
	get("/login")
	if got := get("/"); got != "session=s1" {
		t.Errorf("cookies for / = %q", got)
	}
	if got := get("/app/x"); !strings.Contains(got, "session=s1") || !strings.Contains(got, "app=a1") {
		t.Errorf("cookies for /app/x = %q", got)
	}
}

func TestLocalSetCookie(t *testing.T) {
	for in, want := range map[string]string{
		"a=b; Path=" + testPrefix + "/; Secure":  "a=b; Path=/; Secure",
		"a=b; Path=" + testPrefix:                "a=b; Path=/",
		"a=b;PATH = " + testPrefix + "/app":      "a=b; Path=/app",
		"a=b; Path=" + testPrefix + "-other/app": "a=b; Path=" + testPrefix + "-other/app",
		"a=b; Path=/app":                         "a=b; Path=/app",
		"path=" + testPrefix + "/; HttpOnly":     "path=" + testPrefix + "/; HttpOnly",
		"a=b":                                    "a=b",
	} {
		if got := localSetCookie(in, testPrefix); got != want {
			t.Errorf("localSetCookie(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParsePortForwardArgs(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		listen string
	}{
		{[]string{"box"}, "127.0.0.1:0"},
		{[]string{"box", "--listen", "127.0.0.1:8080"}, "127.0.0.1:8080"},
		{[]string{"box", "--listen", "[::1]:8080"}, "[::1]:8080"},
		{[]string{"box", "--listen", "localhost:8080"}, "localhost:8080"},
	} {
		if name, listen, err := parsePortForwardArgs(tc.args); err != nil || name != "box" || listen != tc.listen {
			t.Errorf("parsePortForwardArgs(%q) = %q, %q, %v", tc.args, name, listen, err)
		}
	}
	for _, args := range [][]string{
		nil,
		{"--listen", "127.0.0.1:8080"},
		{"Bad_Name"},
		{"box", "extra"},
		{"box", "--listen", "127.0.0.1"},
		{"box", "--listen", "0.0.0.0:8080"},
		{"box", "--listen", ":8080"},
		{"box", "--listen", "[::]:8080"},
		{"box", "--listen", "192.168.1.5:8080"},
	} {
		if _, listen, err := parsePortForwardArgs(args); err == nil {
			t.Errorf("parsePortForwardArgs(%q) accepted %q, want error", args, listen)
		}
	}
}
