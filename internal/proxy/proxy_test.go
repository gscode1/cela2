package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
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
}

func newTestEnv(t *testing.T) *testEnv {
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
	env := &testEnv{}

	env.apiSrv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/messages":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"x_api_key":     r.Header.Values("x-api-key"),
				"proxy_auth":    r.Header.Values("Proxy-Authorization"),
				"authorization": r.Header.Values("Authorization"),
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

	p, err := New(Options{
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
	})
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

// Keep unused imports guard happy across build configs.
var _ = os.ErrNotExist
var _ = filepath.Separator
