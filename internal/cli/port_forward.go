package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

const portForwardUsage = "usage: cela port-forward <sandbox> [--listen 127.0.0.1:<port>]"

func cmdPortForward(c *apiClient, args []string) error {
	name, listen, err := parsePortForwardArgs(args)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	handler, err := newPortForwardHandler(c, name, ln.Addr())
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	// Close, not Shutdown: open SSE streams would keep a graceful shutdown waiting.
	context.AfterFunc(ctx, func() { _ = srv.Close() })

	fmt.Printf("forwarding http://%s -> %s (Ctrl-C to stop)\n", ln.Addr(), name)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func parsePortForwardArgs(args []string) (name, listen string, err error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", "", errors.New(portForwardUsage)
	}
	name = args[0]
	if err := model.ValidateName(name); err != nil {
		return "", "", err
	}
	fs := flag.NewFlagSet("port-forward", flag.ContinueOnError)
	fs.StringVar(&listen, "listen", "127.0.0.1:0", "loopback address to listen on")
	if err := fs.Parse(args[1:]); err != nil {
		return "", "", err
	}
	if fs.NArg() != 0 {
		return "", "", errors.New(portForwardUsage)
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return "", "", fmt.Errorf("--listen: %w", err)
	}
	if !isLoopbackHost(host) {
		return "", "", fmt.Errorf("--listen %q: host must be 127.0.0.1, ::1 or localhost, because the forwarded port gives access without authentication", listen)
	}
	return name, listen, nil
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost")
}

// isLocalAuthority reports whether a Host header or origin host is loopback on exactly port.
func isLocalAuthority(authority, port string) bool {
	u := url.URL{Host: authority}
	got := u.Port()
	if got == "" {
		got = "80" // clients omit the default HTTP port
	}
	return got == port && isLoopbackHost(u.Hostname())
}

// newPortForwardHandler proxies to a sandbox with the admin key added. Any web page can
// send requests to a loopback port, so Host, Origin and Sec-Fetch-Site are checked on every request.
func newPortForwardHandler(c *apiClient, name string, addr net.Addr) (http.Handler, error) {
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, err
	}
	transport := &failoverTransport{base: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig:     c.tlsCfg,
		ForceAttemptHTTP2:   false, // WebSocket upgrades need HTTP/1.1
		DisableCompression:  true,
	}}
	for _, ep := range c.endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", ep, err)
		}
		transport.endpoints = append(transport.endpoints, u)
	}

	prefix := "/v1/sandboxes/" + name + "/http"
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Path = prefix + pr.In.URL.Path
			pr.Out.URL.RawPath = prefix + pr.In.URL.EscapedPath()
			// ReverseProxy drops query parameters it cannot parse; keep the original.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Header.Set("Authorization", "Bearer "+c.adminKey)
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			if loc := resp.Header.Get("Location"); loc != "" {
				resp.Header.Set("Location", localLocation(loc, prefix, resp.Request))
			}
			cookies := resp.Header["Set-Cookie"]
			for i, raw := range cookies {
				cookies[i] = localSetCookie(raw, prefix)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, "cela port-forward: "+err.Error(), http.StatusBadGateway)
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocalAuthority(r.Host, port) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Scheme != "http" || !isLocalAuthority(u.Host, port) {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		// Browsers send no Origin on cross-site <img> or <script> GETs. Another localhost port
		// counts as same-site, so that is refused too. Following a link is fine.
		site := r.Header.Get("Sec-Fetch-Site")
		if (strings.EqualFold(site, "cross-site") || strings.EqualFold(site, "same-site")) &&
			!strings.EqualFold(r.Header.Get("Sec-Fetch-Mode"), "navigate") {
			http.Error(w, "forbidden cross-site request", http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

// localLocation strips the API prefix from redirects back into the sandbox, so the
// client stays on the forwarded port. Other redirects are returned unchanged.
func localLocation(loc, prefix string, req *http.Request) string {
	u, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	// Apps may build absolute redirects from the Host header, which is the local address.
	if u.Host != "" && !strings.EqualFold(u.Host, req.URL.Host) && !strings.EqualFold(u.Host, req.Host) {
		return loc
	}
	if p := u.EscapedPath(); p != prefix && !strings.HasPrefix(p, prefix+"/") {
		return loc
	}
	_, rest, _ := strings.Cut(loc, prefix)
	// Browsers read a leading "//" or "/\" as the start of another host.
	return "/" + strings.TrimLeft(rest, `/\`)
}

// localSetCookie strips the API prefix, which the client never sees, from a cookie's
// Path. Otherwise the client would not send the cookie back.
func localSetCookie(raw, prefix string) string {
	parts := strings.Split(raw, ";")
	for i, attr := range parts[1:] {
		key, path, _ := strings.Cut(attr, "=")
		if !strings.EqualFold(strings.TrimSpace(key), "path") {
			continue
		}
		rest, ok := strings.CutPrefix(strings.TrimSpace(path), prefix)
		if ok && (rest == "" || rest[0] == '/') {
			parts[i+1] = " Path=/" + strings.TrimPrefix(rest, "/")
		}
	}
	return strings.Join(parts, ";")
}

// failoverTransport sends each request to the first endpoint that completes a connection.
type failoverTransport struct {
	endpoints []*url.URL
	base      http.RoundTripper
	// last is the endpoint that worked most recently, tried first so that a dead
	// node does not add a dial timeout to every request.
	last atomic.Int64
}

func (t *failoverTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := int(t.last.Load())
	var lastErr error
	for i := range t.endpoints {
		n := (start + i) % len(t.endpoints)
		ctx, connected := traceConnected(req.Context())
		out := req.Clone(ctx)
		out.URL.Scheme = t.endpoints[n].Scheme
		out.URL.Host = t.endpoints[n].Host
		if req.Body != nil {
			// A failed connection attempt closes the body, but the next attempt still needs it.
			// ReverseProxy closes the original.
			out.Body = io.NopCloser(req.Body)
		}
		resp, err := t.base.RoundTrip(out)
		if err == nil {
			t.last.Store(int64(n))
			return resp, nil
		}
		if connected.Load() {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}
