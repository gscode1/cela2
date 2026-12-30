package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

type sandboxNameKey struct{}

// guestRoundTripper removes Set-Cookie and Location from informational (1xx) guest
// responses. ReverseProxy forwards those without calling ModifyResponse, which scopes
// both headers to the sandbox.
type guestRoundTripper struct{ http.RoundTripper }

func (t guestRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// This hook runs before the one that ReverseProxy has put into the context.
	trace := &httptrace.ClientTrace{Got1xxResponse: func(_ int, header textproto.MIMEHeader) error {
		header.Del("Set-Cookie")
		header.Del("Location")
		return nil
	}}
	return t.RoundTripper.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
}

func sandboxNameFromCtx(ctx context.Context) string {
	name, _ := ctx.Value(sandboxNameKey{}).(string)
	return name
}

func (s *Server) initTransports() {
	s.transportOnce.Do(func() {
		s.nodeProxyTransport = s.nodeHTTPClient.Transport.(*http.Transport).Clone()
		s.nodeProxyTransport.DisableCompression = true

		s.guestTransport = &http.Transport{
			// Every sandbox is addressed as localhost:<port>, so a pooled connection
			// could be reused for a different sandbox.
			DisableKeepAlives:  true,
			DisableCompression: true,
			ForceAttemptHTTP2:  false,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return s.sandboxd.Dial(ctx, sandboxNameFromCtx(ctx))
			},
		}
	})
}

func (s *Server) getNodeProxyTransport() *http.Transport {
	s.initTransports()
	return s.nodeProxyTransport
}

func (s *Server) getGuestTransport() *http.Transport {
	s.initTransports()
	return s.guestTransport
}

// authInbound accepts the admin key, a verified peer node client cert on forwarded
// calls, or the scoped token of the sandbox in the path.
func (s *Server) authInbound(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if hasBearer && s.isValidAdminKey(tok) {
			next(w, r)
			return
		}
		if r.Header.Get("X-Cela-Forwarded") == "1" {
			if _, _, ok := s.peerCertIdentity(r); ok {
				next(w, r)
				return
			}
		}
		if !hasBearer || tok == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		entry := s.matchInboundToken(r.Context(), r.PathValue("name"), tok)
		if entry == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stop := context.AfterFunc(entry.ctx, cancel)
		defer stop()
		if entry.ctx.Err() != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r.WithContext(ctx))
	}
}

// matchInboundToken returns the entry tok belongs to, or nil if tok is not valid for name.
func (s *Server) matchInboundToken(ctx context.Context, name, tok string) *inboundTokenEntry {
	if !strings.HasPrefix(tok, inboundTokenPrefix) || model.ValidateName(name) != nil {
		return nil
	}
	sum := sha256.Sum256([]byte(tok))
	lookup := func() *inboundTokenEntry {
		s.tokenMu.Lock()
		defer s.tokenMu.Unlock()
		entry, ok := s.inboundTokens[name]
		if !ok || subtle.ConstantTimeCompare(entry.hash[:], sum[:]) != 1 {
			return nil
		}
		return entry
	}
	if entry := lookup(); entry != nil {
		return entry
	}
	// The token may have been created on another node moments ago, ahead of our watch.
	// Serialize miss reloads so concurrent requests for a new token share one reload
	// instead of tripping the rate limit, while bad tokens still hit etcd at most 1/s.
	s.tokenMissMu.Lock()
	defer s.tokenMissMu.Unlock()
	if entry := lookup(); entry != nil {
		return entry
	}
	if time.Since(s.tokenMissReload) < time.Second {
		return nil
	}
	s.tokenMissReload = time.Now()
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = s.reloadInboundTokens(rctx)
	return lookup()
}

// handleCreateInboundToken creates or rotates the token. Only its hash is stored,
// so this response is the one chance to read it.
func (s *Server) handleCreateInboundToken(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	random, err := randomToken()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	token := inboundTokenPrefix + random
	sum := sha256.Sum256([]byte(token))
	ctx, cancel := storeCtx(r.Context())
	err = s.store.PutInboundTokenHash(ctx, name, hex.EncodeToString(sum[:]))
	cancel()
	if errors.Is(err, model.ErrNotFound) {
		http.Error(w, fmt.Sprintf("sandbox %q not found", name), http.StatusNotFound)
		return
	}
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	_ = s.reloadInboundTokens(r.Context())
	s.enqueueEvent(model.Event{Type: model.EventTokenCreated, Sandbox: name})
	writeJSON(w, http.StatusOK, map[string]string{"sandbox": name, "token": token})
}

func (s *Server) handleRevokeInboundToken(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := storeCtx(r.Context())
	deleted, err := s.store.DeleteInboundToken(ctx, name)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	_ = s.reloadInboundTokens(r.Context())
	if !deleted {
		http.Error(w, fmt.Sprintf("sandbox %q has no token", name), http.StatusNotFound)
		return
	}
	s.enqueueEvent(model.Event{Type: model.EventTokenRevoked, Sandbox: name})
	w.WriteHeader(http.StatusNoContent)
}

// handleHTTPRootRedirect adds the trailing slash that relative links in the guest
// app need. 307 keeps the method and body.
func (s *Server) handleHTTPRootRedirect(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	target := "/v1/sandboxes/" + name + "/http/"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusTemporaryRedirect)
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	runCtx, port, state := s.inboundTarget(name)
	switch state {
	case inboundReady:
		s.proxyToSandbox(w, r, name, port, runCtx)
	case inboundNoPort:
		http.Error(w, fmt.Sprintf("sandbox %q declares no port", name), http.StatusConflict)
	case inboundStarting:
		writeRetry503(w, "sandbox starting")
	case inboundNotOwned:
		s.proxyToOwner(w, r, name)
	}
}

// proxyToOwner forwards to the node holding the claim. The claim is the only
// trusted owner: Sandbox.Node may still name a former one.
func (s *Server) proxyToOwner(w http.ResponseWriter, r *http.Request, name string) {
	if r.Header.Get("X-Cela-Forwarded") != "" {
		writeRetry503(w, "sandbox not active on target node")
		return
	}
	if s.clusterCache != nil {
		if sb, sbOK, claim, claimOK, nodeRec, nodeOK, ready := s.clusterCache.lookupInboundRoute(name); ready &&
			sbOK && sb.Port > 0 && sb.DesiredState == model.DesiredRunning &&
			claimOK && claim.Node != "" && claim.Node != s.cfg.Name &&
			nodeOK && nodeRec.APIURL != "" {
			s.forwardHTTPToNode(w, r, nodeRec.APIURL)
			return
		}
	}
	lookupCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	sb, err := s.store.GetSandbox(lookupCtx, name)
	switch {
	case errors.Is(err, model.ErrNotFound):
		cancel()
		http.Error(w, fmt.Sprintf("sandbox %q not found", name), http.StatusNotFound)
		return
	case err != nil:
		cancel()
		writeRetry503(w, "sandbox lookup failed")
		return
	case sb.Port == 0:
		cancel()
		http.Error(w, fmt.Sprintf("sandbox %q declares no port", name), http.StatusConflict)
		return
	case sb.DesiredState == model.DesiredFinished:
		cancel()
		http.Error(w, fmt.Sprintf("sandbox %q is finished", name), http.StatusConflict)
		return
	}
	claim, err := s.store.GetClaim(lookupCtx, name)
	if err != nil || claim.Node == "" || claim.Node == s.cfg.Name {
		cancel()
		writeRetry503(w, "sandbox not running yet")
		return
	}
	nodeRec, err := s.store.GetNode(lookupCtx, claim.Node)
	cancel()
	if err != nil || nodeRec.APIURL == "" {
		writeRetry503(w, fmt.Sprintf("owner node %q unreachable", claim.Node))
		return
	}
	s.forwardHTTPToNode(w, r, nodeRec.APIURL)
}

// proxyToSandbox streams the request to the guest until either side ends or runCtx
// is canceled because this node lost or gave up the sandbox.
func (s *Server) proxyToSandbox(w http.ResponseWriter, r *http.Request, name string, port int, runCtx context.Context) {
	prefix := "/v1/sandboxes/" + name + "/http"
	escaped := r.URL.EscapedPath()
	if !strings.HasPrefix(escaped, prefix+"/") {
		http.Error(w, "invalid sandbox path", http.StatusBadRequest)
		return
	}
	restEscaped := escaped[len(prefix):]
	restPath, err := url.PathUnescape(restEscaped)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stopAfter := context.AfterFunc(runCtx, cancel)
	defer stopAfter()
	if runCtx.Err() != nil {
		writeRetry503(w, "sandbox no longer owned")
		return
	}
	ctx = context.WithValue(ctx, sandboxNameKey{}, name)

	guestHost := fmt.Sprintf("localhost:%d", port)
	rp := &httputil.ReverseProxy{
		Transport:     guestRoundTripper{s.getGuestTransport()},
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = guestHost
			pr.Out.URL.Path = restPath
			pr.Out.URL.RawPath = restEscaped
			// ReverseProxy drops query parameters it cannot parse; the guest gets them all.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = guestHost

			// Only a peer node, proven by its client certificate, may report the original client IP.
			fromPeer := pr.In.Header.Get("X-Cela-Forwarded") == "1" &&
				(pr.In.TLS == nil || len(pr.In.TLS.VerifiedChains) > 0)
			if fromPeer {
				pr.Out.Header["X-Forwarded-For"] = pr.In.Header["X-Forwarded-For"]
			}
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			pr.Out.Header.Set("X-Forwarded-Prefix", prefix)

			pr.Out.Header.Del("Authorization")
			for k := range pr.Out.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-cela-") {
					delete(pr.Out.Header, k)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			locs := resp.Header.Values("Location")
			resp.Header.Del("Location")
			for _, loc := range locs {
				if loc = rewriteLocation(loc, r.Host, prefix, port, restEscaped); loc != "" {
					resp.Header.Add("Location", loc)
				}
			}
			cookies := resp.Header["Set-Cookie"]
			for i, raw := range cookies {
				cookies[i] = scopeSetCookie(raw, prefix)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			// Check runCtx first: losing the sandbox also surfaces as a canceled or failed dial.
			switch {
			case runCtx.Err() != nil:
				writeRetry503(w, "sandbox fenced or stopped")
			case r.Context().Err() != nil:
				writeRequestCanceled(w)
			default:
				http.Error(w, fmt.Sprintf("sandbox %q upstream error: %v", name, err), http.StatusBadGateway)
			}
		},
	}
	rp.ServeHTTP(w, r.WithContext(ctx))
}

func (s *Server) forwardHTTPToNode(w http.ResponseWriter, r *http.Request, apiURL string) {
	target, err := url.Parse(apiURL)
	if err != nil {
		http.Error(w, "invalid owner node URL", http.StatusBadGateway)
		return
	}
	rp := &httputil.ReverseProxy{
		Transport:     s.getNodeProxyTransport(),
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			// The owner rewrites redirects against the host the client used.
			pr.Out.Host = pr.In.Host
			// Authenticate peer-forwarded requests with the node's mTLS client certificate.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Set("X-Cela-Forwarded", "1")
			pr.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if r.Context().Err() != nil {
				writeRequestCanceled(w)
				return
			}
			writeRetry503(w, fmt.Sprintf("forward to owner node failed: %v", err))
		},
	}
	rp.ServeHTTP(w, r)
}

// rewriteLocation maps a guest redirect back under prefix, so it can neither break
// nor send an authenticated client to another API path. reqPath is the escaped guest
// path of the request. Other origins are returned as is; unparsable values become "".
func rewriteLocation(loc, apiHost, prefix string, port int, reqPath string) string {
	u, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return loc
	}
	if u.Host != "" {
		if !isAPIHost(u, apiHost) && !isGuestHost(u, port) {
			return loc
		}
		if u.Path == "" {
			u.Path = "/"
		}
	} else if u.Opaque != "" {
		// Browsers read "https:foo" as the relative path "foo".
		u.Path = u.Opaque
	} else if u.Path == "" {
		// Query- or fragment-only: already relative to the client's own URL.
		u.Scheme = ""
		return u.String()
	}

	// Clients also treat %2e as a dot segment, so decode it before resolving "..".
	refPath := strings.NewReplacer("%2e", ".", "%2E", ".").Replace(u.EscapedPath())
	ref, refErr := pathURL(refPath)
	base, baseErr := pathURL(reqPath)
	if refErr != nil || baseErr != nil {
		return ""
	}
	path := base.ResolveReference(ref).EscapedPath()
	if path != prefix && !strings.HasPrefix(path, prefix+"/") {
		path = prefix + path
	}
	if u.RawQuery != "" || u.ForceQuery {
		path += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		path += "#" + u.EscapedFragment()
	}
	return path
}

// scopeSetCookie limits a guest cookie to paths under prefix. All sandboxes share the API
// host, so any wider cookie would also be sent to other sandboxes.
func scopeSetCookie(raw, prefix string) string {
	pair, attrs, _ := strings.Cut(raw, ";")
	out := []string{strings.TrimSpace(pair)}
	path := "/"
	for attr := range strings.SplitSeq(attrs, ";") {
		attr = strings.TrimSpace(attr)
		key, val, _ := strings.Cut(attr, "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "", "domain":
		case "path":
			path = strings.TrimSpace(val)
		default:
			out = append(out, attr)
		}
	}
	switch {
	case strings.HasPrefix(path, prefix+"/"):
	case path == prefix || !strings.HasPrefix(path, "/"):
		// Browsers ignore a path without a leading slash.
		path = prefix + "/"
	default:
		path = prefix + path
	}
	return strings.Join(append(out, "Path="+path), "; ")
}

// pathURL avoids url.Parse, which would read a path like "//x/y" as host x.
func pathURL(escaped string) (*url.URL, error) {
	path, err := url.PathUnescape(escaped)
	return &url.URL{Path: path, RawPath: escaped}, err
}

// isAPIHost ignores the scheme because apps often build http:// URLs behind a TLS proxy.
func isAPIHost(u *url.URL, apiHost string) bool {
	return hostPort443(u) == hostPort443(&url.URL{Host: apiHost})
}

func hostPort443(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(model.NormalizeHost(u.Hostname()), port)
}

func isGuestHost(u *url.URL, port int) bool {
	switch model.NormalizeHost(u.Hostname()) {
	case "localhost", "127.0.0.1", "::1":
		return u.Port() == strconv.Itoa(port) || (u.Port() == "" && port == 80)
	}
	return false
}

// writeRequestCanceled answers a request whose token was revoked before the guest
// replied; writing nothing would send an empty 200. If the client left instead,
// nobody reads it.
func writeRequestCanceled(w http.ResponseWriter) {
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func writeRetry503(w http.ResponseWriter, msg string) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, msg, http.StatusServiceUnavailable)
}
