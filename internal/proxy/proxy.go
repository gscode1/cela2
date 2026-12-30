package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
)

const (
	maxHostLen        = 253
	maxHostPortLen    = maxHostLen + len(".:65535")
	maxEventDetailLen = 512

	maxMITMHeaderBytes = 64 * 1024 // per guest request
)

type Options struct {
	Minter             *pki.CertMinter
	OnEvent            func(model.Event)
	OwnerCheck         func(sandbox string) bool
	ConnectTimeout     time.Duration
	ResolveTimeout     time.Duration
	HandshakeTimeout   time.Duration     // guest and MITM upstream TLS handshakes; default 10s
	HalfCloseTimeout   time.Duration     // tunnel idle limit after one side finishes; default 30s
	MaxConnsPerSandbox int               // default 256
	TestUpstreams      map[string]string // optional "host:port" -> "addr:port" (bypasses SSRF check for mapped hosts only)
	TestUpstreamCAs    *x509.CertPool    // optional extra roots for TestUpstreams
}

type snapshot struct {
	grants  map[string]model.Grant  // key: sandbox + "\x00" + host:port
	secrets map[string]model.Secret // key: name
}

type connEntry struct {
	id           uint64
	sandbox      string
	host         string
	port         int
	secretName   string
	secretHash   [32]byte
	allowPrivate bool
	tcp          bool
	closeFn      func()
	closed       atomic.Bool
}

type Proxy struct {
	opts       Options
	snap       atomic.Pointer[snapshot]
	mu         sync.Mutex
	tokens     map[string]string // sandbox -> token
	conns      map[uint64]*connEntry
	active     map[string]int // sandbox -> connections in use, including ones still dialing
	nextConnID atomic.Uint64
	resolver   *net.Resolver
}

func New(opts Options) (*Proxy, error) {
	if opts.Minter == nil {
		return nil, errors.New("proxy: CertMinter is required")
	}
	if opts.ConnectTimeout == 0 {
		opts.ConnectTimeout = 10 * time.Second
	}
	if opts.ResolveTimeout == 0 {
		opts.ResolveTimeout = 5 * time.Second
	}
	if opts.HandshakeTimeout == 0 {
		opts.HandshakeTimeout = 10 * time.Second
	}
	if opts.HalfCloseTimeout == 0 {
		opts.HalfCloseTimeout = 30 * time.Second
	}
	if opts.MaxConnsPerSandbox == 0 {
		opts.MaxConnsPerSandbox = 256
	}
	if opts.TestUpstreams != nil {
		norm := make(map[string]string, len(opts.TestUpstreams))
		for k, v := range opts.TestUpstreams {
			h, p, err := net.SplitHostPort(k)
			if err != nil {
				return nil, fmt.Errorf("invalid test upstream key %q: %w", k, err)
			}
			norm[net.JoinHostPort(model.NormalizeHost(h), p)] = v
		}
		opts.TestUpstreams = norm
	}
	p := &Proxy{
		opts:     opts,
		tokens:   make(map[string]string),
		conns:    make(map[uint64]*connEntry),
		active:   make(map[string]int),
		resolver: &net.Resolver{},
	}
	p.snap.Store(&snapshot{
		grants:  map[string]model.Grant{},
		secrets: map[string]model.Secret{},
	})
	return p, nil
}

func (p *Proxy) RegisterSandbox(sandbox, token string) {
	p.mu.Lock()
	p.tokens[sandbox] = token
	p.mu.Unlock()
}

func (p *Proxy) UnregisterSandbox(sandbox string) {
	p.mu.Lock()
	delete(p.tokens, sandbox)
	p.mu.Unlock()
	p.Sweep()
}

func (p *Proxy) UpdatePolicy(grants []model.Grant, secrets []model.Secret) {
	s := &snapshot{
		grants:  make(map[string]model.Grant, len(grants)),
		secrets: make(map[string]model.Secret, len(secrets)),
	}
	for _, g := range grants {
		h := model.NormalizeHost(g.Host)
		port := g.Port
		if port == 0 {
			port = 443
		}
		g.Host, g.Port = h, port
		s.grants[grantLookupKey(g.Sandbox, h, port)] = g
	}
	for _, sec := range secrets {
		sec.Host = model.NormalizeHost(sec.Host)
		s.secrets[sec.Name] = sec
	}
	p.snap.Store(s)
	p.Sweep()
}

func (p *Proxy) Sweep() int {
	p.mu.Lock()
	entries := make([]*connEntry, 0, len(p.conns))
	for _, e := range p.conns {
		entries = append(entries, e)
	}
	p.mu.Unlock()

	closed := 0
	for _, e := range entries {
		if reason := p.judge(e); reason != "" {
			if e.closed.CompareAndSwap(false, true) {
				e.closeFn()
				p.removeConn(e.id)
				p.emit(model.Event{
					Type:    model.EventEgressRevoked,
					Sandbox: e.sandbox,
					Host:    e.host,
					Port:    e.port,
					Detail:  reason,
				})
				closed++
			}
		}
	}
	return closed
}

func (p *Proxy) CloseAll(reason string) int {
	p.mu.Lock()
	entries := make([]*connEntry, 0, len(p.conns))
	for _, e := range p.conns {
		entries = append(entries, e)
	}
	p.mu.Unlock()

	closed := 0
	for _, e := range entries {
		if e.closed.CompareAndSwap(false, true) {
			e.closeFn()
			p.removeConn(e.id)
			p.emit(model.Event{
				Type:    model.EventEgressRevoked,
				Sandbox: e.sandbox,
				Host:    e.host,
				Port:    e.port,
				Detail:  reason,
			})
			closed++
		}
	}
	return closed
}

func (p *Proxy) track(e *connEntry) *connEntry {
	e.id = p.nextConnID.Add(1)
	p.mu.Lock()
	p.conns[e.id] = e
	p.mu.Unlock()
	return e
}

func (p *Proxy) untrack(e *connEntry) {
	e.closed.Store(true)
	p.removeConn(e.id)
}

func (p *Proxy) removeConn(id uint64) {
	p.mu.Lock()
	delete(p.conns, id)
	p.mu.Unlock()
}

// acquireConn reserves a connection slot; the caller must releaseConn on success.
func (p *Proxy) acquireConn(sandbox string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active[sandbox] >= p.opts.MaxConnsPerSandbox {
		return false
	}
	p.active[sandbox]++
	return true
}

func (p *Proxy) releaseConn(sandbox string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active[sandbox]--
	if p.active[sandbox] == 0 {
		delete(p.active, sandbox)
	}
}

func (p *Proxy) judge(e *connEntry) string {
	p.mu.Lock()
	_, active := p.tokens[e.sandbox]
	p.mu.Unlock()
	if !active {
		return "sandbox stopped"
	}
	if p.opts.OwnerCheck != nil && !p.opts.OwnerCheck(e.sandbox) {
		return "lease lost"
	}
	snap := p.snap.Load()
	g, ok := snap.grants[grantLookupKey(e.sandbox, e.host, e.port)]
	if !ok {
		return "grant removed"
	}
	if g.Secret != e.secretName || g.AllowPrivate != e.allowPrivate || g.TCP != e.tcp {
		return "grant route changed"
	}
	if e.secretName != "" {
		sec, ok := snap.secrets[e.secretName]
		if !ok {
			return "secret removed"
		}
		if !strings.EqualFold(sec.Host, e.host) {
			return "secret host mismatch"
		}
		if secretHash(sec) != e.secretHash {
			return "secret updated"
		}
	}
	return ""
}

func (p *Proxy) authenticate(r *http.Request) (string, bool) {
	h := r.Header.Get("Proxy-Authorization")
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Proxy-Connection")
	if h == "" {
		return "", false
	}
	probe := http.Request{Header: http.Header{"Authorization": {h}}}
	_, token, ok := probe.BasicAuth()
	if !ok || token == "" {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for sb, expected := range p.tokens {
		if subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1 {
			return sb, true
		}
	}
	return "", false
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sandbox, ok := p.authenticate(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="cela"`)
		reject(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if p.opts.OwnerCheck != nil && !p.opts.OwnerCheck(sandbox) {
		p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Detail: "lease lost"})
		reject(w, "sandbox lease is no longer valid", http.StatusForbidden)
		return
	}
	if len(r.Host) > maxHostPortLen {
		p.rejectLongHost(w, sandbox, r.Host)
		return
	}
	if r.Method != http.MethodConnect {
		host := model.NormalizeHost(r.URL.Hostname())
		p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Detail: "only HTTPS CONNECT is allowed"})
		reject(w, "only HTTPS CONNECT is allowed", http.StatusForbidden)
		return
	}

	rawHost, portStr, err := net.SplitHostPort(r.Host)
	if err != nil {
		p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: r.Host, Detail: "destination needs host:port"})
		reject(w, "destination needs host:port", http.StatusBadRequest)
		return
	}
	host := model.NormalizeHost(rawHost)
	if len(host) > maxHostLen {
		p.rejectLongHost(w, sandbox, host)
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Detail: "invalid port"})
		reject(w, "invalid port", http.StatusBadRequest)
		return
	}
	snap := p.snap.Load()
	grant, ok := snap.grants[grantLookupKey(sandbox, host, port)]
	if !ok {
		if err := model.ValidateHost(host); err != nil {
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: err.Error()})
			reject(w, "forbidden: "+err.Error(), http.StatusForbidden)
			return
		}
		p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: "no grant"})
		reject(w, fmt.Sprintf("forbidden: %s is not allowed by grants", host), http.StatusForbidden)
		return
	}
	if err := model.ValidateHostForGrant(host, grant.AllowPrivate); err != nil {
		p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: err.Error()})
		reject(w, "forbidden: "+err.Error(), http.StatusForbidden)
		return
	}

	if !p.acquireConn(sandbox) {
		p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: "too many connections"})
		reject(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	defer p.releaseConn(sandbox)

	if grant.Secret != "" {
		sec, ok := snap.secrets[grant.Secret]
		if !ok {
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: "secret not found"})
			reject(w, "forbidden: secret not found", http.StatusForbidden)
			return
		}
		if !strings.EqualFold(sec.Host, host) {
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: "secret host mismatch"})
			reject(w, "forbidden: secret host mismatch", http.StatusForbidden)
			return
		}
		dialAddr, isTest, err := p.resolveChecked(r.Context(), host, port, grant.AllowPrivate)
		if err != nil {
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: err.Error()})
			reject(w, "forbidden: "+err.Error(), http.StatusForbidden)
			return
		}
		p.serveMITM(w, sandbox, host, port, dialAddr, isTest, grant.AllowPrivate, sec)
		return
	}

	dialAddr, _, err := p.resolveChecked(r.Context(), host, port, grant.AllowPrivate)
	if err != nil {
		p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: err.Error()})
		reject(w, "forbidden: "+err.Error(), http.StatusForbidden)
		return
	}
	p.serveTunnel(w, sandbox, host, port, dialAddr, grant.AllowPrivate, grant.TCP)
}

func (p *Proxy) rejectLongHost(w http.ResponseWriter, sandbox, host string) {
	p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Detail: "host too long"})
	reject(w, "host too long", http.StatusBadRequest)
}

// reject also closes the connection, so a refused guest cannot keep it open.
func reject(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Connection", "close")
	http.Error(w, msg, code)
}

func (p *Proxy) resolveChecked(ctx context.Context, host string, port int, allowPrivate bool) (string, bool, error) {
	if p.opts.TestUpstreams != nil {
		if addr, ok := p.opts.TestUpstreams[net.JoinHostPort(host, strconv.Itoa(port))]; ok {
			return addr, true, nil
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := checkAddr(addr, allowPrivate); err != nil {
			return "", false, err
		}
		return net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port)), false, nil
	}
	rctx, cancel := context.WithTimeout(ctx, p.opts.ResolveTimeout)
	defer cancel()
	addrs, err := p.resolver.LookupNetIP(rctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return "", false, fmt.Errorf("host %s does not resolve", host)
	}
	for _, a := range addrs {
		if err := checkAddr(a, allowPrivate); err != nil {
			return "", false, err
		}
	}
	return net.JoinHostPort(addrs[0].Unmap().String(), strconv.Itoa(port)), false, nil
}

func hijack(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacking not supported")
	}
	return hj.Hijack()
}

func (p *Proxy) serveTunnel(w http.ResponseWriter, sandbox, host string, port int, dialAddr string, allowPrivate, allowTCP bool) {
	clientConn, clientBuf, err := hijack(w)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	var upMu sync.Mutex
	var upConn net.Conn
	var entryClosed bool
	closeBoth := func() {
		upMu.Lock()
		entryClosed = true
		u := upConn
		upMu.Unlock()
		_ = clientConn.Close()
		if u != nil {
			_ = u.Close()
		}
	}

	entry := p.track(&connEntry{
		sandbox:      sandbox,
		host:         host,
		port:         port,
		allowPrivate: allowPrivate,
		tcp:          allowTCP,
		closeFn:      closeBoth,
	})
	defer p.untrack(entry)

	// Re-check after registering so a concurrent Sweep cannot miss this tunnel.
	if reason := p.judge(entry); reason != "" {
		p.emit(model.Event{Type: model.EventEgressRevoked, Sandbox: sandbox, Host: host, Port: port, Detail: reason})
		return
	}

	if _, err := io.WriteString(clientBuf, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := clientBuf.Flush(); err != nil {
		return
	}

	var clientSrc io.Reader = clientBuf
	if !allowTCP {
		sni, replay, perr := peekClientHelloSNI(clientConn, clientBuf, p.opts.HandshakeTimeout)
		if perr != nil {
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: "non-TLS traffic requires tcp grant"})
			return
		}
		if _, ipErr := netip.ParseAddr(host); ipErr != nil {
			if sni == "" || !strings.EqualFold(sni, host) {
				p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: fmt.Sprintf("TLS SNI %q does not match granted host %q", sni, host)})
				return
			}
		}
		clientSrc = io.MultiReader(bytes.NewReader(replay), clientBuf)
	}

	up, err := net.DialTimeout("tcp", dialAddr, p.opts.ConnectTimeout)
	if err != nil {
		return
	}
	upMu.Lock()
	if entryClosed {
		upMu.Unlock()
		_ = up.Close()
		return
	}
	upConn = up
	upMu.Unlock()
	defer up.Close()

	if reason := p.judge(entry); reason != "" {
		p.emit(model.Event{Type: model.EventEgressRevoked, Sandbox: sandbox, Host: host, Port: port, Detail: reason})
		return
	}
	p.emit(model.Event{Type: model.EventEgressAllowed, Sandbox: sandbox, Host: host, Port: port})

	// A peer that never finishes its half would otherwise pin both sockets forever.
	var halfClosed atomic.Bool
	extend := func() {
		deadline := time.Now().Add(p.opts.HalfCloseTimeout)
		_ = clientConn.SetDeadline(deadline)
		_ = up.SetDeadline(deadline)
	}
	finish := func(dst net.Conn) {
		closeWrite(dst)
		halfClosed.Store(true)
		extend()
	}
	onData := func() {
		if halfClosed.Load() {
			extend()
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, &activityReader{r: clientSrc, onData: onData})
		finish(up)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, &activityReader{r: up, onData: onData})
		finish(clientConn)
	}()
	wg.Wait()
}

func (p *Proxy) serveMITM(w http.ResponseWriter, sandbox, host string, port int, dialAddr string, isTest bool, allowPrivate bool, initialSec model.Secret) {
	leafCert, err := p.opts.Minter.CertFor(host)
	if err != nil {
		http.Error(w, "certificate error", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hijack(w)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := io.WriteString(clientBuf, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		return
	}
	if err := clientBuf.Flush(); err != nil {
		_ = clientConn.Close()
		return
	}

	rawClient := &bufferedConn{Conn: clientConn, r: clientBuf.Reader}
	tlsConn := tls.Server(rawClient, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
	})
	defer tlsConn.Close()

	connCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var upMu sync.Mutex
	upConns := make(map[net.Conn]struct{})

	tr := &http.Transport{
		DisableCompression: true,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: p.opts.ConnectTimeout}
			raw, err := d.DialContext(ctx, network, dialAddr)
			if err != nil {
				return nil, err
			}
			tlsCfg := &tls.Config{ServerName: host}
			if isTest && p.opts.TestUpstreamCAs != nil {
				tlsCfg.RootCAs = p.opts.TestUpstreamCAs
			}
			uc := tls.Client(raw, tlsCfg)
			hsCtx, hsCancel := context.WithTimeout(ctx, p.opts.HandshakeTimeout)
			defer hsCancel()
			if err := uc.HandshakeContext(hsCtx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			upMu.Lock()
			upConns[uc] = struct{}{}
			upMu.Unlock()
			return &trackedUpstream{Conn: uc, onClose: func() {
				upMu.Lock()
				delete(upConns, uc)
				upMu.Unlock()
			}}, nil
		},
	}
	defer tr.CloseIdleConnections()

	closeAll := func() {
		cancel()
		_ = tlsConn.Close()
		tr.CloseIdleConnections()
		upMu.Lock()
		for c := range upConns {
			_ = c.Close()
		}
		upMu.Unlock()
	}

	entry := p.track(&connEntry{
		sandbox:      sandbox,
		host:         host,
		port:         port,
		secretName:   initialSec.Name,
		secretHash:   secretHash(initialSec),
		allowPrivate: allowPrivate,
		closeFn:      closeAll,
	})
	defer p.untrack(entry)

	if reason := p.judge(entry); reason != "" {
		p.emit(model.Event{Type: model.EventEgressRevoked, Sandbox: sandbox, Host: host, Port: port, Detail: reason})
		return
	}

	hsCtx, hsCancel := context.WithTimeout(connCtx, p.opts.HandshakeTimeout)
	err = tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		return
	}

	limited := &headerLimitReader{r: tlsConn}
	br := bufio.NewReader(limited)
	for {
		limited.start(maxMITMHeaderBytes - br.Buffered())
		req, err := http.ReadRequest(br)
		if err != nil {
			if limited.exceeded {
				_, _ = io.WriteString(tlsConn, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}
			return
		}
		limited.stop()
		if reason := p.judge(entry); reason != "" {
			_ = req.Body.Close()
			p.emit(model.Event{Type: model.EventEgressRevoked, Sandbox: sandbox, Host: host, Port: port, Detail: reason})
			return
		}
		// An upstream that answers TRACE echoes the request back, including the secret.
		if m := strings.ToUpper(req.Method); m == http.MethodTrace || m == http.MethodConnect {
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: m + " is not allowed"})
			_, _ = io.WriteString(tlsConn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		sec, ok := p.snap.Load().secrets[initialSec.Name]
		if !ok || !strings.EqualFold(sec.Host, host) {
			_ = req.Body.Close()
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: "secret unavailable"})
			return
		}
		if len(sec.Methods) > 0 && !slices.Contains(sec.Methods, strings.ToUpper(req.Method)) {
			_ = req.Body.Close()
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: fmt.Sprintf("secret %s disallows method %s", sec.Name, req.Method)})
			_, _ = io.WriteString(tlsConn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		if !secretPathAllowed(req.URL.Path, sec.PathPrefix) {
			_ = req.Body.Close()
			p.emit(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: host, Port: port, Detail: fmt.Sprintf("secret %s disallows path %s", sec.Name, req.URL.Path)})
			_, _ = io.WriteString(tlsConn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}

		req.URL.Scheme = "https"
		if port == 443 {
			req.URL.Host = host
			req.Host = host
		} else {
			hp := net.JoinHostPort(host, strconv.Itoa(port))
			req.URL.Host = hp
			req.Host = hp
		}
		req.RequestURI = ""
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		req.Header.Del("Connection")
		for _, h := range []string{"Authorization", "X-Api-Key", "Api-Key", "Cookie"} {
			req.Header.Del(h)
		}
		req.Header.Set(sec.Header, sec.Value)

		// Once the request is read, only the next one or a disconnect can arrive. An
		// abandoned request must not hold its upstream call and connection slot.
		watchDone := make(chan struct{})
		watchGuest := func() {
			go func() {
				defer close(watchDone)
				if _, err := br.Peek(1); err != nil {
					cancel()
				}
			}()
		}
		var body *eofTracker
		if req.Body != nil && req.Body != http.NoBody {
			body = &eofTracker{ReadCloser: req.Body, onEOF: watchGuest}
			req.Body = body
		} else {
			watchGuest()
		}
		// The guest may hold its body back until it sees this, and the transport would
		// not pass on an interim response from upstream.
		if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
			req.Header.Del("Expect")
			if req.ProtoAtLeast(1, 1) {
				if _, err := io.WriteString(tlsConn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
					return
				}
			}
		}
		resp, err := tr.RoundTrip(req.WithContext(connCtx))
		if err != nil {
			if connCtx.Err() != nil {
				return
			}
			_, _ = io.WriteString(tlsConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		p.emit(model.Event{Type: model.EventEgressAllowed, Sandbox: sandbox, Host: host, Port: port, Detail: "mitm"})

		// On an early response the transport may still be reading the request body
		// from br, so reading the next request from it would race.
		bodyDone := body == nil || body.eof.Load()
		keepAlive := bodyDone && !req.Close && !resp.Close && req.ProtoAtLeast(1, 1)
		if err := writeMITMResponse(tlsConn, req, resp, keepAlive); err != nil {
			_ = resp.Body.Close()
			return
		}
		_ = resp.Body.Close()
		if !keepAlive {
			return
		}
		// The watcher reads from br too, so it must be done before the next request is read.
		<-watchDone
		if connCtx.Err() != nil {
			return
		}
	}
}

var hopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func writeMITMResponse(dst io.Writer, req *http.Request, resp *http.Response, keepAlive bool) error {
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "HTTP/1.1 %s\r\n", resp.Status)
	for k, vals := range resp.Header {
		if hopHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		if http.CanonicalHeaderKey(k) == "Content-Length" && resp.ContentLength < 0 {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&hdr, "%s: %s\r\n", k, v)
		}
	}
	noBody := resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified ||
		req.Method == http.MethodHead
	// HTTP/1.0 clients do not know chunked encoding; for them the close ends the body.
	useChunked := resp.ContentLength < 0 && !noBody && req.ProtoAtLeast(1, 1)
	if useChunked {
		hdr.WriteString("Transfer-Encoding: chunked\r\n")
	}
	if keepAlive {
		hdr.WriteString("Connection: keep-alive\r\n")
	} else {
		hdr.WriteString("Connection: close\r\n")
	}
	hdr.WriteString("\r\n")
	if _, err := io.WriteString(dst, hdr.String()); err != nil {
		return err
	}
	if noBody {
		return nil
	}

	buf := make([]byte, 32*1024)
	if useChunked {
		cw := httputil.NewChunkedWriter(dst)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := cw.Write(buf[:n]); werr != nil {
					return werr
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					if cerr := cw.Close(); cerr != nil {
						return cerr
					}
					_, werr := io.WriteString(dst, "\r\n")
					return werr
				}
				return err
			}
		}
	}
	_, err := io.CopyBuffer(dst, resp.Body, buf)
	return err
}

func (p *Proxy) emit(ev model.Event) {
	if p.opts.OnEvent != nil {
		ev.Host = clamp(ev.Host, maxHostLen)
		ev.Detail = clamp(ev.Detail, maxEventDetailLen)
		p.opts.OnEvent(ev)
	}
}

// clamp copies the kept prefix so a stored event does not pin the oversized original.
func clamp(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(s[:n])
}

func grantLookupKey(sandbox, host string, port int) string {
	return sandbox + "\x00" + model.NormalizeHost(host) + ":" + strconv.Itoa(port)
}

func secretPathAllowed(reqPath, prefix string) bool {
	if prefix == "" {
		return true
	}
	if !strings.HasPrefix(reqPath, prefix) {
		return false
	}
	for seg := range strings.SplitSeq(reqPath, "/") {
		if seg == ".." {
			return false
		}
	}
	cleaned := path.Clean(reqPath)
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(cleaned, prefix) || (cleaned == strings.TrimSuffix(prefix, "/") && reqPath == prefix)
	}
	return strings.HasPrefix(cleaned, prefix)
}

func secretHash(s model.Secret) [32]byte {
	return sha256.Sum256([]byte(s.Host + "\x00" + s.Header + "\x00" + s.Value + "\x00" + strings.Join(s.Methods, ",") + "\x00" + s.PathPrefix))
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// activityReader calls onData whenever data arrives.
type activityReader struct {
	r      io.Reader
	onData func()
}

func (a *activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.onData()
	}
	return n, err
}

// headerLimitReader fails reads past the limit between start and stop, because
// http.ReadRequest itself accepts headers of any size.
type headerLimitReader struct {
	r         io.Reader
	limiting  bool
	remaining int
	exceeded  bool
}

func (l *headerLimitReader) start(limit int) { l.limiting, l.remaining = true, limit }
func (l *headerLimitReader) stop()           { l.limiting = false }

func (l *headerLimitReader) Read(p []byte) (int, error) {
	if !l.limiting {
		return l.r.Read(p)
	}
	if l.remaining <= 0 {
		l.exceeded = true
		return 0, errors.New("request header too large")
	}
	n, err := l.r.Read(p[:min(len(p), l.remaining)])
	l.remaining -= n
	return n, err
}

// eofTracker records that a request body was read to its end and then calls onEOF once.
type eofTracker struct {
	io.ReadCloser
	eof   atomic.Bool
	onEOF func()
}

func (t *eofTracker) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) && t.eof.CompareAndSwap(false, true) {
		t.onEOF()
	}
	return n, err
}

type trackedUpstream struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (t *trackedUpstream) Close() error {
	t.once.Do(t.onClose)
	return t.Conn.Close()
}
