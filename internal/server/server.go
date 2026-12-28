package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
	"github.com/gscode1/cela2/internal/proxy"
	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/sandboxd"
	"github.com/gscode1/cela2/internal/state"
	"github.com/gscode1/cela2/internal/store"
)

type Config struct {
	Name             string
	ListenAddr       string // e.g. 0.0.0.0:8443
	AdvertiseURL     string // e.g. https://192.168.7.69:8443
	PeerURL          string // e.g. https://192.168.7.69:2380
	InitialCluster   string // e.g. cela-1=https://...,cela-2=https://...,cela-3=https://...
	PeerTLS          bool
	EtcdClientURL    string   // also serve etcd to workers over mTLS, e.g. https://192.168.7.69:2379
	EtcdEndpoints    []string // worker mode: use the etcd of these control nodes instead of running one
	ControlOnly      bool     // run etcd and the API, but no sandboxes
	MemoryBudgetMiB  int      // RAM all sandboxes may use together; 0 derives it from the host
	SecretsKeyFile   string
	AllowLocalState  bool
	DataDir          string // e.g. /var/lib/cela
	RunDir           string // e.g. /run/cela
	ProxyBridgePort  int    // e.g. 3128
	RenewInterval    time.Duration
	SelfFenceTimeout time.Duration
	ClaimTTLSeconds  int64
	HostSANs         []string
	TestUpstreams    map[string]string
	TestUpstreamCA   string
}

const (
	maxAggBuckets       = 256
	maxEventHostBytes   = 253
	maxEventDetailBytes = 512

	policyResyncInterval = 30 * time.Second
	minWatchBackoff      = 500 * time.Millisecond
	maxWatchBackoff      = 5 * time.Second
)

// nodeStaleTimeout is three missed heartbeats.
const nodeStaleTimeout = 30 * time.Second

const inboundTokenPrefix = "cela_sb_"

// inboundTokenEntry is one sandbox's scoped token. ctx is canceled when the token
// is rotated or revoked, which cuts every stream opened with it.
type inboundTokenEntry struct {
	hash   [32]byte
	ctx    context.Context
	cancel context.CancelFunc
}

type aggKey struct {
	typ     string
	sandbox string
	host    string
	port    int
	detail  string
}

// validate reports invalid or contradicting options by their flag names.
func (c Config) validate() error {
	if c.MemoryBudgetMiB < 0 {
		return errors.New("--memory-budget-mib must be non-negative")
	}
	if c.ControlOnly && c.MemoryBudgetMiB > 0 {
		return errors.New("--control-only cannot be combined with --memory-budget-mib")
	}
	if len(c.EtcdEndpoints) == 0 {
		return nil
	}
	for _, o := range []struct {
		flag string
		set  bool
	}{
		{"--peer-url", c.PeerURL != ""},
		{"--initial-cluster", c.InitialCluster != ""},
		{"--etcd-client-url", c.EtcdClientURL != ""},
		{"--control-only", c.ControlOnly},
		{"--allow-local-state", c.AllowLocalState},
	} {
		if o.set {
			return fmt.Errorf("--etcd-endpoints cannot be combined with %s", o.flag)
		}
	}
	return nil
}

// role is the value published in model.NodeRecord.Role.
func (c Config) role() string {
	switch {
	case len(c.EtcdEndpoints) > 0:
		return "worker"
	case c.ControlOnly:
		return "control-only"
	default:
		return "control"
	}
}

type Server struct {
	cfg            Config
	pki            *pki.Bundle
	store          *store.Store
	proxy          *proxy.Proxy     // nil on control-only nodes
	sandboxd       *sandboxd.Client // nil on control-only nodes
	nodeHTTPClient *http.Client
	certDir        string
	memBudgetMiB   int           // 0 on control-only nodes
	applyWait      time.Duration // how long an apply waits for the sandbox to start

	transportOnce      sync.Once
	nodeProxyTransport *http.Transport
	guestTransport     *http.Transport

	eventCh     chan model.Event
	reconcileCh chan struct{}

	aggMu     sync.Mutex
	aggSeen   map[aggKey]struct{}
	aggCounts map[aggKey]int

	policyMu         sync.Mutex
	policyReloadSeq  uint64 // last reload started
	policyAppliedSeq uint64 // newest reload applied

	tokenMu         sync.Mutex
	inboundTokens   map[string]*inboundTokenEntry // by sandbox name
	tokenReloadSeq  uint64                        // last reload started
	tokenAppliedSeq uint64                        // newest reload applied
	tokenMissMu     sync.Mutex                    // serializes miss reloads; acquired outside tokenMu
	tokenMissReload time.Time                     // last reload caused by an unknown token

	purged bool // no orphan purge is due; used only by the reconcile goroutine

	mu           sync.Mutex
	owned        map[string]*ownedSandbox
	pendingStop  map[string]int  // boxes whose stop must be retried -> RAM charge in MiB
	claiming     map[string]int  // claims in progress -> RAM charge in MiB
	logBoxes     map[string]bool // exited boxes kept for `cela logs`
	backoffUntil map[string]time.Time
	imageState   map[string]string // image -> "" | "pulling" | "ready"
	imageRetry   map[string]time.Time
}

func Run(ctx context.Context, cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.Name == "" {
		h, _ := os.Hostname()
		if h == "" {
			h = "cela-1"
		}
		cfg.Name = h
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:8443"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "/var/lib/cela"
	}
	if cfg.RunDir == "" {
		cfg.RunDir = "/run/cela"
	}
	if cfg.ProxyBridgePort == 0 {
		cfg.ProxyBridgePort = 3128
	}
	if cfg.RenewInterval == 0 {
		cfg.RenewInterval = 3 * time.Second
	}
	if cfg.SelfFenceTimeout == 0 {
		cfg.SelfFenceTimeout = 15 * time.Second
	}
	if cfg.ClaimTTLSeconds == 0 {
		cfg.ClaimTTLSeconds = 25
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.RunDir, 0o755); err != nil {
		return err
	}

	var sbClient *sandboxd.Client
	var memBudgetMiB int
	if !cfg.ControlOnly {
		sbClient = sandboxd.NewClient(filepath.Join(cfg.RunDir, "sandboxd.sock"))
		// Nothing fences boxes left from before a restart, and while etcd is unreachable
		// store.Open keeps failing. Best effort: sandboxd may not be up yet, and
		// runReconcile purges again.
		purgeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = sbClient.Purge(purgeCtx, nil)
		cancel()

		memBudgetMiB = cfg.MemoryBudgetMiB
		if memBudgetMiB == 0 {
			var err error
			if memBudgetMiB, err = runtime.ReadHostMemoryBudgetMiB(); err != nil {
				return fmt.Errorf("read host memory budget: %w", err)
			}
		}
	}

	sans := append([]string(nil), cfg.HostSANs...)
	if ip, err := detectLANIP(); err == nil {
		sans = append(sans, ip)
		if cfg.AdvertiseURL == "" {
			_, port, perr := net.SplitHostPort(cfg.ListenAddr)
			if perr == nil {
				cfg.AdvertiseURL = fmt.Sprintf("https://%s:%s", ip, port)
			}
		}
	}
	pkiDir := filepath.Join(cfg.DataDir, "pki")
	bundle, err := pki.EnsurePKI(pkiDir, sans)
	if err != nil {
		return err
	}

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(bundle.CACertPEM)

	var extraCAPEM []byte
	var testUpstreamPool *x509.CertPool
	if cfg.TestUpstreamCA != "" {
		extraCAPEM, err = os.ReadFile(cfg.TestUpstreamCA)
		if err != nil {
			return fmt.Errorf("read test-upstream-ca: %w", err)
		}
		testUpstreamPool = x509.NewCertPool()
		if !testUpstreamPool.AppendCertsFromPEM(extraCAPEM) {
			return fmt.Errorf("invalid PEM in test-upstream-ca %s", cfg.TestUpstreamCA)
		}
	}

	certDir := filepath.Join(cfg.DataDir, "certs")
	if _, _, err := pki.BuildSandboxCertDir(bundle.CACertPEM, extraCAPEM, certDir); err != nil {
		return fmt.Errorf("build sandbox cert dir: %w", err)
	}

	if !cfg.ControlOnly {
		kernelPath := filepath.Join(cfg.DataDir, "krunfw-Image-arm64")
		if err := runtime.EnsureKernelImage(ctx, kernelPath); err != nil {
			return fmt.Errorf("ensure kernel image: %w", err)
		}
	}

	stCfg := store.Config{
		Name:              cfg.Name,
		DataDir:           cfg.DataDir,
		ClientSocketPath:  filepath.Join(cfg.RunDir, "etcd.sock"),
		InitialCluster:    cfg.InitialCluster,
		SecretsKeyFile:    cfg.SecretsKeyFile,
		ClientURL:         cfg.EtcdClientURL,
		Endpoints:         cfg.EtcdEndpoints,
		RequireSecretsKey: len(cfg.EtcdEndpoints) > 0,
	}
	if cfg.PeerURL != "" {
		stCfg.PeerURLs = []string{cfg.PeerURL}
	}
	if cfg.PeerTLS {
		stCfg.PeerCAFile = filepath.Join(pkiDir, "ca.crt")
		stCfg.PeerCertFile = filepath.Join(pkiDir, "server.crt")
		stCfg.PeerKeyFile = filepath.Join(pkiDir, "server.key")
	}
	// Independent of PeerTLS: a single control node has no peers but may have workers.
	if cfg.EtcdClientURL != "" || len(cfg.EtcdEndpoints) > 0 {
		stCfg.ClientCAFile = filepath.Join(pkiDir, "ca.crt")
		stCfg.ClientCertFile = filepath.Join(pkiDir, "server.crt")
		stCfg.ClientKeyFile = filepath.Join(pkiDir, "server.key")
	}
	st, err := store.Open(stCfg)
	if err != nil {
		return err
	}
	defer st.Close()

	s := &Server{
		cfg:            cfg,
		pki:            bundle,
		store:          st,
		sandboxd:       sbClient,
		nodeHTTPClient: &http.Client{Transport: newNodeTransport(caPool, bundle.ServerCert)},
		certDir:        certDir,
		memBudgetMiB:   memBudgetMiB,
		applyWait:      15 * time.Second,
		eventCh:        make(chan model.Event, 512),
		reconcileCh:    make(chan struct{}, 1),
		aggSeen:        make(map[aggKey]struct{}),
		aggCounts:      make(map[aggKey]int),
		inboundTokens:  make(map[string]*inboundTokenEntry),
		owned:          make(map[string]*ownedSandbox),
		pendingStop:    make(map[string]int),
		claiming:       make(map[string]int),
		logBoxes:       make(map[string]bool),
		backoffUntil:   make(map[string]time.Time),
		imageState:     make(map[string]string),
		imageRetry:     make(map[string]time.Time),
	}

	if !cfg.ControlOnly {
		s.proxy, err = proxy.New(proxy.Options{
			Minter:          pki.NewCertMinter(bundle.CACert, bundle.CAKey),
			OnEvent:         s.enqueueEvent,
			OwnerCheck:      s.isOwnedValid,
			TestUpstreams:   cfg.TestUpstreams,
			TestUpstreamCAs: testUpstreamPool,
		})
		if err != nil {
			return err
		}
	}

	if err := s.reloadPolicy(ctx); err != nil {
		return err
	}
	if err := s.reloadInboundTokens(ctx); err != nil {
		return err
	}

	go s.runEventWriter(ctx)
	go s.runEventAggregator(ctx)
	go s.watchPolicy(ctx)
	go s.runNodeHeartbeat(ctx)

	errCh := make(chan error, 2)
	proxySock := filepath.Join(cfg.RunDir, "proxy.sock")
	proxySrv := &http.Server{Handler: s.proxy, ReadHeaderTimeout: 15 * time.Second}
	if !cfg.ControlOnly {
		state.CleanUnpackTempDirs(filepath.Join(cfg.DataDir, "state"))

		go s.runRenewalLoop(ctx)
		go s.runWatchdog(ctx)
		go s.watchCluster(ctx)
		go s.runReconcile(ctx)

		_ = os.Remove(proxySock)
		proxyLn, err := net.Listen("unix", proxySock)
		if err != nil {
			return fmt.Errorf("listen proxy socket: %w", err)
		}
		if err := os.Chmod(proxySock, 0o600); err != nil {
			proxyLn.Close()
			return err
		}
		go func() {
			if err := proxySrv.Serve(proxyLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("proxy server: %w", err)
			}
		}()
	}

	apiLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen API %s: %w", cfg.ListenAddr, err)
	}
	tlsLn := tls.NewListener(apiLn, &tls.Config{
		Certificates: []tls.Certificate{bundle.ServerCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	})
	apiSrv := &http.Server{Handler: s.routes(), ReadHeaderTimeout: 15 * time.Second}
	go func() {
		if err := apiSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("api server: %w", err)
		}
	}()

	etcdDesc := "unix://" + stCfg.ClientSocketPath
	if len(cfg.EtcdEndpoints) > 0 {
		etcdDesc = fmt.Sprintf("remote(%s)", strings.Join(cfg.EtcdEndpoints, ","))
	}
	if cfg.EtcdClientURL != "" {
		etcdDesc += ", client=" + cfg.EtcdClientURL
	}
	if !cfg.ControlOnly {
		etcdDesc += ", proxy=" + proxySock
	}
	fmt.Fprintf(os.Stderr, "cela server %q listening on https://%s (role=%s, etcd=%s)\n",
		cfg.Name, cfg.ListenAddr, cfg.role(), etcdDesc)

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = apiSrv.Shutdown(sctx)
	_ = proxySrv.Shutdown(sctx)
	return nil
}

// newNodeTransport builds the mTLS transport for inter-node calls. It stays on
// HTTP/1.1 because WebSocket upgrades do not work over HTTP/2.
func newNodeTransport(caPool *x509.CertPool, cert tls.Certificate) *http.Transport {
	return &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 3 * time.Second,
			// Long-lived streams send nothing when a peer node dies, so probe for it.
			KeepAliveConfig: net.KeepAliveConfig{
				Enable:   true,
				Idle:     5 * time.Second,
				Interval: 5 * time.Second,
				Count:    3,
			},
		}).DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
		ForceAttemptHTTP2: false,
	}
}

func (s *Server) enqueueEvent(ev model.Event) {
	ev.Node = s.cfg.Name
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	ev.Host = clampString(ev.Host, maxEventHostBytes)
	ev.Detail = clampString(ev.Detail, maxEventDetailBytes)
	if ev.Type == model.EventEgressBlocked || ev.Type == model.EventEgressAllowed {
		key := aggKey{typ: ev.Type, sandbox: ev.Sandbox, host: ev.Host, port: ev.Port, detail: ev.Detail}
		s.aggMu.Lock()
		if _, seen := s.aggSeen[key]; !seen {
			if len(s.aggSeen) >= maxAggBuckets {
				key = aggKey{typ: ev.Type, sandbox: ev.Sandbox, detail: "<rate-limited>"}
				ev.Host = ""
				ev.Port = 0
				ev.Detail = "<rate-limited>"
			}
		}
		if _, seen := s.aggSeen[key]; !seen {
			s.aggSeen[key] = struct{}{}
			s.aggMu.Unlock()
			s.pushEvent(ev)
			return
		}
		s.aggCounts[key]++
		s.aggMu.Unlock()
		return
	}
	s.pushEvent(ev)
}

// clampString copies what it keeps, so a queued event does not pin a huge guest-supplied string.
func clampString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return strings.Clone(s[:maxBytes])
}

func (s *Server) pushEvent(ev model.Event) {
	select {
	case s.eventCh <- ev:
	default:
	}
}

func (s *Server) flushAggregatedEvents() {
	s.aggMu.Lock()
	if len(s.aggCounts) == 0 {
		if len(s.aggSeen) > 0 {
			clear(s.aggSeen)
		}
		s.aggMu.Unlock()
		return
	}
	counts := s.aggCounts
	s.aggCounts = make(map[aggKey]int)
	clear(s.aggSeen)
	s.aggMu.Unlock()

	now := time.Now().UTC()
	for k, n := range counts {
		detail := fmt.Sprintf("(x%d)", n)
		if k.detail != "" {
			detail = fmt.Sprintf("%s (x%d)", k.detail, n)
		}
		s.pushEvent(model.Event{
			Time:    now,
			Node:    s.cfg.Name,
			Type:    k.typ,
			Sandbox: k.sandbox,
			Host:    k.host,
			Port:    k.port,
			Detail:  detail,
		})
	}
}

func (s *Server) runEventAggregator(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.flushAggregatedEvents()
		}
	}
}

func (s *Server) runEventWriter(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.eventCh:
			wctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = s.store.AppendEvent(wctx, ev)
			cancel()
		}
	}
}

func (s *Server) reloadPolicy(ctx context.Context) (err error) {
	if s.proxy == nil {
		return nil
	}
	// Most callers can only wait for the next resync, so report the failure here.
	defer func() {
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s policy reload failed: %v\n", time.Now().UTC().Format(time.RFC3339Nano), err)
		}
	}()
	s.policyMu.Lock()
	s.policyReloadSeq++
	seq := s.policyReloadSeq
	s.policyMu.Unlock()

	grants, err := s.store.ListGrants(ctx)
	if err != nil {
		return err
	}
	// The proxy refuses grants whose secret is missing, so an unreadable secret
	// blocks only its own grants and not the revocation of others.
	secrets, badKeys, err := s.store.ListSecretsBestEffort(ctx)
	if err != nil {
		return err
	}
	if len(badKeys) > 0 {
		fmt.Fprintf(os.Stderr, "%s unreadable secrets skipped: %s\n",
			time.Now().UTC().Format(time.RFC3339Nano), strings.Join(badKeys, ", "))
	}

	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	// A slow reload must not bring back a grant or secret that a later one already dropped.
	if seq < s.policyAppliedSeq {
		return nil
	}
	s.policyAppliedSeq = seq
	s.proxy.UpdatePolicy(grants, secrets)
	return nil
}

func (s *Server) reloadInboundTokens(ctx context.Context) error {
	s.tokenMu.Lock()
	s.tokenReloadSeq++
	seq := s.tokenReloadSeq
	s.tokenMu.Unlock()

	hashes, err := s.store.ListInboundTokenHashes(ctx)
	if err != nil {
		return err
	}

	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	// A slow reload must not bring back a token that a later one already dropped.
	if seq < s.tokenAppliedSeq {
		return nil
	}
	s.tokenAppliedSeq = seq
	if s.inboundTokens == nil {
		s.inboundTokens = make(map[string]*inboundTokenEntry)
	}
	for name, entry := range s.inboundTokens {
		if h, ok := hashes[name]; !ok || h != entry.hash {
			entry.cancel()
			delete(s.inboundTokens, name)
		}
	}
	for name, h := range hashes {
		if _, ok := s.inboundTokens[name]; !ok {
			tokenCtx, cancel := context.WithCancel(context.Background())
			s.inboundTokens[name] = &inboundTokenEntry{hash: h, ctx: tokenCtx, cancel: cancel}
		}
	}
	return nil
}

func (s *Server) watchPolicy(ctx context.Context) {
	keepWatching(ctx, func(ctx context.Context) {
		gch := s.store.WatchPrefix(ctx, "/grants/")
		sch := s.store.WatchPrefix(ctx, "/secrets/")
		tch := s.store.WatchPrefix(ctx, "/inbound-tokens/")
		// Catch changes that landed before the watch started.
		s.resyncPolicy(ctx)
		// A failed reload would otherwise leave revoked access in place until the next change.
		t := time.NewTicker(policyResyncInterval)
		defer t.Stop()
		for {
			var ok bool
			select {
			case <-t.C:
				s.resyncPolicy(ctx)
				continue
			case _, ok = <-gch:
			case _, ok = <-sch:
			case _, ok = <-tch:
				if ok {
					_ = s.reloadInboundTokens(ctx)
					continue
				}
			}
			if !ok {
				return
			}
			_ = s.reloadPolicy(ctx)
		}
	})
}

func (s *Server) resyncPolicy(ctx context.Context) {
	_ = s.reloadPolicy(ctx)
	_ = s.reloadInboundTokens(ctx)
}

// keepWatching runs watch again, with backoff, each time it returns before ctx ends.
// etcd closes a watch channel for good on errors such as ErrCompacted.
func keepWatching(ctx context.Context, watch func(context.Context)) {
	backoff := minWatchBackoff
	for {
		started := time.Now()
		// Canceling ends the sibling watches of the one that closed.
		wctx, cancel := context.WithCancel(ctx)
		watch(wctx)
		cancel()
		if time.Since(started) > maxWatchBackoff {
			backoff = minWatchBackoff
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, maxWatchBackoff)
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /v1/sandboxes", s.auth(s.handleApplySandbox))
	mux.HandleFunc("GET /v1/sandboxes", s.auth(s.handleListSandboxes))
	mux.HandleFunc("DELETE /v1/sandboxes/{name}", s.auth(s.handleDeleteSandbox))
	mux.HandleFunc("GET /v1/sandboxes/{name}/logs", s.auth(s.handleLogs))
	mux.HandleFunc("POST /v1/sandboxes/{name}/exec", s.auth(s.handleExec))
	mux.HandleFunc("/v1/sandboxes/{name}/http", s.authInbound(s.handleHTTPRootRedirect))
	mux.HandleFunc("/v1/sandboxes/{name}/http/{path...}", s.authInbound(s.handleHTTP))
	mux.HandleFunc("POST /v1/sandboxes/{name}/token", s.auth(s.handleCreateInboundToken))
	mux.HandleFunc("DELETE /v1/sandboxes/{name}/token", s.auth(s.handleRevokeInboundToken))
	mux.HandleFunc("POST /v1/sandboxes/{name}/grants", s.auth(s.handleAddGrant))
	mux.HandleFunc("DELETE /v1/sandboxes/{name}/grants/{host}", s.auth(s.handleRemoveGrant))
	mux.HandleFunc("POST /v1/secrets", s.auth(s.handleSetSecret))
	mux.HandleFunc("GET /v1/secrets", s.auth(s.handleListSecrets))
	mux.HandleFunc("DELETE /v1/secrets/{name}", s.auth(s.handleDeleteSecret))
	mux.HandleFunc("POST /v1/s3", s.auth(s.handleSetS3))
	mux.HandleFunc("GET /v1/s3", s.auth(s.handleGetS3))
	mux.HandleFunc("GET /v1/events", s.auth(s.handleEvents))
	mux.HandleFunc("GET /v1/nodes", s.auth(s.handleListNodes))
	return mux
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.pki.AdminKey)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleApplySandbox(w http.ResponseWriter, r *http.Request) {
	var m model.SandboxManifest
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sb, yamlGrants, err := model.ManifestToModel(m, time.Now().UTC())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	prev, prevErr := s.store.GetSandbox(r.Context(), sb.Name)
	sb, err = s.store.ApplySandbox(r.Context(), sb, yamlGrants)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// Push policy synchronously so grants exist before the microVM boots.
	_ = s.reloadPolicy(r.Context())
	s.wakeReconcile()

	// Grant-only updates on an already running sandbox return immediately without restarting.
	specChanged := prevErr == nil && prev.Generation != sb.Generation
	if !specChanged && sb.Status == model.StatusRunning && sb.BoxID != "" {
		// A claim by another node means that sb still describes the previous box.
		if c, err := s.store.GetClaim(r.Context(), sb.Name); err == nil && c.Node == sb.Node {
			writeJSON(w, http.StatusOK, sb)
			return
		}
	}
	// Even an unchanged spec needs a new box here: it finished before, or nobody runs it.
	oldBoxID := ""
	if prevErr == nil {
		oldBoxID = prev.BoxID
	}

	deadline := time.Now().Add(s.applyWait)
	for time.Now().Before(deadline) {
		cur, err := s.store.GetSandbox(r.Context(), sb.Name)
		if err == nil {
			ready := cur.Status == model.StatusRunning && cur.BoxID != "" && cur.BoxID != oldBoxID
			if ready || cur.DesiredState == model.DesiredFinished {
				writeJSON(w, http.StatusOK, cur)
				return
			}
		}
		select {
		case <-r.Context().Done():
			writeJSON(w, http.StatusOK, sb)
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	cur, err := s.store.GetSandbox(r.Context(), sb.Name)
	if err == nil {
		sb = cur
	}
	if sb.DesiredState == model.DesiredRunning {
		c, err := s.store.GetClaim(r.Context(), sb.Name)
		switch {
		case errors.Is(err, model.ErrNotFound):
			// The record may still describe a box that is gone.
			sb.Status = model.StatusPending
			sb.Node = ""
			sb.BoxID = ""
			if sb.Error == "" {
				sb.Error = s.lookupPendingReason(r.Context(), sb)
			}
		case err == nil && sb.Status == model.StatusRunning && sb.BoxID == oldBoxID:
			// Claimed by a node that has not started the replacement box yet.
			sb.Status = model.StatusPending
			sb.Node = c.Node
			sb.BoxID = ""
		case err == nil && sb.Status != model.StatusRunning:
			sb.Node = c.Node
			sb.BoxID = ""
		}
	}
	writeJSON(w, http.StatusOK, sb)
}

// lookupPendingReason is best effort: without the cluster state there is no reason to give.
func (s *Server) lookupPendingReason(ctx context.Context, sb model.Sandbox) string {
	nodes, nodesErr := s.store.ListNodes(ctx)
	claims, claimsErr := s.store.ListClaims(ctx)
	sandboxes, sandboxesErr := s.store.ListSandboxes(ctx)
	if nodesErr != nil || claimsErr != nil || sandboxesErr != nil {
		return ""
	}
	return pendingMemoryReason(sb, nodes, claims, sandboxes, time.Now())
}

// overlayNodeUsage fills in what the claimed sandboxes of each node reserve.
func overlayNodeUsage(nodes []model.NodeRecord, claims []model.Claim, sandboxes []model.Sandbox) []model.NodeRecord {
	charges := make(map[string]int, len(sandboxes))
	for _, sb := range sandboxes {
		charges[sb.Name] = runtime.SandboxMemoryChargeMiB(sb.MemoryMiB)
	}
	count := make(map[string]int, len(nodes))
	reserved := make(map[string]int, len(nodes))
	for _, c := range claims {
		if charge, ok := charges[c.Sandbox]; ok {
			count[c.Node]++
			reserved[c.Node] += charge
		}
	}
	out := slices.Clone(nodes)
	for i := range out {
		out[i].Sandboxes = count[out[i].Name]
		out[i].MemReservedMiB = reserved[out[i].Name]
	}
	return out
}

// pendingMemoryReason explains why no node has room for sb. It returns "" when memory is
// not the reason, or when it cannot tell: an older node does not publish its budget, or no
// node has a recent heartbeat (a node without an advertise URL never registers).
func pendingMemoryReason(sb model.Sandbox, nodes []model.NodeRecord, claims []model.Claim, sandboxes []model.Sandbox, now time.Time) string {
	need := runtime.SandboxMemoryChargeMiB(sb.MemoryMiB)
	liveNodes, maxBudget, bestFree, bestNode := 0, 0, 0, ""
	for _, n := range overlayNodeUsage(nodes, claims, sandboxes) {
		if !n.UpdatedAt.IsZero() && now.Sub(n.UpdatedAt) > nodeStaleTimeout {
			continue
		}
		liveNodes++
		if n.Role == "control-only" {
			continue
		}
		if n.MemBudgetMiB <= 0 {
			return ""
		}
		maxBudget = max(maxBudget, n.MemBudgetMiB)
		free := max(n.MemBudgetMiB-n.MemReservedMiB, 0)
		if bestNode == "" || free > bestFree || free == bestFree && n.Name < bestNode {
			bestFree, bestNode = free, n.Name
		}
	}
	switch {
	case liveNodes == 0:
		return ""
	case bestNode == "":
		return "waiting for a worker node"
	case need > maxBudget:
		return fmt.Sprintf("needs %d MiB of memory; the largest node offers %d MiB", need, maxBudget)
	case need > bestFree:
		return fmt.Sprintf("waiting for memory: needs %d MiB; the most free is %d MiB on %s", need, bestFree, bestNode)
	}
	return ""
}

func (s *Server) handleListSandboxes(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSandboxes(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	claims, claimsErr := s.store.ListClaims(r.Context())
	claimByName := make(map[string]model.Claim, len(claims))
	for _, c := range claims {
		claimByName[c.Sandbox] = c
	}
	var statuses []runtime.BoxStatus
	if s.sandboxd != nil {
		statuses, _ = s.sandboxd.Status(r.Context())
	}
	byName := make(map[string]runtime.BoxStatus, len(statuses))
	for _, st := range statuses {
		byName[st.Name] = st
	}
	listNodes := sync.OnceValues(func() ([]model.NodeRecord, error) { return s.store.ListNodes(r.Context()) })
	for i := range list {
		sb := &list[i]
		if c, ok := claimByName[sb.Name]; ok {
			if sb.Node != c.Node {
				// Claimed by a node that has not started its box yet.
				sb.Status = model.StatusPending
				sb.BoxID = ""
			}
			sb.Node = c.Node
		} else if claimsErr == nil && sb.DesiredState == model.DesiredRunning {
			sb.Status = model.StatusPending
			sb.Node = ""
			sb.BoxID = ""
			if sb.Error == "" {
				if nodes, err := listNodes(); err == nil {
					sb.Error = pendingMemoryReason(*sb, nodes, claims, list, time.Now())
				}
			}
		}
		if s.isLocallyOwned(sb.Name) {
			if st, ok := byName[sb.Name]; ok {
				sb.BoxID = st.BoxID
				sb.ExitCode = st.ExitCode
				if st.Running {
					sb.Status = model.StatusRunning
				} else if st.Exited {
					sb.Status = model.StatusFinished
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleDeleteSandbox(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	// The name ends up in RemoveAll paths and an S3 prefix below.
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.DeleteSandbox(r.Context(), name); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.reloadInboundTokens(r.Context())
	if s.proxy != nil {
		s.proxy.UnregisterSandbox(name)
	}
	s.mu.Lock()
	o, wasOwned := s.owned[name]
	if wasOwned {
		if o.stateStop != nil && !o.stopClosed {
			close(o.stateStop)
			o.stopClosed = true
		}
		if o.runCancel != nil {
			o.runCancel()
		}
		delete(s.owned, name)
		if s.sandboxd != nil {
			// Under the same lock, so the RAM stays reserved until the box is gone.
			s.pendingStop[name] = o.memMiB
		}
	}
	delete(s.logBoxes, name)
	s.mu.Unlock()
	if s.sandboxd != nil {
		// A client that disconnects must not abort the stop.
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stopErr := s.sandboxd.Stop(stopCtx, name)
		cancel()
		// After a failure reconcileOnce retries.
		if stopErr == nil && wasOwned {
			s.clearPendingStop(name)
		}
	}
	_ = os.RemoveAll(s.stateDir(name))
	s.deleteSandboxStateArchives(name)
	s.wakeReconcile()
	s.enqueueEvent(model.Event{Type: model.EventSandboxDeleted, Sandbox: name})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	forwarded := r.Header.Get("X-Cela-Forwarded") != ""
	if !forwarded {
		// This node may still hold an exited box from before the current owner took over.
		// Without etcd, local logs must stay readable, hence the short timeout.
		cctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		c, err := s.store.GetClaim(cctx, name)
		cancel()
		if err == nil && c.Node != "" && c.Node != s.cfg.Name {
			s.forwardToNode(w, r, c.Node)
			return
		}
	}
	var logs io.ReadCloser
	err := runtime.ErrBoxNotFound
	if s.sandboxd != nil {
		logs, err = s.sandboxd.OpenLogs(r.Context(), name, r.URL.Query().Get("follow") == "1")
	}
	// The last node to run the sandbox may still have its logs, also when sandboxd is down here.
	if err != nil && !forwarded {
		if target := s.resolveOwnerNode(r.Context(), name); target != "" && target != s.cfg.Name {
			s.forwardToNode(w, r, target)
			return
		}
	}
	if errors.Is(err, runtime.ErrBoxNotFound) {
		http.Error(w, fmt.Sprintf("sandbox %q not found on this node", name), http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer logs.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fw := &flushWriter{w: w}
	if err := copyFlush(fw, logs); err != nil {
		fmt.Fprintf(fw, "[cela] logs error: %v\n", err)
	}
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !s.isOwnedValid(name) {
		if r.Header.Get("X-Cela-Forwarded") == "" {
			if target := s.resolveOwnerNode(r.Context(), name); target != "" && target != s.cfg.Name {
				s.forwardToNode(w, r, target)
				return
			}
		}
		http.Error(w, fmt.Sprintf("sandbox %q not owned by this node", name), http.StatusNotFound)
		return
	}
	var req sandboxd.ExecRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	res, err := s.sandboxd.Exec(r.Context(), name, req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) resolveOwnerNode(ctx context.Context, name string) string {
	// A worker cut off from etcd would otherwise wait until the client gives up.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if c, err := s.store.GetClaim(ctx, name); err == nil && c.Node != "" {
		return c.Node
	}
	if sb, err := s.store.GetSandbox(ctx, name); err == nil && sb.Node != "" {
		return sb.Node
	}
	return ""
}

func (s *Server) forwardToNode(w http.ResponseWriter, r *http.Request, targetName string) {
	nodeRec, err := s.store.GetNode(r.Context(), targetName)
	if err != nil || nodeRec.APIURL == "" {
		http.Error(w, fmt.Sprintf("owner node %q unreachable", targetName), http.StatusBadGateway)
		return
	}
	targetURL := strings.TrimRight(nodeRec.APIURL, "/") + r.URL.RequestURI()
	req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.pki.AdminKey)
	req.Header.Set("X-Cela-Forwarded", "1")
	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := s.nodeHTTPClient.Do(req)
	if err != nil {
		http.Error(w, fmt.Sprintf("forward to %s failed: %v", targetName, err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_ = copyFlush(&flushWriter{w: w}, resp.Body)
}

// copyFlush streams r to fw, flushing each chunk so followers see it at once.
func copyFlush(fw *flushWriter, r io.Reader) error {
	buf := make([]byte, 4096)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if _, werr := fw.Write(buf[:n]); werr != nil {
				return werr
			}
			fw.Flush()
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

func (s *Server) handleAddGrant(w http.ResponseWriter, r *http.Request) {
	sandbox := r.PathValue("name")
	if _, err := s.store.GetSandbox(r.Context(), sandbox); err != nil {
		writeStoreError(w, err)
		return
	}
	var spec model.GrantSpec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if spec.Port == 0 {
		spec.Port = 443
	}
	g := model.Grant{
		Sandbox:      sandbox,
		Host:         model.NormalizeHost(spec.Host),
		Port:         spec.Port,
		Secret:       strings.TrimSpace(spec.Secret),
		AllowPrivate: spec.AllowPrivate,
		CreatedAt:    time.Now().UTC(),
	}
	g.ID = model.GrantID(g.Host, g.Port)
	if err := s.store.PutGrant(r.Context(), g); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.reloadPolicy(r.Context())
	s.enqueueEvent(model.Event{Type: model.EventGrantAdded, Sandbox: sandbox, Host: g.Host, Port: g.Port, Detail: secretDetail(g.Secret)})
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleRemoveGrant(w http.ResponseWriter, r *http.Request) {
	sandbox := r.PathValue("name")
	host := model.NormalizeHost(r.PathValue("host"))
	port := 443
	if q := r.URL.Query(); q.Has("port") {
		var err error
		port, err = strconv.Atoi(q.Get("port"))
		if err != nil || port < 1 || port > 65535 {
			http.Error(w, fmt.Sprintf("invalid port %q", q.Get("port")), http.StatusBadRequest)
			return
		}
	}
	deleted, err := s.store.DeleteGrant(r.Context(), sandbox, host, port)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.reloadPolicy(r.Context())
	if !deleted {
		http.Error(w, "grant not found", http.StatusNotFound)
		return
	}
	s.enqueueEvent(model.Event{Type: model.EventGrantRemoved, Sandbox: sandbox, Host: host, Port: port})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetSecret(w http.ResponseWriter, r *http.Request) {
	var sec model.Secret
	if err := json.NewDecoder(r.Body).Decode(&sec); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.PutSecret(r.Context(), sec); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.reloadPolicy(r.Context())
	saved, err := s.store.GetSecret(r.Context(), sec.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, saved.Meta())
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	secs, err := s.store.ListSecrets(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]model.SecretMeta, 0, len(secs))
	for _, sec := range secs {
		out = append(out, sec.Meta())
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	deleted, err := s.store.DeleteSecret(r.Context(), name)
	switch {
	case errors.Is(err, model.ErrSecretInUse):
		http.Error(w, err.Error(), http.StatusConflict)
		return
	case err != nil:
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	case !deleted:
		http.Error(w, "secret not found", http.StatusNotFound)
		return
	}
	_ = s.reloadPolicy(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetS3(w http.ResponseWriter, r *http.Request) {
	var cfg model.S3Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(cfg.Region) == "" {
		cfg.Region = "us-east-1"
	}
	cli, err := state.NewS3Client(cfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	hctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	err = cli.HeadBucket(hctx)
	cancel()
	if err != nil {
		http.Error(w, fmt.Sprintf("S3 bucket check failed: %v", err), http.StatusBadGateway)
		return
	}
	if s.cfg.AllowLocalState {
		if err := s.migrateLocalStateToS3(r.Context(), cli); err != nil {
			http.Error(w, fmt.Sprintf("migrate local state to S3 failed: %v", err), http.StatusBadGateway)
			return
		}
	}
	if err := s.store.PutS3Config(r.Context(), cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, err := s.store.GetS3Config(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, saved.Meta())
}

func (s *Server) handleGetS3(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.store.GetS3Config(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg.Meta())
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if ls := r.URL.Query().Get("limit"); ls != "" {
		if n, err := strconv.Atoi(ls); err == nil && n > 0 {
			limit = n
		}
	}
	events, err := s.store.ListEvents(r.Context(), limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("follow") != "1" {
		writeJSON(w, http.StatusOK, events)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	fl, _ := w.(http.Flusher)
	for _, ev := range events {
		_ = enc.Encode(ev)
	}
	if fl != nil {
		fl.Flush()
	}
	wch := s.store.WatchPrefix(r.Context(), "/events/")
	for {
		select {
		case <-r.Context().Done():
			return
		case resp, ok := <-wch:
			if !ok {
				return
			}
			for _, e := range resp.Events {
				if len(e.Kv.Value) == 0 {
					continue
				}
				var ev model.Event
				if err := json.Unmarshal(e.Kv.Value, &ev); err == nil {
					_ = enc.Encode(ev)
				}
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	claims, err := s.store.ListClaims(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sandboxes, err := s.store.ListSandboxes(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, overlayNodeUsage(nodes, claims, sandboxes))
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, model.ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, model.ErrSecretNotFound), errors.Is(err, model.ErrSecretHostMismatch):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func secretDetail(name string) string {
	if name == "" {
		return ""
	}
	return "secret=" + name
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func detectLANIP() (string, error) {
	c, err := net.Dial("udp", "1.1.1.1:80")
	if err != nil {
		return "", err
	}
	defer c.Close()
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || a.IP == nil || a.IP.IsLoopback() {
		return "", errors.New("no LAN IP")
	}
	return a.IP.String(), nil
}

type flushWriter struct {
	w http.ResponseWriter
}

func (f *flushWriter) Write(p []byte) (int, error) { return f.w.Write(p) }
func (f *flushWriter) Flush() {
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
}
