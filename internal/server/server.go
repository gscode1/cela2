package server

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"sync/atomic"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
	"github.com/gscode1/cela2/internal/proxy"
	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/sandboxd"
	"github.com/gscode1/cela2/internal/state"
	"github.com/gscode1/cela2/internal/store"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Config struct {
	Name             string
	Version          string
	ListenAddr       string // e.g. 0.0.0.0:8443
	AdvertiseURL     string // e.g. https://192.168.7.69:8443
	PeerURL          string // e.g. https://192.168.7.69:2380
	InitialCluster   string // e.g. cela-1=https://...,cela-2=https://...,cela-3=https://...
	ClusterState     string // "new" (default) or "existing"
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
	DefaultGrace     time.Duration // SIGTERM wait before ForceRemove; default 10s
	ClaimTTLSeconds  int64
	HostSANs         []string
	TestUpstreams    map[string]string
	TestUpstreamCA   string
}

const (
	// Sandboxes can cause egress events at will, and each one is an etcd write.
	eventWindow              = 2 * time.Second
	maxAggBuckets            = 64
	maxAggBucketsPerSandbox  = 8
	maxEgressEventsPerWindow = 16 // per node; summaries and the first event of each sandbox come on top
	maxEventHostBytes        = 128
	maxEventDetailBytes      = 256

	// spaceRecoveryInterval limits how often a full etcd database is defragmented.
	spaceRecoveryInterval = 30 * time.Second

	storeTimeout  = 5 * time.Second
	healthTimeout = 2 * time.Second

	policyResyncInterval   = 30 * time.Second
	minWatchBackoff        = 500 * time.Millisecond
	maxWatchBackoff        = 5 * time.Second
	defaultMinFreeDisk     = uint64(1 << 30) // 1 GiB reserve for etcd and host OS
	imageGCInterval        = 10 * time.Minute
	imageUnusedTTL         = 24 * time.Hour
	watchdogNotifyInterval = 5 * time.Second
	diskCheckInterval      = 1 * time.Second
	crashResetUptime       = 5 * time.Minute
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

// rateLimitedDetail marks the bucket that collects what the limits above kept out.
const rateLimitedDetail = "<rate-limited>"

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
	clusterID      string        // keeps the state of clusters that share a bucket apart
	memBudgetMiB   int           // 0 on control-only nodes
	applyWait      time.Duration // how long an apply waits for the sandbox to start

	transportOnce      sync.Once
	nodeProxyTransport *http.Transport
	guestTransport     *http.Transport

	clusterCache *clusterCache

	s3Mu        sync.Mutex
	s3CachedKey string
	s3CachedCli *state.S3Client

	stateSemOnce sync.Once
	stateOpSem   chan struct{}

	eventCh     chan model.Event
	reconcileCh chan struct{}

	aggMu     sync.Mutex
	aggSeen   map[aggKey]struct{}
	aggCounts map[aggKey]int
	aggSent   int // egress events sent in this window, without summaries

	spaceMu           sync.Mutex
	lastSpaceRecovery time.Time

	policyMu         sync.Mutex
	policyReloadSeq  uint64 // last reload started
	policyAppliedSeq uint64 // newest reload applied

	tokenMu         sync.Mutex
	inboundTokens   map[string]*inboundTokenEntry // by sandbox name
	tokenReloadSeq  uint64                        // last reload started
	tokenAppliedSeq uint64                        // newest reload applied
	tokenMissMu     sync.Mutex                    // serializes miss reloads; acquired outside tokenMu
	tokenMissReload time.Time                     // last reload caused by an unknown token

	purged           bool // no orphan purge is due; used only by the reconcile goroutine
	defaultGrace     time.Duration
	revOffset        atomic.Int64
	adminKeyHash     atomic.Pointer[[32]byte]
	draining         atomic.Bool
	eventsDropped    atomic.Uint64
	certHolder       *pki.CertHolder
	minFreeDiskBytes uint64
	diskFreeFn       func(string) (uint64, error)
	diskLow          atomic.Bool
	diskWarnLast     time.Time
	watchdogNotify   func()

	mu           sync.Mutex
	owned        map[string]*ownedSandbox
	pendingStop  map[string]int  // boxes whose stop must be retried -> RAM charge in MiB
	claiming     map[string]int  // claims in progress -> RAM charge in MiB
	logBoxes     map[string]bool // exited boxes kept for `cela logs`
	backoffUntil map[string]time.Time
	imageState   map[string]string // image -> "" | "pulling" | "ready"
	imageRetry   map[string]time.Time
	imageErr     map[string]string // image -> last pull error, until a pull succeeds
	imageFails   map[string]int    // consecutive pull failures per image
	imageGCLast  time.Time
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
	if cfg.DefaultGrace == 0 {
		cfg.DefaultGrace = 10 * time.Second
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.RunDir, 0o755); err != nil {
		return err
	}

	// Keep systemd's watchdog fed during slow 3-node etcd bootstrap or kernel download.
	startupCtx, startupCancel := context.WithCancel(ctx)
	defer startupCancel()
	go runWatchdogTicker(startupCtx, sdNotifyWatchdog)

	var sbClient *sandboxd.Client
	var memBudgetMiB int
	if !cfg.ControlOnly {
		// Every sandbox start restores /state from S3 or local-state, so clearing
		// leftover working directories lets etcd reopen after a disk-full crash.
		cleanDirContents(filepath.Join(cfg.DataDir, "state"))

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
	isWorker := len(cfg.EtcdEndpoints) > 0
	pkiDir := filepath.Join(cfg.DataDir, "pki")
	var bundle *pki.Bundle
	var err error
	if isWorker {
		bundle, err = pki.LoadWorkerPKI(pkiDir)
	} else {
		bundle, err = pki.EnsurePKI(pkiDir, sans)
	}
	if err != nil {
		return err
	}
	certHolder, err := pki.NewCertHolder(bundle, sans)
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
	var egressCertPEM []byte
	var egressMinter *pki.CertMinter
	if !cfg.ControlOnly {
		egressCert, egressKey, ePEM, eerr := pki.EnsureEgressCA(pkiDir)
		if eerr != nil {
			return fmt.Errorf("egress CA: %w", eerr)
		}
		egressCertPEM = ePEM
		egressMinter = pki.NewCertMinter(egressCert, egressKey)
		// Trust only the node-local egress CA inside sandboxes, never the cluster CA.
		if _, _, err := pki.BuildSandboxCertDir(egressCertPEM, extraCAPEM, certDir); err != nil {
			return fmt.Errorf("build sandbox cert dir: %w", err)
		}
	}

	if !cfg.ControlOnly {
		kernelPath := filepath.Join(cfg.DataDir, "krunfw-Image-arm64")
		if err := runtime.EnsureKernelImage(ctx, kernelPath); err != nil {
			return fmt.Errorf("ensure kernel image: %w", err)
		}
	}

	etcdSockDir := filepath.Join(cfg.RunDir, "etcd")
	if !isWorker {
		if err := os.MkdirAll(etcdSockDir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(etcdSockDir, 0o700); err != nil {
			return err
		}
	}
	stCfg := store.Config{
		Name:             cfg.Name,
		DataDir:          cfg.DataDir,
		ClientSocketPath: filepath.Join(etcdSockDir, "etcd.sock"),
		InitialCluster:   cfg.InitialCluster,
		ClusterState:     cfg.ClusterState,
		SecretsKeyFile:   cfg.SecretsKeyFile,
		ClientURL:        cfg.EtcdClientURL,
		Endpoints:        cfg.EtcdEndpoints,
		// A new key could not open the secrets that an existing etcd already holds.
		RequireSecretsKey: isWorker ||
			cfg.SecretsKeyFile != "" && dirExists(filepath.Join(cfg.DataDir, "etcd")),
	}
	if !isWorker && cfg.EtcdClientURL != "" && bundle.CAKey != nil {
		rootPW, err := pki.DeriveEtcdRootPassword(bundle.CAKey)
		if err != nil {
			return fmt.Errorf("derive etcd auth password: %w", err)
		}
		stCfg.EtcdAuthRootPassword = rootPW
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

	nodeTransport := newNodeTransport(caPool, bundle.ServerCert)
	nodeTransport.TLSClientConfig.Certificates = nil
	nodeTransport.TLSClientConfig.GetClientCertificate = certHolder.GetClientCertificate

	s := &Server{
		cfg:              cfg,
		pki:              bundle,
		certHolder:       certHolder,
		store:            st,
		sandboxd:         sbClient,
		nodeHTTPClient:   &http.Client{Transport: nodeTransport},
		certDir:          certDir,
		clusterID:        clusterID(bundle),
		memBudgetMiB:     memBudgetMiB,
		defaultGrace:     cfg.DefaultGrace,
		applyWait:        15 * time.Second,
		clusterCache:     newClusterCache(),
		stateOpSem:       make(chan struct{}, maxConcurrentStateOps),
		eventCh:          make(chan model.Event, 512),
		reconcileCh:      make(chan struct{}, 1),
		aggSeen:          make(map[aggKey]struct{}),
		aggCounts:        make(map[aggKey]int),
		inboundTokens:    make(map[string]*inboundTokenEntry),
		minFreeDiskBytes: defaultMinFreeDisk,
		diskFreeFn:       runtime.AvailableDiskBytes,
		watchdogNotify:   sdNotifyWatchdog,
		owned:            make(map[string]*ownedSandbox),
		pendingStop:      make(map[string]int),
		claiming:         make(map[string]int),
		logBoxes:         make(map[string]bool),
		backoffUntil:     make(map[string]time.Time),
		imageState:       make(map[string]string),
		imageRetry:       make(map[string]time.Time),
		imageErr:         make(map[string]string),
		imageFails:       make(map[string]int),
	}

	if !cfg.ControlOnly {
		s.proxy, err = proxy.New(proxy.Options{
			Minter:          egressMinter,
			OnEvent:         s.enqueueEvent,
			OwnerCheck:      s.isOwnedValid,
			TestUpstreams:   cfg.TestUpstreams,
			TestUpstreamCAs: testUpstreamPool,
		})
		if err != nil {
			return err
		}
	}

	initCtx, initCancel := context.WithTimeout(ctx, 10*time.Second)
	var cid string
	if isWorker {
		cid, err = st.GetClusterID(initCtx)
		if err == nil && cid != "" {
			s.clusterID = cid
		}
		err = nil
		if h, herr := st.GetAdminKeyHash(initCtx); herr == nil {
			s.setAdminKeyHashHex(h)
		}
	} else {
		cid, err = st.EnsureClusterID(initCtx, clusterID(bundle))
		if err == nil {
			s.clusterID = cid
		}
		if bundle.AdminKey != "" {
			if h, herr := st.EnsureAdminKeyHash(initCtx, sha256HexString(bundle.AdminKey)); herr == nil {
				s.setAdminKeyHashHex(h)
			}
		}
	}
	if revOff, rerr := st.GetRevOffset(initCtx); rerr == nil {
		s.revOffset.Store(revOff)
	}
	if draining, derr := st.IsNodeDraining(initCtx, cfg.Name); derr == nil {
		s.draining.Store(draining)
	}
	initCancel()
	if err != nil {
		return fmt.Errorf("ensure cluster ID: %w", err)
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
	go s.watchCluster(ctx)
	go s.runNodeHeartbeat(ctx)
	go s.runCertRenewal(ctx)

	errCh := make(chan error, 2)
	proxySock := filepath.Join(cfg.RunDir, "proxy.sock")
	proxySrv := &http.Server{
		Handler: s.proxy,
		// Clients are not authenticated until their headers are read, and all are local.
		ReadHeaderTimeout: 2 * time.Second,
		IdleTimeout:       2 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	// Sandboxes must not be able to hold idle connections open.
	proxySrv.SetKeepAlivesEnabled(false)
	if !cfg.ControlOnly {
		state.CleanUnpackTempDirs(filepath.Join(cfg.DataDir, "state"))
		// Before runReconcile, which starts the first pull.
		runtime.CleanTempOCIBundles(filepath.Join(cfg.DataDir, "images"))

		go s.runRenewalLoop(ctx)
		go s.runWatchdog(ctx)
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
		GetCertificate: certHolder.GetCertificate,
		ClientCAs:      caPool,
		ClientAuth:     tls.VerifyClientCertIfGiven,
		MinVersion:     tls.VersionTLS12,
	})
	apiSrv := &http.Server{Handler: s.routes(), ReadHeaderTimeout: 15 * time.Second}
	go func() {
		if err := apiSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("api server: %w", err)
		}
	}()
	startupCancel()
	if cfg.ControlOnly {
		go runWatchdogTicker(ctx, s.notifyWatchdog)
	}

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
	case err := <-st.Err():
		return fmt.Errorf("embedded etcd: %w", err)
	case <-ctx.Done():
	}

	if !cfg.ControlOnly {
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 30*time.Second)
		s.drainLocal(drainCtx, 30*time.Second)
		drainCancel()
	}

	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = apiSrv.Shutdown(sctx)
	_ = proxySrv.Shutdown(sctx)
	return nil
}

func (s *Server) runCertRenewal(ctx context.Context) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if renewed, err := s.certHolder.RenewIfNeeded(); err != nil {
				fmt.Fprintf(os.Stderr, "%s cert renewal failed: %v\n", time.Now().UTC().Format(time.RFC3339Nano), err)
			} else if renewed {
				fmt.Fprintf(os.Stderr, "%s renewed node TLS certificate\n", time.Now().UTC().Format(time.RFC3339Nano))
			}
		}
	}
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
	ev.Host = cleanEventField(ev.Host, maxEventHostBytes)
	ev.Detail = cleanEventField(ev.Detail, maxEventDetailBytes)
	if ev.Type != model.EventEgressBlocked && ev.Type != model.EventEgressAllowed {
		s.pushEvent(ev)
		return
	}

	key := aggKey{typ: ev.Type, sandbox: ev.Sandbox, host: ev.Host, port: ev.Port, detail: ev.Detail}
	s.aggMu.Lock()
	defer s.aggMu.Unlock()
	if _, seen := s.aggSeen[key]; seen {
		s.aggCounts[key]++
		return
	}
	if !s.admitBucketLocked(ev.Sandbox) {
		s.aggCounts[aggKey{typ: ev.Type, sandbox: ev.Sandbox, detail: rateLimitedDetail}]++
		return
	}
	s.aggSeen[key] = struct{}{}
	s.aggSent++
	s.pushEvent(ev)
}

// admitBucketLocked reports whether sandbox may start another bucket in this window. The
// first one is always admitted, so that noisy sandboxes cannot hide which host another one
// tried to reach. The caller holds s.aggMu.
func (s *Server) admitBucketLocked(sandbox string) bool {
	n := 0
	for k := range s.aggSeen {
		if k.sandbox == sandbox {
			n++
		}
	}
	if n == 0 {
		return true
	}
	return n < maxAggBucketsPerSandbox && s.aggSent < maxEgressEventsPerWindow && len(s.aggSeen) < maxAggBuckets
}

// cleanEventField drops ASCII control characters, which could forge terminal output, and
// limits the length. The copy keeps a queued event from pinning a huge guest-supplied string.
func cleanEventField(s string, maxBytes int) string {
	out := make([]byte, 0, min(len(s), maxBytes))
	for i := 0; i < len(s) && len(out) < maxBytes; i++ {
		if c := s[i]; c >= 0x20 && c != 0x7f {
			out = append(out, c)
		}
	}
	return string(out)
}

func (s *Server) pushEvent(ev model.Event) {
	if raw, err := json.Marshal(ev); err == nil {
		fmt.Fprintf(os.Stderr, "%s event %s\n", time.Now().UTC().Format(time.RFC3339Nano), raw)
	}
	select {
	case s.eventCh <- ev:
	default:
		s.eventsDropped.Add(1)
	}
}

func (s *Server) flushAggregatedEvents() {
	s.aggMu.Lock()
	counts := s.aggCounts
	s.aggCounts = make(map[aggKey]int)
	clear(s.aggSeen)
	s.aggSent = 0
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
	t := time.NewTicker(eventWindow)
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
			err := s.store.AppendEvent(wctx, ev)
			cancel()
			// Blocking the writer is fine: no event can be written meanwhile anyway.
			s.recoverSpaceIfFull(err)
		}
	}
}

// recoverSpaceIfFull frees space in the local etcd if err says that the database is full.
// Workers have none, so every control node must notice it on its own writes.
func (s *Server) recoverSpaceIfFull(err error) {
	if !errors.Is(err, rpctypes.ErrNoSpace) || len(s.cfg.EtcdEndpoints) > 0 {
		return
	}
	s.spaceMu.Lock()
	due := time.Since(s.lastSpaceRecovery) >= spaceRecoveryInterval
	if due {
		s.lastSpaceRecovery = time.Now()
	}
	s.spaceMu.Unlock()
	if !due {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	result := "done"
	if err := s.store.RecoverSpace(ctx); err != nil {
		result = fmt.Sprintf("failed: %v", err)
	}
	fmt.Fprintf(os.Stderr, "%s etcd database full, space recovery %s\n", time.Now().UTC().Format(time.RFC3339Nano), result)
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

	ctx, cancel := storeCtx(ctx)
	defer cancel()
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

	ctx, cancel := storeCtx(ctx)
	defer cancel()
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
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /metrics", s.auth(s.handleMetrics))
	mux.HandleFunc("POST /v1/sandboxes", s.auth(s.handleApplySandbox))
	mux.HandleFunc("GET /v1/sandboxes", s.auth(s.handleListSandboxes))
	mux.HandleFunc("POST /v1/sandboxes/{name}/stop", s.auth(s.handleStopSandbox))
	mux.HandleFunc("DELETE /v1/sandboxes/{name}", s.auth(s.handleDeleteSandbox))
	mux.HandleFunc("GET /v1/sandboxes/{name}/logs", s.authControlPeer(s.handleLogs))
	mux.HandleFunc("POST /v1/sandboxes/{name}/exec", s.authControlPeer(s.handleExec))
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
	mux.HandleFunc("POST /v1/nodes/{name}/drain", s.authControlPeer(s.handleDrainNode))
	mux.HandleFunc("POST /v1/nodes/{name}/uncordon", s.auth(s.handleUncordonNode))
	mux.HandleFunc("POST /v1/nodes/{name}/register-worker", s.auth(s.handleRegisterWorker))
	mux.HandleFunc("POST /v1/nodes/{name}/revoke", s.auth(s.handleRevokeNode))
	mux.HandleFunc("POST /v1/admin/rotate-key", s.auth(s.handleRotateAdminKey))
	mux.HandleFunc("GET /v1/backup", s.auth(s.handleBackup))
	mux.HandleFunc("POST /v1/restore", s.auth(s.handleRestore))
	mux.HandleFunc("GET /v1/cluster/members", s.auth(s.handleListMembers))
	mux.HandleFunc("POST /v1/cluster/members/replace", s.auth(s.handleReplaceMember))
	return mux
}

// handleHealthz fails without an etcd quorum, since the node can do little without it.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), healthTimeout)
	defer cancel()
	if err := s.store.HealthCheck(ctx); err != nil {
		writeRetry503(w, "etcd is unavailable")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func sha256HexString(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *Server) setAdminKeyHashHex(hexStr string) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(raw) != 32 {
		return
	}
	var h [32]byte
	copy(h[:], raw)
	s.adminKeyHash.Store(&h)
}

func (s *Server) isValidAdminKey(tok string) bool {
	if tok == "" {
		return false
	}
	if stored := s.adminKeyHash.Load(); stored != nil {
		sum := sha256.Sum256([]byte(tok))
		return subtle.ConstantTimeCompare(sum[:], stored[:]) == 1
	}
	return s.pki != nil && s.pki.AdminKey != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.pki.AdminKey)) == 1
}

func (s *Server) isNodeRevoked(ctx context.Context, node string) bool {
	if s.clusterCache != nil {
		if revoked, ready := s.clusterCache.isRevoked(node); ready {
			return revoked
		}
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	revoked, err := s.store.IsNodeRevoked(rctx, node)
	return err != nil || revoked
}

func (s *Server) peerCertIdentity(r *http.Request) (nodeName string, isWorker bool, ok bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", false, false
	}
	cn := r.TLS.VerifiedChains[0][0].Subject.CommonName
	if name, found := strings.CutPrefix(cn, pki.WorkerCNPrefix); found {
		if name == "" || s.isNodeRevoked(r.Context(), name) {
			return "", false, false
		}
		return name, true, true
	}
	if cn == "" || s.isNodeRevoked(r.Context(), cn) {
		return "", false, false
	}
	return cn, false, true
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !s.isValidAdminKey(tok) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// authControlPeer allows admin-key calls or mTLS-forwarded calls from an unrevoked control node.
func (s *Server) authControlPeer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if s.isValidAdminKey(tok) {
			next(w, r)
			return
		}
		if r.Header.Get("X-Cela-Forwarded") == "1" {
			if _, isWorker, ok := s.peerCertIdentity(r); ok && !isWorker {
				next(w, r)
				return
			}
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
}

func (s *Server) handleApplySandbox(w http.ResponseWriter, r *http.Request) {
	var m model.SandboxManifest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sb, yamlGrants, err := model.ManifestToModel(m, time.Now().UTC())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	prev, prevErr := s.getSandbox(r.Context(), sb.Name)
	if prevErr != nil && !errors.Is(prevErr, model.ErrNotFound) {
		writeStoreError(w, prevErr, http.StatusInternalServerError)
		return
	}
	actx, cancel := storeCtx(r.Context())
	sb, err = s.store.ApplySandbox(actx, sb, yamlGrants)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusBadRequest)
		return
	}
	// Push policy synchronously so grants exist before the microVM boots.
	_ = s.reloadPolicy(r.Context())
	s.wakeReconcile()

	// Grant-only updates on an already running sandbox return immediately without restarting.
	specChanged := prevErr == nil && prev.Generation != sb.Generation
	if !specChanged && sb.Status == model.StatusRunning && sb.BoxID != "" {
		// A claim by another node means that sb still describes the previous box.
		if c, err := s.getClaim(r.Context(), sb.Name); err == nil && c.Node == sb.Node {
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
		cur, err := s.getSandbox(r.Context(), sb.Name)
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
	cur, err := s.getSandbox(r.Context(), sb.Name)
	if err == nil {
		sb = cur
	}
	if sb.DesiredState == model.DesiredRunning {
		c, err := s.getClaim(r.Context(), sb.Name)
		switch {
		case errors.Is(err, model.ErrNotFound):
			// The record may still describe a box that is gone.
			sb.Status = model.StatusPending
			sb.Node = ""
			sb.BoxID = ""
			if sb.Error == "" {
				sb.Error = s.imagePullError(sb.Image)
			}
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
	ctx, cancel := storeCtx(ctx)
	defer cancel()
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
	ctx, cancel := storeCtx(r.Context())
	defer cancel()
	list, err := s.store.ListSandboxes(ctx)
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	claims, claimsErr := s.store.ListClaims(ctx)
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
	listNodes := sync.OnceValues(func() ([]model.NodeRecord, error) {
		// sandboxd may have used up the time of the first context.
		ctx, cancel := storeCtx(r.Context())
		defer cancel()
		return s.store.ListNodes(ctx)
	})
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
				sb.Error = s.imagePullError(sb.Image)
			}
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

func (s *Server) handleStopSandbox(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := storeCtx(r.Context())
	sb, err := s.store.StopSandbox(ctx, name)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	s.wakeReconcile()
	if o, ok := s.ownedSnapshot(name); ok {
		s.gracefulStopAndRelease(r.Context(), o, sb)
	}
	s.enqueueEvent(model.Event{Type: model.EventSandboxStopped, Sandbox: name})
	writeJSON(w, http.StatusOK, sb)
}

func (s *Server) handleDeleteSandbox(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	// The name ends up in RemoveAll paths and an S3 prefix below.
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := storeCtx(r.Context())
	deleteRev, deleted, err := s.store.DeleteSandbox(ctx, name)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		// An earlier delete may have been committed although its answer got lost.
		s.deleteSandboxStateArchives(name, deleteRev)
		http.Error(w, fmt.Sprintf("sandbox %q not found", name), http.StatusNotFound)
		return
	}
	_ = s.reloadInboundTokens(r.Context())
	s.mu.Lock()
	o, wasOwned := s.owned[name]
	// The sandbox may have been applied again and claimed here since the delete.
	replaced := wasOwned && o.claim.Revision > deleteRev
	wasOwned = wasOwned && !replaced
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
	if !replaced {
		delete(s.logBoxes, name)
	}
	s.mu.Unlock()
	if s.proxy != nil && !replaced {
		s.proxy.UnregisterSandbox(name)
	}
	if s.sandboxd != nil && !replaced {
		// A client that disconnects must not abort the stop.
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stopErr := s.sandboxd.Stop(stopCtx, name)
		cancel()
		// After a failure reconcileOnce retries.
		if stopErr == nil && wasOwned {
			s.clearPendingStop(name)
		}
	}
	// If it is in use again, reconcileOnce or the next start cleans up.
	if !s.isOwnedOrClaiming(name) {
		_ = os.RemoveAll(s.stateDir(name))
		runtime.RemovePersistedLogs(filepath.Join(s.cfg.DataDir, "logs"), name)
	}
	s.deleteSandboxStateArchives(name, deleteRev)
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
		target, ownerErr := s.resolveOwnerNode(r.Context(), name)
		if target != "" && target != s.cfg.Name {
			s.forwardToNode(w, r, target)
			return
		}
		if ownerErr != nil {
			writeStoreError(w, ownerErr, http.StatusInternalServerError)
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
	if readErr, _ := copyFlush(fw, logs); readErr != nil {
		fmt.Fprintf(fw, "[cela] logs error: %v\n", readErr)
	}
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !s.isOwnedValid(name) {
		if r.Header.Get("X-Cela-Forwarded") == "" {
			target, err := s.resolveOwnerNode(r.Context(), name)
			if target != "" && target != s.cfg.Name {
				s.forwardToNode(w, r, target)
				return
			}
			if err != nil {
				writeStoreError(w, err, http.StatusInternalServerError)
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
	s.enqueueEvent(model.Event{Type: model.EventSandboxExec, Sandbox: name, Detail: req.Cmd})
	writeJSON(w, http.StatusOK, res)
}

// resolveOwnerNode returns "" if no node is known for the sandbox, and an error only if
// etcd is unavailable.
func (s *Server) resolveOwnerNode(ctx context.Context, name string) (string, error) {
	// A worker cut off from etcd would otherwise wait until the client gives up.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if c, err := s.store.GetClaim(ctx, name); err == nil && c.Node != "" {
		return c.Node, nil
	}
	sb, err := s.store.GetSandbox(ctx, name)
	if isStoreUnavailable(err) {
		return "", err
	}
	return sb.Node, nil
}

func (s *Server) forwardToNode(w http.ResponseWriter, r *http.Request, targetName string) {
	ctx, cancel := storeCtx(r.Context())
	nodeRec, err := s.store.GetNode(ctx, targetName)
	cancel()
	if isStoreUnavailable(err) {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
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
	// Authenticate inter-node calls via verified mTLS client certificates, never admin.key.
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
	if readErr, _ := copyFlush(&flushWriter{w: w}, resp.Body); readErr != nil {
		// Returning would end the response normally, as if it were complete.
		panic(http.ErrAbortHandler)
	}
}

// copyFlush streams r to fw, flushing each chunk so followers see it at once. At most one
// of the errors is set, depending on which side failed.
func copyFlush(fw *flushWriter, r io.Reader) (readErr, writeErr error) {
	buf := make([]byte, 4096)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if _, werr := fw.Write(buf[:n]); werr != nil {
				return nil, werr
			}
			fw.Flush()
		}
		if errors.Is(rerr, io.EOF) {
			return nil, nil
		}
		if rerr != nil {
			return rerr, nil
		}
	}
}

func (s *Server) handleAddGrant(w http.ResponseWriter, r *http.Request) {
	sandbox := r.PathValue("name")
	if _, err := s.getSandbox(r.Context(), sandbox); err != nil {
		writeStoreError(w, err, http.StatusBadRequest)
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
		TCP:          spec.TCP,
		CreatedAt:    time.Now().UTC(),
	}
	g.ID = model.GrantID(g.Host, g.Port)
	ctx, cancel := storeCtx(r.Context())
	err := s.store.PutGrant(ctx, g)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusBadRequest)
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
	ctx, cancel := storeCtx(r.Context())
	deleted, err := s.store.DeleteGrant(ctx, sandbox, host, port)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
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
	ctx, cancel := storeCtx(r.Context())
	err := s.store.PutSecret(ctx, sec)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusBadRequest)
		return
	}
	_ = s.reloadPolicy(r.Context())
	ctx, cancel = storeCtx(r.Context())
	saved, err := s.store.GetSecret(ctx, sec.Name)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	s.enqueueEvent(model.Event{Type: model.EventSecretUpdated, Host: saved.Host, Detail: "secret=" + saved.Name + " header=" + saved.Header})
	writeJSON(w, http.StatusOK, saved.Meta())
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := storeCtx(r.Context())
	defer cancel()
	secs, err := s.store.ListSecrets(ctx)
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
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
	ctx, cancel := storeCtx(r.Context())
	deleted, err := s.store.DeleteSecret(ctx, name)
	cancel()
	switch {
	case errors.Is(err, model.ErrSecretInUse):
		http.Error(w, err.Error(), http.StatusConflict)
		return
	case err != nil:
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	case !deleted:
		http.Error(w, "secret not found", http.StatusNotFound)
		return
	}
	_ = s.reloadPolicy(r.Context())
	s.enqueueEvent(model.Event{Type: model.EventSecretDeleted, Detail: "secret=" + name})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetS3(w http.ResponseWriter, r *http.Request) {
	var cfg model.S3Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// The same form as in the store, so that it can be compared with the previous config.
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	cfg.Bucket = strings.Trim(strings.TrimSpace(cfg.Bucket), "/")
	cfg.Region = cmp.Or(strings.TrimSpace(cfg.Region), "us-east-1")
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
	ctx, cancel := storeCtx(r.Context())
	prev, prevErr := s.store.GetS3Config(ctx)
	cancel()
	if isStoreUnavailable(prevErr) {
		writeStoreError(w, prevErr, http.StatusInternalServerError)
		return
	}
	var oldCli *state.S3Client
	if prevErr == nil {
		if oldCli, err = state.NewS3Client(prev); err != nil {
			http.Error(w, fmt.Sprintf("previous S3 config: %v", err), http.StatusInternalServerError)
			return
		}
	}
	// An unreadable previous config, e.g. after secrets.key was replaced, must stay
	// replaceable. The migration then succeeds only if the new bucket has all archives.
	sameBucket := prevErr == nil && prev.Endpoint == cfg.Endpoint && prev.Bucket == cfg.Bucket && prev.Region == cfg.Region
	copied := make(map[string]bool)
	if !sameBucket {
		if err := s.migrateStateToS3(r.Context(), oldCli, cli, copied); err != nil {
			http.Error(w, fmt.Sprintf("S3 config not changed: migrate state failed: %v", err), http.StatusBadGateway)
			return
		}
	}
	ctx, cancel = storeCtx(r.Context())
	err = s.store.PutS3Config(ctx, cfg)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusBadRequest)
		return
	}
	// Sandboxes may have saved to the old storage during the first pass. An unchanged bucket
	// is checked too, because an earlier switch to it may have been interrupted here. The
	// config is saved, so a client that disconnects must not abort this.
	if sameBucket {
		oldCli = cli // the previous credentials may be invalid by now
	}
	if err := s.migrateStateToS3(context.WithoutCancel(r.Context()), oldCli, cli, copied); err != nil {
		result := "S3 config changed"
		if prevErr == nil && !sameBucket && s.restoreS3Config(prev) {
			result = "S3 config not changed"
		}
		http.Error(w, fmt.Sprintf("%s: migrate state failed: %v", result, err), http.StatusBadGateway)
		return
	}
	ctx, cancel = storeCtx(r.Context())
	saved, err := s.store.GetS3Config(ctx)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	s.enqueueEvent(model.Event{Type: model.EventS3Updated, Detail: saved.Endpoint + " bucket=" + saved.Bucket})
	writeJSON(w, http.StatusOK, saved.Meta())
}

// restoreS3Config undoes a failed switch, so that a retry can still copy from the old bucket.
func (s *Server) restoreS3Config(prev model.S3Config) bool {
	ctx, cancel := storeCtx(context.Background())
	defer cancel()
	if err := s.store.PutS3Config(ctx, prev); err != nil {
		fmt.Fprintf(os.Stderr, "%s restore previous S3 config failed: %v\n", time.Now().UTC().Format(time.RFC3339Nano), err)
		return false
	}
	return true
}

func (s *Server) handleGetS3(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := storeCtx(r.Context())
	defer cancel()
	cfg, err := s.store.GetS3Config(ctx)
	if err != nil {
		writeStoreError(w, err, http.StatusBadRequest)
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
	ctx, cancel := storeCtx(r.Context())
	events, rev, err := s.store.ListEventsWithRev(ctx, limit)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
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
	wch := s.store.WatchPrefixFromRev(r.Context(), "/events/", rev+1)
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
	ctx, cancel := storeCtx(r.Context())
	defer cancel()
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	claims, err := s.store.ListClaims(ctx)
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	sandboxes, err := s.store.ListSandboxes(ctx)
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	out := overlayNodeUsage(nodes, claims, sandboxes)
	draining, _ := s.store.ListDrainingNodes(ctx)
	live := make(map[string]bool, len(out))
	for i := range out {
		live[out[i].Name] = true
		out[i].Draining = draining[out[i].Name]
		if out[i].Draining {
			out[i].Status = "draining"
		} else {
			out[i].Status = "ready"
		}
	}
	if members, merr := s.store.ListMembers(ctx); merr == nil {
		for _, m := range members {
			if m.Name != "" && !live[m.Name] {
				live[m.Name] = true
				out = append(out, model.NodeRecord{
					Name:     m.Name,
					Role:     "control",
					Status:   "down",
					Draining: draining[m.Name],
				})
			}
		}
	}
	if revoked, rerr := s.store.ListRevokedNodes(ctx); rerr == nil {
		for name := range revoked {
			if !live[name] {
				out = append(out, model.NodeRecord{
					Name:   name,
					Role:   "worker",
					Status: "revoked",
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), healthTimeout)
	healthy := 0
	if s.store.HealthCheck(ctx) == nil {
		healthy = 1
	}
	dbSize, _ := s.store.DBSize(ctx)
	cancel()

	var freeBytes uint64
	if s.diskFreeFn != nil {
		freeBytes, _ = s.diskFreeFn(s.cfg.DataDir)
	}
	diskLow := 0
	if s.diskLow.Load() {
		diskLow = 1
	}
	draining := 0
	if s.draining.Load() {
		draining = 1
	}
	var certExpiry float64
	if s.certHolder != nil {
		certExpiry = time.Until(s.certHolder.NotAfter()).Seconds()
	}
	owned := len(s.snapshotOwned())
	reserved := s.reservedMiB()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "cela_etcd_healthy %d\n", healthy)
	fmt.Fprintf(w, "cela_etcd_db_size_bytes %d\n", dbSize)
	fmt.Fprintf(w, "cela_disk_free_bytes %d\n", freeBytes)
	fmt.Fprintf(w, "cela_disk_low %d\n", diskLow)
	fmt.Fprintf(w, "cela_node_cert_expiry_seconds %.0f\n", certExpiry)
	fmt.Fprintf(w, "cela_node_draining %d\n", draining)
	fmt.Fprintf(w, "cela_sandboxes_owned %d\n", owned)
	fmt.Fprintf(w, "cela_memory_budget_mib %d\n", s.memBudgetMiB)
	fmt.Fprintf(w, "cela_memory_reserved_mib %d\n", reserved)
	fmt.Fprintf(w, "cela_events_dropped_total %d\n", s.eventsDropped.Load())
}

func (s *Server) handleDrainNode(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	timeout := 45 * time.Second
	if ts := r.URL.Query().Get("timeout"); ts != "" {
		d, err := time.ParseDuration(ts)
		if err != nil || d <= 0 || d > 10*time.Minute {
			http.Error(w, fmt.Sprintf("invalid timeout %q", ts), http.StatusBadRequest)
			return
		}
		timeout = d
	}
	if r.Header.Get("X-Cela-Forwarded") != "1" {
		ctx, cancel := storeCtx(r.Context())
		err := s.store.SetNodeDraining(ctx, name, true)
		cancel()
		if err != nil {
			writeStoreError(w, err, http.StatusInternalServerError)
			return
		}
		s.enqueueEvent(model.Event{Type: model.EventNodeDrained, Detail: "node=" + name})
	}
	if name == s.cfg.Name {
		s.drainLocal(r.Context(), timeout)
		writeJSON(w, http.StatusOK, map[string]string{"node": name, "status": "drained"})
		return
	}
	if r.Header.Get("X-Cela-Forwarded") == "" {
		s.forwardToNode(w, r, name)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"node": name, "status": "draining"})
}

func (s *Server) handleRegisterWorker(w http.ResponseWriter, r *http.Request) {
	if len(s.cfg.EtcdEndpoints) > 0 {
		http.Error(w, "control node required", http.StatusForbidden)
		return
	}
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := storeCtx(r.Context())
	err := s.store.EnsureWorkerEtcdUser(ctx, name)
	cancel()
	if errors.Is(err, store.ErrNodeRevoked) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"node": name, "status": "registered"})
}

func (s *Server) handleRevokeNode(w http.ResponseWriter, r *http.Request) {
	if len(s.cfg.EtcdEndpoints) > 0 {
		http.Error(w, "control node required", http.StatusForbidden)
		return
	}
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := storeCtx(r.Context())
	err := s.store.RevokeNode(ctx, name)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	if s.clusterCache != nil {
		s.clusterCache.markRevoked(name)
	}
	s.enqueueEvent(model.Event{Type: model.EventNodeRevoked, Detail: "node=" + name})
	writeJSON(w, http.StatusOK, map[string]string{"node": name, "status": "revoked"})
}

func (s *Server) handleRotateAdminKey(w http.ResponseWriter, r *http.Request) {
	if len(s.cfg.EtcdEndpoints) > 0 {
		http.Error(w, "control node required", http.StatusForbidden)
		return
	}
	newKey, err := pki.GenerateAdminKey()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	hashHex := sha256HexString(newKey)
	ctx, cancel := storeCtx(r.Context())
	err = s.store.PutAdminKeyHash(ctx, hashHex)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	s.setAdminKeyHashHex(hashHex)
	s.enqueueEvent(model.Event{Type: model.EventAdminKeyRotated})
	writeJSON(w, http.StatusOK, map[string]string{"admin_key": newKey})
}

func (s *Server) handleUncordonNode(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := model.ValidateName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := storeCtx(r.Context())
	err := s.store.SetNodeDraining(ctx, name, false)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	if name == s.cfg.Name {
		s.draining.Store(false)
		s.wakeReconcile()
	}
	writeJSON(w, http.StatusOK, map[string]string{"node": name, "status": "ready"})
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	snap, err := s.store.ExportBackup(ctx)
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	var snap model.BackupSnapshot
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<20)).Decode(&snap); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	err := s.store.ImportBackup(ctx, snap)
	cancel()
	if err != nil {
		writeStoreError(w, err, http.StatusBadRequest)
		return
	}
	rctx, rcancel := storeCtx(r.Context())
	if cid, cerr := s.store.EnsureClusterID(rctx, s.clusterID); cerr == nil {
		s.clusterID = cid
	}
	if revOff, rerr := s.store.GetRevOffset(rctx); rerr == nil {
		s.revOffset.Store(revOff)
	}
	if h, herr := s.store.GetAdminKeyHash(rctx); herr == nil {
		s.setAdminKeyHashHex(h)
	}
	rcancel()
	_ = s.reloadPolicy(r.Context())
	_ = s.reloadInboundTokens(r.Context())
	s.wakeReconcile()
	writeJSON(w, http.StatusOK, map[string]any{"restored": len(snap.Entries), "cluster_id": s.clusterID, "rev_offset": s.revOffset.Load()})
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := storeCtx(r.Context())
	defer cancel()
	members, err := s.store.ListMembers(ctx)
	if err != nil {
		writeStoreError(w, err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, members)
}

func (s *Server) handleReplaceMember(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldName    string `json:"old_name"`
		NewName    string `json:"new_name"`
		NewPeerURL string `json:"new_peer_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.OldName == "" || req.NewName == "" || req.NewPeerURL == "" {
		http.Error(w, "old_name, new_name, and new_peer_url are required", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	initialCluster, err := s.store.ReplaceMember(ctx, req.OldName, req.NewName, req.NewPeerURL)
	if err != nil {
		writeStoreError(w, err, http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"initial_cluster": initialCluster})
}

// storeCtx bounds one store access of an API handler. Without a quorum, etcd calls would
// otherwise hang until the client gives up.
func storeCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, storeTimeout)
}

func (s *Server) getSandbox(ctx context.Context, name string) (model.Sandbox, error) {
	ctx, cancel := storeCtx(ctx)
	defer cancel()
	return s.store.GetSandbox(ctx, name)
}

func (s *Server) getClaim(ctx context.Context, name string) (model.Claim, error) {
	ctx, cancel := storeCtx(ctx)
	defer cancel()
	return s.store.GetClaim(ctx, name)
}

// isStoreUnavailable reports whether err means that etcd could not answer in time, e.g.
// without a quorum. Use it only for store errors: S3 calls can also time out.
func isStoreUnavailable(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	code := status.Code(err)
	var etcdErr rpctypes.EtcdError // has no gRPC status
	if errors.As(err, &etcdErr) {
		code = etcdErr.Code()
	}
	return code == codes.Unavailable || code == codes.DeadlineExceeded
}

// writeStoreError answers with fallback unless the error has a status of its own.
func writeStoreError(w http.ResponseWriter, err error, fallback int) {
	switch {
	case isStoreUnavailable(err):
		writeRetry503(w, fmt.Sprintf("cluster state unavailable: %v", err))
	case errors.Is(err, model.ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	default:
		http.Error(w, err.Error(), fallback)
	}
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// cleanDirContents removes all entries inside dir without removing dir itself.
func cleanDirContents(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

func (s *Server) notifyWatchdog() {
	if s.watchdogNotify != nil {
		s.watchdogNotify()
	}
}

func runWatchdogTicker(ctx context.Context, notify func()) {
	if notify == nil {
		return
	}
	notify()
	t := time.NewTicker(watchdogNotifyInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			notify()
		}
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
