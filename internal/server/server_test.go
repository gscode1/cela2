package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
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
	"github.com/gscode1/cela2/internal/pki"
	"github.com/gscode1/cela2/internal/proxy"
	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/sandboxd"
	"github.com/gscode1/cela2/internal/state"
	"github.com/gscode1/cela2/internal/store"
)

type fakeSandboxd struct {
	mu       sync.Mutex
	seq      int
	boxes    map[string]runtime.BoxStatus
	stopHits map[string]int
	targets  map[string]string // sandbox -> address of the test app standing in for its guest port
	logs     map[string]string // sandbox -> log output; others get a 404
	purges   int

	onStop     func(name string) // called at the start of every stop request
	onSignal   func(name string, sig int)
	failStart  atomic.Bool
	failStop   atomic.Bool
	failStatus atomic.Bool
	ln         net.Listener
	srv        *http.Server
}

func startFakeSandboxd(t *testing.T, sockPath string) *fakeSandboxd {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen fake sandboxd: %v", err)
	}
	f := &fakeSandboxd{
		boxes:    make(map[string]runtime.BoxStatus),
		stopHits: make(map[string]int),
		targets:  make(map[string]string),
		logs:     make(map[string]string),
		ln:       ln,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/start", func(w http.ResponseWriter, r *http.Request) {
		var req runtime.StartRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if f.failStart.Load() {
			http.Error(w, "injected start failure", http.StatusInternalServerError)
			return
		}
		f.mu.Lock()
		f.seq++
		id := fmt.Sprintf("fake-box-%d", f.seq)
		f.boxes[req.Name] = runtime.BoxStatus{Name: req.Name, BoxID: id, Running: true}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(sandboxd.StartResponse{BoxID: id})
	})
	mux.HandleFunc("POST /v1/stop/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		f.mu.Lock()
		onStop := f.onStop
		f.mu.Unlock()
		if onStop != nil {
			onStop(name)
		}
		if f.failStop.Load() {
			http.Error(w, "injected stop failure", http.StatusInternalServerError)
			return
		}
		f.mu.Lock()
		delete(f.boxes, name)
		f.stopHits[name]++
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/signal/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		var req sandboxd.SignalRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		_, ok := f.boxes[name]
		onSignal := f.onSignal
		f.mu.Unlock()
		if !ok {
			http.Error(w, "sandbox not found", http.StatusNotFound)
			return
		}
		if onSignal != nil {
			onSignal(name, req.Signal)
		} else {
			f.setExited(name, 143)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/logs/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		out, ok := f.logs[r.PathValue("name")]
		f.mu.Unlock()
		if !ok {
			http.Error(w, "sandbox not found", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(out))
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		if f.failStatus.Load() {
			http.Error(w, "injected status failure", http.StatusInternalServerError)
			return
		}
		f.mu.Lock()
		out := make([]runtime.BoxStatus, 0, len(f.boxes))
		for _, st := range f.boxes {
			out = append(out, st)
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/purge", func(w http.ResponseWriter, r *http.Request) {
		var req sandboxd.PurgeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.purges++
		maps.DeleteFunc(f.boxes, func(name string, _ runtime.BoxStatus) bool { return !slices.Contains(req.Keep, name) })
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/exec/{name}", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(runtime.ExecResult{Stdout: "ok"})
	})
	mux.HandleFunc("CONNECT /v1/dial/{name}", sandboxd.DialHandler(f.dial))
	f.srv = &http.Server{Handler: mux}
	go func() { _ = f.srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = f.srv.Close()
		_ = ln.Close()
	})
	return f
}

func (f *fakeSandboxd) dial(ctx context.Context, name string) (net.Conn, error) {
	f.mu.Lock()
	addr, ok := f.targets[name]
	f.mu.Unlock()
	if !ok {
		return nil, runtime.ErrBoxNotFound
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func (f *fakeSandboxd) setTarget(name, addr string) {
	f.mu.Lock()
	f.targets[name] = addr
	f.mu.Unlock()
}

func (f *fakeSandboxd) setExited(name string, code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st, ok := f.boxes[name]; ok {
		st.Running = false
		st.Exited = true
		c := code
		st.ExitCode = &c
		f.boxes[name] = st
	}
}

func (f *fakeSandboxd) addBox(st runtime.BoxStatus) {
	f.mu.Lock()
	f.boxes[st.Name] = st
	f.mu.Unlock()
}

func (f *fakeSandboxd) setLogs(name, out string) {
	f.mu.Lock()
	f.logs[name] = out
	f.mu.Unlock()
}

func (f *fakeSandboxd) purgeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.purges
}

func (f *fakeSandboxd) stops(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopHits[name]
}

type testServerHarness struct {
	srv      *Server
	fake     *fakeSandboxd
	s3Fail   atomic.Bool
	s3PutErr atomic.Bool // PUT stores the object but still answers with an error
	s3Hang   atomic.Bool // PUT blocks until the client gives up
	s3Puts   atomic.Int32
	s3Gone   chan struct{} // receives once per hung PUT that was given up
	s3Mu     sync.Mutex
	s3Objs   map[string][]byte
	cancelFn context.CancelFunc
}

// s3Keys lists the fake bucket's object keys under prefix, sorted.
func (h *testServerHarness) s3Keys(prefix string) []string {
	h.s3Mu.Lock()
	defer h.s3Mu.Unlock()
	var keys []string
	for p := range h.s3Objs {
		if key := strings.TrimPrefix(p, "/cela-state/"); strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

func newTestServer(t *testing.T, allowLocalState bool) *testServerHarness {
	t.Helper()
	dataDir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "c2srv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	bundle, err := pki.EnsurePKI(filepath.Join(dataDir, "pki"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Config{
		Name:             "node-1",
		DataDir:          dataDir,
		ClientSocketPath: filepath.Join(sockDir, "e.sock"),
		SecretsKeyFile:   filepath.Join(dataDir, "secrets.key"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	sdSock := filepath.Join(sockDir, "sd.sock")
	fake := startFakeSandboxd(t, sdSock)

	h := &testServerHarness{fake: fake, s3Objs: make(map[string][]byte), s3Gone: make(chan struct{}, 8)}
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.s3Fail.Load() {
			http.Error(w, "injected S3 failure", http.StatusInternalServerError)
			return
		}
		switch r.Method {
		case http.MethodHead:
			h.s3Mu.Lock()
			_, ok := h.s3Objs[r.URL.Path]
			h.s3Mu.Unlock()
			// Every bucket exists, but not every object.
			if !ok && strings.Count(r.URL.Path, "/") > 1 {
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodPut:
			var buf []byte
			tmp := make([]byte, 4096)
			for {
				n, rerr := r.Body.Read(tmp)
				if n > 0 {
					buf = append(buf, tmp[:n]...)
				}
				if rerr != nil {
					break
				}
			}
			h.s3Puts.Add(1)
			if h.s3Hang.Load() {
				<-r.Context().Done()
				h.s3Gone <- struct{}{}
				return
			}
			h.s3Mu.Lock()
			h.s3Objs[r.URL.Path] = buf
			h.s3Mu.Unlock()
			if h.s3PutErr.Load() {
				http.Error(w, "injected PUT failure", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			h.s3Mu.Lock()
			delete(h.s3Objs, r.URL.Path)
			h.s3Mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			if r.URL.Path == "/cela-state" && r.URL.Query().Get("list-type") == "2" {
				type object struct{ Key string }
				var page struct {
					XMLName  xml.Name `xml:"ListBucketResult"`
					Contents []object
				}
				for _, key := range h.s3Keys(r.URL.Query().Get("prefix")) {
					page.Contents = append(page.Contents, object{key})
				}
				_ = xml.NewEncoder(w).Encode(page)
				return
			}
			h.s3Mu.Lock()
			data, ok := h.s3Objs[r.URL.Path]
			h.s3Mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		}
	}))
	t.Cleanup(s3Srv.Close)

	if !allowLocalState {
		if err := st.PutS3Config(context.Background(), model.S3Config{
			Endpoint:  s3Srv.URL,
			Bucket:    "cela-state",
			Region:    "us-east-1",
			AccessKey: "ak",
			SecretKey: "sk",
		}); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	h.cancelFn = cancel
	t.Cleanup(cancel)

	h.srv = newTestNode(t, Config{
		Name:             "node-1",
		DataDir:          dataDir,
		RunDir:           sockDir,
		ProxyBridgePort:  3128,
		AllowLocalState:  allowLocalState,
		RenewInterval:    500 * time.Millisecond,
		SelfFenceTimeout: 15 * time.Second,
		ClaimTTLSeconds:  25,
	}, bundle, st, sdSock)

	go h.srv.runEventWriter(ctx)
	return h
}

// testMemBudgetMiB has room for seven default sandboxes and spares tests /proc/meminfo.
const testMemBudgetMiB = 4096

// setOwnedStarting makes s own a sandbox of the default size that it never had to admit.
func (s *Server) setOwnedStarting(name string, claim model.Claim, sentAt time.Duration, generation int64, port int, runCtx context.Context, runCancel context.CancelFunc) {
	if !s.trySetOwnedStarting(name, claim, sentAt, generation, port, runtime.SandboxMemoryChargeMiB(0), runCtx, runCancel) {
		panic("test node has no memory left for " + name)
	}
}

// newTestNode builds one server; nodes sharing bundle and st form a cluster.
func newTestNode(t *testing.T, cfg Config, bundle *pki.Bundle, st *store.Store, sandboxdSock string) *Server {
	t.Helper()
	caPool := x509.NewCertPool()
	caPool.AddCert(bundle.CACert)
	memBudgetMiB := cfg.MemoryBudgetMiB
	if !cfg.ControlOnly && memBudgetMiB == 0 {
		memBudgetMiB = testMemBudgetMiB
	}
	s := &Server{
		cfg:            cfg,
		memBudgetMiB:   memBudgetMiB,
		defaultGrace:   200 * time.Millisecond,
		applyWait:      15 * time.Second,
		pki:            bundle,
		clusterID:      clusterID(bundle),
		store:          st,
		sandboxd:       sandboxd.NewClient(sandboxdSock),
		nodeHTTPClient: &http.Client{Transport: newNodeTransport(caPool, bundle.ServerCert)},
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
		imageErr:       make(map[string]string),
	}
	px, err := proxy.New(proxy.Options{
		Minter:     pki.NewCertMinter(bundle.CACert, bundle.CAKey),
		OnEvent:    s.enqueueEvent,
		OwnerCheck: s.isOwnedValid,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.proxy = px
	return s
}

func TestCommitSymlinkRejectedEndToEnd(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	sbDir := h.srv.stateDir("sym")
	if err := os.MkdirAll(sbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(h.srv.cfg.DataDir, "pki", "admin.key")
	if err := os.Symlink(secretFile, filepath.Join(sbDir, ".commit")); err != nil {
		t.Fatal(err)
	}

	claim, err := h.srv.store.AcquireClaim(ctx, "sym", "node-1", 25)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	h.srv.setOwnedStarting("sym", claim, clock.BootNow(), 1, 0, runCtx, runCancel)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go h.srv.runStateWatcher(runCtx, "sym", claim, 1024*1024, stopCh, doneCh)

	time.Sleep(500 * time.Millisecond)
	close(stopCh)
	<-doneCh

	if _, err := os.Stat(filepath.Join(sbDir, ".committed")); !os.IsNotExist(err) {
		t.Fatalf("expected .committed NOT created on symlink .commit, err=%v", err)
	}
	events, err := h.srv.store.ListEvents(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Type == model.EventStateSaveFailed && strings.Contains(ev.Detail, "not a regular file") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected state.save_failed event for symlink .commit, got %+v", events)
	}
}

func TestDeleteAndReapplyFencesStaleRenew(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	sb, _, _ := model.ManifestToModel(model.SandboxManifest{Sandbox: "r1", Image: "alpine:3.21", Memory: "512Mi"}, time.Now().UTC())
	if _, err := h.srv.store.ApplySandbox(ctx, sb, nil); err != nil {
		t.Fatal(err)
	}
	claim, err := h.srv.store.AcquireClaim(ctx, "r1", "node-1", 25)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, runCancel := context.WithCancel(ctx)
	h.srv.setOwnedStarting("r1", claim, clock.BootNow(), 1, 0, runCtx, runCancel)
	_, err = h.srv.sandboxd.Start(ctx, runtime.StartRequest{Name: "r1", ImageRef: "alpine:3.21", OCIDir: "/tmp"})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate delete + rapid re-apply.
	if _, _, err := h.srv.store.DeleteSandbox(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.store.ApplySandbox(ctx, sb, nil); err != nil {
		t.Fatal(err)
	}

	h.srv.renewOne(ctx, "r1", claim)
	if h.srv.isLocallyOwned("r1") {
		t.Fatal("expected stale owner fenced immediately after delete+reapply")
	}
	if h.fake.stops("r1") < 1 {
		t.Fatalf("expected fake sandboxd Stop called on fence, got %d", h.fake.stops("r1"))
	}
}

func TestExit0RetriesOnTransientS3Failure(t *testing.T) {
	h := newTestServer(t, false)
	ctx := context.Background()
	sb, _, _ := model.ManifestToModel(model.SandboxManifest{Sandbox: "job", Image: "alpine:3.21", Memory: "512Mi", State: "1Mi"}, time.Now().UTC())
	sb, err := h.srv.store.ApplySandbox(ctx, sb, nil)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := h.srv.store.AcquireClaim(ctx, "job", "node-1", 25)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.srv.stateDir("job"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.srv.stateDir("job"), "out.txt"), []byte("done"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCtx, runCancel := context.WithCancel(ctx)
	h.srv.setOwnedStarting("job", claim, clock.BootNow(), sb.Generation, 0, runCtx, runCancel)
	boxID, err := h.srv.sandboxd.Start(ctx, runtime.StartRequest{Name: "job", ImageRef: "alpine:3.21", OCIDir: "/tmp"})
	if err != nil {
		t.Fatal(err)
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	close(doneCh)
	h.srv.markOwnedStarted("job", claim.Revision, boxID, stopCh, doneCh)
	h.fake.setExited("job", 0)

	// Fail S3: reconcileOnce must NOT mark finished or release ownership.
	h.s3Fail.Store(true)
	reconcileAndFinish(t, h.srv)
	got, _ := h.srv.store.GetSandbox(ctx, "job")
	if got.DesiredState == model.DesiredFinished || got.Status == model.StatusFinished {
		t.Fatalf("sandbox prematurely marked finished despite S3 error: %+v", got)
	}
	if !h.srv.isLocallyOwned("job") {
		t.Fatal("expected sandbox to remain owned for exit-0 retry")
	}

	// Recover S3: next reconcileOnce saves and marks finished.
	h.s3Fail.Store(false)
	reconcileAndFinish(t, h.srv)
	got, _ = h.srv.store.GetSandbox(ctx, "job")
	if got.DesiredState != model.DesiredFinished || got.Status != model.StatusFinished || got.LatestStateKey == "" {
		t.Fatalf("expected sandbox saved and finished after S3 recovery, got %+v", got)
	}
}

func TestSpecChangeRestartsGrantOnlyDoesNot(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()

	sb, g1, _ := model.ManifestToModel(model.SandboxManifest{
		Sandbox: "svc", Image: "alpine:3.21", Memory: "512Mi", Cmd: []string{"echo", "v1"},
		Grants: []model.GrantSpec{{Host: "example.com"}},
	}, time.Now().UTC())
	sb, err := h.srv.store.ApplySandbox(ctx, sb, g1)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := h.srv.store.AcquireClaim(ctx, "svc", "node-1", 25)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, runCancel := context.WithCancel(ctx)
	h.srv.setOwnedStarting("svc", claim, clock.BootNow(), sb.Generation, 0, runCtx, runCancel)
	boxID, _ := h.srv.sandboxd.Start(ctx, runtime.StartRequest{Name: "svc", ImageRef: "alpine:3.21", OCIDir: "/tmp"})
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	close(doneCh)
	h.srv.markOwnedStarted("svc", claim.Revision, boxID, stopCh, doneCh)

	// Grant-only apply must NOT stop the sandbox.
	sbGrant, g2, _ := model.ManifestToModel(model.SandboxManifest{
		Sandbox: "svc", Image: "alpine:3.21", Memory: "512Mi", Cmd: []string{"echo", "v1"},
		Grants: []model.GrantSpec{{Host: "example.com"}, {Host: "example.org"}},
	}, time.Now().UTC())
	if _, err := h.srv.store.ApplySandbox(ctx, sbGrant, g2); err != nil {
		t.Fatal(err)
	}
	h.srv.reconcileOnce(ctx)
	if h.fake.stops("svc") != 0 || !h.srv.isLocallyOwned("svc") {
		t.Fatalf("grant-only change unexpectedly stopped sandbox (stops=%d)", h.fake.stops("svc"))
	}

	// Spec change bumps Generation -> reconcileOnce stops the old box cleanly.
	sbSpec, g3, _ := model.ManifestToModel(model.SandboxManifest{
		Sandbox: "svc", Image: "alpine:3.21", Memory: "512Mi", Cmd: []string{"echo", "v2"},
		Grants: []model.GrantSpec{{Host: "example.com"}},
	}, time.Now().UTC())
	if _, err := h.srv.store.ApplySandbox(ctx, sbSpec, g3); err != nil {
		t.Fatal(err)
	}
	h.srv.reconcileOnce(ctx)
	waitFor(t, "spec change to stop sandbox", func() bool {
		return h.fake.stops("svc") == 1 && !h.srv.isLocallyOwned("svc")
	})
}

func TestEventFloodAggregation(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()

	for range 500 {
		h.srv.enqueueEvent(model.Event{
			Type:    model.EventEgressBlocked,
			Sandbox: "noisy",
			Host:    "blocked.example",
			Port:    443,
			Detail:  "no grant",
		})
	}
	h.srv.flushAggregatedEvents()
	time.Sleep(150 * time.Millisecond)

	events, err := h.srv.store.ListEvents(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var blocked []model.Event
	for _, ev := range events {
		if ev.Type == model.EventEgressBlocked && ev.Sandbox == "noisy" {
			blocked = append(blocked, ev)
		}
	}
	if len(blocked) != 2 {
		t.Fatalf("expected 2 aggregated events (initial + summary), got %d: %+v", len(blocked), blocked)
	}
	if !strings.Contains(blocked[1].Detail, "(x499)") {
		t.Fatalf("expected summary count (x499), got %q", blocked[1].Detail)
	}
}

func TestDeleteSecret(t *testing.T) {
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	ctx := context.Background()
	applySandbox(t, h.srv, "web", 0)
	if err := h.srv.store.PutSecret(ctx, model.Secret{Name: "api-key", Host: "example.com", Header: "X-Key", Value: "v"}); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.store.PutGrant(ctx, model.Grant{Sandbox: "web", Host: "example.com", Secret: "api-key"}); err != nil {
		t.Fatal(err)
	}
	del := func(path string, status int) {
		t.Helper()
		wantStatus(t, do(t, ts, newRequest(t, h.srv, http.MethodDelete, ts.URL+path, nil)), status)
	}

	del("/v1/secrets/BAD", http.StatusBadRequest)
	del("/v1/secrets/api-key", http.StatusConflict)
	if _, err := h.srv.store.GetSecret(ctx, "api-key"); err != nil {
		t.Fatalf("secret in use was deleted: %v", err)
	}
	del("/v1/sandboxes/web/grants/example.com", http.StatusNoContent)
	del("/v1/sandboxes/web/grants/example.com", http.StatusNotFound)
	del("/v1/secrets/api-key", http.StatusNoContent)
	del("/v1/secrets/api-key", http.StatusNotFound)
}

func TestStaleStateKeys(t *testing.T) {
	key := func(rev, ts int) string { return fmt.Sprintf("state/a/rev-%d-%d-aabbccdd.tar.gz", rev, ts) }
	keys := []string{
		key(9, 100), key(10, 100), key(9, 99), key(8, 1000),
		"state/a/notes.txt", "state/a/rev-x-1-aa.tar.gz", "state/a/rev-1-2.tar.gz", "state/a/rev-1-2-aa.tar.gz.tmp.ff",
	}
	for _, tc := range []struct {
		name, keep string
		n          int
		want       []string
	}{
		{"numeric rev first, then timestamp", key(10, 100), 2, []string{key(9, 99), key(8, 1000)}},
		{"keepKey survives when oldest", key(8, 1000), 2, []string{key(9, 99)}},
		{"nothing past the limit", key(8, 1000), 4, nil},
	} {
		if got := staleStateKeys(keys, tc.keep, tc.n); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// saveStates commits n snapshots of a running sandbox and returns their keys.
func saveStates(t *testing.T, s *Server, name string, claim model.Claim, n int) []string {
	t.Helper()
	if err := os.MkdirAll(s.stateDir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for i := range n {
		if err := os.WriteFile(filepath.Join(s.stateDir(name), "n"), []byte{byte(i)}, 0o644); err != nil {
			t.Fatal(err)
		}
		key, err := s.saveSandboxState(context.Background(), name, claim, 1<<20, "")
		if err != nil {
			t.Fatal(err)
		}
		s.pruneSandboxStateArchives(name, key, maxStateSnapshots)
		keys = append(keys, key)
	}
	return keys
}

func TestStateRetentionPrunesOldSnapshots(t *testing.T) {
	for mode, local := range map[string]bool{"s3": false, "local": true} {
		t.Run(mode, func(t *testing.T) {
			h := newTestServer(t, local)
			claim := runSandbox(t, h.srv, "job", 0)
			want := saveStates(t, h.srv, "job", claim, 7)[2:]

			got, err := h.srv.listStateArchives(context.Background(), "job")
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("kept %v, want the 5 newest %v", got, want)
			}
			if !local && !slices.Equal(h.s3Keys(""), want) {
				t.Fatalf("bucket holds %v, want %v", h.s3Keys(""), want)
			}
		})
	}
}

func TestRejectedSaveDeletesArchive(t *testing.T) {
	h := newTestServer(t, false)
	ctx := context.Background()
	claim := runSandbox(t, h.srv, "job", 0)
	if err := os.MkdirAll(h.srv.stateDir("job"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The claim is gone from the store, but this node does not know yet.
	if _, _, err := h.srv.store.DeleteSandbox(ctx, "job"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.saveSandboxState(ctx, "job", claim, 1<<20, ""); !errors.Is(err, store.ErrClaimLost) {
		t.Fatalf("save err = %v, want ErrClaimLost", err)
	}
	if keys := h.s3Keys(""); len(keys) != 0 {
		t.Fatalf("uncommitted archive left behind: %v", keys)
	}
}

func TestDeleteSandboxCleansUpS3State(t *testing.T) {
	h := newTestServer(t, false)
	ts := serveNode(t, h.srv)
	saveStates(t, h.srv, "job", runSandbox(t, h.srv, "job", 0), 2)
	// "job-2" shares the name prefix and must survive.
	other := saveStates(t, h.srv, "job-2", runSandbox(t, h.srv, "job-2", 0), 1)
	localDir := filepath.Join(h.srv.cfg.DataDir, "local-state", "state", "job")
	if err := os.MkdirAll(localDir, 0o700); err != nil {
		t.Fatal(err)
	}

	wantStatus(t, do(t, ts, newRequest(t, h.srv, http.MethodDelete, ts.URL+"/v1/sandboxes/job", nil)), http.StatusNoContent)
	if got := h.s3Keys(""); !slices.Equal(got, other) {
		t.Fatalf("bucket holds %v, want only %v", got, other)
	}
	if _, err := os.Stat(localDir); !os.IsNotExist(err) {
		t.Fatalf("local state not removed: %v", err)
	}

	// An encoded traversal must not reach RemoveAll.
	wantStatus(t, do(t, ts, newRequest(t, h.srv, http.MethodDelete, ts.URL+"/v1/sandboxes/..%2F..", nil)), http.StatusBadRequest)
}

func getSandbox(t *testing.T, s *Server, name string) model.Sandbox {
	t.Helper()
	sb, err := s.store.GetSandbox(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// reconcileAndFinish also waits for the exit-0 saves that reconcileOnce started.
func reconcileAndFinish(t *testing.T, s *Server) {
	t.Helper()
	s.reconcileOnce(context.Background())
	waitFor(t, "exit-0 saves", func() bool {
		return !slices.ContainsFunc(s.snapshotOwned(), func(o *ownedSandbox) bool { return o.finishing })
	})
}

func claimHeld(t *testing.T, s *Server, claim model.Claim) bool {
	t.Helper()
	held, err := s.store.VerifyClaim(context.Background(), claim.Sandbox, claim.Revision)
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// skipImagePulls keeps reconcileOnce from pulling the test image or starting sandboxes.
func skipImagePulls(s *Server) {
	s.mu.Lock()
	s.imageState["alpine:3.21"] = "pulling"
	s.mu.Unlock()
}

// runExited runs a sandbox with one file in /state whose box has exited with code 0.
func runExited(t *testing.T, h *testServerHarness, name string) model.Claim {
	t.Helper()
	claim := runSandbox(t, h.srv, name, 0)
	h.fake.addBox(runtime.BoxStatus{Name: name, BoxID: "box-" + name})
	h.fake.setExited(name, 0)
	if err := os.MkdirAll(h.srv.stateDir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.srv.stateDir(name), "out.txt"), []byte("done"), 0o644); err != nil {
		t.Fatal(err)
	}
	return claim
}

func TestFailedStopKeepsClaimAndRetriesWithoutEtcd(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	claim := runSandbox(t, h.srv, "web", 0)

	h.fake.failStop.Store(true)
	h.srv.stopAndRelease(ctx, "web", claim)
	if !claimHeld(t, h.srv, claim) {
		t.Fatal("claim released while the box may still run")
	}
	if h.srv.isLocallyOwned("web") || !h.srv.isPendingStop("web") {
		t.Fatalf("owned=%v pendingStop=%v, want a pending stop only", h.srv.isLocallyOwned("web"), h.srv.isPendingStop("web"))
	}

	_ = h.srv.store.Client().Close()
	if _, err := h.srv.store.ListSandboxes(ctx); err == nil {
		t.Fatal("etcd still reachable")
	}
	h.fake.failStop.Store(false)
	h.srv.reconcileOnce(ctx)
	if h.fake.stops("web") != 1 || h.srv.isPendingStop("web") {
		t.Fatalf("stops=%d pendingStop=%v, want the stop retried without etcd", h.fake.stops("web"), h.srv.isPendingStop("web"))
	}
}

func TestAbortStartKeepsClaimWhenStopFails(t *testing.T) {
	h := newTestServer(t, true)
	for name, failStop := range map[string]bool{"stopped": false, "stuck": true} {
		claim := claimStarting(t, h.srv, name, 0)
		h.fake.failStop.Store(failStop)
		h.srv.abortStart(name, claim, 1, runtime.SandboxMemoryChargeMiB(0), func() {}, errors.New("boom"))
		if held := claimHeld(t, h.srv, claim); held != failStop || h.srv.isPendingStop(name) != failStop {
			t.Errorf("%s: claim held=%v pendingStop=%v, want both %v", name, held, h.srv.isPendingStop(name), failStop)
		}
		if sb := getSandbox(t, h.srv, name); sb.Status != model.StatusError || sb.Error != "boom" || h.srv.isLocallyOwned(name) {
			t.Errorf("%s: start error not recorded: %+v", name, sb)
		}
	}
}

func TestSandboxdRestart(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	skipImagePulls(h.srv)
	purge := func(want int) {
		t.Helper()
		if !h.srv.purgeOrphans(ctx) || h.fake.purgeCount() != want {
			t.Fatalf("purges = %d, want %d", h.fake.purgeCount(), want)
		}
	}
	purge(1)
	purge(1)

	claim := runSandbox(t, h.srv, "web", 0)
	claimStarting(t, h.srv, "booting", 0)
	h.fake.failStatus.Store(true)
	h.srv.reconcileOnce(ctx)
	if !h.srv.isLocallyOwned("web") {
		t.Fatal("sandbox dropped although its status is unknown")
	}
	purge(2)

	// sandboxd is back but lost the box.
	h.fake.failStatus.Store(false)
	h.srv.reconcileOnce(ctx)
	if h.srv.isLocallyOwned("web") || claimHeld(t, h.srv, claim) {
		t.Fatal("sandbox without a box still owned")
	}
	if sb := getSandbox(t, h.srv, "web"); sb.CrashCount != 1 || !h.srv.inBackoff("web") {
		t.Fatalf("missing box not recorded as a crash: %+v", sb)
	}
	if !h.srv.isLocallyOwned("booting") {
		t.Fatal("a sandbox that is still starting has no box yet and must be left alone")
	}
	purge(3)

	deadline := time.Now().Add(streamTimeout)
	for {
		events, err := h.srv.store.ListEvents(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(events, func(ev model.Event) bool {
			return ev.Type == model.EventSandboxExited && ev.Sandbox == "web" && ev.Detail == "box_missing"
		}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no box_missing event in %+v", events)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestReconcileRemovesStaleBoxes(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	skipImagePulls(h.srv)
	for name, node := range map[string]string{
		"orphan": "node-1", "moved": "node-1", "finished": "node-1", "booting": "node-1", "elsewhere": "node-2",
	} {
		sb := applySandbox(t, h.srv, name, 0)
		sb.Node = node
		if err := h.srv.store.PutSandbox(ctx, sb); err != nil {
			t.Fatal(err)
		}
		h.fake.addBox(runtime.BoxStatus{Name: name, Running: true})
	}
	h.fake.addBox(runtime.BoxStatus{Name: "deleted", Running: true})
	h.fake.setExited("moved", 0)
	h.fake.setExited("finished", 0)
	h.fake.setExited("elsewhere", 0)
	if _, err := h.srv.store.AcquireClaim(ctx, "moved", "node-2", 25); err != nil {
		t.Fatal(err)
	}
	h.srv.tryMarkClaiming("booting", runtime.SandboxMemoryChargeMiB(0))

	h.srv.reconcileOnce(ctx)
	for name, want := range map[string]int{"orphan": 1, "moved": 1, "deleted": 1, "elsewhere": 1, "finished": 0, "booting": 0} {
		if got := h.fake.stops(name); got != want {
			t.Errorf("%s: %d stops, want %d", name, got, want)
		}
	}
}

func TestExit0RetriesOnS3ConfigError(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	skipImagePulls(h.srv)
	runExited(t, h, "job")

	// An unreadable config must not be mistaken for "S3 is not configured".
	const key = "/config/s3"
	if _, err := h.srv.store.Client().Put(ctx, key, "garbage"); err != nil {
		t.Fatal(err)
	}
	reconcileAndFinish(t, h.srv)
	if sb := getSandbox(t, h.srv, "job"); sb.DesiredState != model.DesiredRunning || !h.srv.isLocallyOwned("job") {
		t.Fatalf("finished without saving its state: %+v", sb)
	}

	if _, err := h.srv.store.Client().Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	reconcileAndFinish(t, h.srv)
	if sb := getSandbox(t, h.srv, "job"); sb.Status != model.StatusFinished || sb.LatestStateKey == "" {
		t.Fatalf("not saved and finished after recovery: %+v", sb)
	}
}

func TestExit0InvalidStateFinishesWithError(t *testing.T) {
	h := newTestServer(t, true)
	skipImagePulls(h.srv)
	claim := runExited(t, h, "job")
	if err := os.Symlink("/etc/passwd", filepath.Join(h.srv.stateDir("job"), "link")); err != nil {
		t.Fatal(err)
	}
	reconcileAndFinish(t, h.srv)
	sb := getSandbox(t, h.srv, "job")
	if sb.DesiredState != model.DesiredFinished || sb.Status != model.StatusError || sb.Error == "" {
		t.Fatalf("invalid state not reported: %+v", sb)
	}
	if h.srv.isLocallyOwned("job") || claimHeld(t, h.srv, claim) {
		t.Fatal("sandbox still owned, so the save would be retried forever")
	}
}

func TestExit0AfterSpecChangeDoesNotFinishNewSpec(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	claim := runExited(t, h, "job")
	o := h.srv.snapshotOwned()[0]
	// Applied after reconcileOnce listed the sandboxes.
	next := applySandbox(t, h.srv, "job", testPort)

	h.srv.finishExited(ctx, o, 1<<20, "", runtime.BoxStatus{Name: "job", BoxID: "box-job", Exited: true})
	sb := getSandbox(t, h.srv, "job")
	if sb.DesiredState != model.DesiredRunning || sb.Generation != next.Generation || sb.LatestStateKey == "" {
		t.Fatalf("new spec overwritten: %+v", sb)
	}
	if h.srv.isLocallyOwned("job") || claimHeld(t, h.srv, claim) {
		t.Fatal("old sandbox not released for the new spec")
	}
}

func TestLoadStateFallsBackToLocal(t *testing.T) {
	h := newTestServer(t, false)
	ctx := context.Background()
	const key = "state/job/rev-1-1-aabbccdd.tar.gz"
	p, err := h.srv.localStatePath(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("local"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.loadStateArchive(ctx, key, 0); !errors.Is(err, state.ErrObjectNotFound) {
		t.Fatalf("local state disabled: err = %v, want ErrObjectNotFound", err)
	}
	h.srv.cfg.AllowLocalState = true
	if got, err := h.srv.loadStateArchive(ctx, key, 0); err != nil || string(got) != "local" {
		t.Fatalf("got %q, %v, want the local archive", got, err)
	}
	if _, err := h.srv.loadStateArchive(ctx, key+"x", 0); !errors.Is(err, state.ErrObjectNotFound) {
		t.Fatalf("missing everywhere: err = %v, want ErrObjectNotFound", err)
	}
}

func TestFailedUploadIsCleanedUp(t *testing.T) {
	h := newTestServer(t, false)
	claim := runExited(t, h, "job")
	h.s3PutErr.Store(true)
	if _, err := h.srv.saveSandboxState(context.Background(), "job", claim, 1<<20, ""); err == nil {
		t.Fatal("expected the save to fail")
	}
	if keys := h.s3Keys(""); len(keys) != 0 {
		t.Fatalf("failed upload left behind: %v", keys)
	}
}

func TestEnqueueEventCleansStrings(t *testing.T) {
	s := &Server{eventCh: make(chan model.Event, 1)}
	s.enqueueEvent(model.Event{Type: model.EventStateSaveFailed, Host: strings.Repeat("h", 9999), Detail: strings.Repeat("d", 9999)})
	if ev := <-s.eventCh; len(ev.Host) != 128 || len(ev.Detail) != 256 {
		t.Fatalf("host %d bytes, detail %d bytes, want 128 and 256", len(ev.Host), len(ev.Detail))
	}
	s.enqueueEvent(model.Event{Type: model.EventStateSaveFailed, Host: "a\x00\r\n.example\x7f", Detail: "\x1b[31mżółw\t ok"})
	if ev := <-s.eventCh; ev.Host != "a.example" || ev.Detail != "[31mżółw ok" {
		t.Fatalf("host = %q, detail = %q, want no control characters", ev.Host, ev.Detail)
	}
}

// proxyAnswer returns the egress proxy's reply to a CONNECT from the sandbox with token "tok".
func proxyAnswer(s *Server, host string) string {
	req := httptest.NewRequest(http.MethodConnect, host+":443", nil)
	req.SetBasicAuth("x", "tok")
	req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
	rec := httptest.NewRecorder()
	s.proxy.ServeHTTP(rec, req)
	return rec.Body.String()
}

func TestStalePolicyReloadIgnored(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	runSandbox(t, h.srv, "web", 0)
	h.srv.proxy.RegisterSandbox("web", "tok")
	if err := h.srv.store.PutGrant(ctx, model.Grant{Sandbox: "web", Host: "granted.invalid"}); err != nil {
		t.Fatal(err)
	}
	granted := func() bool {
		return !strings.Contains(proxyAnswer(h.srv, "granted.invalid"), "not allowed by grants")
	}

	// As if a reload started later had already been applied, without the grant.
	h.srv.policyAppliedSeq = 2
	if err := h.srv.reloadPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	if granted() {
		t.Fatal("stale reload was applied")
	}
	if err := h.srv.reloadPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	if !granted() {
		t.Fatal("current reload was not applied")
	}
}

func TestWatchPolicyResyncsAfterWatchCloses(t *testing.T) {
	h := newTestServer(t, true)
	applySandbox(t, h.srv, "web", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.srv.watchPolicy(ctx)

	applied := func() (policySeq uint64, tokens int) {
		h.srv.policyMu.Lock()
		policySeq = h.srv.policyAppliedSeq
		h.srv.policyMu.Unlock()
		h.srv.tokenMu.Lock()
		defer h.srv.tokenMu.Unlock()
		return policySeq, len(h.srv.inboundTokens)
	}
	waitFor(t, "the first sync", func() bool { seq, _ := applied(); return seq > 0 })

	// Every watch channel is closed from here on, so only a resync can see the token.
	if err := h.srv.store.Client().Watcher.Close(); err != nil {
		t.Fatal(err)
	}
	before, _ := applied()
	if err := h.srv.store.PutInboundTokenHash(ctx, "web", strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a resync after the watch closed", func() bool {
		seq, tokens := applied()
		return seq > before && tokens == 1
	})
}

func TestExit0SlowS3DoesNotBlockReconcile(t *testing.T) {
	h := newTestServer(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.srv.purged = true // as after the startup purge
	skipImagePulls(h.srv)
	claim := runExited(t, h, "job")
	h.s3Hang.Store(true)

	start := time.Now()
	h.srv.reconcileOnce(ctx)
	waitFor(t, "the hung upload", func() bool { return h.s3Puts.Load() == 1 })

	// A local OCI layout lets the second sandbox start without a registry.
	image := t.TempDir()
	for _, f := range []string{"oci-layout", "index.json"} {
		if err := os.WriteFile(filepath.Join(image, f), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.srv.mu.Lock()
	h.srv.imageState[image] = "ready"
	h.srv.mu.Unlock()
	next, _, err := model.ManifestToModel(model.SandboxManifest{Sandbox: "next", Image: image}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.store.ApplySandbox(ctx, next, nil); err != nil {
		t.Fatal(err)
	}
	h.srv.markPendingStop("stuck", runtime.SandboxMemoryChargeMiB(0))
	h.srv.reconcileOnce(ctx)
	if h.fake.stops("stuck") != 1 || h.srv.isPendingStop("stuck") {
		t.Fatal("pending stop not retried during a slow save")
	}
	waitFor(t, "the second sandbox", func() bool { return getSandbox(t, h.srv, "next").Status == model.StatusRunning })
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("reconcile was held up for %v", d)
	}
	if n := h.s3Puts.Load(); n != 1 {
		t.Fatalf("%d uploads, want only one save in flight", n)
	}

	// Losing the claim aborts the upload at once.
	h.srv.fenceSandbox("job", claim.Revision, "test")
	select {
	case <-h.s3Gone:
	case <-time.After(5 * time.Second):
		t.Fatal("fencing did not cancel the exit-0 save")
	}
	if sb := getSandbox(t, h.srv, "job"); sb.DesiredState != model.DesiredRunning || sb.LatestStateKey != "" {
		t.Fatalf("fenced sandbox was saved or finished: %+v", sb)
	}
}

func TestExit0SavePrunesOldSnapshots(t *testing.T) {
	h := newTestServer(t, false)
	skipImagePulls(h.srv)
	claim := runExited(t, h, "job")
	saveStates(t, h.srv, "job", claim, maxStateSnapshots)
	reconcileAndFinish(t, h.srv)
	keys := h.s3Keys("")
	if last := getSandbox(t, h.srv, "job").LatestStateKey; len(keys) != maxStateSnapshots || !slices.Contains(keys, last) {
		t.Fatalf("bucket holds %v, want the %d newest including %s", keys, maxStateSnapshots, last)
	}
}

func TestAckCommitSkippedAfterRestart(t *testing.T) {
	h := newTestServer(t, true)
	// This claim stands for the restarted sandbox, which is owned and valid.
	runSandbox(t, h.srv, "job", 0)
	dir := h.srv.stateDir("job")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldRun, cancel := context.WithCancel(context.Background())
	cancel()
	if err := h.srv.ackCommit(oldRun, "job", "v1"); !errors.Is(err, store.ErrClaimLost) {
		t.Fatalf("ack of the old run: err = %v, want ErrClaimLost", err)
	}
	if err := h.srv.ackCommit(context.Background(), "not-owned", "v1"); !errors.Is(err, store.ErrClaimLost) {
		t.Fatalf("ack without a claim: err = %v, want ErrClaimLost", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".committed")); !os.IsNotExist(err) {
		t.Fatalf("stale ack written: %v", err)
	}
	if err := h.srv.ackCommit(context.Background(), "job", "v1"); err != nil {
		t.Fatal(err)
	}
}

func TestCommittedWriteErrorBacksOff(t *testing.T) {
	h := newTestServer(t, false)
	claim := runSandbox(t, h.srv, "job", 0)
	dir := h.srv.stateDir("job")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".commit"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The ack cannot be written to a read-only directory. Root can still write it, so as
	// root this test does not reach the backoff.
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go h.srv.runStateWatcher(ctx, "job", claim, 1<<20, make(chan struct{}), done)
	defer func() { cancel(); <-done }()

	waitFor(t, "the first upload", func() bool { return h.s3Puts.Load() > 0 })
	time.Sleep(900 * time.Millisecond)
	// Without a backoff every 200 ms tick uploads again.
	if n := h.s3Puts.Load(); n > 2 {
		t.Fatalf("%d uploads within a second", n)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the ack", func() bool {
		data, _ := os.ReadFile(filepath.Join(dir, ".committed"))
		return string(data) == "v1\n"
	})
}

func TestCorruptSecretDoesNotBlockRevocation(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	runSandbox(t, h.srv, "web", 0)
	h.srv.proxy.RegisterSandbox("web", "tok")
	if err := h.srv.store.PutSecret(ctx, model.Secret{Name: "key", Host: "secret.invalid", Header: "X-Key", Value: "v"}); err != nil {
		t.Fatal(err)
	}
	for _, g := range []model.Grant{
		{Sandbox: "web", Host: "revoked.invalid"},
		{Sandbox: "web", Host: "secret.invalid", Secret: "key"},
	} {
		if err := h.srv.store.PutGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.srv.reloadPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	if got := proxyAnswer(h.srv, "revoked.invalid"); strings.Contains(got, "not allowed by grants") {
		t.Fatalf("grant not applied: %s", got)
	}

	if _, err := h.srv.store.Client().Put(ctx, "/secrets/key", "garbage"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.store.DeleteGrant(ctx, "web", "revoked.invalid", 443); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.reloadPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	if got := proxyAnswer(h.srv, "revoked.invalid"); !strings.Contains(got, "not allowed by grants") {
		t.Fatalf("revoked grant still works: %s", got)
	}
	if got := proxyAnswer(h.srv, "secret.invalid"); !strings.Contains(got, "secret not found") {
		t.Fatalf("grant with an unreadable secret did not fail closed: %s", got)
	}
}

func TestRemoveGrantRejectsInvalidPort(t *testing.T) {
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	ctx := context.Background()
	applySandbox(t, h.srv, "web", 0)
	if err := h.srv.store.PutGrant(ctx, model.Grant{Sandbox: "web", Host: "example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"99999", "0", "-1", "abc", ""} {
		url := ts.URL + "/v1/sandboxes/web/grants/example.com?port=" + port
		wantStatus(t, do(t, ts, newRequest(t, h.srv, http.MethodDelete, url, nil)), http.StatusBadRequest)
	}
	if grants, err := h.srv.store.ListGrantsForSandbox(ctx, "web"); err != nil || len(grants) != 1 {
		t.Fatalf("grants = %v, %v; want the grant on port 443 kept", grants, err)
	}
}

func TestReconcileHealsMissedRunningStatus(t *testing.T) {
	h := newTestServer(t, true)
	skipImagePulls(h.srv)
	runSandbox(t, h.srv, "web", 0)
	h.fake.addBox(runtime.BoxStatus{Name: "web", BoxID: "box-web", Running: true})
	if sb := getSandbox(t, h.srv, "web"); sb.Status != model.StatusPending {
		t.Fatalf("status = %s, want pending", sb.Status)
	}
	h.srv.reconcileOnce(context.Background())
	if sb := getSandbox(t, h.srv, "web"); sb.Status != model.StatusRunning || sb.BoxID != "box-web" || sb.Node != "node-1" {
		t.Fatalf("status not healed: %+v", sb)
	}
}

func TestAmbiguousFinishKeepsLogBox(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	skipImagePulls(h.srv)
	claim := runExited(t, h, "job")
	// The update was committed, but this node never saw the reply.
	if ok, err := h.srv.store.FinishSandboxIfClaimed(ctx, "job", "node-1", "box-job", 0, claim.Revision, 1); err != nil || !ok {
		t.Fatalf("finish: ok=%v err=%v", ok, err)
	}
	h.srv.reconcileOnce(ctx)
	if h.srv.isLocallyOwned("job") || claimHeld(t, h.srv, claim) {
		t.Fatal("finished sandbox not released")
	}
	if n := h.fake.stops("job"); n != 0 {
		t.Fatal("exited box removed together with its logs")
	}
}

func TestLogBoxSurvivesStatusError(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	skipImagePulls(h.srv)
	runExited(t, h, "job")
	h.srv.purgeOrphans(ctx)
	reconcileAndFinish(t, h.srv)

	hasBox := func() bool {
		h.fake.mu.Lock()
		defer h.fake.mu.Unlock()
		_, ok := h.fake.boxes["job"]
		return ok
	}
	h.fake.failStatus.Store(true)
	h.srv.reconcileOnce(ctx)
	h.srv.purgeOrphans(ctx)
	if h.fake.purgeCount() != 2 || !hasBox() {
		t.Fatalf("purges=%d box=%v, want the exited box kept by a second purge", h.fake.purgeCount(), hasBox())
	}

	// After a real sandboxd restart the logs are gone, so what is left must be purged.
	h.fake.failStatus.Store(false)
	h.fake.mu.Lock()
	delete(h.fake.boxes, "job")
	h.fake.mu.Unlock()
	h.srv.reconcileOnce(ctx)
	if h.srv.purged || slices.Contains(h.srv.purgeKeepNames(), "job") {
		t.Fatal("lost box still protected from the purge")
	}
}

func TestReconcileFencesReplacedClaim(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	skipImagePulls(h.srv)
	runSandbox(t, h.srv, "web", 0)
	h.fake.addBox(runtime.BoxStatus{Name: "web", BoxID: "box-web", Running: true})
	if _, _, err := h.srv.store.DeleteSandbox(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	applySandbox(t, h.srv, "web", 0)
	// The renewal ticker is not running, so only the reconciler can notice.
	h.srv.reconcileOnce(ctx)
	waitFor(t, "the old box to be fenced", func() bool { return !h.srv.isLocallyOwned("web") && h.fake.stops("web") > 0 })
}
