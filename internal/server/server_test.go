package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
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
	"github.com/gscode1/cela2/internal/store"
)

type fakeSandboxd struct {
	mu       sync.Mutex
	seq      int
	boxes    map[string]runtime.BoxStatus
	stopHits map[string]int
	targets  map[string]string // sandbox -> address of the test app standing in for its guest port
	ln       net.Listener
	srv      *http.Server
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
		ln:       ln,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/start", func(w http.ResponseWriter, r *http.Request) {
		var req runtime.StartRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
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
		delete(f.boxes, name)
		f.stopHits[name]++
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		out := make([]runtime.BoxStatus, 0, len(f.boxes))
		for _, st := range f.boxes {
			out = append(out, st)
		}
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /v1/purge", func(w http.ResponseWriter, _ *http.Request) {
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

func (f *fakeSandboxd) stops(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopHits[name]
}

type testServerHarness struct {
	srv      *Server
	fake     *fakeSandboxd
	s3Fail   atomic.Bool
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

	h := &testServerHarness{fake: fake, s3Objs: make(map[string][]byte)}
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.s3Fail.Load() {
			http.Error(w, "injected S3 failure", http.StatusInternalServerError)
			return
		}
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusOK)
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
			h.s3Mu.Lock()
			h.s3Objs[r.URL.Path] = buf
			h.s3Mu.Unlock()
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

// newTestNode builds one server; nodes sharing bundle and st form a cluster.
func newTestNode(t *testing.T, cfg Config, bundle *pki.Bundle, st *store.Store, sandboxdSock string) *Server {
	t.Helper()
	caPool := x509.NewCertPool()
	caPool.AddCert(bundle.CACert)
	s := &Server{
		cfg:            cfg,
		pki:            bundle,
		store:          st,
		sandboxd:       sandboxd.NewClient(sandboxdSock),
		nodeHTTPClient: &http.Client{Transport: newNodeTransport(caPool, bundle.ServerCert)},
		eventCh:        make(chan model.Event, 512),
		reconcileCh:    make(chan struct{}, 1),
		aggSeen:        make(map[aggKey]struct{}),
		aggCounts:      make(map[aggKey]int),
		inboundTokens:  make(map[string]*inboundTokenEntry),
		owned:          make(map[string]*ownedSandbox),
		pendingStop:    make(map[string]bool),
		claiming:       make(map[string]bool),
		backoffUntil:   make(map[string]time.Time),
		imageState:     make(map[string]string),
		imageRetry:     make(map[string]time.Time),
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
	if err := h.srv.store.DeleteSandbox(ctx, "r1"); err != nil {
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
	h.srv.reconcileOnce(ctx)
	got, _ := h.srv.store.GetSandbox(ctx, "job")
	if got.DesiredState == model.DesiredFinished || got.Status == model.StatusFinished {
		t.Fatalf("sandbox prematurely marked finished despite S3 error: %+v", got)
	}
	if !h.srv.isLocallyOwned("job") {
		t.Fatal("expected sandbox to remain owned for exit-0 retry")
	}

	// Recover S3: next reconcileOnce saves and marks finished.
	h.s3Fail.Store(false)
	h.srv.reconcileOnce(ctx)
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
	if h.fake.stops("svc") != 1 || h.srv.isLocallyOwned("svc") {
		t.Fatalf("spec change did not stop sandbox (stops=%d owned=%v)", h.fake.stops("svc"), h.srv.isLocallyOwned("svc"))
	}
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
		{"numeric rev breaks timestamp ties", key(8, 1000), 2, []string{key(9, 100), key(9, 99)}},
		{"keepKey survives when oldest", key(9, 99), 2, []string{key(9, 100)}},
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
	if err := h.srv.store.DeleteSandbox(ctx, "job"); err != nil {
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
