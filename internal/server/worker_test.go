package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/sandboxd"
	"github.com/gscode1/cela2/internal/store"
	clientv3 "go.etcd.io/etcd/client/v3"
)

// testCluster holds what the nodes of a cluster started with Run share.
type testCluster struct {
	bundle     *pki.Bundle
	secretsKey string
	client     *http.Client
}

func newTestCluster(t *testing.T) *testCluster {
	t.Helper()
	dir := t.TempDir()
	bundle, err := pki.EnsurePKI(filepath.Join(dir, "pki"), nil)
	if err != nil {
		t.Fatal(err)
	}
	secretsKey := filepath.Join(dir, "secrets.key")
	if _, err := pki.LoadOrCreateSecretsKey(secretsKey); err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(bundle.CACert)
	transport := newNodeTransport(caPool, bundle.ServerCert)
	t.Cleanup(transport.CloseIdleConnections)
	return &testCluster{bundle: bundle, secretsKey: secretsKey, client: &http.Client{Transport: transport}}
}

var (
	freeAddrMu sync.Mutex
	usedAddrs  = map[string]bool{}
)

// freeAddr reserves a loopback port not previously returned in this test process,
// avoiding immediate kernel reuse across consecutive calls or parallel tests.
func freeAddr(t *testing.T) string {
	t.Helper()
	freeAddrMu.Lock()
	defer freeAddrMu.Unlock()
	var held []net.Listener
	defer func() {
		for _, ln := range held {
			_ = ln.Close()
		}
	}()
	for range 64 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, ln)
		addr := ln.Addr().String()
		if !usedAddrs[addr] {
			usedAddrs[addr] = true
			return addr
		}
	}
	t.Fatal("could not find an unused loopback port")
	return ""
}

// nodeConfig prepares the directories of a node, with the PKI of the cluster installed.
func (c *testCluster) nodeConfig(t *testing.T, name string) Config {
	t.Helper()
	return c.nodeConfigWithRole(t, name, false)
}

func (c *testCluster) nodeConfigWithRole(t *testing.T, name string, worker bool) Config {
	t.Helper()
	// t.TempDir paths can exceed the unix socket length limit.
	runDir, err := os.MkdirTemp("/tmp", "c2run-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })
	dataDir := t.TempDir()
	pkiDir := filepath.Join(dataDir, "pki")
	if err := os.MkdirAll(pkiDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var certPEM, keyPEM []byte
	if worker {
		if err := os.WriteFile(filepath.Join(pkiDir, "ca.crt"), c.bundle.CACertPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		certPEM, keyPEM, err = pki.IssueWorkerCert(c.bundle.CACert, c.bundle.CAKey, name, []string{"127.0.0.1"})
	} else {
		if err := os.CopyFS(pkiDir, os.DirFS(c.bundle.Dir)); err != nil {
			t.Fatal(err)
		}
		certPEM, keyPEM, err = pki.IssueControlCert(c.bundle.CACert, c.bundle.CAKey, name, []string{"127.0.0.1"})
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkiDir, "server.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkiDir, "server.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	// Keeps Run from downloading a kernel on linux/arm64.
	if err := os.WriteFile(filepath.Join(dataDir, "krunfw-Image-arm64"), []byte("test"), 0o644); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	return Config{
		Name:            name,
		ListenAddr:      addr,
		AdvertiseURL:    "https://" + addr,
		MemoryBudgetMiB: testMemBudgetMiB,
		SecretsKeyFile:  c.secretsKey,
		DataDir:         dataDir,
		RunDir:          runDir,
	}
}

// start runs a node until the test ends and returns once its API is up.
func (c *testCluster) start(t *testing.T, cfg Config) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("node %s: %v", cfg.Name, err)
		}
	})
	waitFor(t, cfg.Name+" API", func() bool {
		select {
		case err := <-done:
			done <- nil
			t.Fatalf("node %s stopped: %v", cfg.Name, err)
		default:
		}
		resp, err := c.client.Get(cfg.AdvertiseURL + "/healthz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
}

// openStore connects to the etcd of a control node using a registered worker certificate.
func (c *testCluster) openStore(t *testing.T, endpoint string) *store.Store {
	t.Helper()
	// This helper runs after control starts; caller must have registered "worker-test" or
	// pass control's API. Fall back to control's ServerCert when running without worker RBAC.
	st, err := store.Open(store.Config{
		Endpoints:      []string{endpoint},
		SecretsKeyFile: c.secretsKey,
		ClientCAFile:   filepath.Join(c.bundle.Dir, "ca.crt"),
		ClientCertFile: filepath.Join(c.bundle.Dir, "server.crt"),
		ClientKeyFile:  filepath.Join(c.bundle.Dir, "server.key"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// call sends an admin request and returns the status and body.
func (c *testCluster) call(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.bundle.AdminKey)
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(out)
}

func (c *testCluster) nodes(t *testing.T, apiURL string) map[string]model.NodeRecord {
	t.Helper()
	status, body := c.call(t, http.MethodGet, apiURL+"/v1/nodes", "")
	if status != http.StatusOK {
		t.Fatalf("GET /v1/nodes = %d %q", status, body)
	}
	var recs []model.NodeRecord
	if err := json.Unmarshal([]byte(body), &recs); err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]model.NodeRecord, len(recs))
	for _, rec := range recs {
		byName[rec.Name] = rec
	}
	return byName
}

// applyLocalImage applies a sandbox whose image needs no registry.
func applyLocalImage(t *testing.T, st *store.Store, name string) {
	t.Helper()
	image := t.TempDir()
	for _, f := range []string{"oci-layout", "index.json"} {
		if err := os.WriteFile(filepath.Join(image, f), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sb, _, err := model.ManifestToModel(model.SandboxManifest{Sandbox: name, Image: "oci:" + image, Port: testPort}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplySandbox(context.Background(), sb, nil); err != nil {
		t.Fatal(err)
	}
}

// startWorker registers and starts "worker-1" with NO ca.key or admin.key on disk.
func (c *testCluster) startWorker(t *testing.T, controlAPI, endpoint string) (Config, *fakeSandboxd) {
	t.Helper()
	if status, body := c.call(t, http.MethodPost, controlAPI+"/v1/nodes/worker-1/register-worker", ""); status != http.StatusOK {
		t.Fatalf("register worker-1 = %d %q", status, body)
	}
	cfg := c.nodeConfigWithRole(t, "worker-1", true)
	cfg.EtcdEndpoints = []string{endpoint}
	fake := startFakeSandboxd(t, filepath.Join(cfg.RunDir, "sandboxd.sock"))
	fake.setLogs("web", "worker logs")
	startApp(t, fake, "web", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "guest "+r.URL.Path)
	}))
	c.start(t, cfg)
	return cfg, fake
}

// checkForwarding waits until worker-1 runs "web" and then reaches it through apiURL.
func (c *testCluster) checkForwarding(t *testing.T, apiURL string) {
	t.Helper()
	waitFor(t, "web to run on worker-1", func() bool {
		status, body := c.call(t, http.MethodGet, apiURL+"/v1/sandboxes", "")
		if status != http.StatusOK {
			return false
		}
		var list []model.Sandbox
		if json.Unmarshal([]byte(body), &list) != nil {
			return false
		}
		for _, sb := range list {
			if sb.Name == "web" && sb.Status == model.StatusRunning && sb.Node == "worker-1" {
				return true
			}
		}
		return false
	})
	base := apiURL + "/v1/sandboxes/web"
	for _, tc := range []struct{ method, path, body, want string }{
		{http.MethodGet, "/logs", "", "worker logs"},
		{http.MethodPost, "/exec", `{"cmd":"true"}`, `"ok"`},
		{http.MethodGet, "/http/hello", "", "guest /hello"},
	} {
		if status, body := c.call(t, tc.method, base+tc.path, tc.body); status != http.StatusOK || !strings.Contains(body, tc.want) {
			t.Errorf("%s = %d %q, want 200 with %q", tc.path, status, body, tc.want)
		}
	}
}

func (c *testCluster) applyLocalImageAPI(t *testing.T, apiURL, name string) {
	t.Helper()
	image := t.TempDir()
	for _, f := range []string{"oci-layout", "index.json"} {
		if err := os.WriteFile(filepath.Join(image, f), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	body := `{"sandbox":"` + name + `","image":"oci:` + image + `","port":3000}`
	if status, out := c.call(t, http.MethodPost, apiURL+"/v1/sandboxes", body); status != http.StatusOK {
		t.Fatalf("apply %s = %d %q", name, status, out)
	}
}

func TestWorkerRunsSandboxForControl(t *testing.T) {
	t.Parallel()
	c := newTestCluster(t)
	control := c.nodeConfig(t, "control-1")
	control.EtcdClientURL = "https://" + freeAddr(t)
	// Without a sandboxd this node never claims, so the worker always gets the sandbox.
	c.start(t, control)
	worker, _ := c.startWorker(t, control.AdvertiseURL, control.EtcdClientURL)

	waitFor(t, "both nodes to register", func() bool { return len(c.nodes(t, control.AdvertiseURL)) == 2 })
	nodes := c.nodes(t, worker.AdvertiseURL)
	for _, want := range []struct {
		cfg  Config
		role string
	}{{control, "control"}, {worker, "worker"}} {
		got := nodes[want.cfg.Name]
		if got.Role != want.role || got.APIURL != want.cfg.AdvertiseURL || time.Since(got.UpdatedAt) > time.Minute {
			t.Errorf("node %s = %+v, want role %s at %s", want.cfg.Name, got, want.role, want.cfg.AdvertiseURL)
		}
	}
	if _, err := os.Stat(filepath.Join(worker.DataDir, "etcd")); !os.IsNotExist(err) {
		t.Errorf("worker has an etcd data dir (err=%v)", err)
	}
	for _, forbidden := range []string{"ca.key", "admin.key"} {
		if _, err := os.Stat(filepath.Join(worker.DataDir, "pki", forbidden)); !os.IsNotExist(err) {
			t.Errorf("worker holds forbidden key %s (err=%v)", forbidden, err)
		}
	}

	c.applyLocalImageAPI(t, control.AdvertiseURL, "web")
	c.checkForwarding(t, control.AdvertiseURL)
}

func TestControlOnlyNode(t *testing.T) {
	t.Parallel()
	c := newTestCluster(t)
	control := c.nodeConfig(t, "control-1")
	control.EtcdClientURL = "https://" + freeAddr(t)
	control.ControlOnly = true
	control.MemoryBudgetMiB = 0
	c.start(t, control)

	waitFor(t, "node to register", func() bool { return len(c.nodes(t, control.AdvertiseURL)) == 1 })
	if role := c.nodes(t, control.AdvertiseURL)["control-1"].Role; role != "control-only" {
		t.Errorf("role = %q", role)
	}
	if _, err := os.Stat(filepath.Join(control.RunDir, "proxy.sock")); !os.IsNotExist(err) {
		t.Errorf("control-only node has a proxy socket (err=%v)", err)
	}

	c.applyLocalImageAPI(t, control.AdvertiseURL, "web")
	time.Sleep(2 * time.Second) // a node running sandboxes reconciles every second
	if status, body := c.call(t, http.MethodGet, control.AdvertiseURL+"/v1/sandboxes/web/logs", ""); status != http.StatusNotFound {
		t.Errorf("logs without an owner = %d %q, want 404", status, body)
	}

	_, fake := c.startWorker(t, control.AdvertiseURL, control.EtcdClientURL)
	c.checkForwarding(t, control.AdvertiseURL)

	// These touch the proxy and sandboxd on other nodes.
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{http.MethodGet, "/v1/sandboxes", "", http.StatusOK},
		{http.MethodPost, "/v1/secrets", `{"name":"key","header":"X-Key","value":"v","host":"example.com"}`, http.StatusOK},
		{http.MethodPost, "/v1/sandboxes/web/grants", `{"host":"example.com"}`, http.StatusOK},
		{http.MethodDelete, "/v1/sandboxes/web/grants/example.com", "", http.StatusNoContent},
		{http.MethodDelete, "/v1/secrets/key", "", http.StatusNoContent},
		{http.MethodDelete, "/v1/sandboxes/web", "", http.StatusNoContent},
	} {
		if status, body := c.call(t, tc.method, control.AdvertiseURL+tc.path, tc.body); status != tc.status {
			t.Errorf("%s %s = %d %q, want %d", tc.method, tc.path, status, body, tc.status)
		}
	}
	waitFor(t, "worker to stop the deleted sandbox", func() bool { return fake.stops("web") > 0 })
}

func TestLogsFallBackWhenSandboxdIsDown(t *testing.T) {
	h := newTestServer(t, true)
	edge := serveNode(t, h.srv)
	last, lastFake := addPeer(t, h, "node-2")
	lastTS := serveNode(t, last)
	if err := h.srv.store.PutNode(context.Background(), model.NodeRecord{Name: "node-2", APIURL: lastTS.URL}); err != nil {
		t.Fatal(err)
	}
	// Finished on node-2: nobody holds the claim, but its record still names the node.
	sb := applySandbox(t, h.srv, "web", 0)
	sb.Node = "node-2"
	if err := h.srv.store.PutSandbox(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	lastFake.setLogs("web", "final output")
	h.srv.sandboxd = sandboxd.NewClient(filepath.Join(t.TempDir(), "missing.sock"))

	req := newRequest(t, h.srv, http.MethodGet, edge.URL+"/v1/sandboxes/web/logs", nil)
	resp := do(t, edge, req)
	wantStatus(t, resp, http.StatusOK)
	if body, _ := io.ReadAll(resp.Body); string(body) != "final output" {
		t.Errorf("logs = %q", body)
	}

	req = newRequest(t, h.srv, http.MethodGet, edge.URL+"/v1/sandboxes/web/logs", nil)
	req.Header.Set("X-Cela-Forwarded", "1")
	wantStatus(t, do(t, edge, req), http.StatusInternalServerError)
}

func TestSetS3MigratesLocalState(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	edge := serveNode(t, h.srv)
	key := saveStates(t, h.srv, "web", runSandbox(t, h.srv, "web", 0), 2)[1]
	applySandbox(t, h.srv, "fresh", 0) // never saved any state
	archive, err := h.srv.readLocalState(key)
	if err != nil {
		t.Fatal(err)
	}

	var failPuts atomic.Bool
	var objects sync.Map
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			if failPuts.Load() {
				http.Error(w, "injected PUT failure", http.StatusInternalServerError)
				return
			}
			body, _ := io.ReadAll(r.Body)
			objects.Store(r.URL.Path, body)
		case http.MethodGet:
			body, ok := objects.Load(r.URL.Path)
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(body.([]byte))
		}
	}))
	t.Cleanup(s3.Close)
	setS3 := func() *http.Response {
		body := `{"endpoint":"` + s3.URL + `","bucket":"b","access_key":"ak","secret_key":"sk"}`
		return do(t, edge, newRequest(t, h.srv, http.MethodPost, edge.URL+"/v1/s3", strings.NewReader(body)))
	}

	failPuts.Store(true)
	resp := setS3()
	wantStatus(t, resp, http.StatusBadGateway)
	if body, _ := io.ReadAll(resp.Body); !strings.Contains(string(body), "migrate state failed") {
		t.Errorf("body = %q", body)
	}
	if _, err := h.srv.store.GetS3Config(ctx); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("S3 config after a failed migration: err = %v, want ErrNotFound", err)
	}

	failPuts.Store(false)
	wantStatus(t, setS3(), http.StatusOK)
	if got, ok := objects.Load("/b/" + key); !ok || !bytes.Equal(got.([]byte), archive) {
		t.Fatalf("archive %s was not uploaded unchanged (found = %v)", key, ok)
	}

	worker, _ := addPeer(t, h, "worker-1")
	worker.cfg.AllowLocalState = false
	sb, err := worker.store.GetSandbox(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := worker.prepareSandboxState(ctx, sb)
	if err != nil {
		t.Fatalf("restore on a worker: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "n")); err != nil || !bytes.Equal(got, []byte{1}) {
		t.Fatalf("restored file = %v err=%v, want the latest save", got, err)
	}
}

func TestListNodesRequiresAdminKey(t *testing.T) {
	h := newTestServer(t, true)
	rec := httptest.NewRecorder()
	h.srv.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/nodes", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// countingLease counts the leases that AcquireClaim creates.
type countingLease struct {
	clientv3.Lease
	grants atomic.Int32
}

func (l *countingLease) Grant(ctx context.Context, ttl int64) (*clientv3.LeaseGrantResponse, error) {
	l.grants.Add(1)
	return l.Lease.Grant(ctx, ttl)
}

func TestClaimAndStartSkipsHeldClaim(t *testing.T) {
	h := newTestServer(t, true)
	ctx := context.Background()
	applyLocalImage(t, h.srv.store, "web")
	claim, err := h.srv.store.AcquireClaim(ctx, "web", "node-2", 25)
	if err != nil {
		t.Fatal(err)
	}
	cli := h.srv.store.Client()
	lease := &countingLease{Lease: cli.Lease}
	cli.Lease = lease

	h.srv.claimAndStart(ctx, "web")
	if n := lease.grants.Load(); n != 0 {
		t.Errorf("created %d leases for a claim held elsewhere", n)
	}
	if h.srv.isLocallyOwned("web") {
		t.Error("owns a sandbox claimed by node-2")
	}

	// Once free, the same call does claim it.
	if err := h.srv.store.ReleaseClaim(ctx, "web", claim); err != nil {
		t.Fatal(err)
	}
	h.srv.claimAndStart(ctx, "web")
	if n := lease.grants.Load(); n != 1 || !h.srv.isLocallyOwned("web") {
		t.Errorf("free claim: %d leases, owned=%v", n, h.srv.isLocallyOwned("web"))
	}
}

func TestOrphansPurgedWhenEtcdIsUnreachable(t *testing.T) {
	// store.Open retries for 15 seconds, so let other tests run meanwhile.
	t.Parallel()
	c := newTestCluster(t)
	cfg := c.nodeConfig(t, "worker-1")
	cfg.EtcdEndpoints = []string{"https://" + freeAddr(t)}
	fake := startFakeSandboxd(t, filepath.Join(cfg.RunDir, "sandboxd.sock"))
	fake.addBox(runtime.BoxStatus{Name: "orphan", BoxID: "old", Running: true})

	err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), cfg.EtcdEndpoints[0]) {
		t.Fatalf("Run = %v, want an etcd connection error", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.purges != 1 || len(fake.boxes) != 0 {
		t.Fatalf("purges = %d, boxes left = %v", fake.purges, fake.boxes)
	}
}

func TestRunRejectsWorkerWithControlOptions(t *testing.T) {
	for flag, set := range map[string]func(*Config){
		"--peer-url":          func(c *Config) { c.PeerURL = "https://127.0.0.1:2380" },
		"--initial-cluster":   func(c *Config) { c.InitialCluster = "a=https://127.0.0.1:2380" },
		"--etcd-client-url":   func(c *Config) { c.EtcdClientURL = "https://127.0.0.1:2379" },
		"--control-only":      func(c *Config) { c.ControlOnly = true },
		"--allow-local-state": func(c *Config) { c.AllowLocalState = true },
	} {
		dir := filepath.Join(t.TempDir(), "data")
		cfg := Config{EtcdEndpoints: []string{"https://127.0.0.1:2379"}, DataDir: dir, RunDir: dir}
		set(&cfg)
		if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), flag) {
			t.Errorf("%s: err = %v", flag, err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s: Run touched the data dir before rejecting the config", flag)
		}
	}
}
