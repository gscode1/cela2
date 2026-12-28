package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
	clientv3 "go.etcd.io/etcd/client/v3"
)

func testBundle(t *testing.T) *pki.Bundle {
	t.Helper()
	b, err := pki.EnsurePKI(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func withClientTLS(cfg Config, b *pki.Bundle) Config {
	cfg.ClientCAFile = filepath.Join(b.Dir, "ca.crt")
	cfg.ClientCertFile = filepath.Join(b.Dir, "server.crt")
	cfg.ClientKeyFile = filepath.Join(b.Dir, "server.key")
	return cfg
}

func freeURL(t *testing.T, scheme string) string {
	t.Helper()
	addr, err := freeLoopbackAddr()
	if err != nil {
		t.Fatal(err)
	}
	return scheme + "://" + addr
}

// controlConfig returns a control node config with an mTLS client listener. The secrets
// key lives in the bundle dir, so nodes sharing the bundle share the key.
func controlConfig(t *testing.T, b *pki.Bundle) Config {
	t.Helper()
	// t.TempDir paths can exceed the unix socket length limit.
	sockDir, err := os.MkdirTemp("/tmp", "c2-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	return withClientTLS(Config{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		ClientSocketPath: filepath.Join(sockDir, "e.sock"),
		ClientURL:        freeURL(t, "https"),
		SecretsKeyFile:   filepath.Join(b.Dir, "secrets.key"),
	}, b)
}

func workerConfig(b *pki.Bundle, endpoints ...string) Config {
	return withClientTLS(Config{
		Endpoints:      endpoints,
		SecretsKeyFile: filepath.Join(b.Dir, "secrets.key"),
	}, b)
}

func mustOpen(t *testing.T, cfg Config) *Store {
	t.Helper()
	st, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func hasNode(t *testing.T, ctx context.Context, st *Store, name string) bool {
	t.Helper()
	nodes, err := st.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	for _, n := range nodes {
		if n.Name == name {
			return true
		}
	}
	return false
}

func TestClientListenerRequiresNodeCert(t *testing.T) {
	b := testBundle(t)
	cfg := controlConfig(t, b)
	control := mustOpen(t, cfg)
	ctx := testContext(t)

	if got := control.etcd.Config().AdvertiseClientUrls[0].String(); got != cfg.ClientURL {
		t.Fatalf("advertised client URL %s, want %s", got, cfg.ClientURL)
	}
	if err := control.PutSandbox(ctx, model.Sandbox{Name: "web"}); err != nil {
		t.Fatalf("write over the unix socket: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(b.CACert)
	remote, err := clientv3.New(clientv3.Config{
		Endpoints:   []string{cfg.ClientURL},
		DialTimeout: 5 * time.Second,
		TLS:         &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{b.ServerCert}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	if resp, err := remote.Get(ctx, prefixSandboxes+"web"); err != nil || resp.Count != 1 {
		t.Fatalf("read over mTLS: resp=%v err=%v", resp, err)
	}

	// The egress proxy signs its MITM certs with the same CA; they must not open etcd.
	mitm, err := pki.NewCertMinter(b.CACert, b.CAKey).CertFor("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		certs  []tls.Certificate
		reject bool
	}{
		"node cert":       {certs: []tls.Certificate{b.ServerCert}},
		"no cert":         {reject: true},
		"ServerAuth cert": {certs: []tls.Certificate{*mitm}, reject: true},
	} {
		conn, err := tls.Dial("tcp", strings.TrimPrefix(cfg.ClientURL, "https://"), &tls.Config{
			RootCAs:      roots,
			Certificates: tc.certs,
			NextProtos:   []string{"h2"},
		})
		if err != nil {
			t.Fatalf("%s: dial: %v", name, err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		// In TLS 1.3 the client learns about a rejected cert only on its first read. An
		// accepted client gets the HTTP/2 settings frame once it has sent the preface.
		_, _ = conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"))
		_, err = conn.Read(make([]byte, 1))
		_ = conn.Close()
		if !tc.reject && err != nil {
			t.Errorf("%s: %v, want accepted", name, err)
		}
		if tc.reject && (err == nil || !strings.Contains(err.Error(), "remote error: tls:")) {
			t.Errorf("%s: err = %v, want a TLS alert", name, err)
		}
	}
}

func TestClientURLValidation(t *testing.T) {
	b := testBundle(t)
	for name, change := range map[string]func(*Config){
		"plaintext":  func(c *Config) { c.ClientURL = "http://127.0.0.1:2379" },
		"no host":    func(c *Config) { c.ClientURL = "https://:2379" },
		"no port":    func(c *Config) { c.ClientURL = "https://127.0.0.1" },
		"empty port": func(c *Config) { c.ClientURL = "https://127.0.0.1:" },
		"no CA":      func(c *Config) { c.ClientCAFile = "" },
		"no cert":    func(c *Config) { c.ClientCertFile = "" },
		"no key":     func(c *Config) { c.ClientKeyFile = "" },
		// Embedded etcd would start without the listener and report nothing.
		"missing cert file": func(c *Config) { c.ClientCertFile += ".missing" },
	} {
		cfg := controlConfig(t, b)
		change(&cfg)
		if st, err := Open(cfg); err == nil {
			_ = st.Close()
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWorkerConfigValidation(t *testing.T) {
	b := testBundle(t)
	keyFile := filepath.Join(b.Dir, "secrets.key")
	const endpoint = "https://127.0.0.1:2379"

	if _, err := Open(workerConfig(b, endpoint)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing secrets key: err = %v, want ErrNotExist", err)
	}
	if _, err := os.Stat(keyFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("worker must not create a secrets key: %v", err)
	}
	if _, err := LoadOrCreateSecretsKey(keyFile); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"peer URLs":          {func(c *Config) { c.PeerURLs = []string{"https://127.0.0.1:2380"} }, "cannot be combined"},
		"initial cluster":    {func(c *Config) { c.InitialCluster = "a=https://127.0.0.1:2380" }, "cannot be combined"},
		"client URL":         {func(c *Config) { c.ClientURL = endpoint }, "cannot be combined"},
		"plaintext endpoint": {func(c *Config) { c.Endpoints = []string{endpoint, "http://127.0.0.1:2379"} }, "https://"},
		"no secrets key":     {func(c *Config) { c.SecretsKeyFile = "" }, "SecretsKeyFile"},
		"no CA":              {func(c *Config) { c.ClientCAFile = "" }, "ClientCAFile"},
		"no cert":            {func(c *Config) { c.ClientCertFile = "" }, "ClientCertFile"},
		"no key":             {func(c *Config) { c.ClientKeyFile = "" }, "ClientKeyFile"},
	} {
		cfg := workerConfig(b, endpoint)
		tc.change(&cfg)
		if _, err := Open(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
}

func TestControlRequireSecretsKey(t *testing.T) {
	b := testBundle(t)
	cfg := controlConfig(t, b)
	cfg.RequireSecretsKey = true
	if _, err := Open(cfg); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want ErrNotExist", err)
	}
	if _, err := os.Stat(cfg.SecretsKeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("required secrets key must not be created: %v", err)
	}
}

func TestWorkerConnectErrors(t *testing.T) {
	b := testBundle(t)
	control := controlConfig(t, b)
	mustOpen(t, control)

	foreign := testBundle(t)
	badCA := workerConfig(b, control.ClientURL)
	badCA.ClientCAFile = filepath.Join(foreign.Dir, "ca.crt")
	badCert := workerConfig(b, control.ClientURL)
	badCert.ClientCertFile = filepath.Join(foreign.Dir, "server.crt")
	badCert.ClientKeyFile = filepath.Join(foreign.Dir, "server.key")

	for name, cfg := range map[string]Config{
		"wrong CA":    badCA,
		"wrong cert":  badCert,
		"unreachable": workerConfig(b, freeURL(t, "https")),
	} {
		cfg.StartupTimeout = time.Second
		_, err := Open(cfg)
		if err == nil {
			t.Fatalf("%s: connected", name)
		}
		for _, want := range []string{cfg.Endpoints[0], "certs", ":2379"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q does not mention %q", name, err, want)
			}
		}
	}
}

func TestWorkerSurvivesControlNodeLoss(t *testing.T) {
	b := testBundle(t)
	// The nodes start concurrently and must not race to create the key.
	if _, err := LoadOrCreateSecretsKey(filepath.Join(b.Dir, "secrets.key")); err != nil {
		t.Fatal(err)
	}
	var cfgs []Config
	var members, endpoints []string
	for i := range 3 {
		cfg := controlConfig(t, b)
		cfg.Name = fmt.Sprintf("n%d", i+1)
		cfg.PeerURLs = []string{freeURL(t, "https")}
		cfg.PeerCAFile, cfg.PeerCertFile, cfg.PeerKeyFile = cfg.ClientCAFile, cfg.ClientCertFile, cfg.ClientKeyFile
		cfgs = append(cfgs, cfg)
		members = append(members, cfg.Name+"="+cfg.PeerURLs[0])
		endpoints = append(endpoints, cfg.ClientURL)
	}
	// Each node becomes ready only once a quorum is up.
	stores := make([]*Store, len(cfgs))
	errs := make(chan error, len(cfgs))
	for i, cfg := range cfgs {
		cfg.InitialCluster = strings.Join(members, ",")
		go func() {
			var err error
			stores[i], err = Open(cfg)
			errs <- err
		}()
	}
	var openErr error
	for range cfgs {
		openErr = errors.Join(openErr, <-errs)
	}
	t.Cleanup(func() {
		for _, st := range stores {
			if st != nil {
				_ = st.Close()
			}
		}
	})
	if openErr != nil {
		t.Fatalf("open control nodes: %v", openErr)
	}

	worker := mustOpen(t, workerConfig(b, endpoints...))
	ctx := testContext(t)
	secret := model.Secret{Name: "key", Host: "example.com", Header: "x-key", Value: "v"}
	if err := worker.PutSecret(ctx, secret); err != nil {
		t.Fatal(err)
	}

	if err := stores[0].Close(); err != nil {
		t.Fatalf("close control node: %v", err)
	}
	stores[0] = nil
	// More calls than endpoints, so the balancer would hit the closed node.
	for i := range 10 {
		if err := worker.PutNode(ctx, model.NodeRecord{Name: "w1", Role: "worker"}); err != nil {
			t.Fatalf("PutNode %d: %v", i, err)
		}
		if !hasNode(t, ctx, worker, "w1") {
			t.Fatalf("node record missing after PutNode %d", i)
		}
	}
	if got, err := stores[1].GetSecret(ctx, "key"); err != nil || got.Value != secret.Value {
		t.Fatalf("control node must read the worker's secret: err=%v", err)
	}
}

func TestNodeLeaseExpires(t *testing.T) {
	b := testBundle(t)
	cfg := controlConfig(t, b)
	control := mustOpen(t, cfg)
	ctx := testContext(t)

	wcfg := workerConfig(b, cfg.ClientURL)
	wcfg.NodeLeaseTTLSeconds = 2
	worker := mustOpen(t, wcfg)
	putNode := func() {
		t.Helper()
		if err := worker.PutNode(ctx, model.NodeRecord{Name: "w1"}); err != nil {
			t.Fatalf("PutNode: %v", err)
		}
		if !hasNode(t, ctx, control, "w1") {
			t.Fatal("node record missing after PutNode")
		}
	}

	putNode()
	lease := worker.nodeLeaseID
	for start := time.Now(); time.Since(start) < 4*time.Second; time.Sleep(200 * time.Millisecond) {
		putNode()
	}
	if worker.nodeLeaseID != lease {
		t.Fatal("heartbeats must renew one lease, not grant new ones")
	}

	// The worker stays open but stops its heartbeat, as if it had hung.
	for hasNode(t, ctx, control, "w1") {
		time.Sleep(100 * time.Millisecond) // bounded by ctx
	}

	putNode()
	if worker.nodeLeaseID == lease {
		t.Fatal("PutNode must replace an expired lease")
	}
}

func TestCloseRemovesNode(t *testing.T) {
	b := testBundle(t)
	cfg := controlConfig(t, b)
	control := mustOpen(t, cfg)
	ctx := testContext(t)

	worker := mustOpen(t, workerConfig(b, cfg.ClientURL))
	if err := worker.PutNode(ctx, model.NodeRecord{Name: "w1"}); err != nil {
		t.Fatal(err)
	}
	// Far from expiring, so only the revoke in Close can remove the record.
	ttl, err := control.client.TimeToLive(ctx, worker.nodeLeaseID)
	if err != nil || ttl.GrantedTTL != defaultNodeLeaseTTLSeconds || ttl.TTL < 30 {
		t.Fatalf("lease = %+v err=%v, want the default TTL", ttl, err)
	}
	if err := worker.Close(); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Close: %v", err)
	}
	if hasNode(t, ctx, control, "w1") {
		t.Fatal("closed node still listed")
	}
}
