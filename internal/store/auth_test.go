package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
	clientv3 "go.etcd.io/etcd/client/v3"
)

func TestEtcdWorkerRBACAndRevocation(t *testing.T) {
	b := testBundle(t)
	rootPW, err := pki.DeriveEtcdRootPassword(b.CAKey)
	if err != nil {
		t.Fatal(err)
	}
	ctrlCert, ctrlKey, err := pki.IssueControlCert(b.CACert, b.CAKey, "ctrl-1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.Dir, "server.crt"), ctrlCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.Dir, "server.key"), ctrlKey, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := controlConfig(t, b)
	cfg.EtcdAuthRootPassword = rootPW
	control := mustOpen(t, cfg)
	ctx := testContext(t)

	if err := control.PutSandbox(ctx, model.Sandbox{Name: "web", Image: "alpine", DesiredState: model.DesiredRunning, Generation: 1}); err != nil {
		t.Fatal(err)
	}
	if err := control.PutSecret(ctx, model.Secret{Name: "api", Host: "api.example.com", Header: "Authorization", Value: "secret-val"}); err != nil {
		t.Fatal(err)
	}
	if _, err := control.EnsureClusterID(ctx, "cid-rbac"); err != nil {
		t.Fatal(err)
	}
	if err := control.EnsureWorkerEtcdUser(ctx, "worker-1"); err != nil {
		t.Fatalf("EnsureWorkerEtcdUser: %v", err)
	}

	wCertPEM, wKeyPEM, err := pki.IssueWorkerCert(b.CACert, b.CAKey, "worker-1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	wDir := t.TempDir()
	wCertPath := filepath.Join(wDir, "server.crt")
	wKeyPath := filepath.Join(wDir, "server.key")
	if err := os.WriteFile(wCertPath, wCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wKeyPath, wKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	worker := mustOpen(t, Config{
		Endpoints:      []string{cfg.ClientURL},
		SecretsKeyFile: cfg.SecretsKeyFile,
		ClientCAFile:   filepath.Join(b.Dir, "ca.crt"),
		ClientCertFile: wCertPath,
		ClientKeyFile:  wKeyPath,
	})

	// Allowed reads and writes.
	if err := worker.HealthCheck(ctx); err != nil {
		t.Fatalf("worker HealthCheck: %v", err)
	}
	if cid, err := worker.GetClusterID(ctx); err != nil || cid != "cid-rbac" {
		t.Fatalf("worker GetClusterID = %q, %v", cid, err)
	}
	if _, err := worker.GetSandbox(ctx, "web"); err != nil {
		t.Fatalf("worker GetSandbox: %v", err)
	}
	if _, err := worker.GetSecret(ctx, "api"); err != nil {
		t.Fatalf("worker GetSecret: %v", err)
	}
	if _, _, err := worker.SnapshotCluster(ctx); err != nil {
		t.Fatalf("worker SnapshotCluster: %v", err)
	}
	if err := worker.PutNode(ctx, model.NodeRecord{Name: "worker-1", APIURL: "https://127.0.0.1:9443", Role: "worker"}); err != nil {
		t.Fatalf("worker PutNode(self): %v", err)
	}
	claim, err := worker.AcquireClaim(ctx, "web", "worker-1", 20)
	if err != nil {
		t.Fatalf("worker AcquireClaim: %v", err)
	}
	if ok, err := worker.UpdateSandboxStateIfClaimed(ctx, "web", "state/cid/web/rev-1-1-aa.tar.gz", claim.Revision); err != nil || !ok {
		t.Fatalf("worker UpdateSandboxStateIfClaimed: ok=%v err=%v", ok, err)
	}
	if ok, err := worker.UpdateSandboxStatusIfClaimed(ctx, "web", claim.Revision, 1, func(sb *model.Sandbox) {
		sb.Node = "worker-1"
		sb.Status = model.StatusRunning
	}); err != nil || !ok {
		t.Fatalf("worker UpdateSandboxStatusIfClaimed: ok=%v err=%v", ok, err)
	}
	if err := worker.AppendEvent(ctx, model.Event{Type: model.EventSandboxStarted, Sandbox: "web"}); err != nil {
		t.Fatalf("worker AppendEvent: %v", err)
	}

	// Forbidden writes must all fail.
	for name, op := range map[string]func() error{
		"sandboxes":      func() error { _, err := worker.Client().Put(ctx, prefixSandboxes+"evil", "{}"); return err },
		"grants":         func() error { _, err := worker.Client().Put(ctx, prefixGrants+"web/x", "{}"); return err },
		"secrets":        func() error { _, err := worker.Client().Put(ctx, prefixSecrets+"evil", "{}"); return err },
		"inbound-tokens": func() error { _, err := worker.Client().Put(ctx, prefixInboundTokens+"web", "abc"); return err },
		"s3-config":      func() error { _, err := worker.Client().Put(ctx, keyS3Config, "{}"); return err },
		"admin-key-hash": func() error { _, err := worker.Client().Put(ctx, keyAdminKeyHash, "abc"); return err },
		"revoked-nodes":  func() error { _, err := worker.Client().Put(ctx, prefixRevokedNodes+"worker-1", "x"); return err },
		"other-node":     func() error { _, err := worker.Client().Put(ctx, prefixNodes+"control-1", "{}"); return err },
	} {
		if err := op(); err == nil {
			t.Errorf("worker unexpectedly wrote %s", name)
		}
	}

	// Revocation removes etcd access immediately and blocks re-registration.
	if err := control.RevokeNode(ctx, "worker-1"); err != nil {
		t.Fatalf("RevokeNode: %v", err)
	}
	if revoked, err := control.IsNodeRevoked(ctx, "worker-1"); err != nil || !revoked {
		t.Fatalf("IsNodeRevoked = %v, %v", revoked, err)
	}
	if _, err := control.GetNode(ctx, "worker-1"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("expected revoked worker node record deleted, got %v", err)
	}
	if err := control.EnsureWorkerEtcdUser(ctx, "worker-1"); !errors.Is(err, ErrNodeRevoked) {
		t.Fatalf("re-register revoked worker: err=%v, want ErrNodeRevoked", err)
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := worker.Client().Get(rctx, prefixSandboxes+"web"); err == nil {
		t.Fatal("revoked worker unexpectedly read /sandboxes/web")
	}
	if _, err := worker.Client().Put(rctx, prefixEvents+"test", "{}"); err == nil {
		t.Fatal("revoked worker unexpectedly wrote /events/test")
	}
}

func TestEtcdPeerTLSRejectsWorkerCert(t *testing.T) {
	b := testBundle(t)
	ctrlCertPEM, ctrlKeyPEM, err := pki.IssueControlCert(b.CACert, b.CAKey, "ctrl-1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	wCertPEM, wKeyPEM, err := pki.IssueWorkerCert(b.CACert, b.CAKey, "w1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	ctrlDir := t.TempDir()
	ctrlCertPath := filepath.Join(ctrlDir, "server.crt")
	ctrlKeyPath := filepath.Join(ctrlDir, "server.key")
	if err := os.WriteFile(ctrlCertPath, ctrlCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ctrlKeyPath, ctrlKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	peerURL := freeURL(t, "https")
	cfg := controlConfig(t, b)
	cfg.Name = "ctrl-1"
	cfg.PeerURLs = []string{peerURL}
	cfg.InitialCluster = "ctrl-1=" + peerURL
	cfg.PeerCAFile = filepath.Join(b.Dir, "ca.crt")
	cfg.PeerCertFile = ctrlCertPath
	cfg.PeerKeyFile = ctrlKeyPath
	mustOpen(t, cfg)

	ctrlTLSCert, err := tls.X509KeyPair(ctrlCertPEM, ctrlKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	wTLSCert, err := tls.X509KeyPair(wCertPEM, wKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(b.CACert)
	addr := strings.TrimPrefix(peerURL, "https://")

	dial := func(cert tls.Certificate) error {
		conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}})
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = conn.Write([]byte("GET /version HTTP/1.1\r\nHost: " + addr + "\r\n\r\n"))
		if err != nil {
			return err
		}
		_, err = conn.Read(make([]byte, 1))
		return err
	}
	if err := dial(ctrlTLSCert); err != nil {
		t.Fatalf("control cert rejected on :2380: %v", err)
	}
	if err := dial(wTLSCert); err == nil {
		t.Fatal("worker cert accepted on :2380, want rejected")
	}
}

func TestAdminKeyHashSecretScopeAndTCPGrantValidation(t *testing.T) {
	st, ctx := openTestStore(t)
	h1 := strings.Repeat("a", 64)
	h2 := strings.Repeat("b", 64)
	if got, err := st.EnsureAdminKeyHash(ctx, h1); err != nil || got != h1 {
		t.Fatalf("EnsureAdminKeyHash first: %q, %v", got, err)
	}
	if got, err := st.EnsureAdminKeyHash(ctx, h2); err != nil || got != h1 {
		t.Fatalf("EnsureAdminKeyHash second: %q, %v; want %q", got, err, h1)
	}
	if err := st.PutAdminKeyHash(ctx, h2); err != nil {
		t.Fatal(err)
	}
	if got, err := st.GetAdminKeyHash(ctx); err != nil || got != h2 {
		t.Fatalf("GetAdminKeyHash: %q, %v", got, err)
	}
	if err := st.PutAdminKeyHash(ctx, "short"); err == nil {
		t.Fatal("expected error for invalid admin key hash")
	}

	if err := st.PutSandbox(ctx, model.Sandbox{Name: "web", Image: "alpine", DesiredState: model.DesiredRunning}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSecret(ctx, model.Secret{Name: "ok", Host: "api.example.com", Header: "Authorization", Value: "v", Methods: []string{"post", "GET", "post"}, PathPrefix: "/v1/"}); err != nil {
		t.Fatalf("PutSecret valid scope: %v", err)
	}
	sec, err := st.GetSecret(ctx, "ok")
	if err != nil || len(sec.Methods) != 2 || sec.Methods[0] != "GET" || sec.Methods[1] != "POST" || sec.PathPrefix != "/v1/" {
		t.Fatalf("stored secret scope unexpected: %+v err=%v", sec, err)
	}
	for name, bad := range map[string]model.Secret{
		"trace":     {Name: "b1", Host: "api.example.com", Header: "X-Key", Value: "v", Methods: []string{"TRACE"}},
		"connect":   {Name: "b2", Host: "api.example.com", Header: "X-Key", Value: "v", Methods: []string{"CONNECT"}},
		"badmethod": {Name: "b3", Host: "api.example.com", Header: "X-Key", Value: "v", Methods: []string{"GET/1"}},
		"noslash":   {Name: "b4", Host: "api.example.com", Header: "X-Key", Value: "v", PathPrefix: "v1/"},
		"dotdot":    {Name: "b5", Host: "api.example.com", Header: "X-Key", Value: "v", PathPrefix: "/v1/../admin"},
		"query":     {Name: "b6", Host: "api.example.com", Header: "X-Key", Value: "v", PathPrefix: "/v1/?a=1"},
	} {
		if err := st.PutSecret(ctx, bad); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
	if err := st.PutGrant(ctx, model.Grant{Sandbox: "web", Host: "api.example.com", Port: 443, TCP: true, Secret: "ok"}); err == nil {
		t.Fatal("expected error combining tcp grant and secret")
	}
	if err := st.PutGrant(ctx, model.Grant{Sandbox: "web", Host: "db.example.com", Port: 5432, TCP: true}); err != nil {
		t.Fatalf("tcp grant without secret: %v", err)
	}

	// Ensure unused import guard doesn't trip when clientv3 is referenced elsewhere.
	var _ = clientv3.ErrNoAvailableEndpoints
}
