package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
)

func TestPhase4SecurityArchitectureEndToEnd(t *testing.T) {
	t.Parallel()
	c := newTestCluster(t)
	control := c.nodeConfig(t, "control-1")
	control.EtcdClientURL = "https://" + freeAddr(t)
	c.start(t, control)
	worker, _ := c.startWorker(t, control.AdvertiseURL, control.EtcdClientURL)

	// Per-node egress CA must be distinct from the cluster CA and never mounted into sandboxes.
	egressPEM, err := os.ReadFile(filepath.Join(worker.DataDir, "pki", "egress-ca.crt"))
	if err != nil {
		t.Fatalf("missing egress-ca.crt on worker: %v", err)
	}
	if bytes.Equal(bytes.TrimSpace(egressPEM), bytes.TrimSpace(c.bundle.CACertPEM)) {
		t.Fatal("egress CA must not match cluster CA")
	}
	sandboxBundle, err := os.ReadFile(filepath.Join(worker.DataDir, "certs", "ca-bundle.pem"))
	if err != nil {
		t.Fatalf("missing sandbox ca-bundle.pem: %v", err)
	}
	if bytes.Contains(sandboxBundle, bytes.TrimSpace(c.bundle.CACertPEM)) {
		t.Fatal("sandbox ca-bundle.pem must not contain cluster CA")
	}
	if !bytes.Contains(sandboxBundle, bytes.TrimSpace(egressPEM)) {
		t.Fatal("sandbox ca-bundle.pem missing node egress CA")
	}

	// Build raw mTLS clients for control and worker certificates without Authorization headers.
	caPool := x509.NewCertPool()
	caPool.AddCert(c.bundle.CACert)
	wCertPEM, wKeyPEM, err := pki.IssueWorkerCert(c.bundle.CACert, c.bundle.CAKey, "worker-1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	wTLSCert, err := tls.X509KeyPair(wCertPEM, wKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ctrlCertPEM, ctrlKeyPEM, err := pki.IssueControlCert(c.bundle.CACert, c.bundle.CAKey, "control-2", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	ctrlTLSCert, err := tls.X509KeyPair(ctrlCertPEM, ctrlKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	mkClient := func(cert tls.Certificate) *http.Client {
		tr := newNodeTransport(caPool, cert)
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	workerClient := mkClient(wTLSCert)
	ctrlClient := mkClient(ctrlTLSCert)

	doPeer := func(cli *http.Client, method, url string) int {
		req, err := http.NewRequest(method, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Cela-Forwarded", "1")
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	// Worker cert must be rejected on control-only peer routes (logs, exec, drain).
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/sandboxes/web/logs"},
		{http.MethodPost, "/v1/sandboxes/web/exec"},
		{http.MethodPost, "/v1/nodes/worker-1/drain"},
	} {
		if got := doPeer(workerClient, tc.method, worker.AdvertiseURL+tc.path); got != http.StatusUnauthorized {
			t.Errorf("worker cert %s %s = %d, want 401", tc.method, tc.path, got)
		}
	}
	// Control cert (without Authorization header) is accepted on peer logs route (404 because no box yet).
	if got := doPeer(ctrlClient, http.MethodGet, worker.AdvertiseURL+"/v1/sandboxes/missing/logs"); got != http.StatusNotFound {
		t.Errorf("control cert GET logs = %d, want 404", got)
	}

	// Admin key rotation invalidates old key and propagates to worker via watch.
	oldKey := c.bundle.AdminKey
	status, body := c.call(t, http.MethodPost, control.AdvertiseURL+"/v1/admin/rotate-key", "")
	if status != http.StatusOK {
		t.Fatalf("rotate-key = %d %q", status, body)
	}
	var rot struct {
		AdminKey string `json:"admin_key"`
	}
	if err := json.Unmarshal([]byte(body), &rot); err != nil || rot.AdminKey == "" || rot.AdminKey == oldKey {
		t.Fatalf("unexpected rotate response: %q err=%v", body, err)
	}
	if status, _ := c.call(t, http.MethodGet, control.AdvertiseURL+"/v1/nodes", ""); status != http.StatusUnauthorized {
		t.Fatalf("old key on control = %d, want 401", status)
	}
	c.bundle.AdminKey = rot.AdminKey
	waitFor(t, "worker sees rotated admin key", func() bool {
		st, _ := c.call(t, http.MethodGet, worker.AdvertiseURL+"/v1/nodes", "")
		return st == http.StatusOK
	})
	// Old key must also fail on worker.
	req, _ := http.NewRequest(http.MethodGet, worker.AdvertiseURL+"/v1/nodes", nil)
	req.Header.Set("Authorization", "Bearer "+oldKey)
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old key on worker = %d, want 401", resp.StatusCode)
	}

	// Revoking worker-1 lists it as revoked and blocks re-registration with 409.
	if status, body := c.call(t, http.MethodPost, control.AdvertiseURL+"/v1/nodes/worker-1/revoke", ""); status != http.StatusOK {
		t.Fatalf("revoke = %d %q", status, body)
	}
	if status, body := c.call(t, http.MethodPost, control.AdvertiseURL+"/v1/nodes/worker-1/register-worker", ""); status != http.StatusConflict {
		t.Fatalf("re-register revoked worker = %d %q, want 409", status, body)
	}
	var nodes []model.NodeRecord
	status, body = c.call(t, http.MethodGet, control.AdvertiseURL+"/v1/nodes", "")
	if status != http.StatusOK || json.Unmarshal([]byte(body), &nodes) != nil {
		t.Fatalf("GET /v1/nodes = %d %q", status, body)
	}
	foundRevoked := false
	for _, n := range nodes {
		if n.Name == "worker-1" && n.Status == "revoked" {
			foundRevoked = true
		}
	}
	if !foundRevoked {
		t.Fatalf("expected worker-1 with status=revoked in %+v", nodes)
	}
}
