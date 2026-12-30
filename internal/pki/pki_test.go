package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEnsurePKIAndCertMinter(t *testing.T) {
	dir := t.TempDir()
	b, err := EnsurePKI(dir, []string{"192.168.7.69"})
	if err != nil {
		t.Fatalf("EnsurePKI: %v", err)
	}
	if len(b.AdminKey) != 64 {
		t.Fatalf("expected 64-char hex admin key, got %d", len(b.AdminKey))
	}
	// Reloading must preserve the exact same CA and admin key.
	b2, err := EnsurePKI(dir, []string{"192.168.7.69"})
	if err != nil {
		t.Fatalf("EnsurePKI reload: %v", err)
	}
	if b2.AdminKey != b.AdminKey {
		t.Fatal("admin key changed on reload")
	}

	minter := NewCertMinter(b.CACert, b.CAKey)
	leaf, err := minter.CertFor("api.anthropic.com")
	if err != nil {
		t.Fatalf("CertFor: %v", err)
	}
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	certDir := t.TempDir()
	_, bundlePath, err := BuildSandboxCertDir(b.CACertPEM, nil, certDir)
	if err != nil {
		t.Fatalf("BuildSandboxCertDir: %v", err)
	}
	bundlePEM, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("ReadFile bundle: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundlePEM) {
		t.Fatal("failed to parse merged CA bundle")
	}
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "api.anthropic.com", Roots: pool}); err != nil {
		t.Fatalf("MITM leaf failed to verify against merged bundle: %v", err)
	}
	// Merged bundle must also retain public root CAs (not just Cela's CA).
	if len(bundlePEM) <= len(b.CACertPEM)+1024 {
		t.Fatalf("merged bundle looks too small (%d bytes); system roots missing?", len(bundlePEM))
	}
}

// writeServerCert issues a node cert for "node-1" expiring after ttl.
func writeServerCert(t *testing.T, dir string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, ttl time.Duration) []byte {
	t.Helper()
	certPEM, keyPEM, err := IssueNodeCert(caCert, caKey, "node-1", []string{"node-1.lan", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := parseCertPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	key, err := parseECKeyPEM(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.NotBefore = time.Now().Add(-365 * 24 * time.Hour)
	tmpl.NotAfter = time.Now().Add(ttl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "server.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPEM
}

func TestServerCertRenewal(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name      string
		ttl       time.Duration
		loseKey   bool
		wantRenew bool
	}{
		{name: "expired", ttl: -day, wantRenew: true},
		{name: "near expiry", ttl: 29 * day, wantRenew: true},
		{name: "fresh", ttl: 31 * day},
		{name: "fresh with mismatched key", ttl: 31 * day, loseKey: true, wantRenew: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			b, err := EnsurePKI(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			otherKey, err := os.ReadFile(filepath.Join(dir, "server.key"))
			if err != nil {
				t.Fatal(err)
			}
			old := writeServerCert(t, dir, b.CACert, b.CAKey, tc.ttl)
			if tc.loseKey {
				if err := os.WriteFile(filepath.Join(dir, "server.key"), otherKey, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			b, err = EnsurePKI(dir, []string{"10.0.0.5", "10.0.0.6", "node-1.lan", "new.lan"})
			if err != nil {
				t.Fatal(err)
			}
			onDisk, err := os.ReadFile(filepath.Join(dir, "server.crt"))
			if err != nil {
				t.Fatal(err)
			}
			if renewed := !bytes.Equal(onDisk, old); renewed != tc.wantRenew {
				t.Fatalf("renewed = %v, want %v", renewed, tc.wantRenew)
			}
			leaf, err := x509.ParseCertificate(b.ServerCert.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if block, _ := pem.Decode(onDisk); !bytes.Equal(block.Bytes, leaf.Raw) {
				t.Fatal("returned cert differs from the one on disk")
			}
			if !tc.wantRenew {
				return
			}

			if time.Until(leaf.NotAfter) <= renewBefore {
				t.Fatalf("renewed cert expires at %v", leaf.NotAfter)
			}
			if err := leaf.CheckSignatureFrom(b.CACert); err != nil {
				t.Fatal(err)
			}
			if leaf.Subject.CommonName != "node-1" {
				t.Fatalf("CommonName = %q", leaf.Subject.CommonName)
			}
			if want := []string{"localhost", "node-1", "node-1.lan", "new.lan"}; !slices.Equal(leaf.DNSNames, want) {
				t.Fatalf("DNSNames = %v, want %v", leaf.DNSNames, want)
			}
			var ips []string
			for _, ip := range leaf.IPAddresses {
				ips = append(ips, ip.String())
			}
			if want := []string{"127.0.0.1", "::1", "10.0.0.5", "10.0.0.6"}; !slices.Equal(ips, want) {
				t.Fatalf("IPAddresses = %v, want %v", ips, want)
			}
			info, err := os.Stat(filepath.Join(dir, "server.key"))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("server.key: info=%v err=%v", info, err)
			}
			if tmp, _ := filepath.Glob(filepath.Join(dir, ".*.tmp.*")); len(tmp) != 0 {
				t.Fatalf("leftover temp files: %v", tmp)
			}
		})
	}
}

func TestEnsurePKIKeepsUnreadableIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		breakFile  func(path string) error
	}{
		{"empty admin key", "admin.key", func(p string) error { return os.WriteFile(p, []byte("\n"), 0o600) }},
		{"corrupt admin key", "admin.key", func(p string) error { return os.WriteFile(p, []byte("abc123"), 0o600) }},
		{"corrupt CA cert", "ca.crt", func(p string) error { return os.WriteFile(p, nil, 0o600) }},
		{"missing CA key", "ca.key", os.Remove},
		// Reading a directory fails for root too, unlike a file without permissions.
		{"unreadable admin key", "admin.key", func(p string) error { return errors.Join(os.Remove(p), os.Mkdir(p, 0o700)) }},
		{"unreadable CA cert", "ca.crt", func(p string) error { return errors.Join(os.Remove(p), os.Mkdir(p, 0o700)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := EnsurePKI(dir, nil); err != nil {
				t.Fatal(err)
			}
			read := func() []byte {
				var all []byte
				for _, f := range []string{"ca.crt", "ca.key", "admin.key"} {
					data, _ := os.ReadFile(filepath.Join(dir, f))
					all = append(append(all, data...), 0)
				}
				return all
			}
			if err := tc.breakFile(filepath.Join(dir, tc.file)); err != nil {
				t.Fatal(err)
			}
			before := read()
			if _, err := EnsurePKI(dir, nil); err == nil {
				t.Fatal("expected an error")
			}
			if !bytes.Equal(read(), before) {
				t.Fatal("identity files were rewritten")
			}
		})
	}
}

func TestEnsurePKIRecoversFromInterruptedCA(t *testing.T) {
	dir := t.TempDir()
	// The key is written first, so a crash can leave it without a cert.
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := EnsurePKI(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !b.CAKey.PublicKey.Equal(b.CACert.PublicKey) {
		t.Fatal("CA key does not match the cert")
	}
	for name, want := range map[string]os.FileMode{"ca.crt": 0o644, "ca.key": 0o600, "admin.key": 0o600} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: info=%v err=%v, want mode %v", name, info, err, want)
		}
	}
}

func TestLoadSecretsKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.key")
	if _, err := LoadSecretsKey(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing key: err = %v, want ErrNotExist", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing key must not be created: %v", err)
	}

	want, err := LoadOrCreateSecretsKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := LoadSecretsKey(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("valid key: match=%v err=%v", bytes.Equal(got, want), err)
	}

	for name, content := range map[string]string{
		"empty":   "",
		"short":   strings.Repeat("ab", 31),
		"long":    strings.Repeat("ab", 33),
		"not hex": strings.Repeat("zz", 32),
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSecretsKey(path); err == nil {
			t.Errorf("%s key accepted", name)
		}
	}
}

func TestCertHolderRenewIfNeeded(t *testing.T) {
	dir := t.TempDir()
	b, err := EnsurePKI(dir, []string{"10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	writeServerCert(t, dir, b.CACert, b.CAKey, 20*24*time.Hour)
	b, err = EnsurePKI(dir, []string{"10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	// EnsurePKI already renewed it; now force a near-expiry cert directly in holder.
	writeServerCert(t, dir, b.CACert, b.CAKey, 20*24*time.Hour)
	near, err := loadOrCreateServerCert(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), b.CACert, b.CAKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Confirm fresh holder skips renewal.
	b.ServerCert = near
	holder, err := NewCertHolder(b, []string{"10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	if renewed, err := holder.RenewIfNeeded(); err != nil || renewed {
		t.Fatalf("fresh cert renewed=%v err=%v", renewed, err)
	}
	if time.Until(holder.NotAfter()) <= renewBefore {
		t.Fatalf("unexpected NotAfter: %v", holder.NotAfter())
	}
	// Backdate leaf to simulate crossing renewBefore while running.
	oldCertPEM := writeServerCert(t, dir, b.CACert, b.CAKey, 10*24*time.Hour)
	oldLeaf, _ := parseCertPEM(oldCertPEM)
	holder.leaf = oldLeaf
	renewed, err := holder.RenewIfNeeded()
	if err != nil || !renewed {
		t.Fatalf("near-expiry RenewIfNeeded = %v, %v", renewed, err)
	}
	if time.Until(holder.NotAfter()) <= renewBefore {
		t.Fatalf("NotAfter not extended: %v", holder.NotAfter())
	}
	got, err := holder.GetCertificate(nil)
	if err != nil || len(got.Certificate) == 0 {
		t.Fatalf("GetCertificate failed: %v", err)
	}
}

func TestEgressCAWorkerPKIAndRoleCerts(t *testing.T) {
	dir := t.TempDir()
	b, err := EnsurePKI(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	ec1, _, pem1, err := EnsureEgressCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ec1.Equal(b.CACert) {
		t.Fatal("egress CA must be distinct from cluster CA")
	}
	ec2, _, pem2, err := EnsureEgressCA(dir)
	if err != nil || !ec2.Equal(ec1) || !bytes.Equal(pem1, pem2) {
		t.Fatalf("egress CA changed on reload: err=%v", err)
	}

	ctrlCertPEM, ctrlKeyPEM, err := IssueControlCert(b.CACert, b.CAKey, "ctrl-1", []string{"10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	ctrlPath := filepath.Join(t.TempDir(), "ctrl.crt")
	if err := os.WriteFile(ctrlPath, ctrlCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if !CertHasDNSName(ctrlPath, ControlPeerHostname) {
		t.Fatal("control cert missing ControlPeerHostname SAN")
	}
	_ = ctrlKeyPEM

	workerCertPEM, workerKeyPEM, err := IssueWorkerCert(b.CACert, b.CAKey, "w1", []string{"10.0.0.2", ControlPeerHostname})
	if err != nil {
		t.Fatal(err)
	}
	workerDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workerDir, "ca.crt"), b.CACertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerDir, "server.crt"), workerCertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerDir, "server.key"), workerKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	wCert, err := parseCertPEM(workerCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if wCert.Subject.CommonName != WorkerCNPrefix+"w1" {
		t.Fatalf("worker CN = %q, want %q", wCert.Subject.CommonName, WorkerCNPrefix+"w1")
	}
	if CertHasDNSName(filepath.Join(workerDir, "server.crt"), ControlPeerHostname) {
		t.Fatal("worker cert must not carry ControlPeerHostname")
	}
	wb, err := LoadWorkerPKI(workerDir)
	if err != nil || wb.CAKey != nil || wb.AdminKey != "" {
		t.Fatalf("LoadWorkerPKI: err=%v hasCAKey=%v adminLen=%d", err, wb.CAKey != nil, len(wb.AdminKey))
	}
	_ = os.Remove(filepath.Join(workerDir, "server.key"))
	if _, err := LoadWorkerPKI(workerDir); err == nil {
		t.Fatal("expected LoadWorkerPKI to fail when server.key is missing")
	}

	pw1, err := DeriveEtcdRootPassword(b.CAKey)
	if err != nil || len(pw1) != 64 {
		t.Fatalf("DeriveEtcdRootPassword: len=%d err=%v", len(pw1), err)
	}
	pw2, err := DeriveEtcdRootPassword(b.CAKey)
	if err != nil || pw1 != pw2 {
		t.Fatalf("DeriveEtcdRootPassword not deterministic")
	}
}
