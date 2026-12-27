package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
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
