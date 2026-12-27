package pki

import (
	"crypto/x509"
	"os"
	"testing"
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
