package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

func TestWholeRecordAESGCMSealing(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "etc", "secrets.key")
	sockDir, err := os.MkdirTemp("/tmp", "c2sec-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	st, err := Open(Config{
		Name:             "enc-test-1",
		DataDir:          filepath.Join(dir, "data"),
		ClientSocketPath: filepath.Join(sockDir, "e.sock"),
		SecretsKeyFile:   keyPath,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Verify key file permissions (0600).
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected secrets.key mode 0600, got info=%v err=%v", info, err)
	}

	if err := st.PutSecret(ctx, model.Secret{
		Name:   "anthropic-key",
		Host:   "api.anthropic.com",
		Header: "x-api-key",
		Value:  "sk-ant-super-secret",
	}); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	if err := st.PutS3Config(ctx, model.S3Config{
		Endpoint:  "https://s3.internal.example:9000",
		Bucket:    "cela-bucket",
		AccessKey: "AKIAEXAMPLE",
		SecretKey: "super-s3-secret",
	}); err != nil {
		t.Fatalf("PutS3Config: %v", err)
	}

	// Raw etcd bytes must be sealed and leak no fields (including host/header/endpoint).
	secResp, err := st.Client().Get(ctx, "/secrets/anthropic-key")
	if err != nil || len(secResp.Kvs) != 1 {
		t.Fatalf("raw get secret: %v", err)
	}
	rawSec := string(secResp.Kvs[0].Value)
	if !strings.HasPrefix(rawSec, sealedPrefix) {
		t.Fatalf("secret not sealed: %q", rawSec)
	}
	for _, leak := range []string{"sk-ant-super-secret", "api.anthropic.com", "x-api-key"} {
		if strings.Contains(rawSec, leak) {
			t.Fatalf("raw etcd secret leaked %q", leak)
		}
	}

	s3Resp, err := st.Client().Get(ctx, keyS3Config)
	if err != nil || len(s3Resp.Kvs) != 1 {
		t.Fatalf("raw get s3: %v", err)
	}
	rawS3 := string(s3Resp.Kvs[0].Value)
	if !strings.HasPrefix(rawS3, sealedPrefix) {
		t.Fatalf("s3 config not sealed: %q", rawS3)
	}
	for _, leak := range []string{"super-s3-secret", "AKIAEXAMPLE", "s3.internal.example", "cela-bucket"} {
		if strings.Contains(rawS3, leak) {
			t.Fatalf("raw etcd s3 config leaked %q", leak)
		}
	}

	// Round-trip reads succeed.
	sec, err := st.GetSecret(ctx, "anthropic-key")
	if err != nil || sec.Value != "sk-ant-super-secret" || sec.Header != "x-api-key" {
		t.Fatalf("GetSecret mismatch: %+v err=%v", sec, err)
	}
	s3c, err := st.GetS3Config(ctx)
	if err != nil || s3c.SecretKey != "super-s3-secret" || s3c.Endpoint != "https://s3.internal.example:9000" {
		t.Fatalf("GetS3Config mismatch: %+v err=%v", s3c, err)
	}

	// Swapping ciphertext to a different etcd key must fail AAD verification.
	if _, err := st.Client().Put(ctx, "/secrets/other-key", rawSec); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetSecret(ctx, "other-key"); err == nil {
		t.Fatal("expected AAD mismatch when ciphertext moved to /secrets/other-key")
	}

	// Flipping 1 byte inside ciphertext must fail GCM authentication.
	tampered := []byte(rawSec)
	idx := len(tampered) - 4
	if tampered[idx] == 'A' {
		tampered[idx] = 'B'
	} else {
		tampered[idx] = 'A'
	}
	if _, err := st.Client().Put(ctx, "/secrets/tampered-key", string(tampered)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetSecret(ctx, "tampered-key"); err == nil {
		t.Fatal("expected GCM auth error on tampered ciphertext")
	}

	// Clean up bad keys and reopen with same key -> succeeds; wrong key -> fails.
	_, _ = st.Client().Delete(ctx, "/secrets/other-key")
	_, _ = st.Client().Delete(ctx, "/secrets/tampered-key")
	origKey, _ := os.ReadFile(keyPath)
	_ = st.Close()

	st2, err := Open(Config{
		Name:             "enc-test-1",
		DataDir:          filepath.Join(dir, "data"),
		ClientSocketPath: filepath.Join(sockDir, "e2.sock"),
		SecretsKeyFile:   keyPath,
	})
	if err != nil {
		t.Fatalf("reopen same key: %v", err)
	}
	if sec, err := st2.GetSecret(ctx, "anthropic-key"); err != nil || sec.Value != "sk-ant-super-secret" {
		t.Fatalf("reopen GetSecret failed: %+v err=%v", sec, err)
	}
	_ = st2.Close()

	// Ensure LoadOrCreateSecretsKey never overwrites an existing key.
	reloaded, err := LoadOrCreateSecretsKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	origParsed, _ := ParseSecretsKey(string(origKey))
	if !bytes.Equal(reloaded, origParsed) {
		t.Fatal("LoadOrCreateSecretsKey modified existing key")
	}

	wrongKeyPath := filepath.Join(dir, "wrong.key")
	wrongHex, _ := GenerateSecretsKey()
	_ = os.WriteFile(wrongKeyPath, []byte(wrongHex+"\n"), 0o600)
	st3, err := Open(Config{
		Name:             "enc-test-1",
		DataDir:          filepath.Join(dir, "data"),
		ClientSocketPath: filepath.Join(sockDir, "e3.sock"),
		SecretsKeyFile:   wrongKeyPath,
	})
	if err != nil {
		t.Fatalf("reopen wrong key: %v", err)
	}
	defer st3.Close()
	if _, err := st3.GetSecret(ctx, "anthropic-key"); err == nil {
		t.Fatal("expected decrypt failure with wrong key")
	}
}

func TestSealerRawRoundTripAndRejectsTampering(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	sealer, err := NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("gzip-bytes-placeholder")
	sealed, err := sealer.SealRaw("state:k1", plain)
	if err != nil {
		t.Fatal(err)
	}
	if !IsRawSealed(sealed) {
		t.Fatal("expected IsRawSealed true")
	}
	got, err := sealer.OpenRaw("state:k1", sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("OpenRaw = %q, %v; want %q", got, err, plain)
	}
	if _, err := sealer.OpenRaw("state:k2", sealed); err == nil {
		t.Fatal("expected AAD mismatch")
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := sealer.OpenRaw("state:k1", tampered); err == nil {
		t.Fatal("expected GCM auth error on tampered ciphertext")
	}
	if _, err := sealer.OpenRaw("state:k1", []byte(rawSealedMagic+"short")); err == nil {
		t.Fatal("expected truncation error")
	}
	if _, err := sealer.OpenRaw("state:k1", plain); err == nil {
		t.Fatal("expected error for unsealed data")
	}
}
