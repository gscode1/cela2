package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

func TestStoreCRUDAndSecretHostCheck(t *testing.T) {
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "c2-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	st, err := Open(Config{
		Name:             "test-1",
		DataDir:          filepath.Join(dir, "data"),
		ClientSocketPath: filepath.Join(sockDir, "e.sock"),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Missing secret rejected.
	err = st.PutGrant(ctx, model.Grant{Sandbox: "r1", Host: "api.anthropic.com", Port: 443, Secret: "missing"})
	if !errors.Is(err, model.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}

	if err := st.PutSecret(ctx, model.Secret{
		Name:   "anthropic-key",
		Host:   "api.anthropic.com",
		Header: "x-api-key",
		Value:  "sk-test",
	}); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}

	// Wrong-host secret rejected.
	err = st.PutGrant(ctx, model.Grant{Sandbox: "r1", Host: "example.com", Port: 443, Secret: "anthropic-key"})
	if !errors.Is(err, model.ErrSecretHostMismatch) {
		t.Fatalf("expected ErrSecretHostMismatch, got %v", err)
	}

	// Apply sandbox with valid YAML grant.
	sb, yamlGrants, err := model.ManifestToModel(model.SandboxManifest{
		Sandbox: "r1",
		Image:   "alpine:3.21",
		Memory:  "512Mi",
		Grants:  []model.GrantSpec{{Host: "api.anthropic.com", Secret: "anthropic-key"}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("ManifestToModel: %v", err)
	}
	if _, err := st.ApplySandbox(ctx, sb, yamlGrants); err != nil {
		t.Fatalf("ApplySandbox: %v", err)
	}

	// Add an imperative grant (not ManagedByYAML); re-applying YAML must preserve it.
	if err := st.PutGrant(ctx, model.Grant{Sandbox: "r1", Host: "example.com", Port: 443}); err != nil {
		t.Fatalf("PutGrant: %v", err)
	}
	if _, err := st.ApplySandbox(ctx, sb, nil); err != nil {
		t.Fatalf("re-ApplySandbox: %v", err)
	}
	grants, err := st.ListGrantsForSandbox(ctx, "r1")
	if err != nil {
		t.Fatalf("ListGrantsForSandbox: %v", err)
	}
	if len(grants) != 1 || grants[0].Host != "example.com" {
		t.Fatalf("expected only imperative grant example.com to remain, got %+v", grants)
	}

	// Watch delivers grant removal.
	wctx, wcancel := context.WithCancel(ctx)
	defer wcancel()
	wch := st.WatchPrefix(wctx, "/grants/")
	if deleted, err := st.DeleteGrant(ctx, "r1", "example.com", 443); err != nil || !deleted {
		t.Fatalf("DeleteGrant: deleted=%v err=%v", deleted, err)
	}
	select {
	case resp := <-wch:
		if len(resp.Events) == 0 {
			t.Fatal("empty watch response")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for watch event")
	}

	// DeleteSandbox cascades remaining grants.
	if err := st.PutGrant(ctx, model.Grant{Sandbox: "r1", Host: "example.org", Port: 443}); err != nil {
		t.Fatalf("PutGrant: %v", err)
	}
	if err := st.DeleteSandbox(ctx, "r1"); err != nil {
		t.Fatalf("DeleteSandbox: %v", err)
	}
	grants, err = st.ListGrantsForSandbox(ctx, "r1")
	if err != nil {
		t.Fatalf("ListGrantsForSandbox after delete: %v", err)
	}
	if len(grants) != 0 {
		t.Fatalf("expected 0 grants after DeleteSandbox, got %+v", grants)
	}
}

func TestApplyPortChangeBumpsGeneration(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "c2-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	st, err := Open(Config{
		Name:             "port-test-1",
		DataDir:          filepath.Join(t.TempDir(), "data"),
		ClientSocketPath: filepath.Join(sockDir, "e.sock"),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, step := range []struct {
		port    int
		wantGen int64
	}{
		{port: 0, wantGen: 1},
		{port: 8080, wantGen: 2},
		{port: 8080, wantGen: 2},
		{port: 9090, wantGen: 3},
	} {
		sb, _, err := model.ManifestToModel(model.SandboxManifest{
			Sandbox: "web",
			Image:   "alpine:3.21",
			Port:    step.port,
		}, time.Now().UTC())
		if err != nil {
			t.Fatalf("ManifestToModel: %v", err)
		}
		got, err := st.ApplySandbox(ctx, sb, nil)
		if err != nil {
			t.Fatalf("ApplySandbox port %d: %v", step.port, err)
		}
		if got.Generation != step.wantGen || got.Port != step.port {
			t.Fatalf("apply port %d: generation=%d port=%d, want generation=%d", step.port, got.Generation, got.Port, step.wantGen)
		}
	}
}

func openTestStore(t *testing.T) (*Store, context.Context) {
	t.Helper()
	// t.TempDir paths can exceed the unix socket length limit.
	sockDir, err := os.MkdirTemp("/tmp", "c2-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	st, err := Open(Config{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		ClientSocketPath: filepath.Join(sockDir, "e.sock"),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return st, ctx
}

func TestDeleteSecret(t *testing.T) {
	st, ctx := openTestStore(t)

	if _, err := st.DeleteSecret(ctx, "Bad/Name"); err == nil {
		t.Fatal("expected invalid name to be rejected")
	}
	if deleted, err := st.DeleteSecret(ctx, "api-key"); err != nil || deleted {
		t.Fatalf("absent secret: deleted=%v err=%v", deleted, err)
	}

	if err := st.PutSecret(ctx, model.Secret{Name: "api-key", Host: "example.com", Header: "x-api-key", Value: "test"}); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	grants := []model.Grant{
		{Sandbox: "r2", Host: "example.com", Port: 443, Secret: "api-key"},
		{Sandbox: "r1", Host: "example.com", Port: 443, Secret: "api-key"},
		{Sandbox: "r1", Host: "example.com", Port: 8443, Secret: "api-key"},
	}
	for _, g := range grants {
		if err := st.PutGrant(ctx, g); err != nil {
			t.Fatalf("PutGrant: %v", err)
		}
	}
	deleted, err := st.DeleteSecret(ctx, "api-key")
	if deleted || !errors.Is(err, model.ErrSecretInUse) {
		t.Fatalf("referenced secret: deleted=%v err=%v, want ErrSecretInUse", deleted, err)
	}
	if !strings.Contains(err.Error(), "(used by r1, r2)") {
		t.Fatalf("error must list each referencing sandbox once, sorted: %v", err)
	}
	if _, err := st.GetSecret(ctx, "api-key"); err != nil {
		t.Fatalf("refused delete must keep the secret: %v", err)
	}

	for _, g := range grants {
		if _, err := st.DeleteGrant(ctx, g.Sandbox, g.Host, g.Port); err != nil {
			t.Fatalf("DeleteGrant: %v", err)
		}
	}
	if deleted, err := st.DeleteSecret(ctx, "api-key"); err != nil || !deleted {
		t.Fatalf("unreferenced secret: deleted=%v err=%v", deleted, err)
	}
	if _, err := st.GetSecret(ctx, "api-key"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("GetSecret after delete: %v, want ErrNotFound", err)
	}
}

func TestInboundTokens(t *testing.T) {
	st, ctx := openTestStore(t)
	hashA := strings.Repeat("aa", 32)
	hashB := strings.Repeat("BB", 32)

	if err := st.PutInboundTokenHash(ctx, "web", hashA); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("unknown sandbox: %v, want ErrNotFound", err)
	}
	if err := st.PutSandbox(ctx, model.Sandbox{Name: "web"}); err != nil {
		t.Fatalf("PutSandbox: %v", err)
	}
	for _, bad := range []string{"", hashA[:62], hashA + "aa", strings.Repeat("zz", 32)} {
		if err := st.PutInboundTokenHash(ctx, "web", bad); err == nil {
			t.Fatalf("expected hash %q to be rejected", bad)
		}
	}
	if err := st.PutInboundTokenHash(ctx, "Bad/Name", hashA); err == nil {
		t.Fatal("PutInboundTokenHash: expected invalid name to be rejected")
	}
	if _, err := st.DeleteInboundToken(ctx, "Bad/Name"); err == nil {
		t.Fatal("DeleteInboundToken: expected invalid name to be rejected")
	}

	// The second put overwrites the first.
	for _, step := range []struct {
		hash string
		want byte
	}{{hashA, 0xaa}, {hashB, 0xbb}} {
		if err := st.PutInboundTokenHash(ctx, "web", step.hash); err != nil {
			t.Fatalf("PutInboundTokenHash: %v", err)
		}
		hashes, err := st.ListInboundTokenHashes(ctx)
		if err != nil {
			t.Fatalf("ListInboundTokenHashes: %v", err)
		}
		if len(hashes) != 1 || hashes["web"] != [32]byte(bytes.Repeat([]byte{step.want}, 32)) {
			t.Fatalf("unexpected hashes: %x", hashes)
		}
	}

	if deleted, err := st.DeleteInboundToken(ctx, "web"); err != nil || !deleted {
		t.Fatalf("DeleteInboundToken: deleted=%v err=%v", deleted, err)
	}
	if deleted, err := st.DeleteInboundToken(ctx, "web"); err != nil || deleted {
		t.Fatalf("repeated DeleteInboundToken: deleted=%v err=%v", deleted, err)
	}

	if err := st.PutInboundTokenHash(ctx, "web", hashA); err != nil {
		t.Fatalf("PutInboundTokenHash: %v", err)
	}
	if err := st.DeleteSandbox(ctx, "web"); err != nil {
		t.Fatalf("DeleteSandbox: %v", err)
	}
	hashes, err := st.ListInboundTokenHashes(ctx)
	if err != nil || len(hashes) != 0 {
		t.Fatalf("after DeleteSandbox: hashes=%x err=%v, want none", hashes, err)
	}

	// Corrupt stored values must surface instead of being skipped.
	if _, err := st.Client().Put(ctx, prefixInboundTokens+"web", "abcd"); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := st.ListInboundTokenHashes(ctx); err == nil {
		t.Fatal("expected corrupt stored hash to return an error")
	}
}
