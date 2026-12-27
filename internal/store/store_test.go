package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
	for _, name := range []string{"r1", "r2"} {
		if err := st.PutSandbox(ctx, model.Sandbox{Name: name}); err != nil {
			t.Fatalf("PutSandbox: %v", err)
		}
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

func TestPeerURLWithHostname(t *testing.T) {
	addr, err := freeLoopbackAddr()
	if err != nil {
		t.Fatal(err)
	}
	peerURL := "http://localhost:" + addr[strings.LastIndex(addr, ":")+1:]
	sockDir, err := os.MkdirTemp("/tmp", "c2-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	st, err := Open(Config{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		ClientSocketPath: filepath.Join(sockDir, "e.sock"),
		PeerURLs:         []string{peerURL},
	})
	if err != nil {
		t.Fatalf("Open with peer URL %s: %v", peerURL, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if got := st.etcd.Config().AdvertisePeerUrls[0].String(); got != peerURL {
		t.Fatalf("advertised %s, want %s", got, peerURL)
	}
}

func TestPeerListenURLs(t *testing.T) {
	for advertised, want := range map[string]string{
		"http://127.0.0.1:2380":      "http://127.0.0.1:2380",
		"http://127.0.0.2:2380":      "http://127.0.0.2:2380",
		"http://[::1]:2380":          "http://[::1]:2380",
		"http://localhost:2380":      "http://127.0.0.1:2380",
		"http://LocalHost:2380":      "http://127.0.0.1:2380",
		"https://node-1.lan:2380":    "https://0.0.0.0:2380",
		"https://203.0.113.7:2380":   "https://0.0.0.0:2380",
		"https://[2001:db8::7]:2380": "https://[::]:2380",
	} {
		u, err := url.Parse(advertised)
		if err != nil {
			t.Fatal(err)
		}
		if got := peerListenURLs([]url.URL{*u})[0].String(); got != want {
			t.Errorf("peerListenURLs(%s) = %s, want %s", advertised, got, want)
		}
		if u.String() != advertised {
			t.Errorf("advertised URL changed to %s", u)
		}
	}
}

func TestStaleGenerationRejected(t *testing.T) {
	st, ctx := openTestStore(t)
	sb := model.Sandbox{Name: "job", Image: "a:1", DesiredState: model.DesiredRunning, Status: model.StatusPending}
	old, err := st.ApplySandbox(ctx, sb, nil)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := st.AcquireClaim(ctx, "job", "node-1", 25)
	if err != nil {
		t.Fatal(err)
	}
	sb.Image = "a:2"
	if _, err := st.ApplySandbox(ctx, sb, nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.UpdateSandboxStateIfClaimed(ctx, "job", "state/job/new", claim.Revision); err != nil || !ok {
		t.Fatalf("state update: ok=%v err=%v", ok, err)
	}
	before, err := st.GetSandbox(ctx, "job")
	if err != nil {
		t.Fatal(err)
	}

	setError := func(sb *model.Sandbox) { sb.Status = model.StatusError }
	for name, update := range map[string]func(gen int64) (bool, error){
		"finish": func(gen int64) (bool, error) {
			return st.FinishSandboxIfClaimed(ctx, "job", "node-1", "box", 0, claim.Revision, gen)
		},
		"crash": func(gen int64) (bool, error) {
			return st.RecordCrashIfClaimed(ctx, "job", claim.Revision, gen, time.Now())
		},
		"reset": func(gen int64) (bool, error) {
			return st.ResetCrashCountIfClaimed(ctx, "job", claim.Revision, gen)
		},
		"status": func(gen int64) (bool, error) {
			return st.UpdateSandboxStatusIfClaimed(ctx, "job", claim.Revision, gen, setError)
		},
	} {
		if ok, err := update(old.Generation); err != nil || ok {
			t.Fatalf("%s with stale generation: ok=%v err=%v", name, ok, err)
		}
	}
	after, err := st.GetSandbox(ctx, "job")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("stale updates changed the record: %+v, want %+v", after, before)
	}

	if ok, err := st.UpdateSandboxStatusIfClaimed(ctx, "job", claim.Revision, before.Generation, setError); err != nil || !ok {
		t.Fatalf("current generation: ok=%v err=%v", ok, err)
	}
	after, _ = st.GetSandbox(ctx, "job")
	if after.Status != model.StatusError || after.Image != "a:2" || after.LatestStateKey != "state/job/new" {
		t.Fatalf("status update lost other fields: %+v", after)
	}
}

func TestReapplyFinishedSandboxReruns(t *testing.T) {
	st, ctx := openTestStore(t)
	sb := model.Sandbox{Name: "job", Image: "a:1", DesiredState: model.DesiredRunning, Status: model.StatusPending}
	first, err := st.ApplySandbox(ctx, sb, nil)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := st.AcquireClaim(ctx, "job", "node-1", 25)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.FinishSandboxIfClaimed(ctx, "job", "node-1", "box", 0, claim.Revision, first.Generation); err != nil || !ok {
		t.Fatalf("finish: ok=%v err=%v", ok, err)
	}
	if _, err := st.ApplySandbox(ctx, sb, nil); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetSandbox(ctx, "job")
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != first.Generation+1 || got.DesiredState != model.DesiredRunning ||
		got.Status != model.StatusPending || got.ExitCode != nil {
		t.Fatalf("re-applied sandbox not reset: %+v", got)
	}
}

func TestPutGrantRequiresSandbox(t *testing.T) {
	st, ctx := openTestStore(t)
	if err := st.PutSecret(ctx, model.Secret{Name: "key", Host: "example.com", Header: "x-key", Value: "v"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSandbox(ctx, model.Sandbox{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSandbox(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"", "key"} {
		if err := st.PutGrant(ctx, model.Grant{Sandbox: "web", Host: "example.com", Secret: secret}); !errors.Is(err, model.ErrNotFound) {
			t.Fatalf("secret %q: err = %v, want ErrNotFound", secret, err)
		}
	}
	if grants, err := st.ListGrants(ctx); err != nil || len(grants) != 0 {
		t.Fatalf("orphan grants: %+v err=%v", grants, err)
	}
}

func TestDeleteSecretDetectsConcurrentGrant(t *testing.T) {
	st, ctx := openTestStore(t)
	if err := st.PutSecret(ctx, model.Secret{Name: "key", Host: "example.com", Header: "x-key", Value: "v"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSandbox(ctx, model.Sandbox{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	_, emptyRev, err := st.listGrantsRev(ctx, prefixGrants)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutGrant(ctx, model.Grant{Sandbox: "web", Host: "example.com", Secret: "key"}); err != nil {
		t.Fatal(err)
	}
	// As if the grant landed between the in-use check and the delete.
	if _, unchanged, err := st.deleteSecretIfGrantsUnchanged(ctx, "key", emptyRev); err != nil || unchanged {
		t.Fatalf("delete after concurrent grant: unchanged=%v err=%v", unchanged, err)
	}
	if _, err := st.GetSecret(ctx, "key"); err != nil {
		t.Fatalf("secret deleted despite the new grant: %v", err)
	}

	// An unrelated grant must not block the delete.
	if err := st.PutGrant(ctx, model.Grant{Sandbox: "web", Host: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if deleted, err := st.DeleteSecret(ctx, "key"); err != nil || !deleted {
		t.Fatalf("delete with unrelated grant: deleted=%v err=%v", deleted, err)
	}
}

func TestApplyManyGrants(t *testing.T) {
	st, ctx := openTestStore(t)
	m := model.SandboxManifest{Sandbox: "web", Image: "alpine:3.21"}
	for i := range 300 {
		m.Grants = append(m.Grants, model.GrantSpec{Host: fmt.Sprintf("h%d.example.com", i)})
	}
	sb, grants, err := model.ManifestToModel(m, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// The second apply deletes all of them in one transaction.
	for _, want := range [][]model.Grant{grants, nil} {
		if _, err := st.ApplySandbox(ctx, sb, want); err != nil {
			t.Fatalf("apply %d grants: %v", len(want), err)
		}
		if got, err := st.ListGrantsForSandbox(ctx, "web"); err != nil || len(got) != len(want) {
			t.Fatalf("stored %d grants, err=%v, want %d", len(got), err, len(want))
		}
	}
}

func TestListSecretsBestEffort(t *testing.T) {
	st, ctx := openTestStore(t)
	sealer, err := NewSealer(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	st.sealer = sealer
	for _, name := range []string{"a", "b", "c"} {
		if err := st.PutSecret(ctx, model.Secret{Name: name, Host: "example.com", Header: "X-Key", Value: "v-" + name}); err != nil {
			t.Fatal(err)
		}
	}
	notJSON, err := sealer.Seal("/secrets/c", []byte("not json"))
	if err != nil {
		t.Fatal(err)
	}
	for key, val := range map[string]string{"/secrets/a": "garbage", "/secrets/c": string(notJSON)} {
		if _, err := st.client.Put(ctx, key, val); err != nil {
			t.Fatal(err)
		}
	}

	secrets, badKeys, err := st.ListSecretsBestEffort(ctx)
	if err != nil || len(secrets) != 1 || secrets[0].Value != "v-b" {
		t.Fatalf("secrets = %d, err = %v, want only b", len(secrets), err)
	}
	if want := []string{"/secrets/a", "/secrets/c"}; !slices.Equal(badKeys, want) {
		t.Fatalf("badKeys = %v, want %v", badKeys, want)
	}
	if _, err := st.ListSecrets(ctx); err == nil {
		t.Fatal("ListSecrets must still report unreadable records")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := st.ListSecretsBestEffort(canceled); err == nil {
		t.Fatal("expected a transport error")
	}
}
