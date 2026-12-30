package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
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
	if _, _, err := st.DeleteSandbox(ctx, "r1"); err != nil {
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
	if _, _, err := st.DeleteSandbox(ctx, "web"); err != nil {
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

var (
	freeLoopbackMu    sync.Mutex
	usedLoopbackAddrs = map[string]bool{}
)

// freeLoopbackAddr reserves a loopback port not previously returned in this test
// process, avoiding immediate kernel reuse across consecutive calls.
func freeLoopbackAddr() (string, error) {
	freeLoopbackMu.Lock()
	defer freeLoopbackMu.Unlock()
	var held []net.Listener
	defer func() {
		for _, ln := range held {
			_ = ln.Close()
		}
	}()
	for range 64 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		held = append(held, l)
		addr := l.Addr().String()
		if !usedLoopbackAddrs[addr] {
			usedLoopbackAddrs[addr] = true
			return addr, nil
		}
	}
	return "", errors.New("could not find an unused loopback port")
}

// singleNodeConfig returns the config of a control node without PeerURLs.
func singleNodeConfig(t *testing.T) Config {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "c2-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	return Config{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		ClientSocketPath: filepath.Join(sockDir, "etcd.sock"),
	}
}

func checkPeerSocketOnly(t *testing.T, st *Store, cfg Config) {
	t.Helper()
	peerSock := filepath.Join(filepath.Dir(cfg.ClientSocketPath), "peer.sock")
	fi, err := os.Stat(peerSock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o600 {
		t.Fatalf("peer.sock mode = %v, want a 0600 socket", fi.Mode())
	}
	if len(st.etcd.Peers) != 1 {
		t.Fatalf("got %d peer listeners, want 1", len(st.etcd.Peers))
	}
	if addr := st.etcd.Peers[0].Addr(); addr.Network() != "unix" || addr.String() != peerSock {
		t.Fatalf("peer listener = %s %s, want unix %s", addr.Network(), addr, peerSock)
	}
}

func TestSingleNodePeerSocket(t *testing.T) {
	cfg := singleNodeConfig(t)
	// A crash leaves the old socket file behind.
	stale := filepath.Join(filepath.Dir(cfg.ClientSocketPath), "peer.sock")
	if err := os.WriteFile(stale, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	checkPeerSocketOnly(t, mustOpen(t, cfg), cfg)
}

// Older versions gave a single node a random loopback TCP peer port.
func TestSingleNodeReopensTCPPeerData(t *testing.T) {
	ctx := testContext(t)
	cfg := singleNodeConfig(t)
	tcpCfg := cfg
	tcpCfg.PeerURLs = []string{freeURL(t, "http")}
	// Each subtest closes its store when it ends.
	t.Run("create with TCP", func(t *testing.T) {
		st := mustOpen(t, tcpCfg)
		if err := st.PutSandbox(ctx, model.Sandbox{Name: "old"}); err != nil {
			t.Fatal(err)
		}
	})
	// The second reopen starts from data already used with the socket.
	for range 2 {
		t.Run("reopen with socket", func(t *testing.T) {
			st := mustOpen(t, cfg)
			checkPeerSocketOnly(t, st, cfg)
			if _, err := st.GetSandbox(ctx, "old"); err != nil {
				t.Fatalf("read old data: %v", err)
			}
			if err := st.PutSandbox(ctx, model.Sandbox{Name: "new"}); err != nil {
				t.Fatalf("write after reopen: %v", err)
			}
		})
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
			return st.RecordCrashIfClaimed(ctx, "job", "node-1", claim.Revision, gen, nil, time.Now())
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
	if _, _, err := st.DeleteSandbox(ctx, "web"); err != nil {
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

func TestDeleteSandboxReportsRevision(t *testing.T) {
	st, ctx := openTestStore(t)
	if err := st.PutSandbox(ctx, model.Sandbox{Name: "web"}); err != nil {
		t.Fatal(err)
	}
	before, err := st.client.Get(ctx, prefixSandboxes+"web")
	if err != nil {
		t.Fatal(err)
	}
	rev, deleted, err := st.DeleteSandbox(ctx, "web")
	if err != nil || !deleted || rev != before.Header.Revision+1 {
		t.Fatalf("rev=%d deleted=%v err=%v, want the revision after %d", rev, deleted, err, before.Header.Revision)
	}
	// Leftovers of a sandbox that is already gone do not count as deleting it.
	if _, err := st.client.Put(ctx, prefixInboundTokens+"web", "x"); err != nil {
		t.Fatal(err)
	}
	if rev2, deleted, err := st.DeleteSandbox(ctx, "web"); err != nil || deleted || rev2 <= rev {
		t.Fatalf("repeated delete: rev=%d deleted=%v err=%v", rev2, deleted, err)
	}
}

func TestHealthCheck(t *testing.T) {
	st, ctx := openTestStore(t)
	if err := st.HealthCheck(ctx); err != nil {
		t.Fatalf("healthy store: %v", err)
	}
	st.etcd.Server.Stop()
	sctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := st.HealthCheck(sctx); err == nil {
		t.Fatal("expected an error after etcd stopped")
	}
}

func countKeys(t *testing.T, ctx context.Context, st *Store, prefix string) int {
	t.Helper()
	resp, err := st.client.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithCountOnly())
	if err != nil {
		t.Fatal(err)
	}
	return int(resp.Count)
}

func TestEventsSplitAndPrunedSeparately(t *testing.T) {
	st, ctx := openTestStore(t)
	const extra = 7
	for prefix, n := range map[string]int{
		prefixEventsEgress:    maxEgressEvents + extra,
		prefixEventsState:     maxStateEvents + extra,
		prefixEventsLifecycle: maxLifecycleEvents + extra,
	} {
		for i := 0; i < n; i += 500 {
			var ops []clientv3.Op
			for j := i; j < min(i+500, n); j++ {
				id := fmt.Sprintf("%020d", j)
				ops = append(ops, clientv3.OpPut(prefix+id, `{"id":"`+id+`"}`))
			}
			if _, err := st.client.Txn(ctx).Then(ops...).Commit(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.pruneEvents(ctx); err != nil {
		t.Fatal(err)
	}
	for prefix, want := range map[string]int{
		prefixEventsEgress:    maxEgressEvents,
		prefixEventsState:     maxStateEvents,
		prefixEventsLifecycle: maxLifecycleEvents,
	} {
		if got := countKeys(t, ctx, st, prefix); got != want {
			t.Errorf("%s has %d events after pruning, want %d", prefix, got, want)
		}
		resp, err := st.client.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithLimit(1))
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("%s%020d", prefix, extra); string(resp.Kvs[0].Key) != want {
			t.Errorf("oldest kept event = %s, want %s", resp.Kvs[0].Key, want)
		}
	}
}

func TestStateEventFloodKeepsLifecycleEvents(t *testing.T) {
	st, ctx := openTestStore(t)
	if err := st.AppendEvent(ctx, model.Event{Type: model.EventSandboxStarted, Sandbox: "web"}); err != nil {
		t.Fatal(err)
	}
	// More than all lifecycle and state events that are kept, and all newer than the one above.
	prefix, start := eventPrefix(model.EventStateSaveFailed), time.Now().UnixNano()
	for range 4 {
		var ops []clientv3.Op
		for range 500 {
			start++
			id := fmt.Sprintf("%020d", start)
			ops = append(ops, clientv3.OpPut(prefix+id, `{"id":"`+id+`","type":"`+model.EventStateSaveFailed+`"}`))
		}
		if _, err := st.client.Txn(ctx).Then(ops...).Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.pruneEvents(ctx); err != nil {
		t.Fatal(err)
	}
	events, err := st.ListEvents(ctx, 0)
	if err != nil || len(events) != maxStateEvents+1 || events[0].Type != model.EventSandboxStarted {
		t.Fatalf("%d events left, err=%v, want %s and the newest %d", len(events), err, model.EventSandboxStarted, maxStateEvents)
	}
}

func TestListAndWatchEvents(t *testing.T) {
	st, ctx := openTestStore(t)
	start := time.Now().UTC()
	appendEvent := func(offset int, typ string) {
		t.Helper()
		ev := model.Event{Time: start.Add(time.Duration(offset) * time.Second), Type: typ}
		if err := st.AppendEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	// Interleaved, so the key order differs from the time order.
	want := []string{
		model.EventSandboxStarted, model.EventEgressBlocked, model.EventStateSaved,
		model.EventEgressAllowed, model.EventEgressRevoked, model.EventSandboxExited,
	}
	for i, typ := range want {
		appendEvent(i, typ)
	}
	for prefix, want := range map[string]int{prefixEventsEgress: 3, prefixEventsState: 1, prefixEventsLifecycle: 2} {
		if got := countKeys(t, ctx, st, prefix); got != want {
			t.Fatalf("%s has %d events, want %d", prefix, got, want)
		}
	}

	types := func(events []model.Event) (out []string) {
		for _, ev := range events {
			out = append(out, ev.Type)
		}
		return out
	}
	all, err := st.ListEvents(ctx, 0)
	if err != nil || !slices.Equal(types(all), want) {
		t.Fatalf("ListEvents = %v err=%v, want %v", types(all), err, want)
	}
	newest, rev, err := st.ListEventsWithRev(ctx, 4)
	if err != nil || !slices.Equal(types(newest), want[2:]) {
		t.Fatalf("ListEventsWithRev = %v err=%v, want %v", types(newest), err, want[2:])
	}

	// An event appended between the list and the watch must still arrive, and only that one.
	appendEvent(10, model.EventGrantAdded)
	select {
	case resp := <-st.WatchPrefixFromRev(ctx, prefixEvents, rev+1):
		if err := resp.Err(); err != nil {
			t.Fatal(err)
		}
		if len(resp.Events) != 1 || !strings.Contains(string(resp.Events[0].Kv.Value), model.EventGrantAdded) {
			t.Fatalf("watch delivered %v, want one %s", resp.Events, model.EventGrantAdded)
		}
	case <-ctx.Done():
		t.Fatal("the watch missed the event")
	}
}

func TestEventSizeCap(t *testing.T) {
	st, ctx := openTestStore(t)
	for name, ev := range map[string]model.Event{
		"escaped":   {Host: strings.Repeat("&", 253), Detail: strings.Repeat("<", 512)},
		"multibyte": {Detail: strings.Repeat("€", 5000)},
		"mixed":     {Host: "bad-" + strings.Repeat("\xff", 253), Detail: "bad-" + strings.Repeat("\xff", 512)},
		"control":   {Host: strings.Repeat("\x00", 2000)},
	} {
		ev.Type, ev.Sandbox = model.EventEgressBlocked, "web"
		if err := st.AppendEvent(ctx, ev); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := st.AppendEvent(ctx, model.Event{Type: model.EventStateSaved, Detail: "short & kept"}); err != nil {
		t.Fatal(err)
	}
	// Nothing is left of these fields, but the event itself must be stored.
	if err := st.AppendEvent(ctx, model.Event{
		Type: model.EventStateSaved, Sandbox: "invalid", Host: strings.Repeat("\xff", 253), Detail: strings.Repeat("\xff", 512),
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := st.client.Get(ctx, prefixEvents, clientv3.WithPrefix())
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range resp.Kvs {
		if strings.Contains(string(kv.Value), "\uFFFD") || strings.Contains(string(kv.Value), `\ufffd`) {
			t.Errorf("stored a replacement character: %s", kv.Value)
		}
		if len(kv.Value) > maxEventJSONBytes {
			t.Errorf("stored event has %d bytes, want at most %d", len(kv.Value), maxEventJSONBytes)
		}
	}
	events, err := st.ListEvents(ctx, 0)
	if err != nil || len(events) != 6 {
		t.Fatalf("got %d events, err=%v, want 6", len(events), err)
	}
	mixed := false
	for _, ev := range events[:4] {
		if ev.Sandbox != "web" || ev.Host+ev.Detail == "" {
			t.Errorf("event badly shortened: %+v", ev)
		}
		mixed = mixed || ev.Host == "bad-" && ev.Detail == "bad-"
	}
	if !mixed {
		t.Errorf("valid part of a mixed field lost: %+v", events[:4])
	}
	if ev := events[5]; ev.Sandbox != "invalid" || ev.Host != "" || ev.Detail != "" {
		t.Errorf("event with only invalid UTF-8: %+v", ev)
	}
	if events[4].Detail != "short & kept" {
		t.Errorf("small event changed: %+v", events[4])
	}
	if err := st.AppendEvent(ctx, model.Event{Type: strings.Repeat("t", 2000)}); err == nil {
		t.Error("expected an error for an event that cannot be shortened enough")
	}
}

// fillStore overwrites one key until etcd refuses writes, so nearly all space is history.
func fillStore(t *testing.T, ctx context.Context, st *Store) {
	t.Helper()
	val := strings.Repeat("x", 64*1024)
	for range 500 {
		if _, err := st.client.Put(ctx, "/fill", val); errors.Is(err, rpctypes.ErrNoSpace) {
			return
		} else if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("the quota was never reached")
}

func checkWritable(t *testing.T, ctx context.Context, st *Store) {
	t.Helper()
	// Large enough to raise the alarm again unless space was really freed.
	if _, err := st.client.Put(ctx, "/after", strings.Repeat("y", 256*1024)); err != nil {
		t.Fatalf("write after recovery: %v", err)
	}
	alarms, err := st.client.AlarmList(ctx)
	if err != nil || len(alarms.Alarms) != 0 {
		t.Fatalf("alarms = %v err=%v, want none", alarms, err)
	}
}

func TestRecoverSpace(t *testing.T) {
	ctx := testContext(t)
	cfg := singleNodeConfig(t)
	cfg.QuotaBackendBytes = 2 * 1024 * 1024

	// Each subtest closes its store when it ends.
	t.Run("on demand", func(t *testing.T) {
		st := mustOpen(t, cfg)
		if err := st.RecoverSpace(ctx); err != nil {
			t.Fatalf("without an alarm: %v", err)
		}
		if err := st.PutSandbox(ctx, model.Sandbox{Name: "web"}); err != nil {
			t.Fatal(err)
		}
		fillStore(t, ctx, st)
		if err := st.PutSandbox(ctx, model.Sandbox{Name: "x"}); !errors.Is(err, rpctypes.ErrNoSpace) {
			t.Fatalf("write to a full store: %v, want ErrNoSpace", err)
		}
		if err := st.RecoverSpace(ctx); err != nil {
			t.Fatalf("RecoverSpace: %v", err)
		}
		checkWritable(t, ctx, st)
		if _, err := st.GetSandbox(ctx, "web"); err != nil {
			t.Fatalf("recovery lost data: %v", err)
		}
		fillStore(t, ctx, st) // for the next subtest
	})
	t.Run("on open", func(t *testing.T) {
		checkWritable(t, ctx, mustOpen(t, cfg))
	})
}

func TestStopSandboxAndStoreHelpers(t *testing.T) {
	ctx := testContext(t)
	cfg := singleNodeConfig(t)
	cfg.SecretsKeyFile = filepath.Join(t.TempDir(), "secrets.key")
	st := mustOpen(t, cfg)

	if st.Err() == nil {
		t.Error("expected non-nil Err() channel on control store")
	}
	sealed, err := st.SealBytes("state:a", []byte("hello"))
	if err != nil || !IsRawSealed(sealed) {
		t.Fatalf("SealBytes = %q, %v", sealed, err)
	}
	plain, err := st.OpenBytes("state:a", sealed)
	if err != nil || string(plain) != "hello" {
		t.Fatalf("OpenBytes = %q, %v", plain, err)
	}
	// Worker store without a sealer refuses sealed blobs.
	unsealed := &Store{}
	if _, err := unsealed.OpenBytes("state:a", sealed); err == nil {
		t.Error("expected OpenBytes to reject sealed data without sealer")
	}
	if got, err := unsealed.OpenBytes("state:a", []byte("legacy")); err != nil || string(got) != "legacy" {
		t.Errorf("OpenBytes legacy = %q, %v", got, err)
	}
	if unsealed.Err() != nil {
		t.Error("expected nil Err() channel without embedded etcd")
	}

	if _, err := st.StopSandbox(ctx, "missing"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("StopSandbox missing = %v, want ErrNotFound", err)
	}
	if err := st.PutSandbox(ctx, model.Sandbox{
		Name:           "job",
		Image:          "alpine:3.21",
		DesiredState:   model.DesiredRunning,
		Status:         model.StatusRunning,
		LatestStateKey: "state/cid/job/rev-1.tar.gz",
		RestartAfter:   time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	stopped, err := st.StopSandbox(ctx, "job")
	if err != nil {
		t.Fatal(err)
	}
	if stopped.DesiredState != model.DesiredFinished || stopped.Status != model.StatusFinished ||
		!stopped.RestartAfter.IsZero() || stopped.LatestStateKey != "state/cid/job/rev-1.tar.gz" {
		t.Fatalf("stopped = %+v", stopped)
	}
}

func TestClusterIDDrainMembersAndBackupRestore(t *testing.T) {
	ctx := testContext(t)
	cfg := singleNodeConfig(t)
	cfg.SecretsKeyFile = filepath.Join(t.TempDir(), "secrets.key")
	st := mustOpen(t, cfg)

	cid, err := st.EnsureClusterID(ctx, "cid-first")
	if err != nil || cid != "cid-first" {
		t.Fatalf("EnsureClusterID = %q, %v", cid, err)
	}
	if got, err := st.EnsureClusterID(ctx, "cid-other"); err != nil || got != "cid-first" {
		t.Fatalf("EnsureClusterID second = %q, %v; want cid-first", got, err)
	}

	if err := st.SetNodeDraining(ctx, "node-1", true); err != nil {
		t.Fatal(err)
	}
	if d, err := st.IsNodeDraining(ctx, "node-1"); err != nil || !d {
		t.Fatalf("IsNodeDraining = %v, %v", d, err)
	}
	if list, err := st.ListDrainingNodes(ctx); err != nil || !list["node-1"] {
		t.Fatalf("ListDrainingNodes = %v, %v", list, err)
	}
	if err := st.SetNodeDraining(ctx, "node-1", false); err != nil {
		t.Fatal(err)
	}
	if d, err := st.IsNodeDraining(ctx, "node-1"); err != nil || d {
		t.Fatalf("after uncordon IsNodeDraining = %v, %v", d, err)
	}

	members, err := st.ListMembers(ctx)
	if err != nil || len(members) != 1 || members[0].Name != "cela-1" {
		t.Fatalf("ListMembers = %+v, %v", members, err)
	}
	if sz, err := st.DBSize(ctx); err != nil || sz <= 0 {
		t.Fatalf("DBSize = %d, %v", sz, err)
	}

	if err := st.PutSecret(ctx, model.Secret{Name: "api", Host: "api.example.com", Header: "Authorization", Value: "Bearer s3cr3t"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutS3Config(ctx, model.S3Config{Endpoint: "https://s3.example.com", Bucket: "b", AccessKey: "ak", SecretKey: "sk"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSandbox(ctx, model.Sandbox{
		Name: "web", Image: "alpine", DesiredState: model.DesiredRunning, Status: model.StatusRunning, Node: "old-node", BoxID: "old-box", LatestStateKey: "state/cid-first/web/rev-10-1-aa.tar.gz",
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := st.ExportBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Version != "v1" || snap.ClusterID != "cid-first" || snap.MaxRevision <= 0 {
		t.Fatalf("backup = %+v", snap)
	}
	for _, e := range snap.Entries {
		if e.Key == "/secrets/api" && (!strings.HasPrefix(e.Value, sealedPrefix) || strings.Contains(e.Value, "s3cr3t")) {
			t.Fatalf("backup leaked plaintext secret: %q", e.Value)
		}
	}

	// Restore into a fresh store using the same secrets key.
	cfg2 := singleNodeConfig(t)
	cfg2.SecretsKeyFile = cfg.SecretsKeyFile
	st2 := mustOpen(t, cfg2)
	bad := snap
	bad.Entries = append(bad.Entries, model.BackupEntry{Key: "/claims/evil", Value: "{}"})
	if err := st2.ImportBackup(ctx, bad); err == nil {
		t.Fatal("expected disallowed key error")
	}
	if err := st2.ImportBackup(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if got, err := st2.EnsureClusterID(ctx, "new-cid"); err != nil || got != "cid-first" {
		t.Fatalf("restored cluster_id = %q, %v", got, err)
	}
	if off, err := st2.GetRevOffset(ctx); err != nil || off != snap.MaxRevision {
		t.Fatalf("restored rev_offset = %d, %v; want %d", off, err, snap.MaxRevision)
	}
	sec, err := st2.GetSecret(ctx, "api")
	if err != nil || sec.Value != "Bearer s3cr3t" {
		t.Fatalf("restored secret = %+v, %v", sec, err)
	}
	sb, err := st2.GetSandbox(ctx, "web")
	if err != nil || sb.Node != "" || sb.BoxID != "" || sb.Status != model.StatusPending || sb.LatestStateKey != "state/cid-first/web/rev-10-1-aa.tar.gz" {
		t.Fatalf("restored sandbox = %+v, %v", sb, err)
	}
}

func TestSnapshotClusterAndSplitBackup(t *testing.T) {
	st, ctx := openTestStore(t)
	if err := st.PutSandbox(ctx, model.Sandbox{
		Name: "run", Image: "alpine", DesiredState: model.DesiredRunning, Status: model.StatusRunning,
		Node: "old-node", BoxID: "old-box", Generation: 1, LatestStateKey: "state/cid/run/rev-2-1-aa.tar.gz",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSandbox(ctx, model.Sandbox{
		Name: "done", Image: "alpine", DesiredState: model.DesiredFinished, Status: model.StatusError,
		Node: "old-node", BoxID: "old-box2", Generation: 1, Error: "exceeded max_restarts (2)",
	}); err != nil {
		t.Fatal(err)
	}
	c, err := st.AcquireClaim(ctx, "run", "node-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutNode(ctx, model.NodeRecord{Name: "node-1", APIURL: "https://10.0.0.1:8443"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeDraining(ctx, "node-1", true); err != nil {
		t.Fatal(err)
	}

	snap, rev, err := st.SnapshotCluster(ctx)
	if err != nil || rev <= 0 {
		t.Fatalf("SnapshotCluster: rev=%d err=%v", rev, err)
	}
	if len(snap.Specs) != 2 || len(snap.Statuses) != 2 || len(snap.States) != 1 ||
		snap.Claims["run"].Revision != c.Revision || snap.Nodes["node-1"].APIURL != "https://10.0.0.1:8443" || !snap.Draining["node-1"] {
		t.Fatalf("unexpected SnapshotCluster: %+v", snap)
	}

	backup, err := st.ExportBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st2, ctx2 := openTestStore(t)
	if err := st2.ImportBackup(ctx2, backup); err != nil {
		t.Fatal(err)
	}
	runGot, err := st2.GetSandbox(ctx2, "run")
	if err != nil || runGot.Node != "" || runGot.BoxID != "" || runGot.Status != model.StatusPending || runGot.LatestStateKey != "state/cid/run/rev-2-1-aa.tar.gz" {
		t.Fatalf("restored run = %+v, %v", runGot, err)
	}
	doneGot, err := st2.GetSandbox(ctx2, "done")
	if err != nil || doneGot.DesiredState != model.DesiredFinished || doneGot.Status != model.StatusError || doneGot.Error != "exceeded max_restarts (2)" {
		t.Fatalf("restored done = %+v, %v", doneGot, err)
	}
}
