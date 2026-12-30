package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/state"
	"github.com/gscode1/cela2/internal/store"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
)

// adminCall sends an admin request straight to the handlers of s.
func adminCall(s *Server, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+s.pki.AdminKey)
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	return rec
}

func TestEgressEventLimits(t *testing.T) {
	s := &Server{
		eventCh:   make(chan model.Event, 512),
		aggSeen:   make(map[aggKey]struct{}),
		aggCounts: make(map[aggKey]int),
	}
	flood := func(sandbox string, hosts int) {
		for i := range hosts {
			s.enqueueEvent(model.Event{Type: model.EventEgressBlocked, Sandbox: sandbox, Host: fmt.Sprintf("h%d.example", i), Port: 443})
		}
	}
	// drain counts the queued events by sandbox and collects the rate-limited ones.
	drain := func() (sent map[string]int, limited []string) {
		sent = make(map[string]int)
		for len(s.eventCh) > 0 {
			if ev := <-s.eventCh; strings.HasPrefix(ev.Detail, rateLimitedDetail) {
				limited = append(limited, ev.Sandbox+" "+ev.Detail)
			} else {
				sent[ev.Sandbox]++
			}
		}
		slices.Sort(limited)
		return sent, limited
	}

	flood("a", 100)
	if sent, _ := drain(); sent["a"] != maxAggBucketsPerSandbox {
		t.Fatalf("a sent %d events, want %d", sent["a"], maxAggBucketsPerSandbox)
	}
	flood("b", 100)
	flood("c", 100)
	if sent, _ := drain(); sent["b"] != maxAggBucketsPerSandbox || sent["c"] != 1 {
		t.Fatalf("sent %v, want the node limit of %d used up by a and b, and one event of c", sent, maxEgressEventsPerWindow)
	}
	s.flushAggregatedEvents()
	want := []string{"a <rate-limited> (x92)", "b <rate-limited> (x92)", "c <rate-limited> (x99)"}
	if sent, limited := drain(); len(sent) != 0 || !slices.Equal(limited, want) {
		t.Fatalf("flush sent %v and %v, want %v", sent, limited, want)
	}

	// Summaries of repeated events leave the next window to new events.
	flood("a", 8)
	flood("a", 8)
	s.flushAggregatedEvents()
	if sent, _ := drain(); sent["a"] != 16 {
		t.Fatalf("a sent %d events, want 8 and their 8 summaries", sent["a"])
	}
	flood("b", 8)
	flood("c", 8)
	if sent, _ := drain(); sent["b"] != 8 || sent["c"] != 8 {
		t.Fatalf("sent %v, want all 8 events of both", sent)
	}
	s.flushAggregatedEvents()
	drain()

	// However many sandboxes are noisy, the first host of each stays visible.
	const sandboxes = maxAggBuckets + 10
	for i := range sandboxes {
		flood(fmt.Sprintf("s%d", i), 100)
	}
	sent, _ := drain()
	total := 0
	for _, n := range sent {
		total += n
	}
	// Each of the first two takes 8, which uses up the node limit.
	if len(sent) != sandboxes || total != maxEgressEventsPerWindow+sandboxes-2 {
		t.Fatalf("%d sandboxes sent %d events, want all %d with one each after the first two", len(sent), total, sandboxes)
	}
}

func TestNoSpaceTriggersRecovery(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "c2full-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })
	bundle, err := pki.EnsurePKI(filepath.Join(dataDir, "pki"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Config{
		Name: "node-1", DataDir: dataDir, ClientSocketPath: filepath.Join(runDir, "e.sock"), QuotaBackendBytes: 2 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s := newTestNode(t, Config{Name: "node-1", DataDir: dataDir, AdvertiseURL: "https://127.0.0.1:1"}, bundle, st, filepath.Join(runDir, "sd.sock"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.runEventWriter(ctx)

	val := strings.Repeat("x", 64<<10)
	isFull := func() bool {
		_, err := st.Client().Put(ctx, "/fill", val)
		if err != nil && !errors.Is(err, rpctypes.ErrNoSpace) {
			t.Fatal(err)
		}
		return err != nil
	}
	recoveredAt := func() time.Time {
		s.spaceMu.Lock()
		defer s.spaceMu.Unlock()
		return s.lastSpaceRecovery
	}
	waitFor(t, "a full database", isFull)
	s.enqueueEvent(model.Event{Type: model.EventSandboxExited, Sandbox: "web"})
	waitFor(t, "the event writer to recover space", func() bool { return !isFull() })

	first := recoveredAt()
	waitFor(t, "a full database again", isFull)
	s.enqueueEvent(model.Event{Type: model.EventSandboxExited, Sandbox: "web"})
	time.Sleep(time.Second)
	if !recoveredAt().Equal(first) || !isFull() {
		t.Fatal("recovered twice within the interval")
	}

	// A control node that writes no events notices with its heartbeat.
	s.spaceMu.Lock()
	s.lastSpaceRecovery = time.Now().Add(-spaceRecoveryInterval)
	s.spaceMu.Unlock()
	s.publishNode(ctx)
	if isFull() {
		t.Fatal("the heartbeat did not recover space")
	}
}

// hangingKV stands for an etcd without a quorum: calls end only with their context.
type hangingKV struct{ clientv3.KV }

func (hangingKV) Get(ctx context.Context, _ string, _ ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingKV) Put(ctx context.Context, _, _ string, _ ...clientv3.OpOption) (*clientv3.PutResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingKV) Delete(ctx context.Context, _ string, _ ...clientv3.OpOption) (*clientv3.DeleteResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingKV) Txn(ctx context.Context) clientv3.Txn { return hangingTxn{ctx} }

type hangingTxn struct{ ctx context.Context }

func (t hangingTxn) If(...clientv3.Cmp) clientv3.Txn  { return t }
func (t hangingTxn) Then(...clientv3.Op) clientv3.Txn { return t }
func (t hangingTxn) Else(...clientv3.Op) clientv3.Txn { return t }
func (t hangingTxn) Commit() (*clientv3.TxnResponse, error) {
	<-t.ctx.Done()
	return nil, t.ctx.Err()
}

func TestStoreTimeouts(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	if rec := adminCall(h.srv, http.MethodGet, "/healthz", ""); rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", rec.Code)
	}
	cli := h.srv.store.Client()
	cli.KV = hangingKV{cli.KV}

	var wg sync.WaitGroup
	for _, tc := range []struct {
		method, path, body string
		limit              time.Duration
	}{
		{http.MethodGet, "/healthz", "", healthTimeout},
		{http.MethodPost, "/v1/sandboxes", `{"sandbox":"web","image":"alpine:3.21"}`, storeTimeout},
		{http.MethodGet, "/v1/sandboxes", "", storeTimeout},
		{http.MethodDelete, "/v1/sandboxes/web", "", storeTimeout},
		{http.MethodGet, "/v1/sandboxes/web/logs", "", storeTimeout},
		{http.MethodPost, "/v1/sandboxes/web/exec", `{"cmd":"true"}`, storeTimeout},
		{http.MethodPost, "/v1/sandboxes/web/token", "", storeTimeout},
		{http.MethodDelete, "/v1/sandboxes/web/token", "", storeTimeout},
		{http.MethodPost, "/v1/sandboxes/web/grants", `{"host":"example.com"}`, storeTimeout},
		{http.MethodDelete, "/v1/sandboxes/web/grants/example.com", "", storeTimeout},
		{http.MethodPost, "/v1/secrets", `{"name":"key","header":"X-Key","value":"v","host":"example.com"}`, storeTimeout},
		{http.MethodGet, "/v1/secrets", "", storeTimeout},
		{http.MethodDelete, "/v1/secrets/key", "", storeTimeout},
		{http.MethodGet, "/v1/s3", "", storeTimeout},
		{http.MethodGet, "/v1/events?follow=1", "", storeTimeout},
		{http.MethodGet, "/v1/nodes", "", storeTimeout},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			rec := adminCall(h.srv, tc.method, tc.path, tc.body)
			if d := time.Since(start); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" || d > tc.limit+2*time.Second {
				t.Errorf("%s %s = %d %q after %v, want 503 within %v", tc.method, tc.path, rec.Code, rec.Body, d, tc.limit)
			}
		}()
	}
	wg.Wait()
}

func TestIsStoreUnavailable(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{model.ErrNotFound, false},
		{rpctypes.ErrNoSpace, false},
		{context.Canceled, false},
		{fmt.Errorf("get: %w", context.DeadlineExceeded), true},
		{fmt.Errorf("get: %w", rpctypes.ErrNoLeader), true},
		{rpctypes.ErrGRPCTimeout, true},
	} {
		if got := isStoreUnavailable(tc.err); got != tc.want {
			t.Errorf("isStoreUnavailable(%v) = %v", tc.err, got)
		}
	}
}

func TestStateKeysAreNamespacedByCluster(t *testing.T) {
	h := newTestServer(t, false)
	ctx := context.Background()
	const rest = "/job/rev-1-1-aabbccdd.tar.gz"
	// Another cluster and an older version that use the same bucket and sandbox name.
	foreign, legacy := "state/0123456789abcdef"+rest, "state"+rest

	key := saveStates(t, h.srv, "job", runSandbox(t, h.srv, "job", 0), 1)[0]
	if len(h.srv.clusterID) != 16 || !strings.HasPrefix(key, "state/"+h.srv.clusterID+"/job/rev-") {
		t.Fatalf("key = %s, cluster ID = %s", key, h.srv.clusterID)
	}
	h.s3Mu.Lock()
	archive := h.s3Objs["/cela-state/"+key]
	h.s3Objs["/cela-state/"+foreign] = archive
	h.s3Mu.Unlock()
	// Legacy unsealed .tar.gz written by an older release (before archive sealing).
	legacyArchive, err := state.PackDir(ctx, h.srv.stateDir("job"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	h.s3Mu.Lock()
	h.s3Objs["/cela-state/"+legacy] = legacyArchive
	h.s3Mu.Unlock()
	if keys, err := h.srv.listStateArchives(ctx, "job"); err != nil || !slices.Equal(keys, []string{key}) {
		t.Fatalf("listed %v, %v; want only %s", keys, err, key)
	}

	sb := getSandbox(t, h.srv, "job")
	sb.LatestStateKey = legacy
	dir, err := h.srv.prepareSandboxState(ctx, sb)
	if err != nil {
		t.Fatalf("restore from a key without a cluster ID: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "n")); err != nil {
		t.Fatal(err)
	}

	if rec := adminCall(h.srv, http.MethodDelete, "/v1/sandboxes/job", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %q", rec.Code, rec.Body)
	}
	if got, want := h.s3Keys(""), []string{foreign, legacy}; !slices.Equal(got, want) {
		t.Fatalf("bucket holds %v, want %v", got, want)
	}
}

func TestCommitValueIsQuoted(t *testing.T) {
	h := newTestServer(t, true)
	claim := runSandbox(t, h.srv, "job", 0)
	if err := os.MkdirAll(h.srv.stateDir("job"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.saveSandboxState(context.Background(), "job", claim, 1<<20, "v1\nforged line"); err != nil {
		t.Fatal(err)
	}
	// The event carries the same text as the log line.
	waitFor(t, "the event", func() bool {
		events, err := h.srv.store.ListEvents(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(events, func(ev model.Event) bool {
			return ev.Type == model.EventStateSaved && strings.HasSuffix(ev.Detail, `commit="v1\nforged line"`)
		})
	})
}

// putHookKV runs before ahead of the first Put to key.
type putHookKV struct {
	clientv3.KV
	key    string
	before func()
}

func (kv *putHookKV) Put(ctx context.Context, key, val string, opts ...clientv3.OpOption) (*clientv3.PutResponse, error) {
	if before := kv.before; key == kv.key && before != nil {
		kv.before = nil
		before()
	}
	return kv.KV.Put(ctx, key, val, opts...)
}

// getHookKV runs after behind the first Get of key.
type getHookKV struct {
	clientv3.KV
	key   string
	after func()
}

func (kv *getHookKV) Get(ctx context.Context, key string, opts ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	resp, err := kv.KV.Get(ctx, key, opts...)
	if after := kv.after; key == kv.key && after != nil {
		kv.after = nil
		after()
	}
	return resp, err
}

// takeObject removes an object from the fake S3 and returns it.
func (h *testServerHarness) takeObject(path string) []byte {
	h.s3Mu.Lock()
	defer h.s3Mu.Unlock()
	data := h.s3Objs[path]
	delete(h.s3Objs, path)
	return data
}

func (h *testServerHarness) putObject(path string, data []byte) {
	h.s3Mu.Lock()
	defer h.s3Mu.Unlock()
	h.s3Objs[path] = data
}

// setBucket switches the harness to another bucket of its fake S3.
func (h *testServerHarness) setBucket(t *testing.T, bucket string) *httptest.ResponseRecorder {
	t.Helper()
	cfg, err := h.srv.store.GetS3Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return adminCall(h.srv, http.MethodPost, "/v1/s3",
		fmt.Sprintf(`{"endpoint":%q,"bucket":%q,"access_key":"ak","secret_key":"sk"}`, cfg.Endpoint, bucket))
}

func TestFailedS3SwitchCanBeRetried(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	ctx := context.Background()
	claim := runSandbox(t, h.srv, "web", 0)
	saveStates(t, h.srv, "web", claim, 1)

	// A save lands during the switch, and S3 cannot serve it to the second pass.
	var key string
	var archive []byte
	cli := h.srv.store.Client()
	cli.KV = &putHookKV{KV: cli.KV, key: "/config/s3", before: func() {
		key = saveStates(t, h.srv, "web", claim, 1)[0]
		archive = h.takeObject("/cela-state/" + key)
	}}
	for _, attempt := range []string{"switch", "retry"} {
		if rec := h.setBucket(t, "new"); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "S3 config not changed") {
			t.Fatalf("%s without the archive: %d %q, want 502", attempt, rec.Code, rec.Body)
		}
		if cfg, err := h.srv.store.GetS3Config(ctx); err != nil || cfg.Bucket != "cela-state" {
			t.Fatalf("%s: bucket = %q err=%v, want the previous one", attempt, cfg.Bucket, err)
		}
	}

	h.putObject("/cela-state/"+key, archive)
	if rec := h.setBucket(t, "new"); rec.Code != http.StatusOK {
		t.Fatalf("retry after S3 recovered: %d %q", rec.Code, rec.Body)
	}
	if got := h.takeObject("/new/" + key); len(got) == 0 || !bytes.Equal(got, archive) {
		t.Fatal("the archive was not copied")
	}
}

func TestSetSameS3BucketChecksState(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	key := saveStates(t, h.srv, "web", runSandbox(t, h.srv, "web", 0), 1)[0]
	// As after a crash between saving the config and copying the state.
	archive := h.takeObject("/cela-state/" + key)
	if rec := h.setBucket(t, "cela-state"); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "sandbox web") {
		t.Fatalf("missing archive: %d %q, want 502 naming the sandbox", rec.Code, rec.Body)
	}

	h.srv.cfg.AllowLocalState = true
	p, err := h.srv.localStatePath(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := h.setBucket(t, "cela-state"); rec.Code != http.StatusOK {
		t.Fatalf("archive in local state: %d %q", rec.Code, rec.Body)
	}
	if got := h.takeObject("/cela-state/" + key); !bytes.Equal(got, archive) {
		t.Fatal("local archive not uploaded")
	}
}

func TestSwitchS3BucketWhileStateIsPruned(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	busy, deleted := runSandbox(t, h.srv, "busy", 0), runSandbox(t, h.srv, "deleted", 0)
	first := saveStates(t, h.srv, "busy", busy, 1)[0]
	saveStates(t, h.srv, "deleted", deleted, 1)

	// Both change right after the migration has listed them.
	var second string
	cli := h.srv.store.Client()
	cli.KV = &getHookKV{KV: cli.KV, key: "/sandboxes/", after: func() {
		second = saveStates(t, h.srv, "busy", busy, 1)[0]
		h.takeObject("/cela-state/" + first)
		if rec := adminCall(h.srv, http.MethodDelete, "/v1/sandboxes/deleted", ""); rec.Code != http.StatusNoContent {
			t.Errorf("delete = %d %q", rec.Code, rec.Body)
		}
	}}
	if rec := h.setBucket(t, "new"); rec.Code != http.StatusOK {
		t.Fatalf("switch: %d %q", rec.Code, rec.Body)
	}
	if second == "" || len(h.takeObject("/new/"+second)) == 0 {
		t.Fatalf("latest archive %q not copied", second)
	}
}

func TestCrashRecordsExitCode(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	skipImagePulls(h.srv)
	runSandbox(t, h.srv, "failed", 0)
	h.fake.addBox(runtime.BoxStatus{Name: "failed", BoxID: "box-failed"})
	h.fake.setExited("failed", 3)
	runSandbox(t, h.srv, "lost", 0)
	h.srv.reconcileOnce(context.Background())

	// Another node cannot ask the sandboxd of the owner, so it must be in the store.
	peer, _ := addPeer(t, h, "node-2")
	list := listByName(t, peer)
	if sb := list["failed"]; sb.CrashCount != 1 || sb.ExitCode == nil || *sb.ExitCode != 3 {
		t.Errorf("failed: %+v, want one crash with exit code 3", sb)
	}
	if sb := list["lost"]; sb.CrashCount != 1 || sb.ExitCode != nil {
		t.Errorf("lost: %+v, want one crash without an exit code", sb)
	}
}

func TestSwitchS3Bucket(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	ctx := context.Background()
	old, err := h.srv.store.GetS3Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setS3 := func(bucket, secretKey string) *httptest.ResponseRecorder {
		return adminCall(h.srv, http.MethodPost, "/v1/s3",
			fmt.Sprintf(`{"endpoint":%q,"bucket":%q,"access_key":"ak","secret_key":%q}`, old.Endpoint+"/", bucket, secretKey))
	}
	wantBucket := func(bucket, secretKey string) {
		t.Helper()
		if cfg, err := h.srv.store.GetS3Config(ctx); err != nil || cfg.Bucket != bucket || cfg.SecretKey != secretKey {
			t.Fatalf("bucket = %q err=%v, want %q with its key", cfg.Bucket, err, bucket)
		}
	}
	object := func(bucket, key string) []byte {
		h.s3Mu.Lock()
		defer h.s3Mu.Unlock()
		return h.s3Objs["/"+bucket+"/"+key]
	}
	claim := runSandbox(t, h.srv, "web", 0)
	first := saveStates(t, h.srv, "web", claim, 1)[0]
	applySandbox(t, h.srv, "fresh", 0) // never saved any state

	// The archive is in neither bucket.
	archive := object("cela-state", first)
	h.s3Mu.Lock()
	delete(h.s3Objs, "/cela-state/"+first)
	h.s3Mu.Unlock()
	if rec := setS3("new", "sk"); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "sandbox web") {
		t.Fatalf("missing archive: %d %q, want 502 naming the sandbox", rec.Code, rec.Body)
	}
	wantBucket("cela-state", "sk")

	// The same bucket with a new key: the lost archive is reported, but the key must be saved.
	if rec := setS3("cela-state", "rotated"); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "S3 config changed") {
		t.Fatalf("same bucket without the archive: %d %q, want 502", rec.Code, rec.Body)
	}
	wantBucket("cela-state", "rotated")

	// With all archives in place, it copies nothing.
	h.putObject("/cela-state/"+first, archive)
	puts := h.s3Puts.Load()
	if rec := setS3("cela-state", "rotated-again"); rec.Code != http.StatusOK || h.s3Puts.Load() != puts {
		t.Fatalf("same bucket: %d %q, %d uploads", rec.Code, rec.Body, h.s3Puts.Load()-puts)
	}
	wantBucket("cela-state", "rotated-again")
	h.takeObject("/cela-state/" + first)

	// The user has copied it by hand.
	h.s3Mu.Lock()
	h.s3Objs["/copied/"+first] = archive
	h.s3Mu.Unlock()
	if rec := setS3("copied", "sk"); rec.Code != http.StatusOK {
		t.Fatalf("archive already in the new bucket: %d %q", rec.Code, rec.Body)
	}
	wantBucket("copied", "sk")

	// A save that lands during the switch still goes to the old bucket.
	var second string
	cli := h.srv.store.Client()
	cli.KV = &putHookKV{KV: cli.KV, key: "/config/s3", before: func() {
		second = saveStates(t, h.srv, "web", claim, 1)[0]
	}}
	if rec := setS3("new", "sk"); rec.Code != http.StatusOK {
		t.Fatalf("switch: %d %q", rec.Code, rec.Body)
	}
	wantBucket("new", "sk")
	for _, key := range []string{first, second} {
		if got := object("new", key); got == nil || !bytes.Equal(got, object("copied", key)) {
			t.Errorf("%s not copied unchanged", key)
		}
	}
	if sb := getSandbox(t, h.srv, "web"); sb.LatestStateKey != second {
		t.Fatalf("latest = %s, want %s", sb.LatestStateKey, second)
	} else if _, err := h.srv.prepareSandboxState(ctx, sb); err != nil {
		t.Fatalf("restore after the switch: %v", err)
	}
}

func TestDeleteSandboxKeepsNewerState(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	s := h.srv
	del := func(name string, want int) {
		t.Helper()
		if rec := adminCall(s, http.MethodDelete, "/v1/sandboxes/"+name, ""); rec.Code != want {
			t.Fatalf("delete %s = %d %q, want %d", name, rec.Code, rec.Body, want)
		}
	}
	del("missing", http.StatusNotFound)

	saveStates(t, s, "job", runSandbox(t, s, "job", 0), 2)
	// As if saved by a sandbox of the same name that was applied right after the delete.
	newer := s.statePrefix("job") + "rev-999999999-1-aabbccdd.tar.gz"
	local := map[string]bool{ // key -> survives
		newer: true,
		s.statePrefix("job") + "rev-1-1-aabbccdd.tar.gz": false,
		"state/job/rev-999999999-1-aabbccdd.tar.gz":      true,
		"state/job/rev-1-1-aabbccdd.tar.gz":              false,
	}
	h.s3Mu.Lock()
	h.s3Objs["/cela-state/"+newer] = []byte("newer")
	h.s3Mu.Unlock()
	for key := range local {
		p, err := s.localStatePath(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	del("job", http.StatusNoContent)
	if got := h.s3Keys(""); !slices.Equal(got, []string{newer}) {
		t.Errorf("bucket holds %v, want only %s", got, newer)
	}
	for key, survives := range local {
		if _, err := s.readLocalState(key); (err == nil) != survives {
			t.Errorf("local %s: err = %v, want survives = %v", key, err, survives)
		}
	}
	if _, err := os.Stat(s.stateDir("job")); !os.IsNotExist(err) {
		t.Errorf("state dir left behind: %v", err)
	}
	del("job", http.StatusNotFound)

	// Applied again and claimed here while the delete was running.
	runSandbox(t, s, "again", 0)
	s.mu.Lock()
	s.owned["again"].claim.Revision = 1 << 40
	s.mu.Unlock()
	applySandbox(t, s, "claiming", 0)
	if !s.tryMarkClaiming("claiming", 1) {
		t.Fatal("not admitted")
	}
	for _, name := range []string{"again", "claiming"} {
		if err := os.MkdirAll(s.stateDir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		del(name, http.StatusNoContent)
		if _, err := os.Stat(s.stateDir(name)); err != nil {
			t.Errorf("%s: state dir in use was removed: %v", name, err)
		}
	}
	if !s.isLocallyOwned("again") || h.fake.stops("again") != 0 {
		t.Error("the delete stopped the new sandbox")
	}
}

func TestExit0SavesEmptiedState(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	skipImagePulls(h.srv)
	claims := map[string]model.Claim{"emptied": runExited(t, h, "emptied"), "unused": runExited(t, h, "unused")}
	saved := saveStates(t, h.srv, "emptied", claims["emptied"], 1)[0]
	for name := range claims {
		entries, err := os.ReadDir(h.srv.stateDir(name))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if err := os.Remove(filepath.Join(h.srv.stateDir(name), e.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	reconcileAndFinish(t, h.srv)

	if sb := getSandbox(t, h.srv, "unused"); sb.Status != model.StatusFinished || sb.LatestStateKey != "" {
		t.Errorf("never used /state: %+v, want finished without a save", sb)
	}
	sb := getSandbox(t, h.srv, "emptied")
	if sb.Status != model.StatusFinished || sb.LatestStateKey == saved {
		t.Fatalf("emptied /state not saved: %+v", sb)
	}
	dir, err := h.srv.prepareSandboxState(context.Background(), sb)
	if err != nil {
		t.Fatal(err)
	}
	if used, err := state.HasUserFiles(dir); err != nil || used {
		t.Fatalf("the next run gets deleted files back (err=%v)", err)
	}
}

func TestImagePullErrorShownWhilePending(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, 1200)
	s := h.srv
	dir := t.TempDir() // not an OCI layout yet
	image := "oci:" + dir
	applyMemory(t, s, "web", image, 512)
	s.reconcileOnce(context.Background())
	waitFor(t, "the pull to fail", func() bool { return s.imagePullError(image) != "" })

	const want = "image pull failed on node-1: "
	if got := listByName(t, s)["web"]; got.Status != model.StatusPending || !strings.HasPrefix(got.Error, want) {
		t.Errorf("list: %s %q, want pending %q", got.Status, got.Error, want)
	}
	var applied model.Sandbox
	callAPI(t, s, http.MethodPost, "/v1/sandboxes", fmt.Sprintf(`{"sandbox":"web","image":%q,"memory":"512Mi"}`, image), &applied)
	if applied.Status != model.StatusPending || !strings.HasPrefix(applied.Error, want) {
		t.Errorf("apply: %s %q, want pending %q", applied.Status, applied.Error, want)
	}
	if stored := getSandbox(t, s, "web"); stored.Error != "" {
		t.Errorf("reason was stored in etcd: %q", stored.Error)
	}

	// The image was changed to a broken one after the node had found the old one ready.
	s.recordImagePull(image, nil)
	if got := listByName(t, s)["web"]; got.Error != "" {
		t.Errorf("error kept after a successful pull: %q", got.Error)
	}
	s.claimAndStart(context.Background(), "web")
	if _, err := s.store.GetClaim(context.Background(), "web"); !errors.Is(err, model.ErrNotFound) || s.isLocallyOwned("web") {
		t.Errorf("claim err = %v, owned = %v, want the claim released", err, s.isLocallyOwned("web"))
	}
	if s.isImageReady(image) || s.imagePullError(image) == "" {
		t.Error("failed pull not recorded")
	}
}

func TestForwardedStreamAbortsWhenOwnerDrops(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	ctx := context.Background()
	edge := serveNode(t, h.srv)
	drop := true
	owner := serveAsNode(t, h.srv, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "partial")
		_ = http.NewResponseController(w).Flush()
		if drop {
			panic(http.ErrAbortHandler)
		}
	}))
	if err := h.srv.store.PutNode(ctx, model.NodeRecord{Name: "node-2", APIURL: owner.URL}); err != nil {
		t.Fatal(err)
	}
	applySandbox(t, h.srv, "web", 0)
	if _, err := h.srv.store.AcquireClaim(ctx, "web", "node-2", 25); err != nil {
		t.Fatal(err)
	}
	read := func() (string, error) {
		resp := do(t, edge, newRequest(t, h.srv, http.MethodGet, edge.URL+"/v1/sandboxes/web/logs?follow=1", nil))
		wantStatus(t, resp, http.StatusOK)
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	if body, err := read(); err == nil || body != "partial" {
		t.Errorf("dropped stream: body = %q err = %v, want an error after the partial body", body, err)
	}
	drop = false
	if body, err := read(); err != nil || body != "partial" {
		t.Errorf("complete stream: body = %q err = %v", body, err)
	}
}

func TestInformationalResponseHeadersStripped(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	edge := serveNode(t, h.srv)
	owner, ownerFake := addPeer(t, h, "node-2")
	if err := h.srv.store.PutNode(context.Background(), model.NodeRecord{Name: "node-2", APIURL: serveNode(t, owner).URL}); err != nil {
		t.Fatal(err)
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", "</app.css>; rel=preload")
		w.Header().Set("Set-Cookie", "sid=1; Path=/")
		w.Header().Set("Location", "/v1/secrets")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Location")
		_, _ = io.WriteString(w, "done")
	})
	runSandbox(t, h.srv, "local", testPort)
	startApp(t, h.fake, "local", app)
	runSandbox(t, owner, "remote", testPort)
	startApp(t, ownerFake, "remote", app)

	for _, name := range []string{"local", "remote"} {
		var hints []http.Header
		req := newRequest(t, h.srv, http.MethodGet, edge.URL+"/v1/sandboxes/"+name+"/http/", nil)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			Got1xxResponse: func(_ int, header textproto.MIMEHeader) error {
				hints = append(hints, http.Header(header).Clone())
				return nil
			},
		}))
		resp := do(t, edge, req)
		wantStatus(t, resp, http.StatusOK)
		if len(hints) != 1 || hints[0].Get("Link") == "" {
			t.Fatalf("%s: 1xx responses = %v, want one with the Link header", name, hints)
		}
		if hints[0].Get("Set-Cookie") != "" || hints[0].Get("Location") != "" {
			t.Errorf("%s: 103 leaked %v", name, hints[0])
		}
		if got, want := resp.Header.Values("Set-Cookie"), "sid=1; Path=/v1/sandboxes/"+name+"/http/"; !slices.Equal(got, []string{want}) {
			t.Errorf("%s: final Set-Cookie = %q, want %q", name, got, want)
		}
	}
}

// watchHook runs before ahead of every watch.
type watchHook struct {
	clientv3.Watcher
	before func()
}

func (w *watchHook) Watch(ctx context.Context, key string, opts ...clientv3.OpOption) clientv3.WatchChan {
	w.before()
	return w.Watcher.Watch(ctx, key, opts...)
}

func TestFollowEventsHasNoGap(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	ts := serveNode(t, h.srv)
	ctx := context.Background()
	add := func(sandbox string) {
		if err := h.srv.store.AppendEvent(ctx, model.Event{Type: model.EventSandboxExited, Sandbox: sandbox}); err != nil {
			t.Error(err)
		}
	}
	add("listed")
	cli := h.srv.store.Client()
	cli.Watcher = &watchHook{Watcher: cli.Watcher, before: func() { add("between") }}

	resp := do(t, ts, newRequest(t, h.srv, http.MethodGet, ts.URL+"/v1/events?follow=1", nil))
	wantStatus(t, resp, http.StatusOK)
	dec := json.NewDecoder(bufio.NewReader(resp.Body))
	for i, want := range []string{"listed", "between", "later"} {
		if i == 2 {
			add("later")
		}
		var ev model.Event
		if err := dec.Decode(&ev); err != nil || ev.Sandbox != want {
			t.Fatalf("event %d = %q, %v; want %q", i, ev.Sandbox, err, want)
		}
	}
}

func TestExistingControlNodeNeedsItsSecretsKey(t *testing.T) {
	t.Parallel()
	cfg := newTestCluster(t).nodeConfig(t, "control-1")
	cfg.SecretsKeyFile = filepath.Join(t.TempDir(), "secrets.key")
	if err := os.Mkdir(filepath.Join(cfg.DataDir, "etcd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "secrets key") {
		t.Fatalf("Run = %v, want an error about the secrets key", err)
	}
	if _, err := os.Stat(cfg.SecretsKeyFile); !os.IsNotExist(err) {
		t.Fatalf("a new secrets key was created (err=%v)", err)
	}
}

func TestRunCleansPullsAndLimitsProxyHeaders(t *testing.T) {
	t.Parallel()
	c := newTestCluster(t)
	cfg := c.nodeConfig(t, "control-1")
	stale := filepath.Join(cfg.DataDir, "images", "abc.tmp.1")
	if err := os.MkdirAll(stale, 0o755); err != nil {
		t.Fatal(err)
	}
	c.start(t, cfg)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("interrupted image pull left behind: %v", err)
	}

	conn, err := net.Dial("unix", filepath.Join(cfg.RunDir, "proxy.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(streamTimeout))
	go func() {
		_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\nX-Big: %s\r\n\r\n", strings.Repeat("x", 100<<10))
	}()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("100 KiB of headers: status %d, want 431", resp.StatusCode)
	}
}

func TestApplyRejectsUnknownJSONFields(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	rec := adminCall(h.srv, http.MethodPost, "/v1/sandboxes", `{"sandbox":"web","image":"alpine:3.21","bogus":true}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "bogus") {
		t.Fatalf("unknown field: %d %q, want 400 mentioning bogus", rec.Code, rec.Body)
	}
}

func TestStopSandboxPreservesStateAndAllowsRerun(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	skipImagePulls(h.srv)
	claim := runSandbox(t, h.srv, "job", 0)
	key := saveStates(t, h.srv, "job", claim, 1)[0]

	rec := adminCall(h.srv, http.MethodPost, "/v1/sandboxes/job/stop", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("stop = %d %q", rec.Code, rec.Body)
	}
	var stopped model.Sandbox
	if err := json.Unmarshal(rec.Body.Bytes(), &stopped); err != nil {
		t.Fatal(err)
	}
	if stopped.DesiredState != model.DesiredFinished || stopped.Status != model.StatusFinished || stopped.LatestStateKey != key {
		t.Fatalf("stopped = %+v", stopped)
	}
	if h.srv.isLocallyOwned("job") {
		t.Error("stopped sandbox still owned locally")
	}
	if _, err := h.srv.store.GetClaim(context.Background(), "job"); !errors.Is(err, model.ErrNotFound) {
		t.Errorf("claim err = %v, want ErrNotFound", err)
	}
	if got := h.s3Keys(""); !slices.Equal(got, []string{key}) {
		t.Errorf("S3 keys = %v, want [%s]", got, key)
	}

	// Re-applying runs the finished sandbox again with its saved state intact.
	rec = adminCall(h.srv, http.MethodPost, "/v1/sandboxes", `{"sandbox":"job","image":"alpine:3.21"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-apply = %d %q", rec.Code, rec.Body)
	}
	if sb := getSandbox(t, h.srv, "job"); sb.DesiredState != model.DesiredRunning || sb.LatestStateKey != key {
		t.Fatalf("after re-apply = %+v", sb)
	}
}

func TestSealedStateArchiveRoundTripTamperAndLegacy(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	runDir, err := os.MkdirTemp("/tmp", "c2seal-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })
	bundle, err := pki.EnsurePKI(filepath.Join(dataDir, "pki"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Config{
		Name:             "node-1",
		DataDir:          dataDir,
		ClientSocketPath: filepath.Join(runDir, "e.sock"),
		SecretsKeyFile:   filepath.Join(dataDir, "secrets.key"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s := newTestNode(t, Config{
		Name:             "node-1",
		DataDir:          dataDir,
		AllowLocalState:  true,
		SelfFenceTimeout: 15 * time.Second,
		ClaimTTLSeconds:  25,
	}, bundle, st, filepath.Join(runDir, "sd.sock"))
	claim := runSandbox(t, s, "job", 0)
	if err := os.MkdirAll(s.stateDir("job"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.stateDir("job"), "n"), []byte("secret-state"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	key, err := s.saveSandboxState(ctx, "job", claim, 1<<20, "v1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.readLocalState(key)
	if err != nil {
		t.Fatal(err)
	}
	if !store.IsRawSealed(raw) {
		t.Fatal("saved archive was not sealed with CELAENC1")
	}
	if bytes.Contains(raw, []byte("secret-state")) {
		t.Fatal("sealed archive leaked plaintext")
	}
	sb := getSandbox(t, s, "job")
	dir, err := s.prepareSandboxState(ctx, sb)
	if err != nil {
		t.Fatalf("restore sealed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "n")); err != nil || string(got) != "secret-state" {
		t.Fatalf("restored = %q, %v", got, err)
	}

	// Copying ciphertext to another key must fail AAD check.
	otherKey := s.statePrefix("job") + "rev-2-2-deadbeef.tar.gz"
	p, err := s.localStatePath(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadStateArchive(ctx, otherKey, 1<<20); err == nil {
		t.Fatal("expected AAD mismatch when ciphertext copied to another key")
	}

	// Tampering with ciphertext must fail GCM check.
	tampered := bytes.Clone(raw)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(p, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadStateArchive(ctx, otherKey, 1<<20); err == nil {
		t.Fatal("expected GCM auth error on tampered archive")
	}

	// Unsealed legacy .tar.gz must still load cleanly.
	legacy, err := state.PackDir(ctx, s.stateDir("job"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.loadStateArchive(ctx, otherKey, 1<<20); err != nil || !bytes.Equal(got, legacy) {
		t.Fatalf("legacy unsealed load failed: len=%d err=%v", len(got), err)
	}
}

func TestS3PutFailureEmitsEvent(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	claim := runSandbox(t, h.srv, "job", 0)
	if err := os.MkdirAll(h.srv.stateDir("job"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Point S3 at a closed port so PutObject fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "http://" + ln.Addr().String()
	_ = ln.Close()
	if err := h.srv.store.PutS3Config(context.Background(), model.S3Config{
		Endpoint: deadURL, Bucket: "b", AccessKey: "ak", SecretKey: "sk",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.saveSandboxState(context.Background(), "job", claim, 1<<20, "v1"); err == nil {
		t.Fatal("expected S3 upload error")
	}
	waitFor(t, "state.save_failed event", func() bool {
		events, err := h.srv.store.ListEvents(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(events, func(ev model.Event) bool {
			return ev.Type == model.EventStateSaveFailed && ev.Sandbox == "job"
		})
	})
}

func TestStartFailureBackoffAndEvent(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	skipImagePulls(h.srv)
	h.fake.failStart.Store(true)
	applySandbox(t, h.srv, "flaky", 0)
	h.srv.claimAndStart(context.Background(), "flaky")

	sb := getSandbox(t, h.srv, "flaky")
	if sb.CrashCount != 1 || sb.RestartAfter.IsZero() || sb.Status != model.StatusError {
		t.Fatalf("after start failure: %+v", sb)
	}
	waitFor(t, "sandbox.start_failed event", func() bool {
		events, err := h.srv.store.ListEvents(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(events, func(ev model.Event) bool {
			return ev.Type == model.EventSandboxStartFailed && ev.Sandbox == "flaky"
		})
	})
}

func TestDiskPressureSkipsClaimsAndFencesLargest(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	skipImagePulls(h.srv)
	runSandbox(t, h.srv, "small", 0)
	runSandbox(t, h.srv, "big", 0)
	for name, size := range map[string]int{"small": 1024, "big": 16 * 1024} {
		if err := os.MkdirAll(h.srv.stateDir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(h.srv.stateDir(name), "data"), bytes.Repeat([]byte("a"), size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.srv.minFreeDiskBytes = 100
	h.srv.diskFreeFn = func(string) (uint64, error) { return 50, nil }
	h.srv.checkDiskPressure(context.Background())

	if !h.srv.diskLow.Load() {
		t.Fatal("expected diskLow=true")
	}
	if h.srv.isLocallyOwned("big") {
		t.Error("largest /state consumer was not fenced")
	}
	if !h.srv.isLocallyOwned("small") {
		t.Error("smaller sandbox should remain running")
	}
	if _, err := os.Stat(h.srv.stateDir("big")); !os.IsNotExist(err) {
		t.Errorf("big state dir not removed: %v", err)
	}

	// New sandboxes must not be claimed while diskLow is set.
	applySandbox(t, h.srv, "waiting", 0)
	h.srv.purged = true
	h.srv.reconcileOnce(context.Background())
	if _, err := h.srv.store.GetClaim(context.Background(), "waiting"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("claimed new sandbox under disk pressure: err=%v", err)
	}

	h.srv.diskFreeFn = func(string) (uint64, error) { return 200, nil }
	h.srv.checkDiskPressure(context.Background())
	if h.srv.diskLow.Load() {
		t.Fatal("expected diskLow cleared once free space recovered")
	}
}

func TestSDNotifyWatchdog(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "c2wd-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "notify.sock")
	conn, err := net.ListenPacket("unixgram", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	t.Setenv("NOTIFY_SOCKET", sock)
	sdNotifyWatchdog()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, _, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "WATCHDOG=1" {
		t.Fatalf("got %q, err=%v; want WATCHDOG=1", string(buf[:n]), err)
	}
}

func TestGracefulStopSavesOnExitZeroAndReleasesClaim(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	skipImagePulls(h.srv)
	runSandbox(t, h.srv, "graceful", 0)
	h.fake.addBox(runtime.BoxStatus{Name: "graceful", BoxID: "b-g", Running: true})
	if err := os.MkdirAll(h.srv.stateDir("graceful"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.srv.stateDir("graceful"), "data"), []byte("saved-on-sigterm"), 0o644); err != nil {
		t.Fatal(err)
	}
	var gotSig int
	h.fake.onSignal = func(name string, sig int) {
		gotSig = sig
		h.fake.setExited(name, 0)
	}
	rec := adminCall(h.srv, http.MethodPost, "/v1/sandboxes/graceful/stop", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("stop = %d %q", rec.Code, rec.Body)
	}
	if gotSig != 15 {
		t.Fatalf("signal = %d, want SIGTERM (15)", gotSig)
	}
	sb := getSandbox(t, h.srv, "graceful")
	if sb.LatestStateKey == "" {
		t.Fatal("expected /state auto-saved after clean SIGTERM exit 0")
	}
	if _, err := h.srv.store.GetClaim(context.Background(), "graceful"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("claim not released: %v", err)
	}
}

func TestGracefulStopTimeoutAndDrain(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	skipImagePulls(h.srv)
	runSandbox(t, h.srv, "stubborn", 0)
	h.fake.addBox(runtime.BoxStatus{Name: "stubborn", BoxID: "b-s", Running: true})
	h.fake.onSignal = func(string, int) {} // ignore SIGTERM

	rec := adminCall(h.srv, http.MethodPost, "/v1/nodes/node-1/drain?timeout=2s", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("drain = %d %q", rec.Code, rec.Body)
	}
	if !h.srv.draining.Load() {
		t.Fatal("expected draining=true")
	}
	if h.srv.isLocallyOwned("stubborn") {
		t.Fatal("stubborn sandbox still owned after drain")
	}
	if _, err := h.srv.store.GetClaim(context.Background(), "stubborn"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("claim not released after drain: %v", err)
	}

	// Nodes endpoint reports draining status.
	var nodes []model.NodeRecord
	callAPI(t, h.srv, http.MethodGet, "/v1/nodes", "", &nodes)
	if len(nodes) == 0 || nodes[0].Status != "down" {
		// node-1 has no heartbeat yet so etcd member shows as status=down.
		if !slices.ContainsFunc(nodes, func(n model.NodeRecord) bool { return n.Name == "node-1" && n.Draining }) {
			t.Fatalf("nodes missing draining node-1: %+v", nodes)
		}
	}

	rec = adminCall(h.srv, http.MethodPost, "/v1/nodes/node-1/uncordon", "")
	if rec.Code != http.StatusOK || h.srv.draining.Load() {
		t.Fatalf("uncordon = %d %q draining=%v", rec.Code, rec.Body, h.srv.draining.Load())
	}
}

func TestBackupRestoreAndMetrics(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, false)
	claim := runSandbox(t, h.srv, "web", 0)
	firstKey := saveStates(t, h.srv, "web", claim, 1)[0]

	rec := adminCall(h.srv, http.MethodGet, "/v1/backup", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("backup = %d %q", rec.Code, rec.Body)
	}
	var snap model.BackupSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}

	h2 := newTestServer(t, false)
	rec = adminCall(h2.srv, http.MethodPost, "/v1/restore", rec.Body.String())
	if rec.Code != http.StatusOK {
		t.Fatalf("restore = %d %q", rec.Code, rec.Body)
	}
	if h2.srv.revOffset.Load() < snap.MaxRevision {
		t.Fatalf("revOffset = %d, want >= %d", h2.srv.revOffset.Load(), snap.MaxRevision)
	}
	firstRev, _, ok := parseStateKeyOrder(firstKey)
	if !ok {
		t.Fatalf("bad key %s", firstKey)
	}
	if next := h2.srv.effectiveRev(1); next <= firstRev {
		t.Fatalf("post-restore effectiveRev(1)=%d must exceed pre-backup rev %d", next, firstRev)
	}

	metricsRec := adminCall(h2.srv, http.MethodGet, "/metrics", "")
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("metrics = %d %q", metricsRec.Code, metricsRec.Body)
	}
	for _, metric := range []string{"cela_etcd_healthy 1", "cela_etcd_db_size_bytes", "cela_memory_budget_mib", "cela_events_dropped_total"} {
		if !strings.Contains(metricsRec.Body.String(), metric) {
			t.Errorf("metrics missing %q:\n%s", metric, metricsRec.Body.String())
		}
	}
}
