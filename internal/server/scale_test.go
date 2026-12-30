package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/store"
	clientv3 "go.etcd.io/etcd/client/v3"
)

type countingKV struct {
	clientv3.KV
	reads atomic.Int64
}

func (k *countingKV) Get(ctx context.Context, key string, opts ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	k.reads.Add(1)
	return k.KV.Get(ctx, key, opts...)
}

func (k *countingKV) Txn(ctx context.Context) clientv3.Txn {
	k.reads.Add(1)
	return k.KV.Txn(ctx)
}

func TestWatchCacheZeroEtcdReadsAndStateIsolation(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	h.srv.clusterCache = newClusterCache()
	h.srv.cfg.AdvertiseURL = serveNode(t, h.srv).URL
	h.srv.publishNode(context.Background())

	peer, _ := addPeer(t, h, "node-2")
	peer.clusterCache = newClusterCache()
	peerTS := serveNode(t, peer)

	claim := runSandbox(t, h.srv, "web", 8080)
	h.fake.addBox(runtime.BoxStatus{Name: "web", BoxID: "box-web", Running: true})
	startApp(t, h.fake, "web", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("pong"))
	}))
	_, _ = h.srv.store.UpdateSandboxStatusIfClaimed(context.Background(), "web", claim.Revision, 1, func(sb *model.Sandbox) {
		sb.Node = h.srv.cfg.Name
		sb.BoxID = "box-web"
		sb.Status = model.StatusRunning
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.srv.watchCluster(ctx)
	go peer.watchCluster(ctx)
	waitFor(t, "both caches ready", func() bool {
		return h.srv.clusterCache.isReady() && peer.clusterCache.isReady()
	})
	waitFor(t, "both routes cached", func() bool {
		hsb, hok, _, _, _, _, hready := h.srv.clusterCache.lookupInboundRoute("web")
		sb, sbOK, cl, clOK, nd, ndOK, ready := peer.clusterCache.lookupInboundRoute("web")
		return hready && hok && hsb.Status == model.StatusRunning && hsb.BoxID == "box-web" &&
			ready && sbOK && sb.Port == 8080 && clOK && cl.Node == h.srv.cfg.Name && ndOK && nd.APIURL == h.srv.cfg.AdvertiseURL
	})

	// Drain any startup wake signal from initial snapshot.
	select {
	case <-h.srv.reconcileCh:
	default:
	}

	origSrvKV := h.srv.store.Client().KV
	srvCount := &countingKV{KV: origSrvKV}
	h.srv.store.Client().KV = srvCount
	t.Cleanup(func() { h.srv.store.Client().KV = origSrvKV })

	// reconcileOnce must read exclusively from the watch cache.
	h.srv.purged = true
	h.srv.reconcileOnce(ctx)
	if got := srvCount.reads.Load(); got != 0 {
		t.Fatalf("reconcileOnce made %d etcd reads/txns, want 0", got)
	}

	// Forwarded inbound HTTP from peer must read exclusively from peer's watch cache.
	origPeerKV := peer.store.Client().KV
	peerCount := &countingKV{KV: origPeerKV}
	peer.store.Client().KV = peerCount
	t.Cleanup(func() { peer.store.Client().KV = origPeerKV })

	resp := do(t, peerTS, newRequest(t, peer, http.MethodGet, peerTS.URL+"/v1/sandboxes/web/http/ping", nil))
	wantStatus(t, resp, http.StatusOK)
	if got := peerCount.reads.Load(); got != 0 {
		t.Fatalf("forwarded inbound HTTP made %d etcd reads/txns, want 0", got)
	}

	// Updating /sandbox-state/<name> updates cache without waking reconcile.
	h.srv.store.Client().KV = origSrvKV
	const newKey = "state/cid/web/rev-9-1-aabbccdd.tar.gz"
	if ok, err := h.srv.store.UpdateSandboxStateIfClaimed(ctx, "web", newKey, claim.Revision); err != nil || !ok {
		t.Fatalf("UpdateSandboxStateIfClaimed: ok=%v err=%v", ok, err)
	}
	waitFor(t, "cache sees new LatestStateKey", func() bool {
		sb, ok, _, _, _, _, ready := h.srv.clusterCache.lookupInboundRoute("web")
		return ready && ok && sb.LatestStateKey == newKey
	})
	select {
	case <-h.srv.reconcileCh:
		t.Fatal("state save unexpectedly woke reconcile")
	case <-time.After(150 * time.Millisecond):
	}
}

func TestCachedS3ClientReuseAndSwap(t *testing.T) {
	t.Parallel()
	var s Server
	cfg1 := model.S3Config{
		Endpoint:  "http://127.0.0.1:9000",
		Bucket:    "b1",
		Region:    "us-east-1",
		AccessKey: "ak",
		SecretKey: "sk",
	}
	c1, err := s.cachedS3Client(cfg1)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := s.cachedS3Client(cfg1)
	if err != nil {
		t.Fatal(err)
	}
	if c1 != c2 {
		t.Fatal("expected cachedS3Client to reuse client for identical config")
	}
	cfg2 := cfg1
	cfg2.Bucket = "b2"
	c3, err := s.cachedS3Client(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if c3 == c1 {
		t.Fatal("expected cachedS3Client to swap client on config change")
	}
}

func TestAcquireStateOpConcurrencyAndCancel(t *testing.T) {
	t.Parallel()
	var s Server
	ctx := context.Background()
	r1, err := s.acquireStateOp(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.acquireStateOp(ctx)
	if err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := s.acquireStateOp(waitCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected 3rd concurrent state op to block until deadline, got %v", err)
	}
	r1()
	r3, err := s.acquireStateOp(ctx)
	if err != nil {
		t.Fatalf("expected slot freed after release, got %v", err)
	}
	r3()
	r2()
}

func TestStreamingSealedStateRoundTripAndTimeout(t *testing.T) {
	t.Parallel()
	h := newTestServer(t, true)
	ctx := context.Background()
	claim := runSandbox(t, h.srv, "stream", 0)
	dir := h.srv.stateDir("stream")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data := []byte(strings.Repeat("streaming-celaenc2-payload-", 4000))
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	key, err := h.srv.saveSandboxState(ctx, "stream", claim, 10<<20, "v1")
	if err != nil {
		t.Fatalf("saveSandboxState: %v", err)
	}
	raw, err := h.srv.readLocalState(key)
	if err != nil {
		t.Fatal(err)
	}
	if !store.IsRawSealed(raw) || !strings.HasPrefix(string(raw), "CELAENC2") {
		t.Fatalf("expected CELAENC2 sealed archive, got prefix %q", string(raw[:min(len(raw), 8)]))
	}
	sb := getSandbox(t, h.srv, "stream")
	restored, err := h.srv.prepareSandboxState(ctx, sb)
	if err != nil {
		t.Fatalf("prepareSandboxState: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(restored, "big.txt"))
	if err != nil || string(got) != string(data) {
		t.Fatalf("restored mismatch: len=%d err=%v", len(got), err)
	}

	if got := stateOpTimeout(1 << 20); got != 60*time.Second {
		t.Errorf("1Mi timeout = %v, want 60s", got)
	}
	if got := stateOpTimeout(128 << 20); got != 76*time.Second {
		t.Errorf("128Mi timeout = %v, want 76s", got)
	}
	if got := stateOpTimeout(1 << 30); got != 4*time.Minute {
		t.Errorf("1Gi timeout = %v, want 4m", got)
	}
}
