package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/clock"
	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/runtime"
	clientv3 "go.etcd.io/etcd/client/v3"
)

const defaultCharge = runtime.DefaultSandboxMemoryMiB + runtime.SandboxMemoryOverheadMiB // 576

// newMemoryServer returns a registered node with the given budget that does not reconcile yet.
func newMemoryServer(t *testing.T, budgetMiB int) *testServerHarness {
	t.Helper()
	h := newTestServer(t, true)
	h.srv.memBudgetMiB = budgetMiB
	h.srv.applyWait = 300 * time.Millisecond
	h.srv.cfg.AdvertiseURL = "https://127.0.0.1:1"
	h.srv.publishNode(context.Background())
	h.srv.purged = true // as after the startup purge
	return h
}

func startReconciler(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.runReconcile(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// localImage returns an image reference that needs no registry.
func localImage(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"oci-layout", "index.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return "oci:" + dir
}

func applyMemory(t *testing.T, s *Server, name, image string, memoryMiB int) model.Sandbox {
	t.Helper()
	sb, err := s.store.ApplySandbox(context.Background(), model.Sandbox{
		Name: name, Image: image, MemoryMiB: memoryMiB, DesiredState: model.DesiredRunning, Status: model.StatusPending,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

// callAPI sends an admin request to s and decodes a JSON answer into out, if given.
func callAPI(t *testing.T, s *Server, method, path, body string, out any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+s.pki.AdminKey)
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code/100 != 2 {
		t.Fatalf("%s %s = %d %q", method, path, rec.Code, rec.Body)
	}
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
}

func listByName(t *testing.T, s *Server) map[string]model.Sandbox {
	t.Helper()
	var list []model.Sandbox
	callAPI(t, s, http.MethodGet, "/v1/sandboxes", "", &list)
	byName := make(map[string]model.Sandbox, len(list))
	for _, sb := range list {
		byName[sb.Name] = sb
	}
	return byName
}

func wantReserved(t *testing.T, s *Server, want int) {
	t.Helper()
	if got := s.reservedMiB(); got != want {
		t.Fatalf("reserved = %d MiB, want %d", got, want)
	}
}

// runDefault owns a running sandbox of the default size, whose image never gets pulled.
func runDefault(t *testing.T, h *testServerHarness, name string) model.Claim {
	t.Helper()
	skipImagePulls(h.srv)
	claim := runSandbox(t, h.srv, name, 0)
	h.fake.addBox(runtime.BoxStatus{Name: name, BoxID: "box-" + name, Running: true})
	wantReserved(t, h.srv, defaultCharge)
	return claim
}

func TestMemoryBurstAdmission(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, 1200)
	s := h.srv
	image := localImage(t)
	for _, name := range []string{"a", "b", "c"} {
		applyMemory(t, s, name, image, 512)
	}
	startReconciler(t, s)
	running := func(name string) bool { return getSandbox(t, s, name).Status == model.StatusRunning }
	waitFor(t, "a and b", func() bool { return running("a") && running("b") })

	time.Sleep(1500 * time.Millisecond) // more than one reconcile interval
	wantReserved(t, s, 2*defaultCharge)
	got := listByName(t, s)["c"]
	if want := "waiting for memory: needs 576 MiB; the most free is 48 MiB on node-1"; got.Status != model.StatusPending || got.Error != want {
		t.Fatalf("c = %s %q, want pending %q", got.Status, got.Error, want)
	}
	if stored := getSandbox(t, s, "c"); stored.Error != "" {
		t.Fatalf("reason was stored in etcd: %q", stored.Error)
	}
	var nodes []model.NodeRecord
	callAPI(t, s, http.MethodGet, "/v1/nodes", "", &nodes)
	if len(nodes) != 1 || nodes[0].MemBudgetMiB != 1200 || nodes[0].MemReservedMiB != 1152 || nodes[0].Sandboxes != 2 {
		t.Fatalf("nodes = %+v", nodes)
	}

	callAPI(t, s, http.MethodDelete, "/v1/sandboxes/a", "", nil)
	waitFor(t, "c after a was deleted", func() bool { return running("c") })
	waitFor(t, "the claim of c to settle", func() bool { return s.reservedMiB() == 2*defaultCharge })
}

func TestMemoryAdmissionIsAtomic(t *testing.T) {
	s := &Server{
		memBudgetMiB: 1200,
		owned:        map[string]*ownedSandbox{},
		pendingStop:  map[string]int{},
		claiming:     map[string]int{},
	}
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if s.tryMarkClaiming(string(rune('a'+i)), defaultCharge) {
				admitted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := admitted.Load(); n != 2 {
		t.Fatalf("admitted %d sandboxes, want 2", n)
	}
}

func TestMemoryHeldCountsEachSandboxOnce(t *testing.T) {
	s := &Server{
		memBudgetMiB: 1000,
		pendingStop:  map[string]int{"a": 100, "zero": 0},
		claiming:     map[string]int{"a": 300, "b": 50},
		owned:        map[string]*ownedSandbox{"a": {memMiB: 200}, "c": {memMiB: 7}},
	}
	wantReserved(t, s, 300+50+7)
	for _, name := range []string{"a", "b", "c", "zero"} {
		if s.tryMarkClaiming(name, 1) {
			t.Errorf("%s admitted although it is already held", name)
		}
	}
	if !s.isPendingStop("zero") {
		t.Error("a pending stop without a charge is not reported")
	}
	if s.tryMarkClaiming("new", 1000-357+1) || !s.tryMarkClaiming("new", 1000-357) {
		t.Error("admission does not stop exactly at the budget")
	}
}

func TestMemoryReleasedWhenSandboxEnds(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, 1200)
	s := h.srv
	ctx := context.Background()

	t.Run("start failure", func(t *testing.T) {
		h.fake.failStart.Store(true)
		defer h.fake.failStart.Store(false)
		applyMemory(t, s, "broken", localImage(t), 512)
		if !s.tryMarkClaiming("broken", defaultCharge) {
			t.Fatal("not admitted")
		}
		wantReserved(t, s, defaultCharge)
		s.claimAndStart(ctx, "broken")
		if sb := getSandbox(t, s, "broken"); sb.Status != model.StatusError {
			t.Fatalf("start did not fail: %+v", sb)
		}
		wantReserved(t, s, 0)
		if _, _, err := s.store.DeleteSandbox(ctx, "broken"); err != nil {
			t.Fatal(err)
		}
	})
	for name, end := range map[string]func(name string, claim model.Claim){
		"finish": func(name string, _ model.Claim) {
			h.fake.setExited(name, 0)
			reconcileAndFinish(t, s)
		},
		"crash": func(name string, _ model.Claim) {
			h.fake.setExited(name, 1)
			s.reconcileOnce(ctx)
		},
		"delete": func(name string, _ model.Claim) {
			callAPI(t, s, http.MethodDelete, "/v1/sandboxes/"+name, "", nil)
		},
		"fence": func(name string, claim model.Claim) {
			s.fenceSandbox(name, claim.Revision, "test")
		},
	} {
		t.Run(name, func(t *testing.T) {
			end(name, runDefault(t, h, name))
			wantReserved(t, s, 0)
			if s.isOwnedOrClaiming(name) || s.isPendingStop(name) {
				t.Fatal("sandbox still held")
			}
		})
	}
}

func TestMemoryKeptUntilStopSucceeds(t *testing.T) {
	t.Parallel()
	for name, stop := range map[string]func(*testing.T, *Server, model.Claim){
		"delete": func(t *testing.T, s *Server, _ model.Claim) {
			callAPI(t, s, http.MethodDelete, "/v1/sandboxes/old", "", nil)
		},
		"fence": func(_ *testing.T, s *Server, claim model.Claim) {
			s.fenceSandbox("old", claim.Revision, "test")
		},
		"stopAndRelease": func(_ *testing.T, s *Server, claim model.Claim) {
			s.stopAndRelease(context.Background(), "old", claim)
		},
		"abortStart": func(_ *testing.T, s *Server, claim model.Claim) {
			s.abortStart("old", claim, 1, defaultCharge, func() {}, errors.New("boom"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newMemoryServer(t, 600)
			s := h.srv
			ctx := context.Background()
			claim := runDefault(t, h, "old")
			image := localImage(t)
			applyMemory(t, s, "next", image, 512)
			s.mu.Lock()
			s.imageState[image] = "ready"
			s.mu.Unlock()

			h.fake.failStop.Store(true)
			stop(t, s, claim)
			s.reconcileOnce(ctx)
			if s.isLocallyOwned("old") || !s.isPendingStop("old") || s.isOwnedOrClaiming("next") {
				t.Fatal("want only a pending stop of old")
			}
			wantReserved(t, s, defaultCharge)

			h.fake.failStop.Store(false)
			s.setBackoff("next", time.Hour)
			s.reconcileOnce(ctx)
			wantReserved(t, s, 0)

			s.setBackoff("next", 0)
			s.reconcileOnce(ctx)
			waitFor(t, "next", func() bool { return getSandbox(t, s, "next").Status == model.StatusRunning })
		})
	}
}

func TestMemoryReservedWhileDeleteStops(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, 600)
	s := h.srv
	runDefault(t, h, "old")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var during atomic.Int64
	h.fake.mu.Lock()
	h.fake.onStop = func(string) {
		during.Store(int64(s.reservedMiB()))
		cancel() // the client disconnects, which must not abort the stop
		time.Sleep(100 * time.Millisecond)
	}
	h.fake.mu.Unlock()
	req := httptest.NewRequest(http.MethodDelete, "/v1/sandboxes/old", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+s.pki.AdminKey)
	s.routes().ServeHTTP(httptest.NewRecorder(), req)

	if got := during.Load(); got != defaultCharge {
		t.Errorf("reserved during the stop = %d MiB, want %d", got, defaultCharge)
	}
	wantReserved(t, s, 0)
}

// grantHook runs onGrant while AcquireClaim creates its lease.
type grantHook struct {
	clientv3.Lease
	grants  int
	onGrant func()
}

func (l *grantHook) Grant(ctx context.Context, ttl int64) (*clientv3.LeaseGrantResponse, error) {
	l.grants++
	l.onGrant()
	return l.Lease.Grant(ctx, ttl)
}

func TestMemoryRaisedDuringClaim(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		beforeClaim  bool // raised before AcquireClaim, else during it
		raisedMiB    int
		wantGrants   int
		wantReserved int
	}{
		{"too much before the claim", true, 2048, 0, 0},
		{"too much during the claim", false, 2048, 1, 0},
		{"fits before the claim", true, 800, 1, 864},
		{"fits during the claim", false, 800, 1, 864},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newMemoryServer(t, 1200)
			s := h.srv
			image := localImage(t)
			raise := func() { applyMemory(t, s, "web", image, tc.raisedMiB) }
			applyMemory(t, s, "web", image, 512)
			if !s.tryMarkClaiming("web", defaultCharge) {
				t.Fatal("not admitted")
			}
			lease := &grantHook{Lease: s.store.Client().Lease, onGrant: func() {}}
			s.store.Client().Lease = lease
			if tc.beforeClaim {
				raise()
			} else {
				lease.onGrant = raise
			}

			s.claimAndStart(context.Background(), "web")
			if lease.grants != tc.wantGrants {
				t.Errorf("created %d leases, want %d", lease.grants, tc.wantGrants)
			}
			wantReserved(t, s, tc.wantReserved)
			_, err := s.store.GetClaim(context.Background(), "web")
			if started := tc.wantReserved > 0; s.isLocallyOwned("web") != started || errors.Is(err, model.ErrNotFound) == started {
				t.Errorf("owned = %v, claim err = %v, want started = %v", s.isLocallyOwned("web"), err, started)
			}
		})
	}
}

func TestMemoryRaisedChargeKeptAfterDelete(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, 1200)
	s := h.srv
	image := localImage(t)
	applyMemory(t, s, "web", image, 512)
	if !s.tryMarkClaiming("web", defaultCharge) || !s.updateClaimingCharge("web", defaultCharge) {
		t.Fatal("not admitted")
	}
	sb := applyMemory(t, s, "web", image, 800)
	if !s.trySetOwnedStarting("web", model.Claim{}, clock.BootNow(), sb.Generation, 0, 864, context.Background(), func() {}) {
		t.Fatal("raised memory does not fit")
	}
	callAPI(t, s, http.MethodDelete, "/v1/sandboxes/web", "", nil)
	if s.isLocallyOwned("web") || s.isPendingStop("web") {
		t.Fatal("want only the claim in progress")
	}
	// The start has not returned yet, so its box may still exist.
	wantReserved(t, s, 864)
	s.unmarkClaiming("web")
	wantReserved(t, s, 0)
}

func TestNoClaimsWhilePurgeIsDue(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, 1200)
	s := h.srv
	ctx := context.Background()
	runDefault(t, h, "old")
	h.fake.mu.Lock()
	delete(h.fake.boxes, "old")
	h.fake.mu.Unlock()
	image := localImage(t)
	applyMemory(t, s, "next", image, 512)
	s.mu.Lock()
	s.imageState[image] = "ready"
	s.mu.Unlock()

	s.reconcileOnce(ctx)
	if s.isLocallyOwned("old") || s.purged {
		t.Fatal("missing box not noticed")
	}
	select {
	case <-s.reconcileCh:
	default:
		t.Error("the purge waits for the next tick")
	}
	failed, cancel := context.WithCancel(ctx)
	cancel()
	if s.purgeOrphans(failed) {
		t.Fatal("purge did not fail")
	}
	s.reconcileOnce(ctx)
	if s.isOwnedOrClaiming("next") {
		t.Fatal("claimed a sandbox while an old VM may still run")
	}

	if !s.purgeOrphans(ctx) {
		t.Fatal("purge failed")
	}
	s.reconcileOnce(ctx)
	waitFor(t, "next", func() bool { return getSandbox(t, s, "next").Status == model.StatusRunning })
}

func TestMemoryPrePull(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, 600)
	s := h.srv
	runDefault(t, h, "old")
	bigImage, waitingImage := localImage(t), localImage(t)
	applyMemory(t, s, "big", bigImage, 2048)
	applyMemory(t, s, "waiting", waitingImage, 512)

	s.reconcileOnce(context.Background())
	waitFor(t, "the image of a sandbox that waits for memory", func() bool { return s.isImageReady(waitingImage) })
	s.mu.Lock()
	_, pulled := s.imageState[bigImage]
	s.mu.Unlock()
	if pulled {
		t.Error("pulled the image of a sandbox that can never run here")
	}
}

func TestClaimJitter(t *testing.T) {
	for _, tc := range []struct {
		used, budget int
		bias         time.Duration
	}{
		{0, 1000, 0},
		{500, 1000, 250 * time.Millisecond},
		{1000, 1000, 500 * time.Millisecond},
		{5000, 1000, 500 * time.Millisecond},
		{-1, 1000, 0},
		{500, 0, 0},
	} {
		lo := 50*time.Millisecond + tc.bias
		for range 200 {
			if got := claimJitter(tc.used, tc.budget); got < lo || got >= lo+200*time.Millisecond {
				t.Fatalf("claimJitter(%d, %d) = %v, want [%v, %v)", tc.used, tc.budget, got, lo, lo+200*time.Millisecond)
			}
		}
	}
}

func TestOverlayNodeUsage(t *testing.T) {
	nodes := []model.NodeRecord{
		{Name: "n1", MemBudgetMiB: 4000, MemReservedMiB: 9, Sandboxes: 9}, // stale values are replaced
		{Name: "n2", MemBudgetMiB: 2000},
		{Name: "ctl", Role: "control-only"},
	}
	before := append([]model.NodeRecord(nil), nodes...)
	claims := []model.Claim{
		{Sandbox: "a", Node: "n1"},
		{Sandbox: "b", Node: "n1"},
		{Sandbox: "c", Node: "n2"},
		{Sandbox: "deleted", Node: "n2"},
		{Sandbox: "d", Node: "gone"},
	}
	sandboxes := []model.Sandbox{
		{Name: "a", MemoryMiB: 1024}, {Name: "b"}, {Name: "c", MemoryMiB: 256}, {Name: "d"}, {Name: "unclaimed"},
	}
	want := []model.NodeRecord{
		{Name: "n1", MemBudgetMiB: 4000, MemReservedMiB: 1088 + 576, Sandboxes: 2},
		{Name: "n2", MemBudgetMiB: 2000, MemReservedMiB: 320, Sandboxes: 1},
		{Name: "ctl", Role: "control-only"},
	}
	if got := overlayNodeUsage(nodes, claims, sandboxes); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if !reflect.DeepEqual(nodes, before) {
		t.Error("input was modified")
	}
}

func TestPendingMemoryReason(t *testing.T) {
	node := func(name string, budget int) model.NodeRecord {
		return model.NodeRecord{Name: name, Role: "worker", MemBudgetMiB: budget}
	}
	now := time.Now()
	seen := func(n model.NodeRecord, ago time.Duration) model.NodeRecord {
		n.UpdatedAt = now.Add(-ago)
		return n
	}
	controlOnly := model.NodeRecord{Name: "a-ctl", Role: "control-only"}
	sandboxes := []model.Sandbox{{Name: "x", MemoryMiB: 1000}, {Name: "y", MemoryMiB: 1000}} // 1064 MiB each
	on := func(sandbox, node string) model.Claim { return model.Claim{Sandbox: sandbox, Node: node} }

	for _, tc := range []struct {
		name   string
		memory int
		nodes  []model.NodeRecord
		claims []model.Claim
		want   string
	}{
		{"fits", 512, []model.NodeRecord{controlOnly, node("n1", 576)}, nil, ""},
		{"fits on another node", 512, []model.NodeRecord{node("n1", 1100), node("n2", 1100)}, []model.Claim{on("x", "n1")}, ""},
		{"older node", 9000, []model.NodeRecord{node("n1", 1000), node("n2", 0)}, nil, ""},
		{"no nodes", 512, nil, nil, ""},
		{"only stale nodes", 512, []model.NodeRecord{seen(node("n1", 100), time.Minute), seen(controlOnly, time.Minute)}, nil, ""},
		{"live control-only node", 512, []model.NodeRecord{seen(node("n1", 4000), time.Minute), seen(controlOnly, 10*time.Second)}, nil,
			"waiting for a worker node"},
		{"stale node with room", 512, []model.NodeRecord{seen(node("dead", 4000), 31*time.Second), seen(node("n1", 1100), 30*time.Second)},
			[]model.Claim{on("x", "n1")}, "waiting for memory: needs 576 MiB; the most free is 36 MiB on n1"},
		{"stale older node", 9000, []model.NodeRecord{seen(node("dead", 0), time.Minute), seen(node("n1", 1000), 0)}, nil,
			"needs 9064 MiB of memory; the largest node offers 1000 MiB"},
		{"control-only cluster", 512, []model.NodeRecord{controlOnly}, nil, "waiting for a worker node"},
		{"larger than every node", 4096, []model.NodeRecord{node("n1", 1000), node("n2", 3000)}, nil,
			"needs 4160 MiB of memory; the largest node offers 3000 MiB"},
		{"full", 512, []model.NodeRecord{node("n1", 1100), node("n2", 1200)}, []model.Claim{on("x", "n1"), on("y", "n2")},
			"waiting for memory: needs 576 MiB; the most free is 136 MiB on n2"},
		{"tie", 512, []model.NodeRecord{node("n2", 1100), node("n1", 1100)}, []model.Claim{on("x", "n1"), on("y", "n2")},
			"waiting for memory: needs 576 MiB; the most free is 36 MiB on n1"},
		{"overcommitted", 512, []model.NodeRecord{node("n1", 1100)}, []model.Claim{on("x", "n1"), on("y", "n1")},
			"waiting for memory: needs 576 MiB; the most free is 0 MiB on n1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pendingMemoryReason(model.Sandbox{Name: "new", MemoryMiB: tc.memory}, tc.nodes, tc.claims, sandboxes, now); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestApplyDoesNotReturnStaleBox(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, testMemBudgetMiB)
	s := h.srv
	body := make(map[string]string)
	apply := func(name string) model.Sandbox {
		var sb model.Sandbox
		callAPI(t, s, http.MethodPost, "/v1/sandboxes", body[name], &sb)
		return sb
	}
	for name, desired := range map[string]string{"finished": model.DesiredFinished, "unclaimed": model.DesiredRunning} {
		body[name] = `{"sandbox":"` + name + `","image":"` + localImage(t) + `"}`
		apply(name)
		sb := getSandbox(t, s, name)
		sb.DesiredState, sb.Status, sb.Node, sb.BoxID = desired, model.StatusRunning, "node-1", "stale"
		if desired == model.DesiredFinished {
			sb.Status = model.StatusFinished
		}
		if err := s.store.PutSandbox(context.Background(), sb); err != nil {
			t.Fatal(err)
		}
		if got := apply(name); got.Status != model.StatusPending || got.BoxID != "" || got.Node != "" {
			t.Errorf("%s: apply returned %s on %q with box %q, want pending", name, got.Status, got.Node, got.BoxID)
		}
	}

	s.applyWait = 10 * time.Second
	startReconciler(t, s)
	for name := range body {
		got := apply(name)
		if got.Status != model.StatusRunning || got.BoxID == "" || got.BoxID == "stale" {
			t.Errorf("%s: apply returned %s %q with box %q, want a new running box", name, got.Status, got.Error, got.BoxID)
		}
		if again := apply(name); again.BoxID != got.BoxID || again.Status != model.StatusRunning {
			t.Errorf("%s: unchanged apply returned %s with box %q, want the same box", name, again.Status, again.BoxID)
		}
	}
}

// putStale stores a record that still describes a running box of an earlier claim.
func putStale(t *testing.T, s *Server, name string) {
	t.Helper()
	sb := getSandbox(t, s, name)
	sb.Status, sb.Node, sb.BoxID = model.StatusRunning, "node-1", "stale"
	if err := s.store.PutSandbox(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
}

func TestStatusWhileClaimedButStarting(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, testMemBudgetMiB)
	s := h.srv
	image := localImage(t)
	apply := func(memory string) model.Sandbox {
		var sb model.Sandbox
		callAPI(t, s, http.MethodPost, "/v1/sandboxes", `{"sandbox":"web","image":"`+image+`","memory":"`+memory+`"}`, &sb)
		return sb
	}
	apply("512Mi")
	putStale(t, s, "web")
	if _, err := s.store.AcquireClaim(context.Background(), "web", "node-2", 25); err != nil {
		t.Fatal(err)
	}
	check := func(what string, got model.Sandbox) {
		t.Helper()
		if got.Status != model.StatusPending || got.Node != "node-2" || got.BoxID != "" {
			t.Errorf("%s: %s on %q with box %q, want pending on node-2 without a box", what, got.Status, got.Node, got.BoxID)
		}
	}
	check("list", listByName(t, s)["web"])
	check("unchanged apply", apply("512Mi"))
	check("changed apply", apply("1Gi"))
}

func TestListClearsStaleBoxOfUnclaimedSandbox(t *testing.T) {
	t.Parallel()
	s := newMemoryServer(t, testMemBudgetMiB).srv
	applyMemory(t, s, "web", localImage(t), 512)
	putStale(t, s, "web")
	if got := listByName(t, s)["web"]; got.Status != model.StatusPending || got.Node != "" || got.BoxID != "" {
		t.Errorf("list = %s on %q with box %q, want pending without node and box", got.Status, got.Node, got.BoxID)
	}
}

func TestClaimClearsStaleStatus(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, testMemBudgetMiB)
	s := h.srv
	applyMemory(t, s, "web", localImage(t), 512)
	putStale(t, s, "web")
	if !s.tryMarkClaiming("web", defaultCharge) {
		t.Fatal("not admitted")
	}
	// A failed start leaves only what was written before it, plus the error.
	h.fake.failStart.Store(true)
	s.claimAndStart(context.Background(), "web")
	if got := getSandbox(t, s, "web"); got.Status != model.StatusError || got.BoxID != "" || got.Node != "node-1" {
		t.Errorf("record = %s on %q with box %q, want error on node-1 without a box", got.Status, got.Node, got.BoxID)
	}
}

func TestApplyUnschedulable(t *testing.T) {
	t.Parallel()
	h := newMemoryServer(t, 1200)
	s := h.srv
	startReconciler(t, s)
	const want = "needs 2112 MiB of memory; the largest node offers 1200 MiB"
	var got model.Sandbox
	callAPI(t, s, http.MethodPost, "/v1/sandboxes", `{"sandbox":"big","image":"`+localImage(t)+`","memory":"2Gi"}`, &got)
	if got.Status != model.StatusPending || got.Node != "" || got.BoxID != "" || got.Error != want {
		t.Fatalf("apply = %+v, want pending with %q", got, want)
	}
	stored := getSandbox(t, s, "big")
	if stored.Error != "" {
		t.Fatalf("reason was stored in etcd: %q", stored.Error)
	}
	if got := listByName(t, s)["big"]; got.Status != model.StatusPending || got.Error != want {
		t.Fatalf("list = %s %q, want pending with %q", got.Status, got.Error, want)
	}

	// A real error says more than the lack of memory.
	stored.Error = "boom"
	if err := s.store.PutSandbox(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	if got := listByName(t, s)["big"]; got.Error != "boom" {
		t.Fatalf("stored error replaced by %q", got.Error)
	}
}

func TestMemoryBudgetConfig(t *testing.T) {
	for _, tc := range []struct {
		cfg  Config
		want string // "" for a valid config
	}{
		{Config{}, ""},
		{Config{ControlOnly: true}, ""},
		{Config{MemoryBudgetMiB: 2048}, ""},
		{Config{MemoryBudgetMiB: 2048, EtcdEndpoints: []string{"https://127.0.0.1:2379"}}, ""},
		{Config{MemoryBudgetMiB: -1}, "--memory-budget-mib must be non-negative"},
		{Config{MemoryBudgetMiB: -1, EtcdEndpoints: []string{"https://127.0.0.1:2379"}}, "--memory-budget-mib must be non-negative"},
		{Config{ControlOnly: true, MemoryBudgetMiB: 1}, "--control-only cannot be combined with --memory-budget-mib"},
	} {
		got := ""
		if err := tc.cfg.validate(); err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("validate(%+v) = %q, want %q", tc.cfg, got, tc.want)
		}
	}
}
