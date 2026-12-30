package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/gscode1/cela2/internal/clock"
	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/store"
)

type ownedSandbox struct {
	name       string
	claim      model.Claim
	generation int64
	boxID      string
	fenceAt    time.Duration // CLOCK_BOOTTIME deadline
	startedAt  time.Time
	starting   bool
	fencing    bool
	stopping   bool // gracefulStopAndRelease is running in its own goroutine
	finishing  bool // finishExited is running in its own goroutine
	stateStop  chan struct{}
	stateDone  chan struct{}
	stopClosed bool
	port       int
	memMiB     int             // RAM charge
	runCtx     context.Context // canceled when ownership ends: aborts state saves and inbound streams
	runCancel  context.CancelFunc
}

func (s *Server) isOwnedValid(name string) bool {
	s.mu.Lock()
	o, ok := s.owned[name]
	if !ok || o.fencing {
		s.mu.Unlock()
		return false
	}
	fenceAt := o.fenceAt
	s.mu.Unlock()
	return clock.BootNow() < fenceAt
}

type inboundState int

const (
	inboundNotOwned inboundState = iota
	inboundStarting
	inboundNoPort
	inboundReady
)

// inboundTarget reads everything a proxied request needs under one lock, so the
// returned context always belongs to the claim that was checked.
func (s *Server) inboundTarget(name string) (context.Context, int, inboundState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.owned[name]
	switch {
	case !ok || o.fencing || clock.BootNow() >= o.fenceAt:
		return nil, 0, inboundNotOwned
	case o.starting:
		return nil, 0, inboundStarting
	case o.port <= 0:
		return nil, 0, inboundNoPort
	}
	return o.runCtx, o.port, inboundReady
}

func (s *Server) isLocallyOwned(name string) bool {
	s.mu.Lock()
	_, ok := s.owned[name]
	s.mu.Unlock()
	return ok
}

func (s *Server) ownedSnapshot(name string) (*ownedSandbox, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.owned[name]
	if !ok || o.fencing {
		return nil, false
	}
	cp := *o
	return &cp, true
}

func (s *Server) tryMarkStopping(name string, rev int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.owned[name]
	if !ok || o.claim.Revision != rev || o.fencing || o.stopping || o.finishing {
		return false
	}
	o.stopping = true
	return true
}

func (s *Server) clearStopping(name string, rev int64) {
	s.mu.Lock()
	if o, ok := s.owned[name]; ok && o.claim.Revision == rev {
		o.stopping = false
	}
	s.mu.Unlock()
}

// isOwnedOrClaiming takes one lock because a claim in progress turns into ownership,
// and two separate checks could miss both.
func (s *Server) isOwnedOrClaiming(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, owned := s.owned[name]
	_, claiming := s.claiming[name]
	return owned || claiming
}

// heldLocked returns the RAM charge of every sandbox that has or may have a box here.
// One sandbox can be in several maps while it changes hands, so it counts once, at its
// highest charge. The caller holds s.mu.
func (s *Server) heldLocked() map[string]int {
	held := maps.Clone(s.pendingStop)
	for name, memMiB := range s.claiming {
		held[name] = max(held[name], memMiB)
	}
	for name, o := range s.owned {
		held[name] = max(held[name], o.memMiB)
	}
	return held
}

func (s *Server) reservedLocked() int {
	total := 0
	for _, memMiB := range s.heldLocked() {
		total += memMiB
	}
	return total
}

func (s *Server) reservedMiB() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reservedLocked()
}

// fitsLocked reports whether name may hold charge instead of what it holds now.
// The caller holds s.mu.
func (s *Server) fitsLocked(name string, charge int) bool {
	return s.memBudgetMiB <= 0 || s.reservedLocked()-s.heldLocked()[name]+charge <= s.memBudgetMiB
}

// tryMarkFinishing reports whether the caller may start finishExited for this claim.
func (s *Server) tryMarkFinishing(name string, rev int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.owned[name]
	if !ok || o.claim.Revision != rev || o.fencing || o.finishing {
		return false
	}
	o.finishing = true
	return true
}

func (s *Server) clearFinishing(name string, rev int64) {
	s.mu.Lock()
	if o, ok := s.owned[name]; ok && o.claim.Revision == rev {
		o.finishing = false
	}
	s.mu.Unlock()
}

// setLogBox records whether an exited box of a sandbox we do not own is kept for its logs.
func (s *Server) setLogBox(name string, keep bool) {
	s.mu.Lock()
	if keep {
		s.logBoxes[name] = true
	} else {
		delete(s.logBoxes, name)
	}
	s.mu.Unlock()
}

// dropLostLogBoxes forgets kept boxes that sandboxd no longer has. It reports whether
// there were any: their logs are gone, but BoxLite may still store the boxes.
func (s *Server) dropLostLogBoxes(statuses map[string]runtime.BoxStatus) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := len(s.logBoxes)
	maps.DeleteFunc(s.logBoxes, func(name string, _ bool) bool {
		_, ok := statuses[name]
		return !ok
	})
	return len(s.logBoxes) < before
}

// trySetOwnedStarting turns a claim in progress into ownership, unless the sandbox no
// longer fits: its memory may have been raised since it was admitted.
func (s *Server) trySetOwnedStarting(name string, claim model.Claim, sentAt time.Duration, generation int64, port, memMiB int, runCtx context.Context, runCancel context.CancelFunc) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.fitsLocked(name, memMiB) {
		return false
	}
	s.owned[name] = &ownedSandbox{
		name:       name,
		claim:      claim,
		generation: generation,
		fenceAt:    sentAt + s.cfg.SelfFenceTimeout,
		starting:   true,
		port:       port,
		memMiB:     memMiB,
		runCtx:     runCtx,
		runCancel:  runCancel,
	}
	// The claim in progress outlives a delete during the start, so it must hold the new charge.
	if _, ok := s.claiming[name]; ok {
		s.claiming[name] = memMiB
	}
	delete(s.logBoxes, name) // the new box replaces the exited one
	return true
}

func (s *Server) markOwnedStarted(name string, rev int64, boxID string, stateStop, stateDone chan struct{}) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.owned[name]
	if !ok || o.claim.Revision != rev || o.fencing {
		return false
	}
	o.starting = false
	o.boxID = boxID
	o.startedAt = time.Now().UTC()
	o.stateStop = stateStop
	o.stateDone = stateDone
	return true
}

// markPendingStop keeps memMiB reserved until the box is really gone.
func (s *Server) markPendingStop(name string, memMiB int) {
	s.mu.Lock()
	s.pendingStop[name] = memMiB
	s.mu.Unlock()
}

func (s *Server) clearPendingStop(name string) {
	s.mu.Lock()
	delete(s.pendingStop, name)
	s.mu.Unlock()
}

func (s *Server) isPendingStop(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.pendingStop[name]
	return ok
}

func (s *Server) listPendingStops() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.pendingStop))
	for name := range s.pendingStop {
		out = append(out, name)
	}
	return out
}

func (s *Server) stopStateWatcherGraceful(name string, rev int64) {
	s.mu.Lock()
	o, ok := s.owned[name]
	if !ok || o.claim.Revision != rev || o.stateStop == nil {
		s.mu.Unlock()
		return
	}
	if !o.stopClosed {
		close(o.stateStop)
		o.stopClosed = true
	}
	done := o.stateDone
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (s *Server) isFencingOrGone(name string, rev int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.owned[name]
	return !ok || o.claim.Revision != rev || o.fencing
}

func (s *Server) deleteOwnedIfRev(name string, rev int64) {
	s.mu.Lock()
	if o, ok := s.owned[name]; ok && o.claim.Revision == rev {
		delete(s.owned, name)
	}
	s.mu.Unlock()
}

// purgeKeepNames includes sandboxes being claimed, since one may start while a purge
// runs, and exited boxes kept for their logs.
func (s *Server) purgeKeepNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := make(map[string]bool, len(s.owned)+len(s.claiming)+len(s.logBoxes))
	for name := range s.owned {
		keep[name] = true
	}
	for name := range s.claiming {
		keep[name] = true
	}
	maps.Copy(keep, s.logBoxes)
	return slices.Collect(maps.Keys(keep))
}

func (s *Server) snapshotOwned() []*ownedSandbox {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*ownedSandbox, 0, len(s.owned))
	for _, o := range s.owned {
		cp := *o
		out = append(out, &cp)
	}
	return out
}

func (s *Server) runRenewalLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.RenewInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, o := range s.snapshotOwned() {
				if o.fencing {
					continue
				}
				go s.renewOne(ctx, o.name, o.claim)
			}
		}
	}
}

func (s *Server) renewOne(ctx context.Context, name string, claim model.Claim) {
	// Measure before sending so slow RPCs and VM pauses eat into the fence window.
	sentAt := clock.BootNow()
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := s.store.RenewClaim(rctx, name, claim)
	cancel()

	if err == nil {
		s.mu.Lock()
		if cur, ok := s.owned[name]; ok && cur.claim.Revision == claim.Revision && !cur.fencing {
			deadline := sentAt + s.cfg.SelfFenceTimeout
			if deadline > cur.fenceAt {
				cur.fenceAt = deadline
			}
		}
		s.mu.Unlock()
		return
	}
	if errors.Is(err, store.ErrLeaseNotFound) || errors.Is(err, store.ErrClaimLost) {
		s.mu.Lock()
		if cur, ok := s.owned[name]; ok && cur.claim.Revision == claim.Revision {
			cur.fenceAt = 0
		}
		s.mu.Unlock()
		s.fenceSandbox(name, claim.Revision, err.Error())
	}
}

func (s *Server) runWatchdog(ctx context.Context) {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	var lastNotify, lastDiskCheck time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := clock.BootNow()
			var expired []ownedSandbox
			s.mu.Lock()
			for _, o := range s.owned {
				if !o.fencing && now >= o.fenceAt {
					expired = append(expired, *o)
				}
			}
			s.mu.Unlock()
			for _, o := range expired {
				go s.fenceSandbox(o.name, o.claim.Revision, "lease renewal timeout")
			}
			if time.Since(lastNotify) >= watchdogNotifyInterval {
				lastNotify = time.Now()
				s.notifyWatchdog()
			}
			if time.Since(lastDiskCheck) >= diskCheckInterval {
				lastDiskCheck = time.Now()
				s.checkDiskPressure(ctx)
			}
		}
	}
}

// checkDiskPressure stops claiming new sandboxes when free space on DataDir falls below
// minFreeDiskBytes, prunes unreferenced images immediately, and fences the largest local
// /state consumer so one runaway sandbox cannot take down embedded etcd.
func (s *Server) checkDiskPressure(ctx context.Context) {
	if s.minFreeDiskBytes == 0 || s.diskFreeFn == nil {
		return
	}
	avail, err := s.diskFreeFn(s.cfg.DataDir)
	if err != nil {
		return
	}
	if avail >= s.minFreeDiskBytes {
		s.diskLow.Store(false)
		return
	}
	s.diskLow.Store(true)
	if time.Since(s.diskWarnLast) >= 30*time.Second {
		s.diskWarnLast = time.Now()
		fmt.Fprintf(os.Stderr, "%s disk space low on %s: %d MiB free (floor %d MiB)\n",
			time.Now().UTC().Format(time.RFC3339Nano), s.cfg.DataDir, avail>>20, s.minFreeDiskBytes>>20)
	}
	if s.clusterCache != nil {
		if active, ok := s.clusterCache.activeImages(); ok {
			s.gcImagesWithActive(active, 0)
			goto evictState
		}
	}
	if s.store != nil {
		lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		sandboxes, lerr := s.store.ListSandboxes(lctx)
		cancel()
		if lerr == nil {
			active := make(map[string]bool, len(sandboxes))
			for _, sb := range sandboxes {
				active[sb.Image] = true
			}
			s.gcImagesWithActive(active, 0)
		}
	}
evictState:
	var worst *ownedSandbox
	var worstBytes int64
	for _, o := range s.snapshotOwned() {
		if o.fencing {
			continue
		}
		if sz := dirSizeBytes(s.stateDir(o.name)); sz > worstBytes {
			worstBytes = sz
			worst = o
		}
	}
	if worst != nil {
		fmt.Fprintf(os.Stderr, "%s fencing sandbox=%s to free disk (%d MiB in /state)\n",
			time.Now().UTC().Format(time.RFC3339Nano), worst.name, worstBytes>>20)
		s.fenceSandbox(worst.name, worst.claim.Revision, "host disk low")
		_ = os.RemoveAll(s.stateDir(worst.name))
	}
}

func dirSizeBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// fenceSandbox immediately revokes proxy access and hard-kills the sandbox without releasing
// the claim (since we may be partitioned from etcd and another node may already hold a newer one).
func (s *Server) fenceSandbox(name string, rev int64, reason string) {
	s.mu.Lock()
	o, ok := s.owned[name]
	if !ok || o.claim.Revision != rev || o.fencing {
		s.mu.Unlock()
		return
	}
	o.fencing = true
	o.fenceAt = 0
	memMiB := o.memMiB
	runCancel := o.runCancel
	if o.stateStop != nil && !o.stopClosed {
		close(o.stateStop)
		o.stopClosed = true
	}
	s.mu.Unlock()

	if runCancel != nil {
		runCancel()
	}
	s.proxy.UnregisterSandbox(name)

	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	stopErr := s.sandboxd.Stop(stopCtx, name)
	cancel()
	if stopErr != nil {
		s.markPendingStop(name, memMiB)
		fmt.Fprintf(os.Stderr, "%s self-fenced sandbox=%s rev=%d reason=%q stop_err=%v\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, rev, reason, stopErr)
	} else {
		s.clearPendingStop(name)
		fmt.Fprintf(os.Stderr, "%s self-fenced sandbox=%s rev=%d reason=%q\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, rev, reason)
	}
	s.enqueueEvent(model.Event{
		Type:    model.EventSandboxSelfFenced,
		Sandbox: name,
		Detail:  fmt.Sprintf("rev=%d reason=%s", rev, reason),
	})

	s.mu.Lock()
	if cur, ok := s.owned[name]; ok && cur.claim.Revision == rev {
		delete(s.owned, name)
	}
	s.mu.Unlock()
}

// stopAndRelease releases the claim only once the box is gone. Otherwise the box may still
// run, so the lease is left to expire while the stop is retried, as in fenceSandbox.
func (s *Server) stopAndRelease(ctx context.Context, name string, claim model.Claim) {
	s.mu.Lock()
	o, ok := s.owned[name]
	if !ok || o.claim.Revision != claim.Revision || o.fencing {
		s.mu.Unlock()
		return
	}
	o.fencing = true
	o.fenceAt = 0
	memMiB := o.memMiB
	runCancel := o.runCancel
	if o.stateStop != nil && !o.stopClosed {
		close(o.stateStop)
		o.stopClosed = true
	}
	s.mu.Unlock()

	if runCancel != nil {
		runCancel()
	}
	s.proxy.UnregisterSandbox(name)
	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	stopErr := s.sandboxd.Stop(stopCtx, name)
	cancel()
	if stopErr != nil {
		s.markPendingStop(name, memMiB)
		fmt.Fprintf(os.Stderr, "%s stop failed sandbox=%s rev=%d err=%v (will retry)\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, claim.Revision, stopErr)
	} else {
		s.clearPendingStop(name)
		relCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = s.store.ReleaseClaim(relCtx, name, claim)
		cancel()
	}

	s.mu.Lock()
	if cur, ok := s.owned[name]; ok && cur.claim.Revision == claim.Revision {
		delete(s.owned, name)
	}
	s.mu.Unlock()
}

// dropRejected gives up a sandbox whose record refused an update: either a newer spec
// was applied, which must now start, or the claim was lost.
func (s *Server) dropRejected(ctx context.Context, name string, claim model.Claim, reason string) {
	vctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	held, err := s.store.VerifyClaim(vctx, name, claim.Revision)
	cancel()
	switch {
	case err != nil:
		// Unknown: the next reconcile or the lease watchdog decides.
	case held:
		s.stopAndRelease(ctx, name, claim)
	default:
		s.fenceSandbox(name, claim.Revision, "claim lost "+reason)
	}
}

func (s *Server) releaseFinished(ctx context.Context, name string, claim model.Claim) {
	s.mu.Lock()
	o, ok := s.owned[name]
	if !ok || o.claim.Revision != claim.Revision || o.fencing {
		s.mu.Unlock()
		return
	}
	o.fencing = true
	o.fenceAt = 0
	runCancel := o.runCancel
	if o.stateStop != nil && !o.stopClosed {
		close(o.stateStop)
		o.stopClosed = true
	}
	s.mu.Unlock()

	if runCancel != nil {
		runCancel()
	}

	// Keep the exited box registered in sandboxd so cross-node `cela logs` can read its final output.
	s.setLogBox(name, true)
	s.proxy.UnregisterSandbox(name)
	relCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_ = s.store.ReleaseClaim(relCtx, name, claim)
	cancel()

	s.mu.Lock()
	if cur, ok := s.owned[name]; ok && cur.claim.Revision == claim.Revision {
		delete(s.owned, name)
	}
	s.mu.Unlock()
}

// gracefulStopAndRelease sends SIGTERM, waits up to the sandbox's grace period, saves
// /state if the guest exited 0 cleanly, then removes the box and releases its claim.
func (s *Server) gracefulStopAndRelease(ctx context.Context, o *ownedSandbox, sb model.Sandbox) {
	if s.sandboxd == nil || o.starting {
		s.stopAndRelease(ctx, o.name, o.claim)
		return
	}
	grace := time.Duration(sb.GraceSeconds) * time.Second
	if grace <= 0 {
		grace = s.defaultGrace
	}
	sigCtx, sigCancel := context.WithTimeout(ctx, 2*time.Second)
	sigErr := s.sandboxd.Signal(sigCtx, o.name, 15)
	sigCancel()

	cleanExit := false
	if sigErr == nil && grace > 0 {
		deadline := time.Now().Add(grace)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil || o.runCtx.Err() != nil {
				break
			}
			stCtx, stCancel := context.WithTimeout(ctx, 2*time.Second)
			statuses, err := s.sandboxd.Status(stCtx)
			stCancel()
			if err == nil {
				found := false
				for _, st := range statuses {
					if st.Name != o.name {
						continue
					}
					found = true
					if st.Exited {
						cleanExit = st.ExitCode != nil && *st.ExitCode == 0
						goto doneWait
					}
				}
				if !found {
					break
				}
			}
			select {
			case <-ctx.Done():
				goto doneWait
			case <-o.runCtx.Done():
				goto doneWait
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
doneWait:
	if cleanExit && s.isOwnedValid(o.name) {
		s.stopStateWatcherGraceful(o.name, o.claim.Revision)
		bctx, bcancel := context.WithTimeout(context.Background(), 3*time.Second)
		save, berr := s.stateBackendAvailable(bctx)
		bcancel()
		if berr == nil && save {
			saveCtx, scancel := context.WithTimeout(o.runCtx, 30*time.Second)
			key, serr := s.saveSandboxState(saveCtx, o.name, o.claim, sb.StateLimitBytes, "")
			scancel()
			if serr == nil {
				s.pruneSandboxStateArchives(o.name, key, maxStateSnapshots)
			}
		}
	}
	relCtx := ctx
	if relCtx.Err() != nil {
		var cancel context.CancelFunc
		relCtx, cancel = context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
	}
	s.stopAndRelease(relCtx, o.name, o.claim)
}

// drainLocal stops claiming new sandboxes and gracefully stops and releases all locally
// owned sandboxes in parallel up to timeout.
func (s *Server) drainLocal(ctx context.Context, timeout time.Duration) {
	s.draining.Store(true)
	s.wakeReconcile()
	owned := s.snapshotOwned()
	if len(owned) == 0 {
		return
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	byName := make(map[string]model.Sandbox, len(owned))
	lctx, lcancel := context.WithTimeout(dctx, 3*time.Second)
	if list, err := s.store.ListSandboxes(lctx); err == nil {
		for _, sb := range list {
			byName[sb.Name] = sb
		}
	}
	lcancel()
	var wg sync.WaitGroup
	for _, o := range owned {
		sb := byName[o.name]
		wg.Go(func() {
			s.gracefulStopAndRelease(dctx, o, sb)
		})
	}
	wg.Wait()
}
