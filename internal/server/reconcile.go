package server

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gscode1/cela2/internal/clock"
	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/runtime"
	"github.com/gscode1/cela2/internal/state"
	"github.com/gscode1/cela2/internal/store"
	clientv3 "go.etcd.io/etcd/client/v3"
)

const (
	imagePullTimeout      = 10 * time.Minute
	clusterResyncInterval = 30 * time.Second
)

func (s *Server) wakeReconcile() {
	select {
	case s.reconcileCh <- struct{}{}:
	default:
	}
}

func (s *Server) runNodeHeartbeat(ctx context.Context) {
	s.publishNode(ctx)
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.publishNode(ctx)
		}
	}
}

func (s *Server) publishNode(ctx context.Context) {
	if s.cfg.AdvertiseURL == "" {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err := s.store.PutNode(wctx, model.NodeRecord{
		Name:         s.cfg.Name,
		APIURL:       s.cfg.AdvertiseURL,
		Role:         s.cfg.role(),
		Version:      s.cfg.Version,
		UpdatedAt:    time.Now().UTC(),
		MemBudgetMiB: s.memBudgetMiB,
	})
	// A control node may write no events while those of others fill the database.
	s.recoverSpaceIfFull(err)
}

func (s *Server) watchCluster(ctx context.Context) {
	if s.clusterCache == nil {
		s.clusterCache = newClusterCache()
	}
	keepWatching(ctx, func(ctx context.Context) {
		defer s.clusterCache.markDisconnected()
		for {
			sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
			snap, rev, err := s.store.SnapshotCluster(sctx)
			scancel()
			if err != nil {
				return
			}
			s.clusterCache.replace(snap)
			s.draining.Store(snap.Draining[s.cfg.Name])
			if snap.AdminKeyHash != "" {
				s.setAdminKeyHashHex(snap.AdminKeyHash)
			}
			if !s.cfg.ControlOnly {
				s.wakeReconcile()
			}
			if !s.consumeClusterWatches(ctx, rev+1) {
				return
			}
		}
	})
}

func (s *Server) consumeClusterWatches(ctx context.Context, startRev int64) bool {
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sbCh := s.store.WatchPrefixFromRev(wctx, store.PrefixSandboxes, startRev)
	stCh := s.store.WatchPrefixFromRev(wctx, store.PrefixSandboxStatus, startRev)
	srCh := s.store.WatchPrefixFromRev(wctx, store.PrefixSandboxState, startRev)
	clCh := s.store.WatchPrefixFromRev(wctx, store.PrefixClaims, startRev)
	ndCh := s.store.WatchPrefixFromRev(wctx, store.PrefixNodes, startRev)
	drCh := s.store.WatchPrefixFromRev(wctx, store.PrefixDrain, startRev)
	rvCh := s.store.WatchPrefixFromRev(wctx, store.PrefixRevokedNodes, startRev)
	akCh := s.store.WatchPrefixFromRev(wctx, store.KeyAdminKeyHash, startRev)

	resync := time.NewTimer(clusterResyncInterval)
	defer resync.Stop()

	for {
		var prefix string
		var resp clientv3.WatchResponse
		var ok bool
		select {
		case <-ctx.Done():
			return false
		case <-resync.C:
			return true
		case resp, ok = <-sbCh:
			prefix = store.PrefixSandboxes
		case resp, ok = <-stCh:
			prefix = store.PrefixSandboxStatus
		case resp, ok = <-srCh:
			prefix = store.PrefixSandboxState
		case resp, ok = <-clCh:
			prefix = store.PrefixClaims
		case resp, ok = <-ndCh:
			prefix = store.PrefixNodes
		case resp, ok = <-drCh:
			prefix = store.PrefixDrain
		case resp, ok = <-rvCh:
			prefix = store.PrefixRevokedNodes
		case resp, ok = <-akCh:
			prefix = store.KeyAdminKeyHash
		}
		if !ok || resp.Canceled || resp.Err() != nil {
			return false
		}
		wake, drainingChanged := s.clusterCache.applyEvents(prefix, resp.Events)
		if prefix == store.KeyAdminKeyHash {
			for _, ev := range resp.Events {
				if ev.Type != clientv3.EventTypeDelete {
					s.setAdminKeyHashHex(strings.TrimSpace(string(ev.Kv.Value)))
				}
			}
		}
		if drainingChanged {
			if draining, ready := s.clusterCache.isDraining(s.cfg.Name); ready {
				s.draining.Store(draining)
			}
		}
		if wake && !s.cfg.ControlOnly {
			s.wakeReconcile()
		}
	}
}

func (s *Server) runReconcile(ctx context.Context) {
	ready := false
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()

	for {
		// Only the startup purge must succeed first. While a later one is due,
		// reconcileOnce claims nothing but still looks after the sandboxes owned here.
		if s.purgeOrphans(ctx) {
			ready = true
		}
		if ready {
			s.reconcileOnce(ctx)
		}

		select {
		case <-ctx.Done():
			return
		case <-s.reconcileCh:
		case <-t.C:
		}
	}
}

// purgeOrphans removes boxes left by an earlier sandboxd run, unless that is already done.
func (s *Server) purgeOrphans(ctx context.Context) bool {
	if s.purged {
		return true
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := s.sandboxd.Purge(pctx, s.purgeKeepNames()); err != nil {
		return false
	}
	s.purged = true
	fmt.Fprintf(os.Stderr, "%s purged orphaned local boxes on %s\n", time.Now().UTC().Format(time.RFC3339Nano), s.cfg.Name)
	return true
}

func (s *Server) reconcileOnce(ctx context.Context) {
	// Retry failed stops before anything that needs etcd: a fenced box must die during a partition too.
	for _, name := range s.listPendingStops() {
		dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.sandboxd.Stop(dctx, name)
		dcancel()
		if err == nil {
			s.clearPendingStop(name)
		}
	}

	var sandboxes []model.Sandbox
	var claims []model.Claim
	cached := false
	if s.clusterCache != nil {
		sandboxes, claims, cached = s.clusterCache.snapshotForReconcile()
	}
	if !cached {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var err error
		sandboxes, err = s.store.ListSandboxes(rctx)
		if err != nil {
			cancel()
			return
		}
		claims, err = s.store.ListClaims(rctx)
		cancel()
		if err != nil {
			return
		}
	}

	sbByName := make(map[string]model.Sandbox, len(sandboxes))
	for _, sb := range sandboxes {
		sbByName[sb.Name] = sb
	}
	claimByName := make(map[string]model.Claim, len(claims))
	for _, c := range claims {
		claimByName[c.Sandbox] = c
	}

	// Pre-pull images on every node for all desired-running sandboxes. A node that is only
	// full for now may still get the sandbox later; one that is too small never will.
	activeImages := make(map[string]bool, len(sandboxes))
	for _, sb := range sandboxes {
		activeImages[sb.Image] = true
		if sb.DesiredState != model.DesiredRunning {
			continue
		}
		if s.memBudgetMiB > 0 && runtime.SandboxMemoryChargeMiB(sb.MemoryMiB) > s.memBudgetMiB {
			continue
		}
		s.ensureImageAsync(ctx, sb.Image)
	}
	if time.Since(s.imageGCLast) >= imageGCInterval {
		s.imageGCLast = time.Now()
		s.gcImagesWithActive(activeImages, imageUnusedTTL)
	}

	// Stop locally owned sandboxes that were deleted, finished, updated to a newer spec generation, or draining.
	for _, o := range s.snapshotOwned() {
		sb, exists := sbByName[o.name]
		c, held := claimByName[o.name]
		switch {
		case exists && sb.DesiredState == model.DesiredFinished && sb.BoxID == o.boxID:
			// Marked finished, but this node missed the reply or has not released it yet.
			s.releaseFinished(ctx, o.name, o.claim)
		case !exists:
			s.stopAndRelease(ctx, o.name, o.claim)
		case sb.DesiredState != model.DesiredRunning || sb.Generation > o.generation || s.draining.Load():
			if s.tryMarkStopping(o.name, o.claim.Revision) {
				oCopy, sbCopy := o, sb
				go func() {
					defer s.clearStopping(oCopy.name, oCopy.claim.Revision)
					s.gracefulStopAndRelease(ctx, oCopy, sbCopy)
				}()
			}
		case !o.fencing && (!held || c.Revision != o.claim.Revision):
			// Deleted and applied again, or claimed after the list above. The renewal
			// checks the current claim and fences if it is lost.
			go s.renewOne(ctx, o.name, o.claim)
		}
	}

	// Snapshot before asking for status, so every started sandbox in it must have a box.
	ownedBefore := s.snapshotOwned()
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	statuses, stErr := s.sandboxd.Status(sctx)
	cancel()
	if stErr != nil {
		// sandboxd may be restarting, which can leave orphans in BoxLite storage.
		s.purged = false
	} else {
		stByName := make(map[string]runtime.BoxStatus, len(statuses))
		for _, st := range statuses {
			stByName[st.Name] = st
			if s.isOwnedOrClaiming(st.Name) {
				continue
			}
			sb, exists := sbByName[st.Name]
			lastNode := sb.Node
			if c, held := claimByName[st.Name]; held {
				lastNode = c.Node
			}
			// An exited box is kept for its logs until another node runs the sandbox.
			keep := exists && st.Exited && lastNode == s.cfg.Name
			s.setLogBox(st.Name, keep)
			if keep {
				continue
			}
			dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
			_ = s.sandboxd.Stop(dctx, st.Name)
			dcancel()
			if !exists {
				_ = os.RemoveAll(s.stateDir(st.Name))
			}
		}
		if s.dropLostLogBoxes(stByName) {
			s.purged = false
			s.wakeReconcile()
		}
		for _, o := range ownedBefore {
			if o.starting || o.stopping || o.finishing || s.isFencingOrGone(o.name, o.claim.Revision) {
				continue
			}
			sb, exists := sbByName[o.name]
			if !exists {
				s.stopAndRelease(ctx, o.name, o.claim)
				continue
			}
			st, ok := stByName[o.name]
			switch {
			case !ok:
				s.crashAndRelease(ctx, o, nil, "box_missing")
				s.purged = false
				s.wakeReconcile()
			case !st.Exited:
				// The update after start may have failed.
				if sb.BoxID != o.boxID || sb.Status != model.StatusRunning {
					_, _ = s.markRunning(ctx, o.name, o.claim, o.generation, o.boxID)
				}
				if sb.CrashCount > 0 && !o.startedAt.IsZero() && time.Since(o.startedAt) > crashResetUptime {
					uctx, ucancel := context.WithTimeout(ctx, 3*time.Second)
					_, _ = s.store.ResetCrashCountIfClaimed(uctx, o.name, o.claim.Revision, o.generation)
					ucancel()
				}
			case st.ExitCode != nil && *st.ExitCode == 0:
				// In the background, so that a slow S3 does not hold up the other sandboxes.
				if s.tryMarkFinishing(o.name, o.claim.Revision) {
					go func() {
						defer s.clearFinishing(o.name, o.claim.Revision)
						s.finishExited(ctx, o, sb.StateLimitBytes, sb.LatestStateKey, st)
					}()
				}
			case st.ExitCode != nil:
				s.crashAndRelease(ctx, o, st.ExitCode, fmt.Sprintf("exit_code=%d", *st.ExitCode))
			default:
				s.crashAndRelease(ctx, o, nil, "exit_code=unknown")
			}
		}
	}

	// Remove stale local state directories left behind on former/killed owners after delete.
	if entries, err := os.ReadDir(filepath.Join(s.cfg.DataDir, "state")); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if _, exists := sbByName[e.Name()]; !exists && !s.isOwnedOrClaiming(e.Name()) {
				_ = os.RemoveAll(s.stateDir(e.Name()))
				runtime.RemovePersistedLogs(filepath.Join(s.cfg.DataDir, "logs"), e.Name())
			}
		}
	}

	// Boxes left by an earlier sandboxd run may still use RAM that is not reserved here.
	if !s.purged || s.diskLow.Load() || s.draining.Load() {
		return
	}

	// Claim and start unclaimed desired-running sandboxes.
	for _, sb := range sandboxes {
		if sb.DesiredState != model.DesiredRunning {
			continue
		}
		if s.isLocallyOwned(sb.Name) || s.isPendingStop(sb.Name) {
			continue
		}
		if _, held := claimByName[sb.Name]; held {
			continue
		}
		if s.inBackoff(sb.Name) || (!sb.RestartAfter.IsZero() && time.Now().UTC().Before(sb.RestartAfter)) {
			continue
		}
		if !s.isImageReady(sb.Image) {
			continue
		}
		charge := runtime.SandboxMemoryChargeMiB(sb.MemoryMiB)
		if !s.tryMarkClaiming(sb.Name, charge) {
			continue
		}
		go s.claimAndStart(ctx, sb.Name)
	}
}

// crashAndRelease records a crash with backoff and frees the sandbox for a restart on any node.
func (s *Server) crashAndRelease(ctx context.Context, o *ownedSandbox, exitCode *int, detail string) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, _ = s.store.RecordCrashIfClaimed(cctx, o.name, s.cfg.Name, o.claim.Revision, o.generation, exitCode, time.Now().UTC())
	cancel()
	s.enqueueEvent(model.Event{
		Type:    model.EventSandboxExited,
		Sandbox: o.name,
		Detail:  detail,
	})
	s.setBackoff(o.name, 2*time.Second)
	s.stopAndRelease(ctx, o.name, o.claim)
}

// finishExited saves the final state of a sandbox that exited with 0 and marks it finished.
// latestStateKey is empty if the sandbox never saved.
// On a transient error it returns with the sandbox still owned, so the next reconcile retries.
func (s *Server) finishExited(ctx context.Context, o *ownedSandbox, stateLimitBytes int64, latestStateKey string, st runtime.BoxStatus) {
	retryLater := func(step string, err error) {
		fmt.Fprintf(os.Stderr, "%s %s failed sandbox=%s err=%v (will retry)\n",
			time.Now().UTC().Format(time.RFC3339Nano), step, o.name, err)
	}

	s.stopStateWatcherGraceful(o.name, o.claim.Revision)
	if !s.isOwnedValid(o.name) {
		return
	}
	// Auto-save on clean exit when S3 or single-node local state is available.
	bctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	save, err := s.stateBackendAvailable(bctx)
	cancel()
	if err != nil {
		retryLater("exit-0 state backend lookup", err)
		return
	}
	// An emptied /state must replace the last save, or the next run gets the deleted files back.
	if save && latestStateKey == "" {
		save, err = state.HasUserFiles(s.stateDir(o.name))
		if err != nil {
			retryLater("exit-0 state check", err)
			return
		}
	}
	if save {
		// Derived from runCtx so that losing the claim aborts the save.
		saveCtx, cancel := context.WithTimeout(o.runCtx, stateOpTimeout(stateLimitBytes))
		key, err := s.saveSandboxState(saveCtx, o.name, o.claim, stateLimitBytes, "")
		cancel()
		switch {
		case errors.Is(err, store.ErrClaimLost), o.runCtx.Err() != nil:
			return
		case errors.Is(err, state.ErrStateLimitExceeded), errors.Is(err, state.ErrInvalidState):
			s.finishUnsavable(ctx, o, st, err)
			return
		case err != nil:
			retryLater("exit-0 auto-save", err)
			return
		}
		s.pruneSandboxStateArchives(o.name, key, maxStateSnapshots)
	}

	uctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	ok, err := s.store.FinishSandboxIfClaimed(uctx, o.name, s.cfg.Name, st.BoxID, 0, o.claim.Revision, o.generation)
	cancel()
	if err != nil {
		retryLater("mark finished", err)
		return
	}
	if !ok {
		s.dropRejected(ctx, o.name, o.claim, "before finish")
		return
	}
	s.enqueueEvent(model.Event{
		Type:    model.EventSandboxExited,
		Sandbox: o.name,
		Detail:  "exit_code=0",
	})
	fmt.Fprintf(os.Stderr, "%s exited sandbox=%s node=%s exit_code=0\n",
		time.Now().UTC().Format(time.RFC3339Nano), o.name, s.cfg.Name)
	s.releaseFinished(ctx, o.name, o.claim)
}

// finishUnsavable finishes a sandbox whose final state can never be saved, so retrying is pointless.
func (s *Server) finishUnsavable(ctx context.Context, o *ownedSandbox, st runtime.BoxStatus, saveErr error) {
	uctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	ok, err := s.store.UpdateSandboxStatusIfClaimed(uctx, o.name, o.claim.Revision, o.generation, func(sb *model.Sandbox) {
		sb.DesiredState = model.DesiredFinished
		sb.Status = model.StatusError
		sb.ExitCode = st.ExitCode
		sb.Node = s.cfg.Name
		sb.BoxID = st.BoxID
		sb.Error = saveErr.Error()
	})
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s mark failed save sandbox=%s err=%v (will retry)\n",
			time.Now().UTC().Format(time.RFC3339Nano), o.name, err)
		return
	}
	if !ok {
		s.dropRejected(ctx, o.name, o.claim, "before finish")
		return
	}
	s.releaseFinished(ctx, o.name, o.claim)
}

// claimJitter spreads claims and lets nodes with lower post-claim memory use go first.
// used already includes the sandbox being claimed.
func claimJitter(used, budget int) time.Duration {
	var frac float64
	if budget > 0 {
		frac = min(max(float64(used)/float64(budget), 0), 1)
	}
	bias := time.Duration(frac * float64(500*time.Millisecond))
	return 50*time.Millisecond + rand.N(200*time.Millisecond) + bias
}

func (s *Server) claimAndStart(ctx context.Context, name string) {
	defer s.unmarkClaiming(name)

	select {
	case <-ctx.Done():
		return
	case <-time.After(claimJitter(s.reservedMiB(), s.memBudgetMiB)):
	}

	// AcquireClaim creates and revokes an etcd lease even when it loses, so look first.
	cCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, err := s.store.GetClaim(cCtx, name)
	cancel()
	if err == nil {
		return
	}

	sbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	sb, err := s.store.GetSandbox(sbCtx, name)
	cancel()
	if err != nil || sb.DesiredState != model.DesiredRunning {
		return
	}
	if !s.updateClaimingCharge(name, runtime.SandboxMemoryChargeMiB(sb.MemoryMiB)) {
		return
	}

	sentAt := clock.BootNow()
	aCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	claim, err := s.store.AcquireClaim(aCtx, name, s.cfg.Name, s.cfg.ClaimTTLSeconds)
	cancel()
	if err != nil {
		if !errors.Is(err, store.ErrClaimHeld) {
			fmt.Fprintf(os.Stderr, "%s acquire claim %s failed: %v\n",
				time.Now().UTC().Format(time.RFC3339Nano), name, err)
		}
		return
	}

	// Re-check desired state after acquiring in case delete/finish raced with claim.
	sbCtx, cancel = context.WithTimeout(ctx, 3*time.Second)
	sb, err = s.store.GetSandbox(sbCtx, name)
	cancel()
	if err != nil || sb.DesiredState != model.DesiredRunning {
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.store.ReleaseClaim(rctx, name, claim)
		rcancel()
		return
	}

	// Register ownership immediately so lease renewal runs during slow image/S3 restores.
	runCtx, runCancel := context.WithCancel(ctx)
	charge := runtime.SandboxMemoryChargeMiB(sb.MemoryMiB)
	if !s.trySetOwnedStarting(name, claim, sentAt, sb.Generation, sb.Port, charge, runCtx, runCancel) {
		runCancel()
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.store.ReleaseClaim(rctx, name, claim)
		rcancel()
		return
	}
	_, _ = s.markStarting(ctx, name, claim, sb.Generation)

	pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_ = s.reloadPolicy(pCtx)
	cancel()

	// Usually cached, but the image may have changed since reconcileOnce saw it ready.
	pullCtx, cancel := context.WithTimeout(runCtx, imagePullTimeout)
	ociDir, err := runtime.EnsureOCIBundle(pullCtx, sb.Image, filepath.Join(s.cfg.DataDir, "images"))
	cancel()
	if s.isFencingOrGone(name, claim.Revision) {
		runCancel()
		return
	}
	if err != nil {
		s.recordImagePull(sb.Image, err)
		runCancel()
		s.deleteOwnedIfRev(name, claim.Revision)
		s.setBackoff(name, 2*time.Second)
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.store.ReleaseClaim(rctx, name, claim)
		rcancel()
		return
	}

	// Derived from runCtx so that losing the claim aborts the restore.
	restoreCtx, cancel := context.WithTimeout(runCtx, stateOpTimeout(sb.StateLimitBytes))
	stateHostDir, err := s.prepareSandboxState(restoreCtx, sb)
	cancel()
	if s.isFencingOrGone(name, claim.Revision) {
		runCancel()
		return
	}
	if err != nil {
		runCancel()
		s.deleteOwnedIfRev(name, claim.Revision)
		s.setBackoff(name, 2*time.Second)
		fmt.Fprintf(os.Stderr, "%s restore state sandbox=%s failed: %v\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, err)
		s.recordStartFailure(name, claim, sb.Generation, err)
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.store.ReleaseClaim(rctx, name, claim)
		rcancel()
		return
	}

	token, err := randomToken()
	if err != nil {
		runCancel()
		s.deleteOwnedIfRev(name, claim.Revision)
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.store.ReleaseClaim(rctx, name, claim)
		rcancel()
		return
	}
	s.proxy.RegisterSandbox(name, token)

	proxyURL := fmt.Sprintf("http://x:%s@192.168.127.254:%d", token, s.cfg.ProxyBridgePort)
	env := map[string]string{
		"HTTP_PROXY":          proxyURL,
		"HTTPS_PROXY":         proxyURL,
		"http_proxy":          proxyURL,
		"https_proxy":         proxyURL,
		"NO_PROXY":            "localhost,127.0.0.1",
		"no_proxy":            "localhost,127.0.0.1",
		"SSL_CERT_FILE":       "/etc/cela/ca-bundle.pem",
		"REQUESTS_CA_BUNDLE":  "/etc/cela/ca-bundle.pem",
		"CURL_CA_BUNDLE":      "/etc/cela/ca-bundle.pem",
		"NODE_EXTRA_CA_CERTS": "/etc/cela/cela-ca.pem",
		"NODE_USE_ENV_PROXY":  "1",
	}
	for k, v := range sb.Env {
		env[k] = v
	}

	startCtx, cancel := context.WithTimeout(runCtx, 30*time.Second)
	boxID, err := s.sandboxd.Start(startCtx, runtime.StartRequest{
		Name:      sb.Name,
		ImageRef:  sb.Image,
		OCIDir:    ociDir,
		CPU:       sb.CPU,
		MemoryMiB: sb.MemoryMiB,
		DiskGB:    sb.DiskGB,
		Env:       env,
		Cmd:       sb.Cmd,
		Port:      sb.Port,
		Mounts: []runtime.Mount{
			{HostPath: s.certDir, GuestPath: "/etc/cela", ReadOnly: true},
			{HostPath: stateHostDir, GuestPath: "/state", ReadOnly: false},
		},
	})
	cancel()

	stateStop := make(chan struct{})
	stateDone := make(chan struct{})
	if err != nil || !s.markOwnedStarted(name, claim.Revision, boxID, stateStop, stateDone) {
		s.abortStart(name, claim, sb.Generation, charge, runCancel, err)
		return
	}
	go s.runStateWatcher(runCtx, name, claim, sb.StateLimitBytes, stateStop, stateDone)

	ok, uErr := s.markRunning(ctx, name, claim, sb.Generation, boxID)
	if uErr == nil && !ok {
		s.dropRejected(ctx, name, claim, "after start")
		return
	}
	fmt.Fprintf(os.Stderr, "%s started sandbox=%s node=%s box_id=%s rev=%d\n",
		time.Now().UTC().Format(time.RFC3339Nano), sb.Name, s.cfg.Name, boxID, claim.Revision)
	s.enqueueEvent(model.Event{
		Type:    model.EventSandboxStarted,
		Sandbox: sb.Name,
		Detail:  fmt.Sprintf("box_id=%s rev=%d", boxID, claim.Revision),
	})
}

// markStarting replaces the status of the previous box, which is gone by now.
func (s *Server) markStarting(ctx context.Context, name string, claim model.Claim, generation int64) (bool, error) {
	uctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return s.store.UpdateSandboxStatusIfClaimed(uctx, name, claim.Revision, generation, func(sb *model.Sandbox) {
		sb.Node = s.cfg.Name
		sb.BoxID = ""
		sb.Status = model.StatusPending
		sb.Error = ""
	})
}

func (s *Server) markRunning(ctx context.Context, name string, claim model.Claim, generation int64, boxID string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	return s.store.UpdateSandboxStatusIfClaimed(ctx, name, claim.Revision, generation, func(sb *model.Sandbox) {
		sb.Node = s.cfg.Name
		sb.BoxID = boxID
		sb.Status = model.StatusRunning
		sb.ExitCode = nil
		sb.Error = ""
	})
}

// abortStart cleans up after a Start that failed (startErr) or finished too late to be
// owned. Even a failed Start may have left a box, so the claim is released only after a
// successful stop.
func (s *Server) abortStart(name string, claim model.Claim, generation int64, memMiB int, runCancel context.CancelFunc, startErr error) {
	lost := s.isFencingOrGone(name, claim.Revision)
	runCancel()
	s.proxy.UnregisterSandbox(name)
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	stopErr := s.sandboxd.Stop(stopCtx, name)
	cancel()
	if stopErr != nil {
		s.markPendingStop(name, memMiB)
		fmt.Fprintf(os.Stderr, "%s stop failed sandbox=%s rev=%d err=%v (will retry)\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, claim.Revision, stopErr)
	}
	if lost {
		return
	}
	s.deleteOwnedIfRev(name, claim.Revision)
	s.setBackoff(name, 2*time.Second)
	fmt.Fprintf(os.Stderr, "%s start sandbox=%s failed: %v\n",
		time.Now().UTC().Format(time.RFC3339Nano), name, startErr)
	if startErr != nil {
		s.recordStartFailure(name, claim, generation, startErr)
	}
	if stopErr == nil {
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.store.ReleaseClaim(rctx, name, claim)
		rcancel()
	}
}

// recordStartFailure applies cluster-wide crash backoff, emits sandbox.start_failed, and
// stores startErr unless max_restarts has already moved the sandbox to DesiredFinished.
func (s *Server) recordStartFailure(name string, claim model.Claim, generation int64, startErr error) {
	cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, _ = s.store.RecordCrashIfClaimed(cctx, name, s.cfg.Name, claim.Revision, generation, nil, time.Now().UTC())
	cancel()
	s.enqueueEvent(model.Event{
		Type:    model.EventSandboxStartFailed,
		Sandbox: name,
		Detail:  startErr.Error(),
	})
	uctx, ucancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer ucancel()
	_, _ = s.store.UpdateSandboxStatusIfClaimed(uctx, name, claim.Revision, generation, func(sb *model.Sandbox) {
		if sb.DesiredState == model.DesiredFinished {
			return
		}
		sb.Status = model.StatusError
		sb.Error = startErr.Error()
	})
}

func (s *Server) gcImagesWithActive(active map[string]bool, maxUnusedAge time.Duration) {
	removed, err := runtime.PruneUnusedOCIBundles(filepath.Join(s.cfg.DataDir, "images"), active, maxUnusedAge, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s image GC failed: %v\n", time.Now().UTC().Format(time.RFC3339Nano), err)
	}
	if len(removed) == 0 {
		return
	}
	gone := make(map[string]bool, len(removed))
	for _, dir := range removed {
		gone[dir] = true
	}
	s.mu.Lock()
	for img := range s.imageState {
		if gone[runtime.OCIBundleName(img)] {
			delete(s.imageState, img)
		}
	}
	s.mu.Unlock()
}

func (s *Server) ensureImageAsync(ctx context.Context, image string) {
	s.mu.Lock()
	if s.imageState[image] == "ready" || s.imageState[image] == "pulling" {
		s.mu.Unlock()
		return
	}
	if time.Now().Before(s.imageRetry[image]) {
		s.mu.Unlock()
		return
	}
	s.imageState[image] = "pulling"
	s.mu.Unlock()

	go func() {
		pCtx, cancel := context.WithTimeout(ctx, imagePullTimeout)
		_, err := runtime.EnsureOCIBundle(pCtx, image, filepath.Join(s.cfg.DataDir, "images"))
		cancel()
		s.recordImagePull(image, err)
		if err == nil {
			s.wakeReconcile()
		}
	}()
}

func (s *Server) recordImagePull(image string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.imageState[image] = "ready"
		delete(s.imageRetry, image)
		delete(s.imageErr, image)
		delete(s.imageFails, image)
		return
	}
	if s.imageFails == nil {
		s.imageFails = make(map[string]int)
	}
	s.imageFails[image]++
	shift := min(s.imageFails[image]-1, 6)
	backoff := min(5*time.Second<<shift, 5*time.Minute)
	s.imageState[image] = ""
	s.imageRetry[image] = time.Now().Add(backoff)
	s.imageErr[image] = err.Error()
	fmt.Fprintf(os.Stderr, "%s image pull %s failed: %v (retry in %s)\n",
		time.Now().UTC().Format(time.RFC3339Nano), image, err, backoff)
}

// imagePullError explains why this node cannot start sandboxes with image, or returns "".
func (s *Server) imagePullError(image string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if msg := s.imageErr[image]; msg != "" && s.imageState[image] != "ready" {
		return fmt.Sprintf("image pull failed on %s: %s", s.cfg.Name, msg)
	}
	return ""
}

func (s *Server) isImageReady(image string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.imageState[image] == "ready"
}

// tryMarkClaiming admits a sandbox: it reserves charge MiB, or reports false when the
// sandbox is already held here or does not fit.
func (s *Server) tryMarkClaiming(name string, charge int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, held := s.heldLocked()[name]; held || !s.fitsLocked(name, charge) {
		return false
	}
	s.claiming[name] = charge
	return true
}

// updateClaimingCharge applies a memory change made since tryMarkClaiming. It reports
// false when the sandbox no longer fits.
func (s *Server) updateClaimingCharge(name string, charge int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.fitsLocked(name, charge) {
		return false
	}
	s.claiming[name] = charge
	return true
}

func (s *Server) unmarkClaiming(name string) {
	s.mu.Lock()
	delete(s.claiming, name)
	s.mu.Unlock()
}

func (s *Server) setBackoff(name string, d time.Duration) {
	s.mu.Lock()
	s.backoffUntil[name] = time.Now().Add(d)
	s.mu.Unlock()
}

func (s *Server) inBackoff(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.backoffUntil[name])
}
