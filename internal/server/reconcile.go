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
	_ = s.store.PutNode(wctx, model.NodeRecord{
		Name:      s.cfg.Name,
		APIURL:    s.cfg.AdvertiseURL,
		UpdatedAt: time.Now().UTC(),
	})
}

func (s *Server) watchCluster(ctx context.Context) {
	sbCh := s.store.WatchPrefix(ctx, "/sandboxes/")
	clCh := s.store.WatchPrefix(ctx, "/claims/")
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-sbCh:
			if !ok {
				return
			}
			s.wakeReconcile()
		case _, ok := <-clCh:
			if !ok {
				return
			}
			s.wakeReconcile()
		}
	}
}

func (s *Server) runReconcile(ctx context.Context) {
	purged := false
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()

	for {
		if !purged {
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.sandboxd.Purge(pctx, s.ownedNames())
			cancel()
			if err == nil {
				purged = true
				fmt.Fprintf(os.Stderr, "%s purged orphaned local boxes on %s\n", time.Now().UTC().Format(time.RFC3339Nano), s.cfg.Name)
			}
		}
		if purged {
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

func (s *Server) reconcileOnce(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	sandboxes, err := s.store.ListSandboxes(rctx)
	if err != nil {
		cancel()
		return
	}
	claims, err := s.store.ListClaims(rctx)
	cancel()
	if err != nil {
		return
	}

	sbByName := make(map[string]model.Sandbox, len(sandboxes))
	for _, sb := range sandboxes {
		sbByName[sb.Name] = sb
	}
	claimByName := make(map[string]model.Claim, len(claims))
	for _, c := range claims {
		claimByName[c.Sandbox] = c
	}

	// Retry any failed sandbox stops before reclaiming or starting new boxes.
	for _, name := range s.listPendingStops() {
		dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.sandboxd.Stop(dctx, name)
		dcancel()
		if err == nil {
			s.markPendingStop(name, false)
		}
	}

	// Pre-pull images on every node for all desired-running sandboxes.
	for _, sb := range sandboxes {
		if sb.DesiredState == model.DesiredRunning {
			s.ensureImageAsync(ctx, sb.Image)
		}
	}

	// Stop locally owned sandboxes that were deleted, finished, or updated to a newer spec generation.
	for _, o := range s.snapshotOwned() {
		sb, exists := sbByName[o.name]
		if !exists || sb.DesiredState != model.DesiredRunning || sb.Generation > o.generation {
			s.stopAndRelease(ctx, o.name, o.claim)
		}
	}

	// Monitor running owned sandboxes and remove local leftovers of deleted sandboxes.
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	statuses, stErr := s.sandboxd.Status(sctx)
	cancel()
	if stErr == nil {
		stByName := make(map[string]runtime.BoxStatus, len(statuses))
		for _, st := range statuses {
			stByName[st.Name] = st
			if _, exists := sbByName[st.Name]; !exists && !s.isLocallyOwned(st.Name) {
				dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
				_ = s.sandboxd.Stop(dctx, st.Name)
				dcancel()
				_ = os.RemoveAll(s.stateDir(st.Name))
			}
		}
		for _, o := range s.snapshotOwned() {
			if o.fencing || o.starting {
				continue
			}
			st, ok := stByName[o.name]
			if !ok || !st.Exited {
				if sb, exists := sbByName[o.name]; exists && sb.CrashCount > 0 && !o.startedAt.IsZero() && time.Since(o.startedAt) > 30*time.Second {
					uctx, ucancel := context.WithTimeout(ctx, 3*time.Second)
					_, _ = s.store.ResetCrashCountIfClaimed(uctx, o.name, o.claim.Revision)
					ucancel()
				}
				continue
			}
			sb, exists := sbByName[o.name]
			if !exists {
				s.stopAndRelease(ctx, o.name, o.claim)
				continue
			}
			if st.ExitCode != nil && *st.ExitCode == 0 {
				s.stopStateWatcherGraceful(o.name, o.claim.Revision)
				if !s.isOwnedValid(o.name) {
					continue
				}
				// Auto-save on clean exit when S3 or single-node local state is available.
				if s.stateBackendAvailable(ctx) {
					if has, hErr := state.HasUserFiles(s.stateDir(o.name)); hErr == nil && has {
						saveCtx, scancel := context.WithTimeout(ctx, 30*time.Second)
						_, saveErr := s.saveSandboxState(saveCtx, o.name, o.claim, sb.StateLimitBytes, "")
						scancel()
						if errors.Is(saveErr, store.ErrClaimLost) {
							continue
						}
						if errors.Is(saveErr, state.ErrStateLimitExceeded) {
							sb.DesiredState = model.DesiredFinished
							sb.Status = model.StatusError
							sb.ExitCode = st.ExitCode
							sb.Node = s.cfg.Name
							sb.BoxID = st.BoxID
							sb.Error = saveErr.Error()
							sb.UpdatedAt = time.Now().UTC()
							uctx, ucancel := context.WithTimeout(ctx, 3*time.Second)
							_, _ = s.store.UpdateSandboxIfClaimed(uctx, sb, o.claim.Revision)
							ucancel()
							s.releaseFinished(ctx, o.name, o.claim)
							continue
						}
						if saveErr != nil {
							fmt.Fprintf(os.Stderr, "%s exit-0 auto-save failed sandbox=%s err=%v (will retry)\n",
								time.Now().UTC().Format(time.RFC3339Nano), o.name, saveErr)
							continue
						}
					}
				}
				uctx, ucancel := context.WithTimeout(ctx, 3*time.Second)
				ok, fErr := s.store.FinishSandboxIfClaimed(uctx, o.name, s.cfg.Name, st.BoxID, 0, o.claim.Revision)
				ucancel()
				if fErr != nil {
					fmt.Fprintf(os.Stderr, "%s mark finished failed sandbox=%s err=%v (will retry)\n",
						time.Now().UTC().Format(time.RFC3339Nano), o.name, fErr)
					continue
				}
				if !ok {
					s.fenceSandbox(o.name, o.claim.Revision, "claim lost before finish")
					continue
				}
				s.enqueueEvent(model.Event{
					Type:    model.EventSandboxExited,
					Sandbox: sb.Name,
					Detail:  "exit_code=0",
				})
				fmt.Fprintf(os.Stderr, "%s exited sandbox=%s node=%s exit_code=0\n",
					time.Now().UTC().Format(time.RFC3339Nano), sb.Name, s.cfg.Name)
				s.releaseFinished(ctx, o.name, o.claim)
				continue
			}

			codeStr := "unknown"
			if st.ExitCode != nil {
				codeStr = fmt.Sprintf("%d", *st.ExitCode)
			}
			cctx, ccancel := context.WithTimeout(ctx, 3*time.Second)
			_, _ = s.store.RecordCrashIfClaimed(cctx, sb.Name, o.claim.Revision, time.Now().UTC())
			ccancel()
			s.enqueueEvent(model.Event{
				Type:    model.EventSandboxExited,
				Sandbox: sb.Name,
				Detail:  "exit_code=" + codeStr,
			})
			s.setBackoff(sb.Name, 2*time.Second)
			s.stopAndRelease(ctx, o.name, o.claim)
		}
	}

	// Remove stale local state directories left behind on former/killed owners after delete.
	if entries, err := os.ReadDir(filepath.Join(s.cfg.DataDir, "state")); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if _, exists := sbByName[e.Name()]; !exists && !s.isLocallyOwned(e.Name()) {
				_ = os.RemoveAll(s.stateDir(e.Name()))
			}
		}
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
		if !s.tryMarkClaiming(sb.Name) {
			continue
		}
		go s.claimAndStart(ctx, sb.Name)
	}
}

func (s *Server) claimAndStart(ctx context.Context, name string) {
	defer s.unmarkClaiming(name)

	// Random jitter reduces thundering-herd claim attempts across the 3 nodes.
	jitter := time.Duration(50+rand.IntN(200)) * time.Millisecond
	select {
	case <-ctx.Done():
		return
	case <-time.After(jitter):
	}

	sbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	sb, err := s.store.GetSandbox(sbCtx, name)
	cancel()
	if err != nil || sb.DesiredState != model.DesiredRunning {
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
	s.setOwnedStarting(name, claim, sentAt, sb.Generation, sb.Port, runCtx, runCancel)

	pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_ = s.reloadPolicy(pCtx)
	cancel()

	ociDir, err := runtime.EnsureOCIBundle(ctx, sb.Image, filepath.Join(s.cfg.DataDir, "images"))
	if err != nil {
		runCancel()
		s.deleteOwnedIfRev(name, claim.Revision)
		s.setBackoff(name, 2*time.Second)
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.store.ReleaseClaim(rctx, name, claim)
		rcancel()
		return
	}
	if s.isFencingOrGone(name, claim.Revision) {
		runCancel()
		return
	}

	stateHostDir, err := s.prepareSandboxState(ctx, sb)
	if err != nil {
		runCancel()
		s.deleteOwnedIfRev(name, claim.Revision)
		s.setBackoff(name, 2*time.Second)
		fmt.Fprintf(os.Stderr, "%s restore state sandbox=%s failed: %v\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, err)
		sb.Status = model.StatusError
		sb.Error = err.Error()
		sb.UpdatedAt = time.Now().UTC()
		uCtx, ucancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = s.store.UpdateSandboxIfClaimed(uCtx, sb, claim.Revision)
		_ = s.store.ReleaseClaim(uCtx, name, claim)
		ucancel()
		return
	}
	if s.isFencingOrGone(name, claim.Revision) {
		runCancel()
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

	startCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	boxID, err := s.sandboxd.Start(startCtx, runtime.StartRequest{
		Name:      sb.Name,
		ImageRef:  sb.Image,
		OCIDir:    ociDir,
		CPU:       sb.CPU,
		MemoryMiB: sb.MemoryMiB,
		Env:       env,
		Cmd:       sb.Cmd,
		Port:      sb.Port,
		Mounts: []runtime.Mount{
			{HostPath: s.certDir, GuestPath: "/etc/cela", ReadOnly: true},
			{HostPath: stateHostDir, GuestPath: "/state", ReadOnly: false},
		},
	})
	cancel()

	if s.isFencingOrGone(name, claim.Revision) {
		runCancel()
		stopCtx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.sandboxd.Stop(stopCtx, name)
		scancel()
		return
	}
	if err != nil {
		runCancel()
		s.proxy.UnregisterSandbox(name)
		s.deleteOwnedIfRev(name, claim.Revision)
		s.setBackoff(name, 2*time.Second)
		sb.Status = model.StatusError
		sb.Error = err.Error()
		sb.UpdatedAt = time.Now().UTC()
		uCtx, ucancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = s.store.UpdateSandboxIfClaimed(uCtx, sb, claim.Revision)
		_ = s.store.ReleaseClaim(uCtx, name, claim)
		ucancel()
		fmt.Fprintf(os.Stderr, "%s start sandbox=%s failed: %v\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, err)
		return
	}

	stateStop := make(chan struct{})
	stateDone := make(chan struct{})
	if !s.markOwnedStarted(name, claim.Revision, boxID, stateStop, stateDone) {
		runCancel()
		stopCtx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.sandboxd.Stop(stopCtx, name)
		scancel()
		return
	}
	go s.runStateWatcher(runCtx, name, claim, sb.StateLimitBytes, stateStop, stateDone)

	sb.Node = s.cfg.Name
	sb.BoxID = boxID
	sb.Status = model.StatusRunning
	sb.ExitCode = nil
	sb.Error = ""
	sb.UpdatedAt = time.Now().UTC()

	uCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	ok, uErr := s.store.UpdateSandboxIfClaimed(uCtx, sb, claim.Revision)
	cancel()
	if uErr == nil && !ok {
		s.fenceSandbox(name, claim.Revision, "claim lost after start")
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
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		_, err := runtime.EnsureOCIBundle(pCtx, image, filepath.Join(s.cfg.DataDir, "images"))
		cancel()
		s.mu.Lock()
		if err == nil {
			s.imageState[image] = "ready"
			delete(s.imageRetry, image)
		} else {
			s.imageState[image] = ""
			s.imageRetry[image] = time.Now().Add(5 * time.Second)
			fmt.Fprintf(os.Stderr, "%s image pull %s failed: %v\n",
				time.Now().UTC().Format(time.RFC3339Nano), image, err)
		}
		s.mu.Unlock()
		if err == nil {
			s.wakeReconcile()
		}
	}()
}

func (s *Server) isImageReady(image string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.imageState[image] == "ready"
}

func (s *Server) tryMarkClaiming(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claiming[name] {
		return false
	}
	s.claiming[name] = true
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
