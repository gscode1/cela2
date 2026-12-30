package server

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
	"github.com/gscode1/cela2/internal/state"
	"github.com/gscode1/cela2/internal/store"
)

// maxStateSnapshots is how many state archives are kept per sandbox.
const maxStateSnapshots = 5

// clusterID is the same on every node, because all of them share the CA.
func clusterID(bundle *pki.Bundle) string {
	sum := sha256.Sum256(bundle.CACert.Raw)
	return hex.EncodeToString(sum[:8])
}

func (s *Server) statePrefix(name string) string {
	return "state/" + s.clusterID + "/" + name + "/"
}

func (s *Server) stateDir(name string) string {
	return filepath.Join(s.cfg.DataDir, "state", name)
}

func (s *Server) localStatePath(key string) (string, error) {
	base := filepath.Join(s.cfg.DataDir, "local-state")
	clean := filepath.Clean(filepath.FromSlash(strings.TrimLeft(key, "/")))
	if clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
		return "", fmt.Errorf("invalid local state key %q", key)
	}
	return filepath.Join(base, clean), nil
}

func (s *Server) stateBackendAvailable(ctx context.Context) (bool, error) {
	_, err := s.store.GetS3Config(ctx)
	if errors.Is(err, model.ErrNotFound) {
		return s.cfg.AllowLocalState, nil
	}
	return err == nil, err
}

func (s *Server) loadStateArchive(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	downloadMax := maxBytes
	if downloadMax > 0 {
		// Leave room for the CELAENC1 header, nonce, and GCM tag.
		downloadMax += 64
	}
	s3Cfg, err := s.store.GetS3Config(ctx)
	var raw []byte
	switch {
	case err == nil:
		cli, cerr := state.NewS3Client(s3Cfg)
		if cerr != nil {
			return nil, cerr
		}
		var gerr error
		raw, gerr = cli.GetObject(ctx, key, downloadMax)
		if errors.Is(gerr, state.ErrObjectNotFound) && s.cfg.AllowLocalState {
			// Archives saved before S3 was configured exist only locally.
			local, lerr := s.readLocalState(key)
			if !errors.Is(lerr, os.ErrNotExist) {
				raw, gerr = local, lerr
			}
		}
		if gerr != nil {
			return nil, gerr
		}
	case errors.Is(err, model.ErrNotFound) && s.cfg.AllowLocalState:
		var lerr error
		raw, lerr = s.readLocalState(key)
		if lerr != nil {
			return nil, lerr
		}
	default:
		return nil, fmt.Errorf("load S3 config for restore %q: %w", key, err)
	}
	if store.IsRawSealed(raw) {
		return s.store.OpenBytes("state:"+key, raw)
	}
	// Accept legacy unsealed archives written by older releases.
	return raw, nil
}

func (s *Server) readLocalState(key string) ([]byte, error) {
	p, err := s.localStatePath(key)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// migrateStateToS3 copies the latest archive of every sandbox to the bucket behind to,
// because nodes restore only from the configured one. It fails if an archive is in neither.
// from is the previous bucket, or nil if there was none, or to if the bucket stays the same.
// Keys in copied are skipped, and new ones are added to it.
func (s *Server) migrateStateToS3(ctx context.Context, from, to *state.S3Client, copied map[string]bool) error {
	lctx, cancel := storeCtx(ctx)
	sandboxes, err := s.store.ListSandboxes(lctx)
	cancel()
	if err != nil {
		return err
	}
	for _, sb := range sandboxes {
		key := sb.LatestStateKey
		if key == "" || copied[key] {
			continue
		}
		err := s.copyStateArchive(ctx, key, from, to)
		if errors.Is(err, state.ErrObjectNotFound) {
			// A busy sandbox may have saved since the list above, which prunes old archives.
			cur, gerr := s.getSandbox(ctx, sb.Name)
			if errors.Is(gerr, model.ErrNotFound) {
				continue // deleted, together with its archives
			}
			if gerr == nil && cur.LatestStateKey != key {
				if key = cur.LatestStateKey; key == "" {
					continue // deleted and applied again
				}
				err = s.copyStateArchive(ctx, key, from, to)
			}
		}
		if err != nil {
			return fmt.Errorf("sandbox %s: %w", sb.Name, err)
		}
		copied[key] = true
	}
	return nil
}

func (s *Server) copyStateArchive(ctx context.Context, key string, from, to *state.S3Client) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if from == to {
		if exists, err := to.HeadObject(ctx, key); err != nil || exists {
			return err
		}
	}
	archive, err := s.readPreviousState(ctx, key, from)
	if err == nil {
		return to.PutObject(ctx, key, archive)
	}
	// An earlier attempt or the user may have copied it already.
	exists, headErr := to.HeadObject(ctx, key)
	if headErr != nil {
		return fmt.Errorf("archive %s: old storage: %w; new bucket: %w", key, err, headErr)
	}
	if !exists {
		return fmt.Errorf("archive %s is not in the new bucket, and reading the old copy failed: %w", key, err)
	}
	return nil
}

func (s *Server) readPreviousState(ctx context.Context, key string, from *state.S3Client) ([]byte, error) {
	err := state.ErrObjectNotFound
	if from != nil {
		var archive []byte
		if archive, err = from.GetObject(ctx, key, 0); err == nil {
			return archive, nil
		}
	}
	if s.cfg.AllowLocalState && errors.Is(err, state.ErrObjectNotFound) {
		if local, lerr := s.readLocalState(key); !errors.Is(lerr, os.ErrNotExist) {
			return local, lerr
		}
	}
	return nil, err
}

func (s *Server) putStateArchive(ctx context.Context, key string, archive []byte) error {
	s3Cfg, err := s.store.GetS3Config(ctx)
	if err == nil {
		cli, cerr := state.NewS3Client(s3Cfg)
		if cerr != nil {
			return cerr
		}
		return cli.PutObject(ctx, key, archive)
	}
	if errors.Is(err, model.ErrNotFound) && s.cfg.AllowLocalState {
		p, perr := s.localStatePath(key)
		if perr != nil {
			return perr
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		tmp := p + ".tmp." + randomStateHex4()
		if err := os.WriteFile(tmp, archive, 0o600); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if err := os.Rename(tmp, p); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	if errors.Is(err, model.ErrNotFound) {
		return errors.New("S3 is not configured")
	}
	return err
}

func (s *Server) listStateArchives(ctx context.Context, name string) ([]string, error) {
	prefix := s.statePrefix(name)
	s3Cfg, err := s.store.GetS3Config(ctx)
	if err == nil {
		cli, cerr := state.NewS3Client(s3Cfg)
		if cerr != nil {
			return nil, cerr
		}
		return cli.ListObjects(ctx, prefix)
	}
	if !errors.Is(err, model.ErrNotFound) {
		return nil, err
	}
	return s.listLocalState(prefix)
}

func (s *Server) listLocalState(prefix string) ([]string, error) {
	dir, err := s.localStatePath(prefix)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, prefix+e.Name())
	}
	return keys, nil
}

func (s *Server) removeStateArchives(ctx context.Context, keys []string) error {
	s3Cfg, err := s.store.GetS3Config(ctx)
	if err == nil {
		cli, cerr := state.NewS3Client(s3Cfg)
		if cerr != nil {
			return cerr
		}
		for _, key := range keys {
			err = errors.Join(err, cli.DeleteObject(ctx, key))
		}
		return err
	}
	if !errors.Is(err, model.ErrNotFound) {
		return err
	}
	return s.removeLocalState(keys)
}

func (s *Server) removeLocalState(keys []string) error {
	var err error
	for _, key := range keys {
		p, perr := s.localStatePath(key)
		if perr == nil {
			perr = os.Remove(p)
		}
		// A failed local save has nothing to remove.
		if errors.Is(perr, os.ErrNotExist) {
			continue
		}
		err = errors.Join(err, perr)
	}
	return err
}

// The cleanups below are best-effort and use their own context: they must still run
// when the save or request that triggered them was canceled.

func (s *Server) deleteStateArchive(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	logStateCleanup(key, s.removeStateArchives(ctx, []string{key}))
}

func (s *Server) pruneSandboxStateArchives(name, keepKey string, keepN int) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	keys, err := s.listStateArchives(ctx, name)
	if err == nil {
		if stale := staleStateKeys(keys, keepKey, keepN); len(stale) > 0 {
			err = s.removeStateArchives(ctx, stale)
		}
	}
	logStateCleanup(s.statePrefix(name), err)
}

// deleteSandboxStateArchives deletes the archives saved up to maxRev, the revision of the
// delete. Later ones belong to a new sandbox with the same name.
func (s *Server) effectiveRev(rev int64) int64 {
	return rev + s.revOffset.Load()
}

func (s *Server) deleteSandboxStateArchives(name string, maxRev int64) {
	maxRev = s.effectiveRev(maxRev)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	keys, err := s.listStateArchives(ctx, name)
	if err == nil {
		if keys = stateKeysUpTo(keys, maxRev); len(keys) > 0 {
			err = s.removeStateArchives(ctx, keys)
		}
	}
	// Local archives are not listed above if they were saved before S3 was configured, or by
	// a version that had no cluster ID in the key. A bucket may hold such keys of another
	// cluster, so there they stay.
	for _, prefix := range []string{s.statePrefix(name), "state/" + name + "/"} {
		local, lerr := s.listLocalState(prefix)
		err = errors.Join(err, lerr, s.removeLocalState(stateKeysUpTo(local, maxRev)))
		if dir, derr := s.localStatePath(prefix); derr == nil {
			_ = os.Remove(dir) // fails unless empty
		}
	}
	logStateCleanup(s.statePrefix(name), err)
}

// stateKeysUpTo returns the keys saved under a claim revision of at most maxRev.
func stateKeysUpTo(keys []string, maxRev int64) []string {
	var out []string
	for _, key := range keys {
		if rev, _, ok := parseStateKeyOrder(key); ok && rev <= maxRev {
			out = append(out, key)
		}
	}
	return out
}

func logStateCleanup(target string, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s state cleanup failed target=%s err=%v\n",
			time.Now().UTC().Format(time.RFC3339Nano), target, err)
	}
}

// parseStateKeyOrder reads the claim revision and timestamp from a
// ".../rev-<rev>-<ts>-<hex>.tar.gz" key.
func parseStateKeyOrder(key string) (rev int64, ts int64, ok bool) {
	base, ok := strings.CutSuffix(path.Base(key), ".tar.gz")
	parts := strings.Split(base, "-")
	if !ok || len(parts) != 4 || parts[0] != "rev" {
		return 0, 0, false
	}
	rev, revErr := strconv.ParseInt(parts[1], 10, 64)
	ts, tsErr := strconv.ParseInt(parts[2], 10, 64)
	if revErr != nil || tsErr != nil {
		return 0, 0, false
	}
	return rev, ts, true
}

// staleStateKeys returns the keys older than the keepN newest. It never returns
// keepKey or a key it cannot parse, since that is not a file we wrote.
func staleStateKeys(keys []string, keepKey string, keepN int) []string {
	type snapshot struct {
		key     string
		rev, ts int64
	}
	var snaps []snapshot
	for _, key := range keys {
		if rev, ts, ok := parseStateKeyOrder(key); ok {
			snaps = append(snaps, snapshot{key, rev, ts})
		}
	}
	// The claim revision comes first: clocks differ between nodes, revisions do not.
	slices.SortFunc(snaps, func(a, b snapshot) int {
		return cmp.Or(cmp.Compare(b.rev, a.rev), cmp.Compare(b.ts, a.ts), cmp.Compare(b.key, a.key))
	})
	var stale []string
	for i, snap := range snaps {
		if i >= keepN && snap.key != keepKey {
			stale = append(stale, snap.key)
		}
	}
	return stale
}

func (s *Server) prepareSandboxState(ctx context.Context, sb model.Sandbox) (string, error) {
	dir := s.stateDir(sb.Name)
	if err := os.RemoveAll(dir); err != nil {
		return "", fmt.Errorf("clean state dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create state dir: %w", err)
	}
	if sb.LatestStateKey == "" {
		return dir, nil
	}

	archive, err := s.loadStateArchive(ctx, sb.LatestStateKey, sb.StateLimitBytes)
	if err != nil {
		return "", fmt.Errorf("download state %q: %w", sb.LatestStateKey, err)
	}
	if err := state.UnpackDir(archive, dir, sb.StateLimitBytes); err != nil {
		return "", fmt.Errorf("unpack state %q: %w", sb.LatestStateKey, err)
	}

	detail := fmt.Sprintf("key=%s bytes=%d", sb.LatestStateKey, len(archive))
	fmt.Fprintf(os.Stderr, "%s restored sandbox=%s node=%s %s\n",
		time.Now().UTC().Format(time.RFC3339Nano), sb.Name, s.cfg.Name, detail)
	s.enqueueEvent(model.Event{
		Type:    model.EventStateRestored,
		Sandbox: sb.Name,
		Detail:  detail,
	})
	return dir, nil
}

func (s *Server) saveSandboxState(ctx context.Context, name string, claim model.Claim, limitBytes int64, commitVal string) (string, error) {
	if !s.isOwnedValid(name) {
		return "", store.ErrClaimLost
	}
	archive, err := state.PackDir(ctx, s.stateDir(name), limitBytes)
	if err != nil {
		s.enqueueEvent(model.Event{
			Type:    model.EventStateSaveFailed,
			Sandbox: name,
			Detail:  fmt.Sprintf("rev=%d err=%v", claim.Revision, err),
		})
		return "", err
	}

	key := fmt.Sprintf("%srev-%d-%d-%s.tar.gz", s.statePrefix(name), s.effectiveRev(claim.Revision), time.Now().UTC().UnixNano(), randomStateHex4())
	payload, err := s.store.SealBytes("state:"+key, archive)
	if err != nil {
		s.enqueueEvent(model.Event{
			Type:    model.EventStateSaveFailed,
			Sandbox: name,
			Detail:  fmt.Sprintf("rev=%d key=%s err=%v", claim.Revision, key, err),
		})
		return "", err
	}
	if err := s.putStateArchive(ctx, key, payload); err != nil {
		s.enqueueEvent(model.Event{
			Type:    model.EventStateSaveFailed,
			Sandbox: name,
			Detail:  fmt.Sprintf("rev=%d key=%s err=%v", claim.Revision, key, err),
		})
		// The upload may still have landed, and no record references it yet.
		s.deleteStateArchive(key)
		return "", err
	}

	if !s.isOwnedValid(name) {
		fmt.Fprintf(os.Stderr, "%s stale state save rejected sandbox=%s rev=%d key=%s reason=lease_expired\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, claim.Revision, key)
		s.enqueueEvent(model.Event{
			Type:    model.EventStateSaveFailed,
			Sandbox: name,
			Detail:  fmt.Sprintf("rev=%d key=%s reason=claim lost", claim.Revision, key),
		})
		s.fenceSandbox(name, claim.Revision, "claim lost before state CAS")
		s.deleteStateArchive(key)
		return "", store.ErrClaimLost
	}

	casCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	ok, err := s.store.UpdateSandboxStateIfClaimed(casCtx, name, key, claim.Revision)
	cancel()
	if err != nil {
		// The CAS may have been committed, so the archive must stay.
		return "", err
	}
	if !ok {
		fmt.Fprintf(os.Stderr, "%s stale state save rejected sandbox=%s rev=%d key=%s reason=cas_mismatch\n",
			time.Now().UTC().Format(time.RFC3339Nano), name, claim.Revision, key)
		s.enqueueEvent(model.Event{
			Type:    model.EventStateSaveFailed,
			Sandbox: name,
			Detail:  fmt.Sprintf("rev=%d key=%s reason=claim lost", claim.Revision, key),
		})
		s.fenceSandbox(name, claim.Revision, "stale state CAS rejected")
		s.deleteStateArchive(key)
		return "", store.ErrClaimLost
	}

	detail := fmt.Sprintf("key=%s bytes=%d rev=%d", key, len(archive), claim.Revision)
	if commitVal != "" {
		// Quoted, because the guest could otherwise forge host log lines.
		detail += fmt.Sprintf(" commit=%q", commitVal)
	}
	fmt.Fprintf(os.Stderr, "%s saved sandbox=%s node=%s %s\n",
		time.Now().UTC().Format(time.RFC3339Nano), name, s.cfg.Name, detail)
	s.enqueueEvent(model.Event{
		Type:    model.EventStateSaved,
		Sandbox: name,
		Detail:  detail,
	})
	return key, nil
}

// ackCommit tells the guest that its commit is saved. After losing the claim it must not:
// the directory may already belong to the next run of the sandbox, which never saved val.
func (s *Server) ackCommit(runCtx context.Context, name, val string) error {
	if runCtx.Err() != nil || !s.isOwnedValid(name) {
		return store.ErrClaimLost
	}
	return state.WriteCommittedFile(s.stateDir(name), val)
}

func (s *Server) runStateWatcher(saveCtx context.Context, name string, claim model.Claim, limitBytes int64, stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	dir := s.stateDir(name)

	var lastCommitted string
	var lastLimitErrVal string
	var lastTransientVal string
	var lastInvalidErr string
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-saveCtx.Done():
			return
		case <-ticker.C:
		}

		val, err := state.ReadCommitFile(dir)
		if err != nil {
			if errors.Is(err, state.ErrInvalidCommitFile) {
				msg := err.Error()
				if msg != lastInvalidErr {
					lastInvalidErr = msg
					fmt.Fprintf(os.Stderr, "%s rejected invalid .commit sandbox=%s err=%s\n",
						time.Now().UTC().Format(time.RFC3339Nano), name, msg)
					s.enqueueEvent(model.Event{
						Type:    model.EventStateSaveFailed,
						Sandbox: name,
						Detail:  fmt.Sprintf("rev=%d err=%s", claim.Revision, msg),
					})
				}
			}
			continue
		}
		lastInvalidErr = ""
		if val == "" || val == lastCommitted || val == lastLimitErrVal {
			continue
		}

		callCtx, cancel := context.WithTimeout(saveCtx, 60*time.Second)
		key, err := s.saveSandboxState(callCtx, name, claim, limitBytes, val)
		cancel()
		if err == nil {
			// The guest waits for the ack, so it goes before the slow pruning. A failed
			// ack is retried below with a new upload, so it must not skip the pruning.
			err = s.ackCommit(saveCtx, name, val)
			if !errors.Is(err, store.ErrClaimLost) {
				s.pruneSandboxStateArchives(name, key, maxStateSnapshots)
			}
			if err == nil {
				lastCommitted = val
				lastTransientVal = ""
				continue
			}
		}
		if errors.Is(err, store.ErrClaimLost) || errors.Is(err, context.Canceled) {
			return
		}
		if errors.Is(err, state.ErrStateLimitExceeded) || errors.Is(err, state.ErrInvalidState) {
			lastLimitErrVal = val
			fmt.Fprintf(os.Stderr, "%s state save rejected sandbox=%s commit=%q err=%v\n",
				time.Now().UTC().Format(time.RFC3339Nano), name, val, err)
			continue
		}
		if val != lastTransientVal {
			lastTransientVal = val
			fmt.Fprintf(os.Stderr, "%s state save error sandbox=%s commit=%q err=%v\n",
				time.Now().UTC().Format(time.RFC3339Nano), name, val, err)
		}
		select {
		case <-stopCh:
			return
		case <-saveCtx.Done():
			return
		case <-time.After(1 * time.Second):
		}
	}
}

func randomStateHex4() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
