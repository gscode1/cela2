package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

func TestClaimsAndCAS(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(Config{
		Name:             "claim-test-1",
		DataDir:          filepath.Join(dir, "data"),
		ClientSocketPath: filepath.Join(dir, "etcd.sock"),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sb := model.Sandbox{
		Name:         "worker",
		Image:        "alpine:3.21",
		DesiredState: model.DesiredRunning,
		Status:       model.StatusPending,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := st.PutSandbox(ctx, sb); err != nil {
		t.Fatalf("PutSandbox: %v", err)
	}

	// Acquire claim with short TTL for expiry test.
	c1, err := st.AcquireClaim(ctx, "worker", "node-1", 2)
	if err != nil {
		t.Fatalf("AcquireClaim node-1: %v", err)
	}
	if c1.Revision <= 0 || c1.LeaseID == 0 {
		t.Fatalf("invalid claim: %+v", c1)
	}

	// Mutual exclusion: node-2 rejected while node-1 holds claim.
	if _, err := st.AcquireClaim(ctx, "worker", "node-2", 2); !errors.Is(err, ErrClaimHeld) {
		t.Fatalf("expected ErrClaimHeld, got %v", err)
	}

	// VerifyClaim and UpdateSandboxStatusIfClaimed succeed for c1.
	if ok, err := st.VerifyClaim(ctx, "worker", c1.Revision); err != nil || !ok {
		t.Fatalf("VerifyClaim(c1): ok=%v err=%v", ok, err)
	}
	setRunning := func(sb *model.Sandbox) {
		sb.Node = "node-1"
		sb.Status = model.StatusRunning
	}
	if ok, err := st.UpdateSandboxStatusIfClaimed(ctx, "worker", c1.Revision, 0, setRunning); err != nil || !ok {
		t.Fatalf("UpdateSandboxStatusIfClaimed(c1): ok=%v err=%v", ok, err)
	}

	// Renewal succeeds.
	if err := st.RenewLease(ctx, c1.LeaseID); err != nil {
		t.Fatalf("RenewLease: %v", err)
	}

	// GetClaim returns matching revision.
	got, err := st.GetClaim(ctx, "worker")
	if err != nil || got.Revision != c1.Revision || got.Node != "node-1" {
		t.Fatalf("GetClaim mismatch: got=%+v err=%v wantRev=%d", got, err, c1.Revision)
	}

	// Wait for lease expiry, then node-2 takes over with strictly higher revision.
	var c2 model.Claim
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		c2, err = st.AcquireClaim(ctx, "worker", "node-2", 10)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrClaimHeld) {
			t.Fatalf("unexpected AcquireClaim error: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("node-2 never acquired expired claim: %v", err)
	}
	if c2.Revision <= c1.Revision {
		t.Fatalf("expected c2.Revision (%d) > c1.Revision (%d)", c2.Revision, c1.Revision)
	}

	// Renewing expired lease returns ErrLeaseNotFound.
	if err := st.RenewLease(ctx, c1.LeaseID); !errors.Is(err, ErrLeaseNotFound) {
		t.Fatalf("expected ErrLeaseNotFound for expired lease, got %v", err)
	}

	// Old revision rejected by VerifyClaim and UpdateSandboxStatusIfClaimed.
	if ok, err := st.VerifyClaim(ctx, "worker", c1.Revision); err != nil || ok {
		t.Fatalf("expected old VerifyClaim false, got ok=%v err=%v", ok, err)
	}
	if ok, err := st.UpdateSandboxStatusIfClaimed(ctx, "worker", c1.Revision, 0, setRunning); err != nil || ok {
		t.Fatalf("expected old UpdateSandboxStatusIfClaimed false, got ok=%v err=%v", ok, err)
	}

	// Releasing with old revision must NOT delete c2.
	if err := st.ReleaseClaim(ctx, "worker", c1); err != nil {
		t.Fatalf("ReleaseClaim(c1): %v", err)
	}
	if ok, err := st.VerifyClaim(ctx, "worker", c2.Revision); err != nil || !ok {
		t.Fatalf("expected c2 still held after stale release, ok=%v err=%v", ok, err)
	}

	// Releasing c2 succeeds and frees the key.
	if err := st.ReleaseClaim(ctx, "worker", c2); err != nil {
		t.Fatalf("ReleaseClaim(c2): %v", err)
	}
	if _, err := st.GetClaim(ctx, "worker"); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after release, got %v", err)
	}
}

func TestS3ConfigAndStateCAS(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(Config{
		Name:             "s3-test-1",
		DataDir:          filepath.Join(dir, "data"),
		ClientSocketPath: filepath.Join(dir, "etcd.sock"),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Missing S3 config returns ErrNotFound.
	if _, err := st.GetS3Config(ctx); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	// Invalid endpoint rejected.
	if err := st.PutS3Config(ctx, model.S3Config{
		Endpoint:  "ftp://bad",
		Bucket:    "b",
		AccessKey: "ak",
		SecretKey: "sk",
	}); err == nil {
		t.Fatal("expected invalid endpoint error")
	}
	if err := st.PutS3Config(ctx, model.S3Config{
		Endpoint:  "http://192.168.7.100:9000/",
		Bucket:    "cela-state",
		AccessKey: "ak",
		SecretKey: "sk",
	}); err != nil {
		t.Fatalf("PutS3Config: %v", err)
	}
	cfg, err := st.GetS3Config(ctx)
	if err != nil {
		t.Fatalf("GetS3Config: %v", err)
	}
	if cfg.Endpoint != "http://192.168.7.100:9000" || cfg.Region != "us-east-1" || cfg.Bucket != "cela-state" {
		t.Fatalf("unexpected S3 config: %+v", cfg)
	}

	sb := model.Sandbox{
		Name:         "agent",
		Image:        "python:3.13-alpine",
		DesiredState: model.DesiredRunning,
		Status:       model.StatusRunning,
		Node:         "node-1",
		BoxID:        "box-1",
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := st.PutSandbox(ctx, sb); err != nil {
		t.Fatalf("PutSandbox: %v", err)
	}
	c1, err := st.AcquireClaim(ctx, "agent", "node-1", 10)
	if err != nil {
		t.Fatalf("AcquireClaim c1: %v", err)
	}

	// UpdateSandboxStateIfClaimed succeeds and preserves unrelated fields.
	ok, err := st.UpdateSandboxStateIfClaimed(ctx, "agent", "state/agent/save-1.tar.gz", c1.Revision)
	if err != nil || !ok {
		t.Fatalf("UpdateSandboxStateIfClaimed c1: ok=%v err=%v", ok, err)
	}
	got, err := st.GetSandbox(ctx, "agent")
	if err != nil {
		t.Fatalf("GetSandbox: %v", err)
	}
	if got.LatestStateKey != "state/agent/save-1.tar.gz" || got.Node != "node-1" || got.BoxID != "box-1" {
		t.Fatalf("unexpected sandbox after state update: %+v", got)
	}

	// Simulate failover: release c1, acquire c2 with higher revision.
	if err := st.ReleaseClaim(ctx, "agent", c1); err != nil {
		t.Fatalf("ReleaseClaim c1: %v", err)
	}
	c2, err := st.AcquireClaim(ctx, "agent", "node-2", 10)
	if err != nil {
		t.Fatalf("AcquireClaim c2: %v", err)
	}
	ok, err = st.UpdateSandboxStateIfClaimed(ctx, "agent", "state/agent/save-2.tar.gz", c2.Revision)
	if err != nil || !ok {
		t.Fatalf("UpdateSandboxStateIfClaimed c2: ok=%v err=%v", ok, err)
	}

	// Stale revision c1 rejected without clobbering save-2.
	ok, err = st.UpdateSandboxStateIfClaimed(ctx, "agent", "state/agent/stale.tar.gz", c1.Revision)
	if err != nil || ok {
		t.Fatalf("expected stale state update false, got ok=%v err=%v", ok, err)
	}
	got, _ = st.GetSandbox(ctx, "agent")
	if got.LatestStateKey != "state/agent/save-2.tar.gz" {
		t.Fatalf("stale write clobbered LatestStateKey: %q", got.LatestStateKey)
	}

	// FinishSandboxIfClaimed rejects stale revision c1.
	ok, err = st.FinishSandboxIfClaimed(ctx, "agent", "node-1", "box-1", 0, c1.Revision, 0)
	if err != nil || ok {
		t.Fatalf("expected stale finish false, got ok=%v err=%v", ok, err)
	}

	// FinishSandboxIfClaimed with c2 preserves LatestStateKey.
	ok, err = st.FinishSandboxIfClaimed(ctx, "agent", "node-2", "box-2", 0, c2.Revision, 0)
	if err != nil || !ok {
		t.Fatalf("FinishSandboxIfClaimed c2: ok=%v err=%v", ok, err)
	}
	got, _ = st.GetSandbox(ctx, "agent")
	if got.DesiredState != model.DesiredFinished || got.Status != model.StatusFinished || got.ExitCode == nil || *got.ExitCode != 0 {
		t.Fatalf("unexpected finished sandbox: %+v", got)
	}
	if got.LatestStateKey != "state/agent/save-2.tar.gz" || got.Node != "node-2" || got.BoxID != "box-2" {
		t.Fatalf("finish did not preserve state/owner fields: %+v", got)
	}
}

func TestApplyGenerationDeleteLeaseAndCrashBackoff(t *testing.T) {
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "c2gen-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	st, err := Open(Config{
		Name:             "gen-test-1",
		DataDir:          filepath.Join(dir, "data"),
		ClientSocketPath: filepath.Join(sockDir, "e.sock"),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sb1, g1, err := model.ManifestToModel(model.SandboxManifest{
		Sandbox: "app",
		Image:   "alpine:3.21",
		Memory:  "512Mi",
		Cmd:     []string{"echo", "v1"},
		Grants:  []model.GrantSpec{{Host: "example.com"}},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	applied1, err := st.ApplySandbox(ctx, sb1, g1)
	if err != nil || applied1.Generation != 1 {
		t.Fatalf("expected gen=1, got %+v err=%v", applied1, err)
	}

	c1, err := st.AcquireClaim(ctx, "app", "node-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.UpdateSandboxStateIfClaimed(ctx, "app", "state/app/s1.tar.gz", c1.Revision); err != nil || !ok {
		t.Fatalf("state update failed: ok=%v err=%v", ok, err)
	}

	// Grant-only update preserves Generation AND LatestStateKey.
	sbGrantOnly, g2, _ := model.ManifestToModel(model.SandboxManifest{
		Sandbox: "app",
		Image:   "alpine:3.21",
		Memory:  "512Mi",
		Cmd:     []string{"echo", "v1"},
		Grants:  []model.GrantSpec{{Host: "example.com"}, {Host: "example.org"}},
	}, time.Now().UTC())
	applied2, err := st.ApplySandbox(ctx, sbGrantOnly, g2)
	if err != nil {
		t.Fatal(err)
	}
	if applied2.Generation != 1 || applied2.LatestStateKey != "state/app/s1.tar.gz" {
		t.Fatalf("grant-only apply unexpected: %+v", applied2)
	}

	// Spec change bumps Generation and preserves LatestStateKey.
	sbSpec, g3, _ := model.ManifestToModel(model.SandboxManifest{
		Sandbox: "app",
		Image:   "alpine:3.21",
		Memory:  "512Mi",
		Cmd:     []string{"echo", "v2"},
		Grants:  []model.GrantSpec{{Host: "example.com"}},
	}, time.Now().UTC())
	applied3, err := st.ApplySandbox(ctx, sbSpec, g3)
	if err != nil {
		t.Fatal(err)
	}
	if applied3.Generation != 2 || applied3.LatestStateKey != "state/app/s1.tar.gz" {
		t.Fatalf("spec apply unexpected: %+v", applied3)
	}

	// RecordCrashIfClaimed increments CrashCount, keeps the exit code and sets exponential RestartAfter.
	now := time.Now().UTC()
	exitCode := 3
	if ok, err := st.RecordCrashIfClaimed(ctx, "app", "node-1", c1.Revision, applied3.Generation, &exitCode, now); err != nil || !ok {
		t.Fatalf("RecordCrashIfClaimed: ok=%v err=%v", ok, err)
	}
	afterCrash, _ := st.GetSandbox(ctx, "app")
	if afterCrash.CrashCount != 1 || !afterCrash.RestartAfter.After(now) || afterCrash.ExitCode == nil || *afterCrash.ExitCode != 3 || afterCrash.Node != "node-1" {
		t.Fatalf("unexpected crash state: %+v", afterCrash)
	}
	if ok, err := st.RecordCrashIfClaimed(ctx, "app", "node-1", c1.Revision, applied3.Generation, nil, now); err != nil || !ok {
		t.Fatalf("RecordCrashIfClaimed: ok=%v err=%v", ok, err)
	}
	if sb, _ := st.GetSandbox(ctx, "app"); sb.CrashCount != 2 || sb.ExitCode != nil {
		t.Fatalf("crash with an unknown exit code: %+v", sb)
	}
	if ok, err := st.ResetCrashCountIfClaimed(ctx, "app", c1.Revision, applied3.Generation); err != nil || !ok {
		t.Fatalf("ResetCrashCountIfClaimed: ok=%v err=%v", ok, err)
	}
	afterReset, _ := st.GetSandbox(ctx, "app")
	if afterReset.CrashCount != 0 || !afterReset.RestartAfter.IsZero() {
		t.Fatalf("unexpected reset state: %+v", afterReset)
	}

	// The exit code of a crash does not describe a new generation.
	if ok, err := st.RecordCrashIfClaimed(ctx, "app", "node-1", c1.Revision, applied3.Generation, &exitCode, now); err != nil || !ok {
		t.Fatalf("RecordCrashIfClaimed: ok=%v err=%v", ok, err)
	}
	if sb, err := st.ApplySandbox(ctx, sbGrantOnly, g2); err != nil || sb.Generation != 3 || sb.ExitCode != nil {
		t.Fatalf("spec apply after a crash: %+v err=%v", sb, err)
	}

	// DeleteSandbox revokes the old lease; RenewClaim fails even after re-apply.
	if _, _, err := st.DeleteSandbox(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplySandbox(ctx, sbSpec, g3); err != nil {
		t.Fatal(err)
	}
	err = st.RenewClaim(ctx, "app", c1)
	if !errors.Is(err, ErrLeaseNotFound) && !errors.Is(err, ErrClaimLost) {
		t.Fatalf("expected ErrLeaseNotFound/ErrClaimLost after delete+reapply, got %v", err)
	}
}

func TestRecordCrashMaxRestarts(t *testing.T) {
	st, ctx := openTestStore(t)
	sb, _, err := model.ManifestToModel(model.SandboxManifest{
		Sandbox:     "limited",
		Image:       "alpine:3.21",
		Memory:      "512Mi",
		MaxRestarts: 2,
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	applied, err := st.ApplySandbox(ctx, sb, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := st.AcquireClaim(ctx, "limited", "node-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	code := 1
	if ok, err := st.RecordCrashIfClaimed(ctx, "limited", "node-1", c.Revision, applied.Generation, &code, now); err != nil || !ok {
		t.Fatalf("crash 1: ok=%v err=%v", ok, err)
	}
	got, _ := st.GetSandbox(ctx, "limited")
	if got.DesiredState != model.DesiredRunning || got.CrashCount != 1 || !got.RestartAfter.After(now) {
		t.Fatalf("after crash 1: %+v", got)
	}
	if ok, err := st.RecordCrashIfClaimed(ctx, "limited", "node-1", c.Revision, applied.Generation, &code, now); err != nil || !ok {
		t.Fatalf("crash 2: ok=%v err=%v", ok, err)
	}
	got, _ = st.GetSandbox(ctx, "limited")
	if got.DesiredState != model.DesiredFinished || got.Status != model.StatusError || !got.RestartAfter.IsZero() || !strings.Contains(got.Error, "max_restarts (2)") {
		t.Fatalf("after crash 2: %+v", got)
	}
}

func TestSplitSchemaProtectsSpecAndUnknownFields(t *testing.T) {
	st, ctx := openTestStore(t)
	sbKey := prefixSandboxes + "split"
	// Simulate a future spec record containing an unknown field and legacy state/status fields.
	raw := `{"name":"split","image":"alpine:3.21","cpu":1,"memory_mib":512,"desired_state":"running","status":"pending","generation":1,"future_field":"keep-me"}`
	if _, err := st.Client().Put(ctx, sbKey, raw); err != nil {
		t.Fatal(err)
	}
	before, err := st.Client().Get(ctx, sbKey)
	if err != nil || len(before.Kvs) != 1 {
		t.Fatal(err)
	}
	beforeModRev := before.Kvs[0].ModRevision

	c, err := st.AcquireClaim(ctx, "split", "node-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.UpdateSandboxStateIfClaimed(ctx, "split", "state/cid/split/rev-1-1-aa.tar.gz", c.Revision); err != nil || !ok {
		t.Fatalf("UpdateSandboxStateIfClaimed: ok=%v err=%v", ok, err)
	}
	if ok, err := st.UpdateSandboxStatusIfClaimed(ctx, "split", c.Revision, 1, func(sb *model.Sandbox) {
		sb.Node = "node-1"
		sb.BoxID = "box-1"
		sb.Status = model.StatusRunning
	}); err != nil || !ok {
		t.Fatalf("UpdateSandboxStatusIfClaimed: ok=%v err=%v", ok, err)
	}
	code := 2
	if ok, err := st.RecordCrashIfClaimed(ctx, "split", "node-1", c.Revision, 1, &code, time.Now().UTC()); err != nil || !ok {
		t.Fatalf("RecordCrashIfClaimed: ok=%v err=%v", ok, err)
	}
	if ok, err := st.ResetCrashCountIfClaimed(ctx, "split", c.Revision, 1); err != nil || !ok {
		t.Fatalf("ResetCrashCountIfClaimed: ok=%v err=%v", ok, err)
	}
	if ok, err := st.FinishSandboxIfClaimed(ctx, "split", "node-1", "box-1", 0, c.Revision, 1); err != nil || !ok {
		t.Fatalf("FinishSandboxIfClaimed: ok=%v err=%v", ok, err)
	}

	after, err := st.Client().Get(ctx, sbKey)
	if err != nil || len(after.Kvs) != 1 {
		t.Fatal(err)
	}
	if after.Kvs[0].ModRevision != beforeModRev {
		t.Fatalf("/sandboxes/split ModRevision changed from %d to %d", beforeModRev, after.Kvs[0].ModRevision)
	}
	if !strings.Contains(string(after.Kvs[0].Value), `"future_field":"keep-me"`) {
		t.Fatalf("unknown spec field lost: %s", after.Kvs[0].Value)
	}
	got, err := st.GetSandbox(ctx, "split")
	if err != nil {
		t.Fatal(err)
	}
	if got.DesiredState != model.DesiredFinished || got.Status != model.StatusFinished || got.LatestStateKey != "state/cid/split/rev-1-1-aa.tar.gz" {
		t.Fatalf("merged sandbox unexpected: %+v", got)
	}

	// Legacy single-key record preserves LatestStateKey across ApplySandbox.
	legacyRaw := `{"name":"legacy","image":"alpine:3.21","cpu":1,"memory_mib":512,"desired_state":"running","status":"running","node":"old","box_id":"b0","latest_state_key":"state/legacy/s1.tar.gz","generation":1}`
	if _, err := st.Client().Put(ctx, prefixSandboxes+"legacy", legacyRaw); err != nil {
		t.Fatal(err)
	}
	legacyGot, err := st.GetSandbox(ctx, "legacy")
	if err != nil || legacyGot.LatestStateKey != "state/legacy/s1.tar.gz" || legacyGot.Node != "old" {
		t.Fatalf("legacy GetSandbox: %+v err=%v", legacyGot, err)
	}
	sbSpec, _, _ := model.ManifestToModel(model.SandboxManifest{Sandbox: "legacy", Image: "alpine:3.21", Memory: "512Mi"}, time.Now().UTC())
	applied, err := st.ApplySandbox(ctx, sbSpec, nil)
	if err != nil || applied.LatestStateKey != "state/legacy/s1.tar.gz" {
		t.Fatalf("legacy ApplySandbox lost state key: %+v err=%v", applied, err)
	}
}
