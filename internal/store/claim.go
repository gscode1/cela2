package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
)

var (
	ErrClaimHeld     = errors.New("claim already held")
	ErrClaimLost     = errors.New("claim lost or revision mismatch")
	ErrLeaseNotFound = errors.New("lease not found")
)

const (
	renewAttempts       = 3
	renewAttemptTimeout = 650 * time.Millisecond
)

// AcquireClaim creates an etcd lease and atomically claims sandbox if unclaimed.
// Claim.Revision is set to the transaction header revision (matching CreateRevision).
func (s *Store) AcquireClaim(ctx context.Context, sandbox, node string, ttlSeconds int64) (model.Claim, error) {
	if ttlSeconds < 1 {
		ttlSeconds = 25
	}
	leaseResp, err := s.client.Grant(ctx, ttlSeconds)
	if err != nil {
		return model.Claim{}, err
	}
	claim := model.Claim{
		Sandbox:   sandbox,
		Node:      node,
		LeaseID:   int64(leaseResp.ID),
		UpdatedAt: time.Now().UTC(),
	}
	raw, err := json.Marshal(claim)
	if err != nil {
		s.revokeBestEffort(leaseResp.ID)
		return model.Claim{}, err
	}
	key := prefixClaims + sandbox
	txnResp, err := s.client.Txn(ctx).
		If(clientv3.Compare(clientv3.CreateRevision(key), "=", 0)).
		Then(clientv3.OpPut(key, string(raw), clientv3.WithLease(leaseResp.ID))).
		Commit()
	if err != nil {
		s.revokeBestEffort(leaseResp.ID)
		return model.Claim{}, err
	}
	if !txnResp.Succeeded {
		s.revokeBestEffort(leaseResp.ID)
		return model.Claim{}, ErrClaimHeld
	}
	claim.Revision = txnResp.Header.Revision
	return claim, nil
}

// RenewClaim refreshes the lease TTL and confirms the claim key still carries claim.Revision.
// Returning ErrClaimLost ensures a deleted/re-created sandbox can never keep renewing a stale lease.
//
// The client spreads calls over all control nodes, and one that lost its etcd peers accepts
// them without answering. Requiring a leader makes it refuse instead, and short attempts
// cover the time until it notices the loss: a retry goes to another node.
func (s *Store) RenewClaim(ctx context.Context, sandbox string, claim model.Claim) error {
	ctx = clientv3.WithRequireLeader(ctx)
	var err error
	for range renewAttempts {
		attemptCtx, cancel := context.WithTimeout(ctx, renewAttemptTimeout)
		err = s.renewClaimOnce(attemptCtx, sandbox, claim)
		cancel()
		if err == nil || errors.Is(err, ErrLeaseNotFound) || errors.Is(err, ErrClaimLost) || ctx.Err() != nil {
			return err
		}
	}
	return err
}

func (s *Store) renewClaimOnce(ctx context.Context, sandbox string, claim model.Claim) error {
	if _, err := s.client.KeepAliveOnce(ctx, clientv3.LeaseID(claim.LeaseID)); err != nil {
		if errors.Is(err, rpctypes.ErrLeaseNotFound) {
			return ErrLeaseNotFound
		}
		return err
	}
	ok, err := s.VerifyClaim(ctx, sandbox, claim.Revision)
	if err != nil {
		return err
	}
	if !ok {
		return ErrClaimLost
	}
	return nil
}

// RenewLease refreshes the TTL of an existing claim lease.
func (s *Store) RenewLease(ctx context.Context, leaseID int64) error {
	_, err := s.client.KeepAliveOnce(ctx, clientv3.LeaseID(leaseID))
	if err != nil {
		if errors.Is(err, rpctypes.ErrLeaseNotFound) {
			return ErrLeaseNotFound
		}
		return err
	}
	return nil
}

// ReleaseClaim deletes the claim only if its CreateRevision still matches and revokes its lease.
func (s *Store) ReleaseClaim(ctx context.Context, sandbox string, claim model.Claim) error {
	key := prefixClaims + sandbox
	_, err := s.client.Txn(ctx).
		If(clientv3.Compare(clientv3.CreateRevision(key), "=", claim.Revision)).
		Then(clientv3.OpDelete(key)).
		Commit()
	if claim.LeaseID != 0 {
		s.revokeBestEffort(clientv3.LeaseID(claim.LeaseID))
	}
	return err
}

func (s *Store) GetClaim(ctx context.Context, sandbox string) (model.Claim, error) {
	resp, err := s.client.Get(ctx, prefixClaims+sandbox)
	if err != nil {
		return model.Claim{}, err
	}
	if len(resp.Kvs) == 0 {
		return model.Claim{}, model.ErrNotFound
	}
	var c model.Claim
	if err := json.Unmarshal(resp.Kvs[0].Value, &c); err != nil {
		return model.Claim{}, err
	}
	c.Revision = resp.Kvs[0].CreateRevision
	return c, nil
}

func (s *Store) ListClaims(ctx context.Context) ([]model.Claim, error) {
	resp, err := s.client.Get(ctx, prefixClaims, clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	out := make([]model.Claim, 0, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		var c model.Claim
		if err := json.Unmarshal(kv.Value, &c); err != nil {
			return nil, err
		}
		c.Revision = kv.CreateRevision
		out = append(out, c)
	}
	return out, nil
}

func (s *Store) VerifyClaim(ctx context.Context, sandbox string, rev int64) (bool, error) {
	resp, err := s.client.Get(ctx, prefixClaims+sandbox)
	if err != nil {
		return false, err
	}
	return len(resp.Kvs) > 0 && resp.Kvs[0].CreateRevision == rev, nil
}

// UpdateSandboxStatusIfClaimed applies mutate to the current status record, never
// rewriting /sandboxes/<name>. Like the other *IfClaimed updates that take expectedGen,
// it returns false without writing if the claim was lost, the sandbox was deleted, or
// its Generation is no longer expectedGen (0 skips that check).
func (s *Store) UpdateSandboxStatusIfClaimed(ctx context.Context, name string, claimRev, expectedGen int64, mutate func(*model.Sandbox)) (bool, error) {
	return s.mutateSandboxStatusIfClaimed(ctx, name, claimRev, expectedGen, func(sb *model.Sandbox) {
		mutate(sb)
		sb.UpdatedAt = time.Now().UTC()
	})
}

// UpdateSandboxStateIfClaimed writes only /sandbox-state/<name>, never touching
// /sandboxes/<name>, so .commit saves never trigger /sandboxes/ watches.
func (s *Store) UpdateSandboxStateIfClaimed(ctx context.Context, name, stateKey string, claimRev int64) (bool, error) {
	sbKey := prefixSandboxes + name
	srKey := prefixSandboxState + name
	claimKey := prefixClaims + name
	raw, err := json.Marshal(model.SandboxStateRecord{
		Sandbox:        name,
		LatestStateKey: stateKey,
		UpdatedAt:      time.Now().UTC(),
	})
	if err != nil {
		return false, err
	}
	txnResp, err := s.client.Txn(ctx).
		If(
			clientv3.Compare(clientv3.CreateRevision(claimKey), "=", claimRev),
			clientv3.Compare(clientv3.CreateRevision(sbKey), ">", 0),
		).
		Then(clientv3.OpPut(srKey, string(raw))).
		Commit()
	if err != nil {
		return false, err
	}
	return txnResp.Succeeded, nil
}

// FinishSandboxIfClaimed marks a sandbox finished in /sandbox-status/<name>.
func (s *Store) FinishSandboxIfClaimed(ctx context.Context, name, node, boxID string, exitCode int, claimRev, expectedGen int64) (bool, error) {
	return s.mutateSandboxStatusIfClaimed(ctx, name, claimRev, expectedGen, func(sb *model.Sandbox) {
		code := exitCode
		sb.DesiredState = model.DesiredFinished
		sb.Status = model.StatusFinished
		sb.ExitCode = &code
		sb.Node = node
		sb.BoxID = boxID
		sb.Error = ""
		sb.UpdatedAt = time.Now().UTC()
	})
}

// RecordCrashIfClaimed increments CrashCount and sets a cluster-wide exponential backoff (max 60s),
// or marks the sandbox finished/error once MaxRestarts is reached. node records where the crash
// logs live; exitCode is nil if unknown.
func (s *Store) RecordCrashIfClaimed(ctx context.Context, name, node string, claimRev, expectedGen int64, exitCode *int, now time.Time) (bool, error) {
	return s.mutateSandboxStatusIfClaimed(ctx, name, claimRev, expectedGen, func(sb *model.Sandbox) {
		sb.CrashCount++
		sb.ExitCode = exitCode
		if node != "" {
			sb.Node = node
		}
		if sb.MaxRestarts > 0 && sb.CrashCount >= sb.MaxRestarts {
			sb.DesiredState = model.DesiredFinished
			sb.Status = model.StatusError
			sb.Error = fmt.Sprintf("exceeded max_restarts (%d)", sb.MaxRestarts)
			sb.RestartAfter = time.Time{}
		} else {
			shift := min(sb.CrashCount-1, 5)
			backoff := min(2*time.Second<<shift, 60*time.Second)
			sb.RestartAfter = now.UTC().Add(backoff)
		}
		sb.UpdatedAt = now.UTC()
	})
}

// ResetCrashCountIfClaimed clears crash backoff after sustained healthy uptime.
func (s *Store) ResetCrashCountIfClaimed(ctx context.Context, name string, claimRev, expectedGen int64) (bool, error) {
	return s.mutateSandboxStatusIfClaimed(ctx, name, claimRev, expectedGen, func(sb *model.Sandbox) {
		sb.CrashCount = 0
		sb.RestartAfter = time.Time{}
		sb.UpdatedAt = time.Now().UTC()
	})
}

func (s *Store) mutateSandboxStatusIfClaimed(ctx context.Context, name string, claimRev, expectedGen int64, mutate func(*model.Sandbox)) (bool, error) {
	sbKey := prefixSandboxes + name
	stKey := prefixSandboxStatus + name
	claimKey := prefixClaims + name
	for range 3 {
		getResp, err := s.client.Txn(ctx).Then(
			clientv3.OpGet(sbKey),
			clientv3.OpGet(stKey),
		).Commit()
		if err != nil {
			return false, err
		}
		sbKvs := getResp.Responses[0].GetResponseRange().Kvs
		if len(sbKvs) == 0 {
			return false, nil
		}
		stKvs := getResp.Responses[1].GetResponseRange().Kvs
		var spec model.Sandbox
		if err := json.Unmarshal(sbKvs[0].Value, &spec); err != nil {
			return false, err
		}
		if expectedGen > 0 && spec.Generation != expectedGen {
			return false, nil
		}
		var stModRev int64
		var curSt *model.SandboxStatusRecord
		if len(stKvs) > 0 {
			stModRev = stKvs[0].ModRevision
			var rec model.SandboxStatusRecord
			if err := json.Unmarshal(stKvs[0].Value, &rec); err != nil {
				return false, err
			}
			curSt = &rec
		}
		merged := model.MergeSandbox(spec, curSt, nil)
		mutate(&merged)
		nextSt := statusRecordFromSandbox(merged)
		nextSt.Sandbox = name
		if nextSt.Finished {
			nextSt.FinishedGeneration = spec.Generation
		} else {
			nextSt.FinishedGeneration = 0
		}
		raw, err := json.Marshal(nextSt)
		if err != nil {
			return false, err
		}
		txnResp, err := s.client.Txn(ctx).
			If(
				clientv3.Compare(clientv3.CreateRevision(claimKey), "=", claimRev),
				clientv3.Compare(clientv3.ModRevision(sbKey), "=", sbKvs[0].ModRevision),
				clientv3.Compare(clientv3.ModRevision(stKey), "=", stModRev),
			).
			Then(clientv3.OpPut(stKey, string(raw))).
			Commit()
		if err != nil {
			return false, err
		}
		if txnResp.Succeeded {
			return true, nil
		}
		stillOwned, err := s.VerifyClaim(ctx, name, claimRev)
		if err != nil {
			return false, err
		}
		if !stillOwned {
			return false, nil
		}
	}
	return false, errors.New("concurrent sandbox update conflict")
}

func (s *Store) revokeBestEffort(id clientv3.LeaseID) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = s.client.Revoke(ctx, id)
}
