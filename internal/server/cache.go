package server

import (
	"encoding/json"
	"strings"
	"sync"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/store"
	clientv3 "go.etcd.io/etcd/client/v3"
)

// clusterCache holds the watch-backed local copy of cluster metadata so reconcileOnce
// and forwarded inbound HTTP requests avoid polling etcd.
type clusterCache struct {
	mu           sync.RWMutex
	ready        bool
	specs        map[string]model.Sandbox
	statuses     map[string]model.SandboxStatusRecord
	states       map[string]model.SandboxStateRecord
	claims       map[string]model.Claim
	nodes        map[string]model.NodeRecord
	draining     map[string]bool
	revoked      map[string]bool
	adminKeyHash string
}

func newClusterCache() *clusterCache {
	return &clusterCache{
		specs:    make(map[string]model.Sandbox),
		statuses: make(map[string]model.SandboxStatusRecord),
		states:   make(map[string]model.SandboxStateRecord),
		claims:   make(map[string]model.Claim),
		nodes:    make(map[string]model.NodeRecord),
		draining: make(map[string]bool),
		revoked:  make(map[string]bool),
	}
}

func (c *clusterCache) replace(snap store.ClusterSnapshot) {
	revoked := snap.RevokedNodes
	if revoked == nil {
		revoked = make(map[string]bool)
	}
	c.mu.Lock()
	c.specs = snap.Specs
	c.statuses = snap.Statuses
	c.states = snap.States
	c.claims = snap.Claims
	c.nodes = snap.Nodes
	c.draining = snap.Draining
	c.revoked = revoked
	c.adminKeyHash = snap.AdminKeyHash
	c.ready = true
	c.mu.Unlock()
}

func (c *clusterCache) markDisconnected() {
	c.mu.Lock()
	c.ready = false
	c.mu.Unlock()
}

func (c *clusterCache) isReady() bool {
	c.mu.RLock()
	ready := c.ready
	c.mu.RUnlock()
	return ready
}

func (c *clusterCache) isDraining(node string) (bool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.ready {
		return false, false
	}
	return c.draining[node], true
}

func (c *clusterCache) isRevoked(node string) (bool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.ready {
		return false, false
	}
	return c.revoked[node], true
}

func (c *clusterCache) markRevoked(node string) {
	c.mu.Lock()
	if c.revoked == nil {
		c.revoked = make(map[string]bool)
	}
	c.revoked[node] = true
	delete(c.nodes, node)
	c.mu.Unlock()
}

func (c *clusterCache) applyEvents(prefix string, events []*clientv3.Event) (wakeReconcile, drainingChanged bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ev := range events {
		name := strings.TrimPrefix(string(ev.Kv.Key), prefix)
		deleted := ev.Type == clientv3.EventTypeDelete
		switch prefix {
		case store.PrefixSandboxes:
			if deleted {
				delete(c.specs, name)
				wakeReconcile = true
			} else {
				var sb model.Sandbox
				if json.Unmarshal(ev.Kv.Value, &sb) == nil {
					c.specs[name] = sb
					wakeReconcile = true
				}
			}
		case store.PrefixSandboxStatus:
			if deleted {
				if _, existed := c.statuses[name]; existed {
					delete(c.statuses, name)
					wakeReconcile = true
				}
			} else {
				var rec model.SandboxStatusRecord
				if json.Unmarshal(ev.Kv.Value, &rec) == nil {
					prev, existed := c.statuses[name]
					if !existed || prev.Finished != rec.Finished || prev.FinishedGeneration != rec.FinishedGeneration {
						wakeReconcile = true
					}
					c.statuses[name] = rec
				}
			}
		case store.PrefixSandboxState:
			// State key updates never wake reconcile.
			if deleted {
				delete(c.states, name)
			} else {
				var rec model.SandboxStateRecord
				if json.Unmarshal(ev.Kv.Value, &rec) == nil {
					c.states[name] = rec
				}
			}
		case store.PrefixClaims:
			if deleted {
				delete(c.claims, name)
				wakeReconcile = true
			} else {
				var cl model.Claim
				if json.Unmarshal(ev.Kv.Value, &cl) == nil {
					cl.Revision = ev.Kv.CreateRevision
					c.claims[name] = cl
					wakeReconcile = true
				}
			}
		case store.PrefixNodes:
			// Node heartbeats never wake reconcile.
			if deleted {
				delete(c.nodes, name)
			} else {
				var rec model.NodeRecord
				if json.Unmarshal(ev.Kv.Value, &rec) == nil {
					c.nodes[name] = rec
				}
			}
		case store.PrefixDrain:
			if deleted {
				delete(c.draining, name)
			} else {
				c.draining[name] = true
			}
			wakeReconcile = true
			drainingChanged = true
		case store.PrefixRevokedNodes:
			if deleted {
				delete(c.revoked, name)
			} else {
				c.revoked[name] = true
				delete(c.nodes, name)
			}
		case store.KeyAdminKeyHash:
			if deleted {
				c.adminKeyHash = ""
			} else {
				c.adminKeyHash = strings.TrimSpace(string(ev.Kv.Value))
			}
		}
	}
	return wakeReconcile, drainingChanged
}

func (c *clusterCache) snapshotForReconcile() ([]model.Sandbox, []model.Claim, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.ready {
		return nil, nil, false
	}
	sandboxes := make([]model.Sandbox, 0, len(c.specs))
	for name, spec := range c.specs {
		sandboxes = append(sandboxes, c.mergeLocked(name, spec))
	}
	claims := make([]model.Claim, 0, len(c.claims))
	for _, cl := range c.claims {
		claims = append(claims, cl)
	}
	return sandboxes, claims, true
}

func (c *clusterCache) activeImages() (map[string]bool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.ready {
		return nil, false
	}
	active := make(map[string]bool, len(c.specs))
	for _, spec := range c.specs {
		active[spec.Image] = true
	}
	return active, true
}

func (c *clusterCache) lookupInboundRoute(name string) (sb model.Sandbox, sbOK bool, claim model.Claim, claimOK bool, node model.NodeRecord, nodeOK bool, ready bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.ready {
		return model.Sandbox{}, false, model.Claim{}, false, model.NodeRecord{}, false, false
	}
	spec, ok := c.specs[name]
	if !ok {
		return model.Sandbox{}, false, model.Claim{}, false, model.NodeRecord{}, false, true
	}
	sb = c.mergeLocked(name, spec)
	claim, claimOK = c.claims[name]
	if claimOK && claim.Node != "" {
		node, nodeOK = c.nodes[claim.Node]
	}
	return sb, true, claim, claimOK, node, nodeOK, true
}

func (c *clusterCache) mergeLocked(name string, spec model.Sandbox) model.Sandbox {
	var st *model.SandboxStatusRecord
	if rec, ok := c.statuses[name]; ok {
		cp := rec
		st = &cp
	}
	var sr *model.SandboxStateRecord
	if rec, ok := c.states[name]; ok {
		cp := rec
		sr = &cp
	}
	return model.MergeSandbox(spec, st, sr)
}
