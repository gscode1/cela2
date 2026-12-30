package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	"go.etcd.io/etcd/client/pkg/v3/types"
	clientv3 "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/server/v3/embed"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
)

const (
	prefixSandboxes       = "/sandboxes/"
	prefixGrants          = "/grants/"
	prefixSecrets         = "/secrets/"
	prefixClaims          = "/claims/"
	prefixNodes           = "/nodes/"
	prefixEvents          = "/events/"
	prefixEventsEgress    = prefixEvents + "egress/"
	prefixEventsState     = prefixEvents + "state/"
	prefixEventsLifecycle = prefixEvents + "lifecycle/"
	prefixInboundTokens   = "/inbound-tokens/"
	prefixDrain           = "/drain/"
	keyS3Config           = "/config/s3"
	keyClusterID          = "/config/cluster_id"
	keyRevOffset          = "/config/rev_offset"

	// Sandboxes can trigger egress and state events at will, so those must not push out
	// lifecycle events.
	maxEgressEvents    = 500
	maxStateEvents     = 500
	maxLifecycleEvents = 1000
	maxEventJSONBytes  = 1024

	defaultNodeLeaseTTLSeconds = 60
	defaultQuotaBackendBytes   = 256 * 1024 * 1024

	// etcd requires advertised URLs to be TCP host:port. Nothing listens on this one.
	unroutableURL = "http://127.0.0.1:1"
)

// Config selects one of two modes: control nodes run embedded etcd, while workers set
// Endpoints and only connect to it.
type Config struct {
	Name             string
	DataDir          string
	ClientSocketPath string
	PeerURLs         []string // defaults to a Unix socket, peer.sock next to ClientSocketPath
	InitialCluster   string   // defaults to this node only
	ClusterState     string   // "new" (default) or "existing"
	PeerCAFile       string
	PeerCertFile     string
	PeerKeyFile      string
	SecretsKeyFile   string
	StartupTimeout   time.Duration

	QuotaBackendBytes int64 // control only: etcd database size limit; defaults to 256 MiB

	ClientURL      string   // control only: also serve clients over mTLS, e.g. https://192.168.7.69:2379
	Endpoints      []string // worker only: https client URLs of the control nodes
	ClientCAFile   string   // the Client*File fields are required with ClientURL or Endpoints
	ClientCertFile string
	ClientKeyFile  string

	RequireSecretsKey   bool  // fail instead of creating a missing SecretsKeyFile; always on for workers
	NodeLeaseTTLSeconds int64 // defaults to 60
}

type Store struct {
	etcd     *embed.Etcd // nil on workers
	client   *clientv3.Client
	sealer   *Sealer
	eventSeq atomic.Uint64

	nodeLeaseMu  sync.Mutex
	nodeLeaseID  clientv3.LeaseID
	nodeLeaseTTL int64
}

func Open(cfg Config) (*Store, error) {
	if cfg.NodeLeaseTTLSeconds <= 0 {
		cfg.NodeLeaseTTLSeconds = defaultNodeLeaseTTLSeconds
	}
	if len(cfg.Endpoints) > 0 {
		return openWorker(cfg)
	}
	return openControl(cfg)
}

// openWorker connects to the etcd of the control nodes without running a local one.
func openWorker(cfg Config) (*Store, error) {
	if len(cfg.PeerURLs) > 0 || cfg.InitialCluster != "" || cfg.ClientURL != "" {
		return nil, errors.New("store: Endpoints cannot be combined with PeerURLs, InitialCluster, or ClientURL")
	}
	for _, ep := range cfg.Endpoints {
		// clientv3 silently ignores the TLS config for http:// endpoints.
		if _, err := parseClientURL(ep); err != nil {
			return nil, fmt.Errorf("etcd endpoint: %w", err)
		}
	}
	tlsCfg, err := loadClientTLS(cfg)
	if err != nil {
		return nil, err
	}
	cfg.RequireSecretsKey = true
	sealer, err := openSealer(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.StartupTimeout == 0 {
		cfg.StartupTimeout = 15 * time.Second
	}

	// AutoSync stays off: it would replace Endpoints with the advertised URLs, which
	// may not be reachable from this node.
	cli, err := clientv3.New(clientv3.Config{
		Endpoints:            cfg.Endpoints,
		DialTimeout:          5 * time.Second,
		DialKeepAliveTime:    10 * time.Second,
		DialKeepAliveTimeout: 3 * time.Second,
		TLS:                  tlsCfg,
		// The default backoff grows to 2 minutes, far longer than a claim lease lasts.
		DialOptions: []grpc.DialOption{grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  250 * time.Millisecond,
				Multiplier: 1.6,
				Jitter:     0.2,
				MaxDelay:   2 * time.Second,
			},
			MinConnectTimeout: 3 * time.Second,
		})},
	})
	if err != nil {
		return nil, fmt.Errorf("connect etcd at %s: %w", strings.Join(cfg.Endpoints, ", "), err)
	}
	// clientv3.New does not wait for a connection, so bad certs would only surface later.
	probeCtx, cancel := context.WithTimeout(context.Background(), cfg.StartupTimeout)
	defer cancel()
	if _, err := cli.Get(probeCtx, prefixNodes, clientv3.WithPrefix(), clientv3.WithKeysOnly(), clientv3.WithLimit(1)); err != nil {
		_ = cli.Close()
		return nil, fmt.Errorf("connect etcd at %s (check the TLS certs and CA, and that port :2379 is reachable): %w",
			strings.Join(cfg.Endpoints, ", "), err)
	}
	return &Store{client: cli, sealer: sealer, nodeLeaseTTL: cfg.NodeLeaseTTLSeconds}, nil
}

// openControl starts embedded etcd and connects to it over its Unix socket.
func openControl(cfg Config) (*Store, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("store: DataDir is required")
	}
	if cfg.ClientSocketPath == "" {
		return nil, errors.New("store: ClientSocketPath is required")
	}
	if cfg.Name == "" {
		cfg.Name = "cela-1"
	}
	if cfg.QuotaBackendBytes == 0 {
		cfg.QuotaBackendBytes = defaultQuotaBackendBytes
	}
	if cfg.StartupTimeout == 0 {
		if cfg.InitialCluster != "" {
			cfg.StartupTimeout = 60 * time.Second
		} else {
			cfg.StartupTimeout = 30 * time.Second
		}
	}
	var advertisedClient []url.URL
	if cfg.ClientURL != "" {
		var err error
		if advertisedClient, err = parseClientURL(cfg.ClientURL); err != nil {
			return nil, fmt.Errorf("etcd client URL: %w", err)
		}
		// Embedded etcd loads these files only after startup and does not report a failure.
		if _, err := loadClientTLS(cfg); err != nil {
			return nil, err
		}
	}
	sealer, err := openSealer(cfg)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	sockDir := filepath.Dir(cfg.ClientSocketPath)
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return nil, err
	}
	if filepath.Base(sockDir) == "etcd" {
		if err := os.Chmod(sockDir, 0o700); err != nil {
			return nil, err
		}
	}
	_ = os.Remove(cfg.ClientSocketPath)

	peerURLs := cfg.PeerURLs
	var peerSock string
	if len(peerURLs) == 0 {
		peerURLs = []string{unroutableURL}
		peerSock = filepath.Join(filepath.Dir(cfg.ClientSocketPath), "peer.sock")
		_ = os.Remove(peerSock)
	}

	ec := embed.NewConfig()
	ec.Name = cfg.Name
	ec.Dir = filepath.Join(cfg.DataDir, "etcd")
	ec.LogLevel = "warn"
	ec.Logger = "zap"
	ec.QuotaBackendBytes = cfg.QuotaBackendBytes
	ec.MaxTxnOps = 1024 // ApplySandbox writes all grants in one transaction; the default is 128
	ec.AutoCompactionMode = "periodic"
	ec.AutoCompactionRetention = "5m"
	// Nothing uses the REST gateway, so do not expose it on the client listeners.
	ec.EnableGRPCGateway = false

	clientURL, err := url.Parse("unix://" + cfg.ClientSocketPath)
	if err != nil {
		return nil, err
	}
	// etcd v3.6 listens on unix:// (0600) and never binds AdvertiseClientUrls;
	// setting an unroutable placeholder satisfies checkHostURLs without opening TCP.
	advClientURL, _ := url.Parse(unroutableURL)
	ec.ListenClientUrls = []url.URL{*clientURL}
	ec.AdvertiseClientUrls = []url.URL{*advClientURL}
	if cfg.ClientURL != "" {
		ec.ListenClientUrls = append(ec.ListenClientUrls, peerListenURLs(advertisedClient)...)
		ec.AdvertiseClientUrls = advertisedClient
		// etcd applies these only to the https listener; the Unix socket stays plaintext.
		ec.ClientTLSInfo.CertFile = cfg.ClientCertFile
		ec.ClientTLSInfo.KeyFile = cfg.ClientKeyFile
		ec.ClientTLSInfo.TrustedCAFile = cfg.ClientCAFile
		ec.ClientTLSInfo.ClientCertAuth = true
	}

	parsedPeers, err := types.NewURLs(peerURLs)
	if err != nil {
		return nil, fmt.Errorf("parse peer URLs: %w", err)
	}
	ec.ListenPeerUrls = peerListenURLs(parsedPeers)
	if peerSock != "" {
		// etcd v3.6 rejects unix:///path peer URLs: configurePeerListeners listens on u.Host and
		// ignores the path, so Host carries it, and checkHostURLs requires host:port for
		// advertised URLs, so those use the placeholder. A single node has no peers to dial it.
		ec.ListenPeerUrls = []url.URL{{Scheme: "unix", Host: peerSock}}
	}
	ec.AdvertisePeerUrls = parsedPeers
	if cfg.InitialCluster != "" {
		ec.InitialCluster = cfg.InitialCluster
	} else {
		ec.InitialCluster = fmt.Sprintf("%s=%s", cfg.Name, peerURLs[0])
	}
	clusterState := embed.ClusterStateFlagNew
	switch cfg.ClusterState {
	case "", embed.ClusterStateFlagNew:
	case embed.ClusterStateFlagExisting:
		clusterState = embed.ClusterStateFlagExisting
	default:
		return nil, fmt.Errorf("store: invalid ClusterState %q (want new or existing)", cfg.ClusterState)
	}
	ec.ClusterState = clusterState
	if cfg.PeerCertFile != "" && cfg.PeerKeyFile != "" {
		ec.PeerTLSInfo.CertFile = cfg.PeerCertFile
		ec.PeerTLSInfo.KeyFile = cfg.PeerKeyFile
		ec.PeerTLSInfo.TrustedCAFile = cfg.PeerCAFile
		ec.PeerTLSInfo.ClientCertAuth = cfg.PeerCAFile != ""
	}

	e, err := embed.StartEtcd(ec)
	if err != nil {
		return nil, fmt.Errorf("start embedded etcd: %w", err)
	}

	select {
	case <-e.Server.ReadyNotify():
	case <-time.After(cfg.StartupTimeout):
		// Close first waits for the client listeners, which wait for the server to be ready or stopped.
		e.Server.Stop()
		e.Close()
		return nil, errors.New("embedded etcd startup timed out")
	}

	if err := os.Chmod(cfg.ClientSocketPath, 0o600); err != nil {
		e.Close()
		return nil, err
	}
	if peerSock != "" {
		if err := os.Chmod(peerSock, 0o600); err != nil {
			e.Close()
			return nil, err
		}
	}

	cli, err := clientv3.New(clientv3.Config{
		Endpoints:   []string{"unix://" + cfg.ClientSocketPath},
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		e.Close()
		return nil, fmt.Errorf("connect embedded etcd: %w", err)
	}

	st := &Store{etcd: e, client: cli, sealer: sealer, nodeLeaseTTL: cfg.NodeLeaseTTLSeconds}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.StartupTimeout)
	defer cancel()
	// Reads and deletes still work without free space, so a failure must not keep the node down.
	if err := st.RecoverSpace(ctx); err != nil {
		e.GetLogger().Sugar().Warnf("recover etcd space: %v", err)
	}
	return st, nil
}

// openSealer returns nil if no key file is configured and none is required.
func openSealer(cfg Config) (*Sealer, error) {
	load := LoadOrCreateSecretsKey
	if cfg.RequireSecretsKey {
		load = LoadSecretsKey
	}
	if cfg.SecretsKeyFile == "" {
		if cfg.RequireSecretsKey {
			return nil, errors.New("store: SecretsKeyFile is required")
		}
		return nil, nil
	}
	key, err := load(cfg.SecretsKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load secrets key: %w", err)
	}
	sealer, err := NewSealer(key)
	if err != nil {
		return nil, fmt.Errorf("init secrets sealer: %w", err)
	}
	return sealer, nil
}

func parseClientURL(raw string) ([]url.URL, error) {
	urls, err := types.NewURLs([]string{raw})
	if err != nil {
		return nil, err
	}
	if u := urls[0]; u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("%q must have the form https://host:port", raw)
	}
	return urls, nil
}

func loadClientTLS(cfg Config) (*tls.Config, error) {
	if cfg.ClientCAFile == "" || cfg.ClientCertFile == "" || cfg.ClientKeyFile == "" {
		return nil, errors.New("store: ClientCAFile, ClientCertFile, and ClientKeyFile are required")
	}
	caPEM, err := os.ReadFile(cfg.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("load etcd client CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("load etcd client CA: no certificate in %s", cfg.ClientCAFile)
	}
	cert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load etcd client cert: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      roots,
		Certificates: []tls.Certificate{cert},
	}, nil
}

// peerListenURLs derives bind addresses from advertised peer or client URLs. etcd only binds
// IP addresses, and behind NAT the advertised one is not on any local interface.
func peerListenURLs(advertised []url.URL) []url.URL {
	listen := slices.Clone(advertised)
	for i := range listen {
		u := &listen[i]
		host := u.Hostname()
		switch {
		case net.ParseIP(host).IsLoopback() || strings.HasPrefix(u.Scheme, "unix"):
		case strings.EqualFold(host, "localhost"):
			u.Host = net.JoinHostPort("127.0.0.1", u.Port())
		case strings.Contains(host, ":"):
			u.Host = net.JoinHostPort("::", u.Port())
		default:
			u.Host = net.JoinHostPort("0.0.0.0", u.Port())
		}
	}
	return listen
}

func (s *Store) Close() error {
	// If a PutNode is still in flight, let its lease expire rather than block shutdown on it.
	if s.nodeLeaseMu.TryLock() {
		defer s.nodeLeaseMu.Unlock()
		if s.nodeLeaseID != 0 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, _ = s.client.Revoke(ctx, s.nodeLeaseID)
			cancel()
			s.nodeLeaseID = 0
		}
	}
	var err error
	if s.client != nil {
		err = s.client.Close()
	}
	if s.etcd != nil {
		s.etcd.Close()
	}
	return err
}

func (s *Store) Client() *clientv3.Client { return s.client }

// Err returns the embedded etcd fatal error channel on control nodes, or nil on workers.
func (s *Store) Err() <-chan error {
	if s.etcd == nil {
		return nil
	}
	return s.etcd.Err()
}

// SealBytes encrypts plaintext with the store's sealer bound to aad when configured.
func (s *Store) SealBytes(aad string, plaintext []byte) ([]byte, error) {
	if s.sealer == nil {
		return plaintext, nil
	}
	return s.sealer.SealRaw(aad, plaintext)
}

// OpenBytes decrypts stored data produced by SealBytes. It refuses sealed data if no
// sealer is configured rather than returning ciphertext verbatim.
func (s *Store) OpenBytes(aad string, stored []byte) ([]byte, error) {
	if s.sealer == nil {
		if IsRawSealed(stored) {
			return nil, errors.New("stored blob is encrypted but no secrets key is configured")
		}
		return stored, nil
	}
	return s.sealer.OpenRaw(aad, stored)
}

// HealthCheck does a linearizable read, which fails unless etcd has a quorum.
func (s *Store) HealthCheck(ctx context.Context) error {
	_, err := s.client.Get(clientv3.WithRequireLeader(ctx), "/healthz", clientv3.WithKeysOnly())
	return err
}

// RecoverSpace makes etcd writable again after its database hit the size quota, and does
// nothing otherwise. Defragmenting shrinks only the local database, so every control node
// must call it. On workers it is a no-op.
func (s *Store) RecoverSpace(ctx context.Context) error {
	if s.etcd == nil {
		return nil
	}
	resp, err := s.client.AlarmList(ctx)
	if err != nil {
		return fmt.Errorf("list etcd alarms: %w", err)
	}
	var full []*clientv3.AlarmMember
	for _, a := range resp.Alarms {
		if a.Alarm == etcdserverpb.AlarmType_NOSPACE {
			full = append(full, (*clientv3.AlarmMember)(a))
		}
	}
	if len(full) == 0 {
		return nil
	}

	if err := s.pruneEvents(ctx); err != nil {
		return fmt.Errorf("prune events: %w", err)
	}
	cur, err := s.client.Get(ctx, prefixEvents, clientv3.WithKeysOnly())
	if err != nil {
		return fmt.Errorf("read etcd revision: %w", err)
	}
	// Defragment can only reclaim what the compaction has already removed from disk. Another
	// control node may have compacted this revision first.
	_, err = s.client.Compact(ctx, cur.Header.Revision, clientv3.WithCompactPhysical())
	if err != nil && !errors.Is(err, rpctypes.ErrCompacted) {
		return fmt.Errorf("compact etcd: %w", err)
	}
	if _, err := s.client.Defragment(ctx, s.client.Endpoints()[0]); err != nil {
		return fmt.Errorf("defragment etcd: %w", err)
	}
	for _, a := range full {
		if _, err := s.client.AlarmDisarm(ctx, a); err != nil {
			return fmt.Errorf("disarm etcd NOSPACE alarm: %w", err)
		}
	}
	return nil
}

func (s *Store) PutSandbox(ctx context.Context, sb model.Sandbox) error {
	raw, err := json.Marshal(sb)
	if err != nil {
		return err
	}
	_, err = s.client.Put(ctx, prefixSandboxes+sb.Name, string(raw))
	return err
}

func (s *Store) GetSandbox(ctx context.Context, name string) (model.Sandbox, error) {
	resp, err := s.client.Get(ctx, prefixSandboxes+name)
	if err != nil {
		return model.Sandbox{}, err
	}
	if len(resp.Kvs) == 0 {
		return model.Sandbox{}, model.ErrNotFound
	}
	var sb model.Sandbox
	if err := json.Unmarshal(resp.Kvs[0].Value, &sb); err != nil {
		return model.Sandbox{}, err
	}
	return sb, nil
}

func (s *Store) ListSandboxes(ctx context.Context) ([]model.Sandbox, error) {
	resp, err := s.client.Get(ctx, prefixSandboxes, clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	out := make([]model.Sandbox, 0, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		var sb model.Sandbox
		if err := json.Unmarshal(kv.Value, &sb); err != nil {
			return nil, err
		}
		out = append(out, sb)
	}
	return out, nil
}

// ApplySandbox saves the sandbox using ModRevision CAS so concurrent LatestStateKey
// saves are never rolled back. It replaces only YAML-managed grants, validates every
// secret binding, and bumps Generation only when execution spec fields change or a
// finished sandbox is applied again, which re-runs it.
func (s *Store) ApplySandbox(ctx context.Context, sb model.Sandbox, yamlGrants []model.Grant) (model.Sandbox, error) {
	sbKey := prefixSandboxes + sb.Name
	base := sb
	for range 3 {
		// Validate on every attempt: a secret deleted meanwhile also fails the transaction.
		for _, g := range yamlGrants {
			if err := s.validateGrantSecret(ctx, g); err != nil {
				return model.Sandbox{}, err
			}
		}
		sb = base
		var expectedModRev int64
		getResp, err := s.client.Get(ctx, sbKey)
		if err != nil {
			return model.Sandbox{}, err
		}
		if len(getResp.Kvs) > 0 {
			kv := getResp.Kvs[0]
			expectedModRev = kv.ModRevision
			var existing model.Sandbox
			if err := json.Unmarshal(kv.Value, &existing); err != nil {
				return model.Sandbox{}, err
			}
			sb.CreatedAt = existing.CreatedAt
			sb.Node = existing.Node
			sb.BoxID = existing.BoxID
			sb.Status = existing.Status
			sb.ExitCode = existing.ExitCode
			sb.LatestStateKey = existing.LatestStateKey
			sb.Generation = existing.Generation
			sb.CrashCount = existing.CrashCount
			sb.RestartAfter = existing.RestartAfter
			finished := existing.DesiredState == model.DesiredFinished
			if finished || sandboxSpecChanged(existing, sb) {
				sb.Generation++
				sb.CrashCount = 0
				sb.RestartAfter = time.Time{}
				sb.ExitCode = nil
			}
			if finished {
				sb.Status = model.StatusPending
				sb.Error = ""
			}
		} else if sb.Generation == 0 {
			sb.Generation = 1
		}
		sb.UpdatedAt = time.Now().UTC()

		existingGrants, err := s.ListGrantsForSandbox(ctx, sb.Name)
		if err != nil {
			return model.Sandbox{}, err
		}

		sbRaw, err := json.Marshal(sb)
		if err != nil {
			return model.Sandbox{}, err
		}
		conds := []clientv3.Cmp{clientv3.Compare(clientv3.ModRevision(sbKey), "=", expectedModRev)}
		ops := []clientv3.Op{clientv3.OpPut(sbKey, string(sbRaw))}

		desiredIDs := make(map[string]struct{}, len(yamlGrants))
		for _, g := range yamlGrants {
			desiredIDs[g.ID] = struct{}{}
			raw, err := json.Marshal(g)
			if err != nil {
				return model.Sandbox{}, err
			}
			ops = append(ops, clientv3.OpPut(grantKey(sb.Name, g.ID), string(raw)))
			if g.Secret != "" {
				conds = append(conds, clientv3.Compare(clientv3.CreateRevision(prefixSecrets+g.Secret), ">", 0))
			}
		}
		for _, eg := range existingGrants {
			if eg.ManagedByYAML {
				if _, keep := desiredIDs[eg.ID]; !keep {
					ops = append(ops, clientv3.OpDelete(grantKey(sb.Name, eg.ID)))
				}
			}
		}
		txnResp, err := s.client.Txn(ctx).
			If(conds...).
			Then(ops...).
			Commit()
		if err != nil {
			return model.Sandbox{}, err
		}
		if txnResp.Succeeded {
			return sb, nil
		}
	}
	return model.Sandbox{}, errors.New("concurrent sandbox apply conflict")
}

func sandboxSpecChanged(prev, next model.Sandbox) bool {
	return prev.Image != next.Image ||
		prev.CPU != next.CPU ||
		prev.MemoryMiB != next.MemoryMiB ||
		prev.StateLimitBytes != next.StateLimitBytes ||
		prev.Port != next.Port ||
		prev.DiskGB != next.DiskGB ||
		prev.MaxRestarts != next.MaxRestarts ||
		!slices.Equal(prev.Cmd, next.Cmd) ||
		!maps.Equal(prev.Env, next.Env)
}

// StopSandbox marks a sandbox desired_state=finished without deleting its record or
// saved state snapshots.
func (s *Store) StopSandbox(ctx context.Context, name string) (model.Sandbox, error) {
	sbKey := prefixSandboxes + name
	for range 3 {
		getResp, err := s.client.Get(ctx, sbKey)
		if err != nil {
			return model.Sandbox{}, err
		}
		if len(getResp.Kvs) == 0 {
			return model.Sandbox{}, model.ErrNotFound
		}
		kv := getResp.Kvs[0]
		var sb model.Sandbox
		if err := json.Unmarshal(kv.Value, &sb); err != nil {
			return model.Sandbox{}, err
		}
		// Keep StatusError intact when a sandbox already ended with an error.
		if sb.DesiredState != model.DesiredFinished || sb.Status != model.StatusError {
			sb.DesiredState = model.DesiredFinished
			sb.Status = model.StatusFinished
		}
		sb.RestartAfter = time.Time{}
		sb.UpdatedAt = time.Now().UTC()
		raw, err := json.Marshal(sb)
		if err != nil {
			return model.Sandbox{}, err
		}
		txnResp, err := s.client.Txn(ctx).
			If(clientv3.Compare(clientv3.ModRevision(sbKey), "=", kv.ModRevision)).
			Then(clientv3.OpPut(sbKey, string(raw))).
			Commit()
		if err != nil {
			return model.Sandbox{}, err
		}
		if txnResp.Succeeded {
			return sb, nil
		}
	}
	return model.Sandbox{}, errors.New("concurrent sandbox stop conflict")
}

// DeleteSandbox transactionally removes the sandbox, its grants, its claim, and its
// inbound token, then revokes the claim's lease so the old owner stops renewing immediately.
// It returns the store revision of the delete and whether the sandbox existed.
func (s *Store) DeleteSandbox(ctx context.Context, name string) (rev int64, deleted bool, err error) {
	var leaseID int64
	if claim, err := s.GetClaim(ctx, name); err == nil {
		leaseID = claim.LeaseID
	}
	resp, err := s.client.Txn(ctx).Then(
		clientv3.OpDelete(prefixSandboxes+name),
		clientv3.OpDelete(prefixGrants+name+"/", clientv3.WithPrefix()),
		clientv3.OpDelete(prefixClaims+name),
		clientv3.OpDelete(prefixInboundTokens+name),
	).Commit()
	if leaseID != 0 {
		s.revokeBestEffort(clientv3.LeaseID(leaseID))
	}
	if err != nil {
		return 0, false, err
	}
	return resp.Header.Revision, resp.Responses[0].GetResponseDeleteRange().Deleted > 0, nil
}

func (s *Store) validateGrantSecret(ctx context.Context, g model.Grant) error {
	if g.Secret == "" {
		return nil
	}
	sec, err := s.GetSecret(ctx, g.Secret)
	if err != nil {
		if errors.Is(err, model.ErrNotFound) {
			return fmt.Errorf("%w: %s", model.ErrSecretNotFound, g.Secret)
		}
		return err
	}
	if !strings.EqualFold(model.NormalizeHost(sec.Host), model.NormalizeHost(g.Host)) {
		return fmt.Errorf("%w: secret %q is bound to %q, not %q", model.ErrSecretHostMismatch, sec.Name, sec.Host, g.Host)
	}
	return nil
}

func (s *Store) PutGrant(ctx context.Context, g model.Grant) error {
	g.Host = model.NormalizeHost(g.Host)
	if err := model.ValidateHostForGrant(g.Host, g.AllowPrivate); err != nil {
		return err
	}
	if g.Port == 0 {
		g.Port = 443
	}
	if g.Port < 1 || g.Port > 65535 {
		return fmt.Errorf("invalid port %d", g.Port)
	}
	if g.ID == "" {
		g.ID = model.GrantID(g.Host, g.Port)
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	if err := s.validateGrantSecret(ctx, g); err != nil {
		return err
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	// Guard against concurrent deletion of the sandbox or the secret.
	sbKey := prefixSandboxes + g.Sandbox
	conds := []clientv3.Cmp{clientv3.Compare(clientv3.CreateRevision(sbKey), ">", 0)}
	if g.Secret != "" {
		conds = append(conds, clientv3.Compare(clientv3.CreateRevision(prefixSecrets+g.Secret), ">", 0))
	}
	resp, err := s.client.Txn(ctx).
		If(conds...).
		Then(clientv3.OpPut(grantKey(g.Sandbox, g.ID), string(raw))).
		Else(clientv3.OpGet(sbKey, clientv3.WithCountOnly())).
		Commit()
	if err != nil {
		return err
	}
	if resp.Succeeded {
		return nil
	}
	if resp.Responses[0].GetResponseRange().Count == 0 {
		return model.ErrNotFound
	}
	return fmt.Errorf("%w: %s", model.ErrSecretNotFound, g.Secret)
}

func (s *Store) DeleteGrant(ctx context.Context, sandbox, host string, port int) (bool, error) {
	if port == 0 {
		port = 443
	}
	id := model.GrantID(host, port)
	resp, err := s.client.Delete(ctx, grantKey(sandbox, id))
	if err != nil {
		return false, err
	}
	return resp.Deleted > 0, nil
}

func (s *Store) ListGrantsForSandbox(ctx context.Context, sandbox string) ([]model.Grant, error) {
	return s.listGrantsPrefix(ctx, prefixGrants+sandbox+"/")
}

func (s *Store) ListGrants(ctx context.Context) ([]model.Grant, error) {
	return s.listGrantsPrefix(ctx, prefixGrants)
}

func (s *Store) listGrantsPrefix(ctx context.Context, prefix string) ([]model.Grant, error) {
	grants, _, err := s.listGrantsRev(ctx, prefix)
	return grants, err
}

// listGrantsRev also returns the store revision the list was read at.
func (s *Store) listGrantsRev(ctx context.Context, prefix string) ([]model.Grant, int64, error) {
	resp, err := s.client.Get(ctx, prefix, clientv3.WithPrefix())
	if err != nil {
		return nil, 0, err
	}
	out := make([]model.Grant, 0, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		var g model.Grant
		if err := json.Unmarshal(kv.Value, &g); err != nil {
			return nil, 0, err
		}
		out = append(out, g)
	}
	return out, resp.Header.Revision, nil
}

func (s *Store) PutSecret(ctx context.Context, sec model.Secret) error {
	if err := model.ValidateName(sec.Name); err != nil {
		return fmt.Errorf("secret name: %w", err)
	}
	sec.Host = model.NormalizeHost(sec.Host)
	if err := model.ValidateHost(sec.Host); err != nil {
		return fmt.Errorf("secret host: %w", err)
	}
	sec.Header = strings.TrimSpace(sec.Header)
	if sec.Header == "" || strings.ContainsAny(sec.Header, "\r\n:") {
		return fmt.Errorf("invalid header name %q", sec.Header)
	}
	if sec.Value == "" || strings.ContainsAny(sec.Value, "\r\n") {
		return errors.New("secret value must be non-empty and single-line")
	}
	sec.UpdatedAt = time.Now().UTC()
	raw, err := json.Marshal(sec)
	if err != nil {
		return err
	}
	key := prefixSecrets + sec.Name
	if s.sealer != nil {
		raw, err = s.sealer.Seal(key, raw)
		if err != nil {
			return err
		}
	}
	_, err = s.client.Put(ctx, key, string(raw))
	return err
}

func (s *Store) GetSecret(ctx context.Context, name string) (model.Secret, error) {
	key := prefixSecrets + name
	resp, err := s.client.Get(ctx, key)
	if err != nil {
		return model.Secret{}, err
	}
	if len(resp.Kvs) == 0 {
		return model.Secret{}, model.ErrNotFound
	}
	return s.openSecret(key, resp.Kvs[0].Value)
}

func (s *Store) openSecret(key string, raw []byte) (model.Secret, error) {
	if s.sealer != nil {
		var err error
		if raw, err = s.sealer.Open(key, raw); err != nil {
			return model.Secret{}, err
		}
	}
	var sec model.Secret
	if err := json.Unmarshal(raw, &sec); err != nil {
		return model.Secret{}, err
	}
	return sec, nil
}

func (s *Store) ListSecrets(ctx context.Context) ([]model.Secret, error) {
	secrets, badKeys, err := s.ListSecretsBestEffort(ctx)
	if err != nil {
		return nil, err
	}
	if len(badKeys) > 0 {
		return nil, fmt.Errorf("unreadable secret records: %s", strings.Join(badKeys, ", "))
	}
	return secrets, nil
}

// ListSecretsBestEffort skips records that cannot be decrypted or decoded and returns
// their etcd keys, so one bad secret does not hide the others.
func (s *Store) ListSecretsBestEffort(ctx context.Context) (secrets []model.Secret, badKeys []string, err error) {
	resp, err := s.client.Get(ctx, prefixSecrets, clientv3.WithPrefix())
	if err != nil {
		return nil, nil, err
	}
	secrets = make([]model.Secret, 0, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		sec, err := s.openSecret(string(kv.Key), kv.Value)
		if err != nil {
			badKeys = append(badKeys, string(kv.Key))
			continue
		}
		secrets = append(secrets, sec)
	}
	return secrets, badKeys, nil
}

// DeleteSecret refuses to delete a secret that any grant still references.
func (s *Store) DeleteSecret(ctx context.Context, name string) (bool, error) {
	if err := model.ValidateName(name); err != nil {
		return false, fmt.Errorf("secret name: %w", err)
	}
	for range 3 {
		grants, listRev, err := s.listGrantsRev(ctx, prefixGrants)
		if err != nil {
			return false, err
		}
		var usedBy []string
		for _, g := range grants {
			if g.Secret == name {
				usedBy = append(usedBy, g.Sandbox)
			}
		}
		if len(usedBy) > 0 {
			slices.Sort(usedBy)
			usedBy = slices.Compact(usedBy)
			return false, fmt.Errorf("%w (used by %s)", model.ErrSecretInUse, strings.Join(usedBy, ", "))
		}
		deleted, unchanged, err := s.deleteSecretIfGrantsUnchanged(ctx, name, listRev)
		if err != nil {
			return false, err
		}
		if unchanged {
			return deleted, nil
		}
	}
	return false, errors.New("concurrent grant update conflict")
}

// deleteSecretIfGrantsUnchanged deletes the secret unless a grant was written after
// listRev, since that grant may reference it.
func (s *Store) deleteSecretIfGrantsUnchanged(ctx context.Context, name string, listRev int64) (deleted, unchanged bool, err error) {
	resp, err := s.client.Txn(ctx).
		// clientv3.Compare has no "<=".
		If(clientv3.Compare(clientv3.ModRevision(prefixGrants), "<", listRev+1).WithPrefix()).
		Then(clientv3.OpDelete(prefixSecrets + name)).
		Commit()
	if err != nil || !resp.Succeeded {
		return false, false, err
	}
	return resp.Responses[0].GetResponseDeleteRange().Deleted > 0, true, nil
}

// PutInboundTokenHash stores the hex SHA-256 of a sandbox's inbound token,
// replacing any previous one. The token itself is never stored.
func (s *Store) PutInboundTokenHash(ctx context.Context, sandbox, hashHex string) error {
	if err := model.ValidateName(sandbox); err != nil {
		return fmt.Errorf("sandbox: %w", err)
	}
	if _, err := decodeTokenHash(hashHex); err != nil {
		return err
	}
	// Guard against concurrent deletion of the sandbox, which would orphan the token.
	resp, err := s.client.Txn(ctx).
		If(clientv3.Compare(clientv3.CreateRevision(prefixSandboxes+sandbox), ">", 0)).
		Then(clientv3.OpPut(prefixInboundTokens+sandbox, strings.ToLower(hashHex))).
		Commit()
	if err != nil {
		return err
	}
	if !resp.Succeeded {
		return model.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteInboundToken(ctx context.Context, sandbox string) (bool, error) {
	if err := model.ValidateName(sandbox); err != nil {
		return false, fmt.Errorf("sandbox: %w", err)
	}
	resp, err := s.client.Delete(ctx, prefixInboundTokens+sandbox)
	if err != nil {
		return false, err
	}
	return resp.Deleted > 0, nil
}

// ListInboundTokenHashes returns the inbound token hashes keyed by sandbox name.
func (s *Store) ListInboundTokenHashes(ctx context.Context) (map[string][32]byte, error) {
	resp, err := s.client.Get(ctx, prefixInboundTokens, clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	out := make(map[string][32]byte, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		sandbox := strings.TrimPrefix(string(kv.Key), prefixInboundTokens)
		hash, err := decodeTokenHash(string(kv.Value))
		if err != nil {
			return nil, fmt.Errorf("sandbox %q: %w", sandbox, err)
		}
		out[sandbox] = hash
	}
	return out, nil
}

func decodeTokenHash(hashHex string) ([32]byte, error) {
	raw, err := hex.DecodeString(hashHex)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, errors.New("inbound token hash must be 64 hex characters")
	}
	return [32]byte(raw), nil
}

func (s *Store) AppendEvent(ctx context.Context, ev model.Event) error {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	seq := s.eventSeq.Add(1)
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("%020d-%06d", ev.Time.UnixNano(), seq%1000000)
	}
	raw, err := marshalEvent(ev)
	if err != nil {
		return err
	}
	if _, err := s.client.Put(ctx, eventPrefix(ev.Type)+ev.ID, string(raw)); err != nil {
		return err
	}
	// Best-effort pruning to bound etcd size.
	if seq%50 == 0 {
		_ = s.pruneEvents(ctx)
	}
	return nil
}

func eventPrefix(eventType string) string {
	switch eventType {
	case model.EventEgressAllowed, model.EventEgressBlocked, model.EventEgressRevoked:
		return prefixEventsEgress
	case model.EventStateSaved, model.EventStateSaveFailed:
		return prefixEventsState
	}
	return prefixEventsLifecycle
}

// marshalEvent shortens Host and Detail until the JSON fits maxEventJSONBytes. It measures
// the JSON because escaping can make a field up to six times longer.
func marshalEvent(ev model.Event) ([]byte, error) {
	// Go versions encode invalid UTF-8 at different lengths, so remove it before measuring.
	ev.Host = strings.ToValidUTF8(ev.Host, "")
	ev.Detail = strings.ToValidUTF8(ev.Detail, "")
	for {
		raw, err := json.Marshal(ev)
		if err != nil || len(raw) <= maxEventJSONBytes {
			return raw, err
		}
		field := &ev.Detail
		if len(ev.Host) > len(ev.Detail) {
			field = &ev.Host
		}
		if *field == "" {
			return nil, fmt.Errorf("event exceeds %d bytes", maxEventJSONBytes)
		}
		// The cut may split a UTF-8 character.
		*field = strings.ToValidUTF8((*field)[:len(*field)/2], "")
	}
}

func (s *Store) pruneEvents(ctx context.Context) error {
	return errors.Join(
		s.pruneEventPrefix(ctx, prefixEventsEgress, maxEgressEvents),
		s.pruneEventPrefix(ctx, prefixEventsState, maxStateEvents),
		s.pruneEventPrefix(ctx, prefixEventsLifecycle, maxLifecycleEvents),
	)
}

// pruneEventPrefix deletes all but the newest keep events under prefix.
func (s *Store) pruneEventPrefix(ctx context.Context, prefix string, keep int) error {
	resp, err := s.client.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil || len(resp.Kvs) <= keep {
		return err
	}
	oldestKept := string(resp.Kvs[len(resp.Kvs)-keep].Key)
	_, err = s.client.Delete(ctx, prefix, clientv3.WithRange(oldestKept))
	return err
}

func (s *Store) ListEvents(ctx context.Context, limit int) ([]model.Event, error) {
	events, _, err := s.ListEventsWithRev(ctx, limit)
	return events, err
}

// ListEventsWithRev returns the newest limit events (all if limit is 0), oldest first, and
// the store revision they were read at.
func (s *Store) ListEventsWithRev(ctx context.Context, limit int) ([]model.Event, int64, error) {
	resp, err := s.client.Get(ctx, prefixEvents, clientv3.WithPrefix())
	if err != nil {
		return nil, 0, err
	}
	out := make([]model.Event, 0, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		var ev model.Event
		if err := json.Unmarshal(kv.Value, &ev); err != nil {
			return nil, 0, err
		}
		out = append(out, ev)
	}
	// The keys are ordered by prefix first, but IDs start with the time.
	slices.SortFunc(out, func(a, b model.Event) int { return strings.Compare(a.ID, b.ID) })
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, resp.Header.Revision, nil
}

func (s *Store) WatchPrefix(ctx context.Context, prefix string) clientv3.WatchChan {
	return s.client.Watch(ctx, prefix, clientv3.WithPrefix())
}

// WatchPrefixFromRev also delivers past changes, starting with those made at rev. To
// continue after a list without gaps, pass the list's revision + 1.
func (s *Store) WatchPrefixFromRev(ctx context.Context, prefix string, rev int64) clientv3.WatchChan {
	return s.client.Watch(ctx, prefix, clientv3.WithPrefix(), clientv3.WithRev(rev))
}

// PutNode stores the record under a lease that each call renews, so a node that stops
// calling it drops out of ListNodes.
func (s *Store) PutNode(ctx context.Context, rec model.NodeRecord) error {
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	s.nodeLeaseMu.Lock()
	defer s.nodeLeaseMu.Unlock()
	renewed := false
	if s.nodeLeaseID != 0 {
		_, err := s.client.KeepAliveOnce(ctx, s.nodeLeaseID)
		renewed = err == nil
	}
	if !renewed {
		lease, err := s.client.Grant(ctx, s.nodeLeaseTTL)
		if err != nil {
			return err
		}
		s.nodeLeaseID = lease.ID
	}
	_, err = s.client.Put(ctx, prefixNodes+rec.Name, string(raw), clientv3.WithLease(s.nodeLeaseID))
	return err
}

func (s *Store) GetNode(ctx context.Context, name string) (model.NodeRecord, error) {
	resp, err := s.client.Get(ctx, prefixNodes+name)
	if err != nil {
		return model.NodeRecord{}, err
	}
	if len(resp.Kvs) == 0 {
		return model.NodeRecord{}, model.ErrNotFound
	}
	var rec model.NodeRecord
	if err := json.Unmarshal(resp.Kvs[0].Value, &rec); err != nil {
		return model.NodeRecord{}, err
	}
	return rec, nil
}

func (s *Store) ListNodes(ctx context.Context) ([]model.NodeRecord, error) {
	resp, err := s.client.Get(ctx, prefixNodes, clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	out := make([]model.NodeRecord, 0, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		var rec model.NodeRecord
		if err := json.Unmarshal(kv.Value, &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

func (s *Store) PutS3Config(ctx context.Context, cfg model.S3Config) error {
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("s3 endpoint must be an http:// or https:// URL")
	}
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	if cfg.Bucket == "" {
		return errors.New("s3 bucket is required")
	}
	cfg.Region = strings.TrimSpace(cfg.Region)
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if strings.TrimSpace(cfg.AccessKey) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return errors.New("s3 access_key and secret_key are required")
	}
	cfg.UpdatedAt = time.Now().UTC()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if s.sealer != nil {
		raw, err = s.sealer.Seal(keyS3Config, raw)
		if err != nil {
			return err
		}
	}
	_, err = s.client.Put(ctx, keyS3Config, string(raw))
	return err
}

func (s *Store) GetS3Config(ctx context.Context) (model.S3Config, error) {
	resp, err := s.client.Get(ctx, keyS3Config)
	if err != nil {
		return model.S3Config{}, err
	}
	if len(resp.Kvs) == 0 {
		return model.S3Config{}, model.ErrNotFound
	}
	raw := resp.Kvs[0].Value
	if s.sealer != nil {
		raw, err = s.sealer.Open(keyS3Config, raw)
		if err != nil {
			return model.S3Config{}, err
		}
	}
	var cfg model.S3Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return model.S3Config{}, err
	}
	return cfg, nil
}

// EnsureClusterID returns the stored cluster ID, atomically recording fallbackID if absent.
func (s *Store) EnsureClusterID(ctx context.Context, fallbackID string) (string, error) {
	resp, err := s.client.Txn(ctx).
		If(clientv3.Compare(clientv3.CreateRevision(keyClusterID), "=", 0)).
		Then(clientv3.OpPut(keyClusterID, fallbackID)).
		Else(clientv3.OpGet(keyClusterID)).
		Commit()
	if err != nil {
		return "", err
	}
	if resp.Succeeded {
		return fallbackID, nil
	}
	if kvs := resp.Responses[0].GetResponseRange().Kvs; len(kvs) > 0 && len(kvs[0].Value) > 0 {
		return string(kvs[0].Value), nil
	}
	return fallbackID, nil
}

// GetRevOffset returns the revision floor persisted by logical backup restores.
func (s *Store) GetRevOffset(ctx context.Context) (int64, error) {
	resp, err := s.client.Get(ctx, keyRevOffset)
	if err != nil || len(resp.Kvs) == 0 {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(resp.Kvs[0].Value)), 10, 64)
}

func (s *Store) SetNodeDraining(ctx context.Context, node string, draining bool) error {
	if draining {
		_, err := s.client.Put(ctx, prefixDrain+node, "1")
		return err
	}
	_, err := s.client.Delete(ctx, prefixDrain+node)
	return err
}

func (s *Store) IsNodeDraining(ctx context.Context, node string) (bool, error) {
	resp, err := s.client.Get(ctx, prefixDrain+node, clientv3.WithKeysOnly())
	if err != nil {
		return false, err
	}
	return len(resp.Kvs) > 0, nil
}

func (s *Store) ListDrainingNodes(ctx context.Context) (map[string]bool, error) {
	resp, err := s.client.Get(ctx, prefixDrain, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		out[strings.TrimPrefix(string(kv.Key), prefixDrain)] = true
	}
	return out, nil
}

func (s *Store) ListMembers(ctx context.Context) ([]model.MemberInfo, error) {
	resp, err := s.client.MemberList(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.MemberInfo, 0, len(resp.Members))
	for _, m := range resp.Members {
		out = append(out, model.MemberInfo{
			ID:         m.ID,
			Name:       m.Name,
			PeerURLs:   m.PeerURLs,
			ClientURLs: m.ClientURLs,
		})
	}
	return out, nil
}

// DBSize returns the local etcd backend database size in bytes (0 for workers).
func (s *Store) DBSize(ctx context.Context) (int64, error) {
	if s.etcd == nil {
		return 0, nil
	}
	resp, err := s.client.Status(ctx, s.client.Endpoints()[0])
	if err != nil {
		return 0, err
	}
	return resp.DbSize, nil
}

// ReplaceMember removes oldName from a 3-member etcd cluster and adds a new member
// at newPeerURL, returning the updated --initial-cluster string.
func (s *Store) ReplaceMember(ctx context.Context, oldName, newName, newPeerURL string) (string, error) {
	resp, err := s.client.MemberList(ctx)
	if err != nil {
		return "", err
	}
	if len(resp.Members) < 3 {
		return "", fmt.Errorf("replace requires a 3-member etcd cluster, found %d member(s)", len(resp.Members))
	}
	var oldID uint64
	var parts []string
	for _, m := range resp.Members {
		if m.Name == oldName {
			oldID = m.ID
			continue
		}
		if len(m.PeerURLs) == 0 {
			return "", fmt.Errorf("member %q has no peer URL", m.Name)
		}
		parts = append(parts, m.Name+"="+m.PeerURLs[0])
	}
	if oldID == 0 {
		return "", fmt.Errorf("etcd member %q not found", oldName)
	}
	if _, err := s.client.MemberRemove(ctx, oldID); err != nil {
		return "", fmt.Errorf("remove member %q: %w", oldName, err)
	}
	if _, err := s.client.MemberAdd(ctx, []string{newPeerURL}); err != nil {
		return "", fmt.Errorf("add member %q (%s): %w", newName, newPeerURL, err)
	}
	parts = append(parts, newName+"="+newPeerURL)
	slices.Sort(parts)
	return strings.Join(parts, ","), nil
}

func allowedBackupKey(key string) bool {
	if key == keyS3Config || key == keyClusterID {
		return true
	}
	for _, p := range []string{prefixSandboxes, prefixGrants, prefixSecrets, prefixInboundTokens} {
		if strings.HasPrefix(key, p) && len(key) > len(p) {
			return true
		}
	}
	return false
}

// ExportBackup dumps durable cluster records without unsealing secrets or S3 credentials.
// Ephemeral claims, node heartbeats, and events are excluded.
func (s *Store) ExportBackup(ctx context.Context) (model.BackupSnapshot, error) {
	offset, err := s.GetRevOffset(ctx)
	if err != nil {
		return model.BackupSnapshot{}, err
	}
	var entries []model.BackupEntry
	var clusterID string
	var maxRev int64
	for _, key := range []string{keyClusterID, keyS3Config} {
		resp, err := s.client.Get(ctx, key)
		if err != nil {
			return model.BackupSnapshot{}, err
		}
		maxRev = max(maxRev, resp.Header.Revision)
		if len(resp.Kvs) > 0 {
			val := string(resp.Kvs[0].Value)
			if key == keyClusterID {
				clusterID = val
			}
			entries = append(entries, model.BackupEntry{Key: key, Value: val})
		}
	}
	for _, prefix := range []string{prefixSandboxes, prefixGrants, prefixSecrets, prefixInboundTokens} {
		resp, err := s.client.Get(ctx, prefix, clientv3.WithPrefix())
		if err != nil {
			return model.BackupSnapshot{}, err
		}
		maxRev = max(maxRev, resp.Header.Revision)
		for _, kv := range resp.Kvs {
			entries = append(entries, model.BackupEntry{Key: string(kv.Key), Value: string(kv.Value)})
		}
	}
	return model.BackupSnapshot{
		Version:     "v1",
		CreatedAt:   time.Now().UTC(),
		ClusterID:   clusterID,
		MaxRevision: maxRev + offset,
		Entries:     entries,
	}, nil
}

// ImportBackup restores durable records from ExportBackup, clearing stale sandbox owner
// metadata and advancing keyRevOffset so post-restore snapshots stay strictly newer.
func (s *Store) ImportBackup(ctx context.Context, snap model.BackupSnapshot) error {
	if snap.Version != "v1" {
		return fmt.Errorf("unsupported backup version %q (want v1)", snap.Version)
	}
	for _, e := range snap.Entries {
		if !allowedBackupKey(e.Key) {
			return fmt.Errorf("disallowed backup key %q", e.Key)
		}
	}
	for _, e := range snap.Entries {
		val := e.Value
		if strings.HasPrefix(e.Key, prefixSandboxes) {
			var sb model.Sandbox
			if err := json.Unmarshal([]byte(val), &sb); err != nil {
				return fmt.Errorf("decode sandbox %q: %w", e.Key, err)
			}
			sb.Node = ""
			sb.BoxID = ""
			if sb.DesiredState == model.DesiredRunning {
				sb.Status = model.StatusPending
				sb.RestartAfter = time.Time{}
				sb.Error = ""
			}
			raw, err := json.Marshal(sb)
			if err != nil {
				return err
			}
			val = string(raw)
		}
		if _, err := s.client.Put(ctx, e.Key, val); err != nil {
			return fmt.Errorf("restore %q: %w", e.Key, err)
		}
	}
	if snap.ClusterID != "" {
		if _, err := s.client.Put(ctx, keyClusterID, snap.ClusterID); err != nil {
			return err
		}
	}
	if snap.MaxRevision > 0 {
		cur, _ := s.GetRevOffset(ctx)
		next := max(cur, snap.MaxRevision)
		if _, err := s.client.Put(ctx, keyRevOffset, strconv.FormatInt(next, 10)); err != nil {
			return err
		}
	}
	return nil
}

func grantKey(sandbox, id string) string {
	return prefixGrants + sandbox + "/" + id
}
