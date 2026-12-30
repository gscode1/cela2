//go:build linux && cgo

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gscode1/cela2/internal/cli"
	"github.com/gscode1/cela2/internal/sandboxd"
	"github.com/gscode1/cela2/internal/server"
)

type kvFlags map[string]string

func (k kvFlags) String() string { return "" }
func (k kvFlags) Set(v string) error {
	left, right, ok := strings.Cut(v, "=")
	if !ok || left == "" || right == "" {
		return fmt.Errorf("expected key=value, got %q", v)
	}
	k[left] = right
	return nil
}

func parseEtcdEndpoints(raw string) ([]string, error) {
	var out []string
	for ep := range strings.SplitSeq(raw, ",") {
		if ep = strings.TrimSpace(ep); ep != "" {
			out = append(out, ep)
		}
	}
	// Without endpoints the node would silently start its own etcd.
	if raw != "" && len(out) == 0 {
		return nil, fmt.Errorf("--etcd-endpoints %q contains no URL", raw)
	}
	return out, nil
}

func runNodeCommand(cmd string, args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "server":
		fs := flag.NewFlagSet("server", flag.ContinueOnError)
		name := fs.String("name", "", "node name")
		listen := fs.String("listen", "0.0.0.0:8443", "HTTPS API listen address")
		advertiseURL := fs.String("advertise-url", "", "node API URL advertised to peers (e.g. https://192.168.7.69:8443)")
		peerURL := fs.String("peer-url", "", "embedded etcd peer URL (e.g. https://192.168.7.69:2380)")
		initialCluster := fs.String("initial-cluster", "", "embedded etcd initial-cluster string")
		clusterState := fs.String("cluster-state", "new", "embedded etcd cluster state (new or existing)")
		peerTLS := fs.Bool("peer-tls", false, "enable mTLS for embedded etcd peer traffic")
		etcdClientURL := fs.String("etcd-client-url", "", "embedded etcd mTLS client listener URL for worker nodes (e.g. https://192.168.7.69:2379)")
		etcdEndpoints := fs.String("etcd-endpoints", "", "comma-separated etcd client URLs of the control nodes; runs this node as a worker without embedded etcd")
		controlOnly := fs.Bool("control-only", false, "run etcd and the API without running sandboxes")
		memoryBudgetMiB := fs.Int("memory-budget-mib", 0, "override sandbox RAM admission budget in MiB (0 = auto from /proc/meminfo)")
		secretsKey := fs.String("secrets-key", "/etc/cela/secrets.key", "path to 32-byte hex key for etcd secret sealing")
		allowLocalState := fs.Bool("allow-local-state", false, "allow local disk state saves when S3 is not configured (single-node mode)")
		renewInterval := fs.Duration("renew-interval", 3*time.Second, "claim lease renewal interval")
		selfFenceTimeout := fs.Duration("self-fence-timeout", 15*time.Second, "CLOCK_BOOTTIME self-fence deadline")
		claimTTL := fs.Int64("claim-ttl", 25, "claim lease TTL in seconds")
		dataDir := fs.String("data-dir", "/var/lib/cela", "data directory")
		runDir := fs.String("run-dir", "/run/cela", "runtime socket directory")
		proxyPort := fs.Int("proxy-bridge-port", 3128, "proxy bridge TCP port inside sandbox netns")
		testCA := fs.String("test-upstream-ca", "", "optional PEM CA for --test-upstream")
		testUpstreams := kvFlags{}
		fs.Var(testUpstreams, "test-upstream", "test-only host:port=addr:port override")
		if err := fs.Parse(args); err != nil {
			return err
		}
		endpoints, err := parseEtcdEndpoints(*etcdEndpoints)
		if err != nil {
			return err
		}
		var up map[string]string
		if len(testUpstreams) > 0 {
			up = map[string]string(testUpstreams)
		}
		return server.Run(ctx, server.Config{
			Name:             *name,
			Version:          cli.DefaultVersion(),
			ListenAddr:       *listen,
			AdvertiseURL:     *advertiseURL,
			PeerURL:          *peerURL,
			InitialCluster:   *initialCluster,
			ClusterState:     *clusterState,
			PeerTLS:          *peerTLS,
			EtcdClientURL:    *etcdClientURL,
			EtcdEndpoints:    endpoints,
			ControlOnly:      *controlOnly,
			MemoryBudgetMiB:  *memoryBudgetMiB,
			SecretsKeyFile:   *secretsKey,
			AllowLocalState:  *allowLocalState,
			RenewInterval:    *renewInterval,
			SelfFenceTimeout: *selfFenceTimeout,
			ClaimTTLSeconds:  *claimTTL,
			DataDir:          *dataDir,
			RunDir:           *runDir,
			ProxyBridgePort:  *proxyPort,
			TestUpstreams:    up,
			TestUpstreamCA:   *testCA,
		})

	case "sandbox":
		_ = os.Setenv("BOXLITE_TELEMETRY", "off")
		fs := flag.NewFlagSet("sandbox", flag.ContinueOnError)
		controlSock := fs.String("control-sock", "/run/cela/sandboxd.sock", "control Unix socket path")
		proxySock := fs.String("proxy-sock", "/run/cela/proxy.sock", "host proxy Unix socket path")
		bridgeAddr := fs.String("bridge-addr", "127.0.0.1:3128", "private loopback bridge address")
		homeDir := fs.String("home-dir", "/var/lib/cela/boxlite", "BoxLite home directory")
		logDir := fs.String("log-dir", "/var/lib/cela/logs", "persisted sandbox log directory")
		kernelPath := fs.String("kernel-path", "/var/lib/cela/krunfw-Image-arm64", "raw ARM64 kernel Image path")
		skipNetCheck := fs.Bool("skip-net-check", false, "skip loopback-only check")
		if err := fs.Parse(args); err != nil {
			return err
		}
		return sandboxd.Run(ctx, sandboxd.Config{
			ControlSocket: *controlSock,
			ProxySocket:   *proxySock,
			BridgeAddr:    *bridgeAddr,
			HomeDir:       *homeDir,
			LogDir:        *logDir,
			KernelPath:    *kernelPath,
			SkipNetCheck:  *skipNetCheck,
		})
	default:
		return fmt.Errorf("unknown node command %q", cmd)
	}
}
