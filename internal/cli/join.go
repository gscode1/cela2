package cli

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/gscode1/cela2/internal/model"
)

// cmdJoin adds worker nodes to an existing cluster, or upgrades them in place. It has no
// --reset, so a mistyped host can never wipe a control node.
func cmdJoin(defaultCfgPath string, args []string) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	from := fs.String("from", "", "SSH target of a control node to copy the cluster keys from")
	var bin binarySource
	bin.addFlags(fs)
	cfgPath := fs.String("config", defaultCfgPath, "path of the laptop config YAML written by cela init")
	acceptHostKeys := fs.Bool("accept-host-keys", false, "automatically accept unknown SSH host keys (StrictHostKeyChecking=accept-new)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bin.applyPrecedence(fs)
	targets := fs.Args()
	if *from == "" || len(targets) == 0 {
		return errors.New("usage: cela join --from <user@control> [--binary path] [--version v] [--base-url url] [--config path] [--accept-host-keys] <user@w1> [<user@w2> ...]")
	}
	if err := checkJoinTargets(*from, targets); err != nil {
		return err
	}
	if err := bin.validate(); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("--config path is required")
	}
	// Not for --from: nodes never see that name, so it may be an SSH config alias.
	for _, target := range targets {
		host, err := targetHost(target)
		if err != nil {
			return err
		}
		if err := checkResolvableHost(host, net.LookupHost); err != nil {
			return err
		}
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return fmt.Errorf("load config %s: %w", *cfgPath, err)
	}
	if n := len(cfg.Endpoints); n != 1 && n != 3 {
		return fmt.Errorf("config %s must list the 1 or 3 control nodes, but has %d endpoints", *cfgPath, n)
	}
	etcdEndpoints, err := deriveEtcdEndpoints(cfg.Endpoints)
	if err != nil {
		return err
	}
	client, err := newClient(cfg)
	if err != nil {
		return err
	}
	if err := checkS3Configured(client); err != nil {
		return err
	}
	existing, err := existingNodes(client)
	if err != nil {
		return err
	}

	keys, fromArch, err := loadControlKeys(*from, cfg, *acceptHostKeys)
	if err != nil {
		return err
	}
	workers, err := checkWorkers(targets, fromArch, existing, etcdEndpoints, *acceptHostKeys, checkRemoteHost, remotePathExists, readRemoteFile)
	if err != nil {
		return err
	}

	// Download everything before touching any node, so a bad release never leaves a half-installed worker.
	cacheDir, temp, err := releaseCacheDir(bin.releaseURL())
	if err != nil {
		return err
	}
	if temp {
		defer os.RemoveAll(cacheDir)
	}
	if err := bin.fetch(workers, cacheDir); err != nil {
		return err
	}

	for i := range workers {
		w := workers[i]
		if err := client.doJSON(context.Background(), http.MethodPost, "/v1/nodes/"+url.PathEscape(w.name)+"/register-worker", nil, nil); err != nil {
			return fmt.Errorf("register worker %s: %w", w.name, err)
		}
		if err := workers[i].issueWorkerCert(keys); err != nil {
			return err
		}
		w = workers[i]
		spec := nodeInstallSpec{execStart: workerExecStart(w, etcdEndpoints), sandbox: true, worker: true}
		if err := installNode(w, keys, spec); err != nil {
			return fmt.Errorf("install %s (%s): %w", w.name, w.target, err)
		}
		fmt.Printf("installed %s (%s)\n", w.name, w.target)
	}
	if err := rollingRestart(workers, keys.caCertPEM, true); err != nil {
		return fmt.Errorf("%w (workers must reach %s)", err, strings.Join(etcdEndpoints, ", "))
	}

	fmt.Printf("joined %d worker node(s):\n", len(workers))
	for _, w := range workers {
		fmt.Printf("  %s (%s)\n", w.name, w.apiURL())
	}
	fmt.Println("check them with: cela nodes")
	return nil
}

// checkJoinTargets compares hosts rather than targets, since root@m1 and ubuntu@m1 are one machine.
func checkJoinTargets(from string, targets []string) error {
	fromHost, err := targetHost(from)
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, target := range targets {
		host, err := targetHost(target)
		if err != nil {
			return err
		}
		if host == fromHost {
			return fmt.Errorf("%s is the --from control node and cannot join as a worker", target)
		}
		if seen[host] {
			return fmt.Errorf("duplicate worker %s", target)
		}
		seen[host] = true
	}
	return nil
}

// deriveEtcdEndpoints maps the API URLs of the control nodes to their etcd client URLs.
func deriveEtcdEndpoints(apiEndpoints []string) ([]string, error) {
	out := make([]string, 0, len(apiEndpoints))
	for _, ep := range apiEndpoints {
		u, err := url.Parse(ep)
		if err != nil {
			return nil, fmt.Errorf("invalid endpoint in config: %w", err)
		}
		if u.Scheme != "https" || u.Hostname() == "" {
			return nil, fmt.Errorf("invalid endpoint %q in config: want https://<host>:8443", ep)
		}
		out = append(out, "https://"+net.JoinHostPort(u.Hostname(), "2379"))
	}
	return out, nil
}

func checkS3Configured(c *apiClient) error {
	err := c.doJSON(context.Background(), http.MethodGet, "/v1/s3", nil, nil)
	if isNotFound(err) {
		return errors.New("S3 must be configured before joining worker nodes (run: cela s3 set ...)")
	}
	if err != nil {
		return fmt.Errorf("check that S3 is configured: %w", err)
	}
	return nil
}

// existingNodes returns the API URL of each live node by name.
func existingNodes(c *apiClient) (map[string]string, error) {
	var list []model.NodeRecord
	err := c.doJSON(context.Background(), http.MethodGet, "/v1/nodes", nil, &list)
	if isNotFound(err) {
		return nil, errors.New("the control nodes run a version without worker support (upgrade them first by running cela init again)")
	}
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	nodes := make(map[string]string, len(list))
	for _, n := range list {
		nodes[n.Name] = n.APIURL
	}
	return nodes, nil
}

func isNotFound(err error) bool {
	var apiErr *apiError
	return errors.As(err, &apiErr) && apiErr.status == http.StatusNotFound
}

// loadControlKeys reads the cluster keys and the CPU architecture from a control node.
func loadControlKeys(from string, cfg Config, acceptHostKeys bool) (*clusterKeys, string, error) {
	fmt.Printf("checking %s...\n", from)
	_, arch, useSudo, err := checkRemoteHost(from, false, acceptHostKeys)
	if err != nil {
		return nil, "", fmt.Errorf("host check %s failed: %w", from, err)
	}
	keys, err := readNodeKeys(initNode{target: from, useSudo: useSudo, acceptHostKeys: acceptHostKeys}, readRemoteFile)
	if err != nil {
		return nil, "", fmt.Errorf("cluster keys on %s: %w", from, err)
	}
	if keys == nil {
		return nil, "", fmt.Errorf("%s has no cluster keys (--from must be a control node set up by cela init)", from)
	}
	if err := checkClusterCA(cfg, keys); err != nil {
		return nil, "", err
	}
	return keys, arch, nil
}

func configCA(cfg Config) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(cfg.CACert))
	if block == nil {
		// Like newClient, accept a file path.
		data, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, errors.New("invalid ca_cert in config")
		}
		if block, _ = pem.Decode(data); block == nil {
			return nil, errors.New("invalid ca_cert in config")
		}
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ca_cert in config: %w", err)
	}
	return ca, nil
}

// checkClusterCA prevents workers from joining a different cluster than the one in the config.
func checkClusterCA(cfg Config, keys *clusterKeys) error {
	ca, err := configCA(cfg)
	if err != nil {
		return err
	}
	if !ca.Equal(keys.caCert) {
		return fmt.Errorf("the CA certificate on %s differs from ca_cert in the config: they belong to different clusters", keys.source)
	}
	return nil
}

// checkWorkers inspects every worker before Cela is installed on any. existing maps the names of the
// cluster's nodes to their API URLs, and etcdEndpoints lists its control nodes.
func checkWorkers(
	targets []string,
	controlArch string,
	existing map[string]string,
	etcdEndpoints []string,
	acceptHostKeys bool,
	checkHost func(target string, requireSandbox, acceptHostKeys bool) (name, arch string, useSudo bool, err error),
	pathExists func(n initNode, path string) (bool, error),
	readFile func(n initNode, path string) (data string, found bool, err error),
) ([]initNode, error) {
	workers := make([]initNode, 0, len(targets))
	seenNames := make(map[string]bool)
	for _, target := range targets {
		host, err := targetHost(target)
		if err != nil {
			return nil, err
		}
		fmt.Printf("checking %s...\n", target)
		name, arch, useSudo, err := checkHost(target, true, acceptHostKeys)
		if err != nil {
			return nil, fmt.Errorf("host check %s failed: %w", target, err)
		}
		w := initNode{target: target, host: host, name: name, arch: arch, useSudo: useSudo, acceptHostKeys: acceptHostKeys}
		if arch != controlArch {
			return nil, fmt.Errorf("%s has CPU architecture %s but the control node has %s: all nodes must match", target, arch, controlArch)
		}
		isControl, err := pathExists(w, etcdDir)
		if err != nil {
			return nil, fmt.Errorf("check %s on %s: %w", etcdDir, target, err)
		}
		if isControl {
			return nil, fmt.Errorf("%s has etcd data in %s: it is a control node and cannot join as a worker", target, etcdDir)
		}
		unit, _, err := readFile(w, celaUnitPath)
		if err != nil {
			return nil, fmt.Errorf("read %s on %s: %w", celaUnitPath, target, err)
		}
		if current := unitFlag(unit, "--etcd-endpoints"); current != "" && !sameMembers(current, strings.Join(etcdEndpoints, ",")) {
			return nil, fmt.Errorf("%s is a worker of another cluster (%s), not of this one (%s): retire it there first and remove %s",
				target, current, strings.Join(etcdEndpoints, ","), celaUnitPath)
		}
		if seenNames[name] {
			return nil, fmt.Errorf("duplicate worker hostname %q", name)
		}
		seenNames[name] = true
		if apiURL, ok := existing[name]; ok && apiURL != w.apiURL() {
			return nil, fmt.Errorf("hostname %q of %s is already used by the node at %s", name, target, apiURL)
		}
		workers = append(workers, w)
		fmt.Printf("checked %s (name=%s arch=%s)\n", target, name, arch)
	}
	return workers, nil
}
