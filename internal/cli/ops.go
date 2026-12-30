package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"go.yaml.in/yaml/v3"
)

func cmdDrain(c *apiClient, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: cela drain <node> [--timeout 60s]")
	}
	node := args[0]
	if err := model.ValidateName(node); err != nil {
		return err
	}
	fs := flag.NewFlagSet("drain", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 60*time.Second, "max time to wait for graceful sandbox stop")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: cela drain <node> [--timeout 60s]")
	}
	path := fmt.Sprintf("/v1/nodes/%s/drain?timeout=%s", url.PathEscape(node), url.QueryEscape(timeout.String()))
	if err := c.doJSON(context.Background(), http.MethodPost, path, nil, nil); err != nil {
		return err
	}
	fmt.Printf("drained node: %s\n", node)
	return nil
}

func cmdUncordon(c *apiClient, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: cela uncordon <node>")
	}
	node := args[0]
	if err := model.ValidateName(node); err != nil {
		return err
	}
	if err := c.doJSON(context.Background(), http.MethodPost, "/v1/nodes/"+url.PathEscape(node)+"/uncordon", nil, nil); err != nil {
		return err
	}
	fmt.Printf("uncordoned node: %s\n", node)
	return nil
}

func cmdBackup(c *apiClient, args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	outPath := fs.String("out", "", "output file path (default stdout; written mode 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: cela backup [--out path]")
	}
	var snap model.BackupSnapshot
	if err := c.doJSON(context.Background(), http.MethodGet, "/v1/backup", nil, &snap); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if *outPath == "" {
		_, err = os.Stdout.Write(raw)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o700); err != nil {
		return err
	}
	if err := writePrivateFile(*outPath, raw); err != nil {
		return err
	}
	fmt.Printf("backup written to %s (%d entries)\n", *outPath, len(snap.Entries))
	return nil
}

// cmdConfig recovers the laptop config YAML from an existing control node without
// restarting any service.
func cmdConfig(defaultCfgPath string, args []string) error {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	from := fs.String("from", "", "SSH target of a control node")
	cfgPath := fs.String("config", defaultCfgPath, "output path for laptop config YAML")
	acceptHostKeys := fs.Bool("accept-host-keys", false, "automatically accept unknown SSH host keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *from == "" || fs.NArg() != 0 {
		return errors.New("usage: cela config --from <user@control> [--accept-host-keys] [--config path]")
	}
	if *cfgPath == "" {
		return errors.New("--config path is required")
	}
	_, _, useSudo, err := checkRemoteHost(*from, false, *acceptHostKeys)
	if err != nil {
		return fmt.Errorf("host check %s failed: %w", *from, err)
	}
	node := initNode{target: *from, useSudo: useSudo, acceptHostKeys: *acceptHostKeys}
	keys, err := readNodeKeys(node, readRemoteFile)
	if err != nil || keys == nil {
		return fmt.Errorf("cluster keys on %s: %v", *from, err)
	}
	unit, found, err := readRemoteFile(node, celaUnitPath)
	if err != nil || !found {
		return fmt.Errorf("read %s on %s: found=%v err=%v", celaUnitPath, *from, found, err)
	}
	endpoints := endpointsFromUnit(unit)
	if len(endpoints) == 0 {
		return fmt.Errorf("could not determine API endpoints from %s on %s", celaUnitPath, *from)
	}
	if err := os.MkdirAll(filepath.Dir(*cfgPath), 0o700); err != nil {
		return err
	}
	if _, err := backupConfigIfDifferentCA(*cfgPath, keys.caCert); err != nil {
		return err
	}
	raw, err := yaml.Marshal(Config{Endpoints: endpoints, CACert: string(keys.caCertPEM), AdminKey: keys.adminKey})
	if err != nil {
		return err
	}
	if err := writePrivateFile(*cfgPath, raw); err != nil {
		return err
	}
	fmt.Printf("config written to %s (%s)\n", *cfgPath, strings.Join(endpoints, ", "))
	return nil
}

func endpointsFromUnit(unit string) []string {
	if ic := unitFlag(unit, "--initial-cluster"); ic != "" {
		var eps []string
		for member := range strings.SplitSeq(ic, ",") {
			_, peerURL, ok := strings.Cut(member, "=")
			if !ok {
				continue
			}
			if u, err := url.Parse(peerURL); err == nil && u.Hostname() != "" {
				eps = append(eps, "https://"+net.JoinHostPort(u.Hostname(), "8443"))
			}
		}
		if len(eps) > 0 {
			return eps
		}
	}
	if adv := unitFlag(unit, "--advertise-url"); adv != "" {
		return []string{adv}
	}
	return nil
}

// cmdControl replaces a dead control-node etcd member on a 3-node cluster.
func cmdControl(defaultCfgPath string, args []string) error {
	const usage = "usage: cela control replace --from <user@healthy-control> --old-name <dead-name> [--binary path] [--version v] [--base-url url] [--control-only] [--accept-host-keys] [--config path] <user@new-control>"
	if len(args) == 0 || args[0] != "replace" {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("control replace", flag.ContinueOnError)
	from := fs.String("from", "", "SSH target of a healthy surviving control node")
	oldName := fs.String("old-name", "", "name of the failed etcd member to replace")
	var bin binarySource
	bin.addFlags(fs)
	controlOnly := fs.Bool("control-only", false, "run no sandboxes on the replacement node")
	acceptHostKeys := fs.Bool("accept-host-keys", false, "automatically accept unknown SSH host keys")
	cfgPath := fs.String("config", defaultCfgPath, "laptop config YAML path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	bin.applyPrecedence(fs)
	if *from == "" || *oldName == "" || fs.NArg() != 1 {
		return errors.New(usage)
	}
	if err := bin.validate(); err != nil {
		return err
	}
	target := fs.Arg(0)
	host, err := targetHost(target)
	if err != nil {
		return err
	}
	if err := checkResolvableHost(host, net.LookupHost); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return fmt.Errorf("load config %s: %w", *cfgPath, err)
	}
	client, err := newClient(cfg)
	if err != nil {
		return err
	}
	keys, fromArch, err := loadControlKeys(*from, cfg, *acceptHostKeys)
	if err != nil {
		return err
	}
	name, arch, useSudo, err := checkRemoteHost(target, !*controlOnly, *acceptHostKeys)
	if err != nil {
		return fmt.Errorf("host check %s failed: %w", target, err)
	}
	if arch != fromArch {
		return fmt.Errorf("%s has CPU architecture %s but %s has %s: all nodes must match", target, arch, *from, fromArch)
	}
	n := initNode{target: target, host: host, name: name, arch: arch, useSudo: useSudo, acceptHostKeys: *acceptHostKeys}
	cacheDir, temp, err := releaseCacheDir(bin.releaseURL())
	if err != nil {
		return err
	}
	if temp {
		defer os.RemoveAll(cacheDir)
	}
	nodes := []initNode{n}
	if err := bin.fetch(nodes, cacheDir); err != nil {
		return err
	}
	n = nodes[0]
	if err := n.issueCert(keys); err != nil {
		return err
	}

	var resp struct {
		InitialCluster string `json:"initial_cluster"`
	}
	err = client.doJSON(context.Background(), http.MethodPost, "/v1/cluster/members/replace", map[string]string{
		"old_name":     *oldName,
		"new_name":     n.name,
		"new_peer_url": "https://" + formatURLHost(n.host) + ":2380",
	}, &resp)
	if err != nil {
		return fmt.Errorf("replace etcd member: %w", err)
	}
	spec := nodeInstallSpec{
		execStart:    controlExecStartWithState(n, resp.InitialCluster, *controlOnly, "existing"),
		sandbox:      !*controlOnly,
		clusterState: "existing",
	}
	if err := installNodeStaged(&n, keys, spec); err != nil {
		return fmt.Errorf("install replacement %s: %w", n.name, err)
	}
	if err := restartNodeWithDrain(n, keys.caCertPEM, !*controlOnly, nil); err != nil {
		return err
	}
	updatedEndpoints := endpointsFromUnit("--initial-cluster " + resp.InitialCluster)
	if len(updatedEndpoints) > 0 {
		cfg.Endpoints = updatedEndpoints
		if raw, merr := yaml.Marshal(cfg); merr == nil {
			_ = writePrivateFile(*cfgPath, raw)
		}
	}
	fmt.Printf("replaced control member %s with %s (%s)\n", *oldName, n.name, n.apiURL())
	fmt.Printf("initial_cluster=%s\n", resp.InitialCluster)
	return nil
}

// cmdAdmin handles admin-level operations such as rotating the cluster admin API key.
func cmdAdmin(defaultCfgPath string, args []string) error {
	const usage = "usage: cela admin rotate-key [--config path]"
	if len(args) == 0 || args[0] != "rotate-key" {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("admin rotate-key", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultCfgPath, "path to laptop config YAML")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(usage)
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return fmt.Errorf("load config %s: %w", *cfgPath, err)
	}
	client, err := newClient(cfg)
	if err != nil {
		return err
	}
	var resp struct {
		AdminKey string `json:"admin_key"`
	}
	if err := client.doJSON(context.Background(), http.MethodPost, "/v1/admin/rotate-key", nil, &resp); err != nil {
		return err
	}
	if resp.AdminKey == "" {
		return errors.New("server returned empty admin key")
	}
	cfg.AdminKey = resp.AdminKey
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := writePrivateFile(*cfgPath, raw); err != nil {
		return err
	}
	fmt.Printf("admin key rotated; updated %s\n", *cfgPath)
	return nil
}
