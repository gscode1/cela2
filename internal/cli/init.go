package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"github.com/gscode1/cela2/internal/pki"
	"go.yaml.in/yaml/v3"
	"golang.org/x/term"
)

type initNode struct {
	target         string // e.g. root@192.168.7.69
	host           string // e.g. 192.168.7.69
	name           string // e.g. cela-1
	arch           string // e.g. aarch64
	useSudo        bool   // SSH user is not root
	acceptHostKeys bool   // pass StrictHostKeyChecking=accept-new for scripts
	binPath        string // local path of the Linux binary to install
	stagedBin      string // remote staged path when stageOnly is used
	cert           []byte
	key            []byte
}

// defaultVersion is set by release builds with -ldflags -X. Source builds leave it empty, because
// no release is known to match their code.
var defaultVersion = ""

const releasesURL = "https://github.com/gscode1/cela2/releases/download/"

var sshBaseArgs = []string{
	"-o", "BatchMode=yes",
	"-o", "ConnectTimeout=5",
	"-o", "ServerAliveInterval=5",
	"-o", "ServerAliveCountMax=3",
}

func sshArgsFor(acceptHostKeys bool) []string {
	args := append([]string(nil), sshBaseArgs...)
	if acceptHostKeys {
		args = append(args, "-o", "StrictHostKeyChecking=accept-new")
	}
	return args
}

func isUnknownHostKeyError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "Host key verification failed") &&
		!strings.Contains(msg, "REMOTE HOST IDENTIFICATION HAS CHANGED")
}

// etcdDir exists only on control nodes; workers never run etcd.
const etcdDir = "/var/lib/cela/etcd"

const celaUnitPath = "/etc/systemd/system/cela.service"

func (n initNode) apiURL() string {
	return "https://" + formatURLHost(n.host) + ":8443"
}

// binarySource holds the flags of init and join that select the node binary.
type binarySource struct {
	path    string
	version string
	baseURL string
}

func (b *binarySource) addFlags(fs *flag.FlagSet) {
	fs.StringVar(&b.path, "binary", "", "path to Linux cela binary to install (default: download the release binary matching each host)")
	fs.StringVar(&b.version, "version", envOr("CELA_VERSION", defaultVersion), "release version to download (env CELA_VERSION)")
	fs.StringVar(&b.baseURL, "base-url", os.Getenv("CELA_BASE_URL"), "release download URL (env CELA_BASE_URL, default "+releasesURL+"<version>)")
}

// applyPrecedence must run after parsing fs. It lets an explicit --version win over CELA_BASE_URL,
// which would otherwise silently select another release.
func (b *binarySource) applyPrecedence(fs *flag.FlagSet) {
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if set["version"] && !set["base-url"] {
		b.baseURL = ""
	}
}

func (b *binarySource) validate() error {
	if b.path != "" {
		if st, err := os.Stat(b.path); err != nil || st.IsDir() {
			return fmt.Errorf("invalid --binary %q", b.path)
		}
	}
	if b.path == "" && b.baseURL == "" && b.version == "" {
		return errors.New("this cela was built from source and has no default release version: pass --binary <path>, --version <tag>, or --base-url <url>")
	}
	return nil
}

func (b *binarySource) releaseURL() string {
	if b.baseURL != "" {
		return b.baseURL
	}
	return releasesURL + b.version
}

// fetch sets binPath on every node, downloading into cacheDir unless --binary was given.
func (b *binarySource) fetch(nodes []initNode, cacheDir string) error {
	downloaded := make(map[string]string) // path by arch
	for i := range nodes {
		if b.path != "" {
			nodes[i].binPath = b.path
			continue
		}
		arch, err := archFromUname(nodes[i].arch)
		if err != nil {
			return fmt.Errorf("%s: %w", nodes[i].target, err)
		}
		if downloaded[arch] == "" {
			downloaded[arch], err = downloadVerifiedBinary(b.releaseURL(), arch, cacheDir)
			if err != nil {
				return fmt.Errorf("download binary for %s: %w", nodes[i].target, err)
			}
		}
		nodes[i].binPath = downloaded[arch]
	}
	return nil
}

func cmdInit(defaultCfgPath string, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	var bin binarySource
	bin.addFlags(fs)
	cfgPath := fs.String("config", defaultCfgPath, "output path for laptop config YAML")
	reset := fs.Bool("reset", false, "wipe /var/lib/cela and /run/cela before initializing")
	controlOnly := fs.Bool("control-only", false, "run no sandboxes on these nodes (no /dev/kvm needed); add workers with cela join")
	allowRoleChange := fs.Bool("allow-role-change", false, "allow switching existing control nodes between control and control-only")
	skipHost := fs.String("skip", "", "skip an unreachable control node during a 3-node upgrade")
	restorePath := fs.String("restore", "", "restore cluster state from a backup JSON created by cela backup")
	secretsKeyPath := fs.String("secrets-key", "", "path to 64-hex secrets.key file to install with --restore")
	acceptHostKeys := fs.Bool("accept-host-keys", false, "automatically accept unknown SSH host keys (StrictHostKeyChecking=accept-new)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bin.applyPrecedence(fs)
	hosts := fs.Args()
	if len(hosts) != 1 && len(hosts) != 3 {
		return errors.New("usage: cela init [--binary path] [--version v] [--base-url url] [--config path] [--control-only] [--allow-role-change] [--skip host] [--restore backup.json --secrets-key path] [--accept-host-keys] [--reset] <user@m1> [<user@m2> <user@m3>]")
	}
	singleNode := len(hosts) == 1
	if *skipHost != "" && singleNode {
		return errors.New("--skip is only valid for 3-node control upgrades")
	}
	var restoreRaw []byte
	var restoreSnap *model.BackupSnapshot
	var restoreSecretsKey string
	if *restorePath != "" {
		var err error
		if restoreRaw, restoreSnap, err = loadBackupFile(*restorePath); err != nil {
			return err
		}
		if *secretsKeyPath != "" {
			data, err := os.ReadFile(*secretsKeyPath)
			if err != nil {
				return fmt.Errorf("read --secrets-key: %w", err)
			}
			k := strings.TrimSpace(string(data))
			if _, err := pki.ParseSecretsKey(k); err != nil {
				return fmt.Errorf("invalid --secrets-key: %w", err)
			}
			restoreSecretsKey = k
		}
	}
	if err := bin.validate(); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("--config path is required")
	}

	nodes := make([]initNode, len(hosts))
	var activeIdx []int
	for i, target := range hosts {
		host, err := targetHost(target)
		if err != nil {
			return err
		}
		if *skipHost != "" && (target == *skipHost || host == *skipHost) {
			nodes[i] = initNode{target: target, host: host, name: host, acceptHostKeys: *acceptHostKeys}
			continue
		}
		if err := checkResolvableHost(host, net.LookupHost); err != nil {
			return err
		}
		nodes[i] = initNode{target: target, host: host, acceptHostKeys: *acceptHostKeys}
		activeIdx = append(activeIdx, i)
	}
	if len(activeIdx) == 0 || (*skipHost != "" && len(activeIdx) != 2) {
		return fmt.Errorf("--skip %q did not match exactly one of the 3 control nodes", *skipHost)
	}
	activeNodes := func() []initNode {
		out := make([]initNode, len(activeIdx))
		for j, i := range activeIdx {
			out[j] = nodes[i]
		}
		return out
	}
	seenNames := make(map[string]bool)
	for pos, i := range activeIdx {
		target := hosts[i]
		fmt.Printf("checking %s...\n", target)
		name, arch, useSudo, err := checkRemoteHost(target, !*controlOnly, *acceptHostKeys)
		if err != nil {
			return fmt.Errorf("host check %s failed: %w", target, err)
		}
		if seenNames[name] {
			return fmt.Errorf("duplicate node hostname %q", name)
		}
		seenNames[name] = true
		if pos > 0 && arch != nodes[activeIdx[0]].arch {
			return fmt.Errorf("%s has CPU architecture %s but %s has %s: all nodes must match", target, arch, nodes[activeIdx[0]].target, nodes[activeIdx[0]].arch)
		}
		nodes[i].name, nodes[i].arch, nodes[i].useSudo, nodes[i].acceptHostKeys = name, arch, useSudo, *acceptHostKeys
		fmt.Printf("checked %s (name=%s arch=%s)\n", target, name, arch)
	}

	clusterParts := make([]string, 0, len(nodes))
	endpoints := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if !singleNode {
			clusterParts = append(clusterParts, fmt.Sprintf("%s=https://%s:2380", n.name, formatURLHost(n.host)))
		}
		endpoints = append(endpoints, n.apiURL())
	}
	initialCluster := strings.Join(clusterParts, ",")
	if *skipHost != "" {
		// Derive the skipped member's real etcd name from a surviving node's unit.
		if unit, found, err := readRemoteFile(nodes[activeIdx[0]], celaUnitPath); err == nil && found {
			if existing := unitFlag(unit, "--initial-cluster"); existing != "" {
				initialCluster = existing
			}
		}
	}

	hasExistingEtcd := false
	if !*reset {
		var err error
		hasExistingEtcd, err = checkExistingEtcd(activeNodes(), remotePathExists, readRemoteFile)
		if err != nil {
			return err
		}
		if *skipHost != "" && !hasExistingEtcd {
			return errors.New("--skip requires an existing 3-node cluster with etcd data on the 2 surviving nodes")
		}
		if err := checkExistingUnits(activeNodes(), initialCluster, hasExistingEtcd, readRemoteFile); err != nil {
			return err
		}
		if hasExistingEtcd {
			if err := checkRoleChange(activeNodes(), *controlOnly, *allowRoleChange, readRemoteFile); err != nil {
				return err
			}
		}
	}

	// Download everything before touching any node, so a bad release never leaves a half-installed cluster.
	cacheDir, temp, err := releaseCacheDir(bin.releaseURL())
	if err != nil {
		return err
	}
	if temp {
		defer os.RemoveAll(cacheDir)
	}
	fetched := activeNodes()
	if err := bin.fetch(fetched, cacheDir); err != nil {
		return err
	}
	for j, i := range activeIdx {
		nodes[i].binPath = fetched[j].binPath
	}

	// Reuse existing CA, admin key, and secrets key on re-init so secrets stay decryptable.
	var keys *clusterKeys
	if !*reset {
		keys, err = loadExistingClusterKeys(activeNodes(), readRemoteFile)
		if err != nil {
			return err
		}
	}
	switch {
	case keys != nil:
		fmt.Printf("reusing existing CA, admin key, and secrets key from %s\n", keys.source)
	case hasExistingEtcd:
		// New keys could not decrypt the existing secrets, and a new CA would split the running cluster.
		return errors.New("the nodes have etcd data but no cluster keys (restore the keys, or pass --reset to wipe all cluster data and create new keys)")
	default:
		keys, err = generateClusterKeys()
		if err != nil {
			return err
		}
		if restoreSecretsKey != "" {
			keys.secretsKey = restoreSecretsKey
		}
	}
	if restoreSnap != nil && backupHasSealedData(*restoreSnap) && restoreSecretsKey == "" && keys.source == "" {
		return errors.New("backup contains encrypted secrets or S3 credentials: pass --secrets-key <path>")
	}

	for _, i := range activeIdx {
		if err := nodes[i].issueCert(keys); err != nil {
			return err
		}
	}

	// Install binary, PKI, and systemd units on each active node. Upgrades stage the binary
	// so a node keeps its old binary until its turn to restart (and saves .prev for rollback).
	for _, i := range activeIdx {
		spec := nodeInstallSpec{
			execStart: controlExecStart(nodes[i], initialCluster, *controlOnly),
			sandbox:   !*controlOnly,
			reset:     *reset,
			stageOnly: hasExistingEtcd,
		}
		if err := installNodeStaged(&nodes[i], keys, spec); err != nil {
			return fmt.Errorf("install %s (%s): %w", nodes[i].name, nodes[i].target, err)
		}
		fmt.Printf("installed %s (%s)\n", nodes[i].name, nodes[i].target)
	}

	liveNodes := activeNodes()
	// Keep a rotated admin key if the local config already belongs to this cluster.
	if hasExistingEtcd && keys.caCert != nil {
		if existingCfg, err := loadConfig(*cfgPath); err == nil {
			if ca, cerr := configCA(existingCfg); cerr == nil && ca.Equal(keys.caCert) && existingCfg.AdminKey != "" {
				keys.adminKey = existingCfg.AdminKey
			}
		}
	}
	if hasExistingEtcd {
		drainClient, _ := newClient(Config{
			Endpoints: endpoints,
			CACert:    string(keys.caCertPEM),
			AdminKey:  keys.adminKey,
		})
		// Does nothing on running nodes. If the cluster was down, the first restarted node
		// could never become healthy without a quorum of the others.
		if err := runParallelNodes(liveNodes, func(n initNode) error {
			return systemctl(n, "start cela.service")
		}); err != nil {
			return fmt.Errorf("start cela.service: %w", err)
		}
		if singleNode {
			err = restartNodeWithDrain(liveNodes[0], keys.caCertPEM, !*controlOnly, drainClient)
		} else {
			err = restartControlNodes(liveNodes, func(ns []initNode, timeout time.Duration) error {
				return waitClusterHealth(ns, keys.caCertPEM, timeout)
			}, func(n initNode) error {
				return restartNodeWithDrain(n, keys.caCertPEM, !*controlOnly, drainClient)
			})
		}
		if err != nil {
			return err
		}
	} else if err := startAll(liveNodes, keys.caCertPEM, !*controlOnly); err != nil {
		return err
	}

	if restoreSnap != nil {
		rc, err := newClient(Config{
			Endpoints: endpoints,
			CACert:    string(keys.caCertPEM),
			AdminKey:  keys.adminKey,
		})
		if err != nil {
			return err
		}
		resp, err := rc.send(context.Background(), http.MethodPost, "/v1/restore", restoreRaw, 30*time.Second)
		if err != nil {
			return fmt.Errorf("restore backup: %w", err)
		}
		resp.Body.Close()
		fmt.Printf("restored %d backup entries from %s\n", len(restoreSnap.Entries), *restorePath)
	}

	if err := os.MkdirAll(filepath.Dir(*cfgPath), 0o700); err != nil {
		return err
	}
	cfgRaw, err := yaml.Marshal(Config{
		Endpoints: endpoints,
		CACert:    string(keys.caCertPEM),
		AdminKey:  keys.adminKey,
	})
	if err != nil {
		return err
	}
	if _, err := backupConfigIfDifferentCA(*cfgPath, keys.caCert); err != nil {
		return fmt.Errorf("back up previous config: %w", err)
	}
	if err := writePrivateFile(*cfgPath, cfgRaw); err != nil {
		return err
	}

	switch {
	case *controlOnly:
		fmt.Printf("control-only cluster ready (%s)\nsandboxes need workers: run cela s3 set, then cela join --from %s <user@worker>\n", strings.Join(endpoints, ", "), nodes[0].target)
	case singleNode:
		fmt.Printf("single-node cluster ready (%s, local state enabled, no failover)\n", strings.Join(endpoints, ", "))
	default:
		fmt.Printf("cluster ready (%s)\n", strings.Join(endpoints, ", "))
	}
	fmt.Printf("config written to %s\n", *cfgPath)
	if !singleNode && !*controlOnly && !hasExistingEtcd {
		fmt.Println("next: configure S3 before running sandboxes (cela s3 set --endpoint <url> --bucket <bucket>)")
	}
	return nil
}

// targetHost returns the host part of an SSH target such as root@192.168.7.69.
func targetHost(target string) (string, error) {
	host := target
	if _, after, ok := strings.Cut(target, "@"); ok {
		host = after
	}
	if host == "" {
		return "", fmt.Errorf("invalid host target %q", target)
	}
	return host, nil
}

// checkResolvableHost catches SSH config aliases, which only this machine's ssh understands,
// before they end up in the URLs that nodes advertise to each other.
func checkResolvableHost(host string, lookup func(string) ([]string, error)) error {
	if net.ParseIP(host) != nil {
		return nil
	}
	if addrs, err := lookup(host); err != nil || len(addrs) == 0 {
		return fmt.Errorf("host %q does not resolve (SSH config aliases cannot be advertised to peers; pass an IP address or DNS name)", host)
	}
	return nil
}

// checkExistingEtcd reports whether the nodes already form a cluster. A mix of old and new
// nodes is refused: etcd ignores a changed --initial-cluster on a node that has data.
func checkExistingEtcd(nodes []initNode, exists func(n initNode, path string) (bool, error), read func(n initNode, path string) (data string, found bool, err error)) (bool, error) {
	var withNodes []initNode
	var with, without []string
	for _, n := range nodes {
		found, err := exists(n, etcdDir)
		if err != nil {
			return false, fmt.Errorf("check %s on %s: %w", etcdDir, n.target, err)
		}
		if found {
			withNodes = append(withNodes, n)
			with = append(with, n.target)
		} else {
			without = append(without, n.target)
		}
	}
	if len(with) > 0 && len(without) > 0 && len(nodes) == 3 {
		threeMember := len(with) >= 2
		if !threeMember && read != nil {
			for _, n := range withNodes {
				if unit, found, err := read(n, celaUnitPath); err == nil && found && unitFlag(unit, "--initial-cluster") != "" {
					threeMember = true
					break
				}
			}
		}
		if threeMember {
			// No hint at --reset here: it would wipe the last surviving copy of a 3-node cluster.
			return false, fmt.Errorf("%d control nodes still hold cluster data (%s) but %s does not: replacing a lost control node in place is unsupported",
				len(with), strings.Join(with, ", "), strings.Join(without, ", "))
		}
	}
	if len(with) > 0 && len(without) > 0 {
		return false, fmt.Errorf("%s already runs etcd but %s does not: in-place 1 → 3 control expansion is unsupported (pass --reset to wipe all cluster data and rebuild, or use cela join to add worker nodes)",
			strings.Join(with, ", "), strings.Join(without, ", "))
	}
	return len(with) > 0, nil
}

// checkExistingUnits refuses to turn a worker into a control node, and to change the members
// of a cluster that has etcd data. Nodes without data may have a unit from an interrupted init.
func checkExistingUnits(nodes []initNode, initialCluster string, hasEtcd bool, read func(n initNode, path string) (data string, found bool, err error)) error {
	for _, n := range nodes {
		unit, found, err := read(n, celaUnitPath)
		if err != nil {
			return fmt.Errorf("read %s on %s: %w", celaUnitPath, n.target, err)
		}
		if !found {
			continue
		}
		if strings.Contains(unit, "--etcd-endpoints") {
			return fmt.Errorf("%s is already configured as a worker node (use 'cela join' to upgrade workers, or pass --reset to repurpose it as a control node)", n.target)
		}
		if !hasEtcd {
			continue
		}
		if existing := unitFlag(unit, "--initial-cluster"); !sameMembers(existing, initialCluster) {
			return fmt.Errorf("%s belongs to a different cluster (%s) than requested (%s); pass all existing control nodes to upgrade, or pass --reset to rebuild",
				n.target, describeCluster(existing), describeCluster(initialCluster))
		}
		// With 3 nodes, --initial-cluster already holds the addresses.
		if existing := unitFlag(unit, "--advertise-url"); initialCluster == "" && existing != "" && existing != n.apiURL() {
			return fmt.Errorf("%s was set up as %s, not %s; pass the same host as before to upgrade, or pass --reset to rebuild",
				n.target, existing, n.apiURL())
		}
	}
	return nil
}

// checkRoleChange refuses to silently convert control nodes between control and control-only.
func checkRoleChange(nodes []initNode, controlOnly, allow bool, read func(n initNode, path string) (string, bool, error)) error {
	if allow {
		return nil
	}
	for _, n := range nodes {
		unit, found, err := read(n, celaUnitPath)
		if err != nil {
			return fmt.Errorf("read %s on %s: %w", celaUnitPath, n.target, err)
		}
		if !found {
			continue
		}
		wasControlOnly := strings.Contains(unit, "--control-only")
		if wasControlOnly != controlOnly {
			return fmt.Errorf("%s role change (%s -> %s) refused: pass --control-only to keep it, or --allow-role-change to convert",
				n.target, roleName(wasControlOnly), roleName(controlOnly))
		}
	}
	return nil
}

func roleName(controlOnly bool) string {
	if controlOnly {
		return "control-only"
	}
	return "control"
}

func loadBackupFile(path string) ([]byte, *model.BackupSnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read --restore %s: %w", path, err)
	}
	var snap model.BackupSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, nil, fmt.Errorf("parse --restore %s: %w", path, err)
	}
	if snap.Version != "v1" {
		return nil, nil, fmt.Errorf("unsupported backup version %q in %s", snap.Version, path)
	}
	return raw, &snap, nil
}

func backupHasSealedData(snap model.BackupSnapshot) bool {
	for _, e := range snap.Entries {
		if strings.HasPrefix(e.Key, "/secrets/") || e.Key == "/config/s3" {
			return true
		}
	}
	return false
}

// unitFlag returns the value of a flag in a cela.service unit, empty if it is not set.
func unitFlag(unit, name string) string {
	fields := strings.Fields(unit)
	if i := slices.Index(fields, name); i >= 0 && i+1 < len(fields) {
		return fields[i+1]
	}
	return ""
}

// sameMembers compares two comma-separated lists, ignoring the order of their members.
func sameMembers(a, b string) bool {
	return slices.Equal(slices.Sorted(strings.SplitSeq(a, ",")), slices.Sorted(strings.SplitSeq(b, ",")))
}

func describeCluster(initialCluster string) string {
	if initialCluster == "" {
		return "single node"
	}
	return initialCluster
}

func (n *initNode) issueCert(keys *clusterKeys) error {
	var err error
	n.cert, n.key, err = pki.IssueControlCert(keys.caCert, keys.caKey, n.name, []string{n.host})
	if err != nil {
		return fmt.Errorf("issue cert for %s: %w", n.name, err)
	}
	return nil
}

func (n *initNode) issueWorkerCert(keys *clusterKeys) error {
	var err error
	n.cert, n.key, err = pki.IssueWorkerCert(keys.caCert, keys.caKey, n.name, []string{n.host})
	if err != nil {
		return fmt.Errorf("issue worker cert for %s: %w", n.name, err)
	}
	return nil
}

// writePrivateFile replaces path in one step. Unlike os.WriteFile, it never keeps the
// permissions of an existing file, which may be readable by others.
func writePrivateFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(data)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// backupConfigIfDifferentCA keeps the config of another cluster, which may hold the only local copy
// of its admin key. It returns the backup path, empty if no backup was needed.
func backupConfigIfDifferentCA(cfgPath string, newCA *x509.Certificate) (string, error) {
	raw, err := os.ReadFile(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err == nil {
		if ca, err := configCA(cfg); err == nil && ca.Equal(newCA) {
			return "", nil
		}
	}
	base := fmt.Sprintf("%s.bak.%s", cfgPath, time.Now().UTC().Format("20060102T150405Z"))
	backup := base
	for i := 1; ; i++ {
		if _, err := os.Lstat(backup); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return "", err
		}
		backup = fmt.Sprintf("%s-%d", base, i)
	}
	if err := writePrivateFile(backup, raw); err != nil {
		return "", err
	}
	fmt.Printf("backed up previous config to %s\n", backup)
	return backup, nil
}

type clusterKeys struct {
	source     string // node the keys came from, empty for new keys
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	caCertPEM  []byte
	caKeyPEM   []byte
	adminKey   string
	secretsKey string
}

func generateClusterKeys() (*clusterKeys, error) {
	var (
		k   clusterKeys
		err error
	)
	k.caCert, k.caKey, k.caCertPEM, k.caKeyPEM, err = pki.GenerateCA()
	if err != nil {
		return nil, fmt.Errorf("generate CA: %w", err)
	}
	k.adminKey, err = pki.GenerateAdminKey()
	if err != nil {
		return nil, fmt.Errorf("generate admin key: %w", err)
	}
	k.secretsKey, err = pki.GenerateSecretsKey()
	if err != nil {
		return nil, fmt.Errorf("generate secrets key: %w", err)
	}
	return &k, nil
}

// loadExistingClusterKeys returns the keys already installed on nodes, or nil if no node
// has any. Anything unclear is an error: new keys would make existing secrets unreadable.
// read reports found=false only if the file is known to be missing.
func loadExistingClusterKeys(nodes []initNode, read func(n initNode, path string) (data string, found bool, err error)) (*clusterKeys, error) {
	var existing *clusterKeys
	for _, n := range nodes {
		k, err := readNodeKeys(n, read)
		if err != nil {
			return nil, fmt.Errorf("existing keys on %s: %w (fix this, or pass --reset to wipe all cluster data and create new keys)", n.target, err)
		}
		if k == nil {
			continue
		}
		if existing == nil {
			existing = k
			continue
		}
		if !existing.caCert.Equal(k.caCert) || !existing.caKey.Equal(k.caKey) || existing.adminKey != k.adminKey || existing.secretsKey != k.secretsKey {
			return nil, fmt.Errorf("existing keys on %s and %s differ (fix this, or pass --reset to wipe all cluster data and create new keys)", existing.source, k.source)
		}
	}
	return existing, nil
}

// readNodeKeys returns nil if the node has none of the key files.
func readNodeKeys(n initNode, read func(n initNode, path string) (string, bool, error)) (*clusterKeys, error) {
	paths := []string{
		"/var/lib/cela/pki/ca.crt",
		"/var/lib/cela/pki/ca.key",
		"/var/lib/cela/pki/admin.key",
		"/etc/cela/secrets.key",
	}
	contents := make([]string, len(paths))
	var missing []string
	for i, path := range paths {
		data, found, err := read(n, path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if !found {
			missing = append(missing, path)
		}
		contents[i] = data
	}
	if len(missing) == len(paths) {
		return nil, nil
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("incomplete, missing %s", strings.Join(missing, ", "))
	}

	k := &clusterKeys{
		source:     n.target,
		caCertPEM:  []byte(contents[0]),
		caKeyPEM:   []byte(contents[1]),
		adminKey:   strings.TrimSpace(contents[2]),
		secretsKey: strings.TrimSpace(contents[3]),
	}
	certBlock, _ := pem.Decode(k.caCertPEM)
	keyBlock, _ := pem.Decode(k.caKeyPEM)
	if certBlock == nil || keyBlock == nil {
		return nil, errors.New("ca.crt or ca.key is not valid PEM")
	}
	var err error
	if k.caCert, err = x509.ParseCertificate(certBlock.Bytes); err != nil {
		return nil, fmt.Errorf("parse ca.crt: %w", err)
	}
	if k.caKey, err = x509.ParseECPrivateKey(keyBlock.Bytes); err != nil {
		return nil, fmt.Errorf("parse ca.key: %w", err)
	}
	if !k.caKey.PublicKey.Equal(k.caCert.PublicKey) {
		return nil, errors.New("ca.key does not belong to ca.crt")
	}
	if raw, err := hex.DecodeString(k.adminKey); err != nil || len(raw) != 32 {
		return nil, errors.New("admin.key must hold 64 hex characters")
	}
	if _, err := pki.ParseSecretsKey(k.secretsKey); err != nil {
		return nil, err
	}
	return k, nil
}

const missingFileMarker = "MISSING"

// readRemoteFile tells a missing file apart from a failed read, which both make cat fail.
func readRemoteFile(n initNode, path string) (string, bool, error) {
	out, err := sshOutput(n.target, readFileCommand(path, n.useSudo), n.acceptHostKeys)
	if err != nil {
		return "", false, err
	}
	if out == missingFileMarker {
		return "", false, nil
	}
	return out, true, nil
}

func readFileCommand(remotePath string, useSudo bool) string {
	// The test must run inside the sudo'd shell; the SSH user cannot look into 0700 directories.
	return fmt.Sprintf(`%ssh -c 'if [ -e "$1" ]; then cat "$1"; else printf %s; fi' _ %s`,
		sudoPrefix(useSudo), missingFileMarker, shellQuote(remotePath))
}

// remotePathExists tells a missing path apart from a failed check.
func remotePathExists(n initNode, path string) (bool, error) {
	out, err := sshOutput(n.target, pathExistsCommand(path, n.useSudo), n.acceptHostKeys)
	if err != nil {
		return false, err
	}
	switch out {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	return false, fmt.Errorf("unexpected output: %q", out)
}

func pathExistsCommand(remotePath string, useSudo bool) string {
	return fmt.Sprintf(`%ssh -c 'if [ -e "$1" ]; then printf yes; else printf no; fi' _ %s`,
		sudoPrefix(useSudo), shellQuote(remotePath))
}

// hostCheckScript leaves out what only microVMs need if requireSandbox is false.
func hostCheckScript(requireSandbox bool) string {
	kvm, bwrap := "", ""
	if requireSandbox {
		kvm = `test -e /dev/kvm || { echo "missing /dev/kvm" >&2; exit 1; }
`
		bwrap = `if ! command -v bwrap >/dev/null 2>&1; then
  if command -v dnf >/dev/null 2>&1; then
    ${sudo}dnf install -y bubblewrap >&2 || { echo "installing bubblewrap with dnf failed" >&2; exit 1; }
  elif command -v apt-get >/dev/null 2>&1; then
    { ${sudo}apt-get update -qq && ${sudo}apt-get install -y -qq bubblewrap; } >&2 || { echo "installing bubblewrap with apt-get failed" >&2; exit 1; }
  else
    echo "bubblewrap (bwrap) not installed and neither dnf nor apt-get found" >&2; exit 1
  fi
  command -v bwrap >/dev/null 2>&1 || { echo "bwrap still missing after installing bubblewrap" >&2; exit 1; }
fi
`
	}
	return `set -e
` + kvm + `test -f /sys/fs/cgroup/cgroup.controllers || { echo "cgroup v2 required" >&2; exit 1; }
uid=$(id -u)
sudo=""
if [ "$uid" != 0 ]; then
  sudo -n true >&2 || { echo "non-root SSH user needs passwordless sudo (sudo -n true failed)" >&2; exit 1; }
  sudo="sudo -n "
fi
` + bwrap + `printf '%s %s %s\n' "$(hostname -s)" "$(uname -m)" "$uid"`
}

// checkRemoteHost verifies host prerequisites. With requireSandbox it also needs KVM, and
// installs bubblewrap if it is missing. When acceptHostKeys is false, an unknown host key
// triggers an interactive OpenSSH prompt on a TTY, or fails with guidance non-interactively.
func checkRemoteHost(target string, requireSandbox, acceptHostKeys bool) (name, arch string, useSudo bool, err error) {
	script := "sh -c " + shellQuote(hostCheckScript(requireSandbox))
	// Run under sh: the login shell may be one that does not word-split ${sudo}.
	out, err := sshOutput(target, script, acceptHostKeys)
	if err != nil && !acceptHostKeys && isUnknownHostKeyError(err) {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return "", "", false, fmt.Errorf("%w (add the host key to ~/.ssh/known_hosts or pass --accept-host-keys)", err)
		}
		prompt := exec.Command("ssh", "-o", "ConnectTimeout=5", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", target, "true")
		prompt.Stdin, prompt.Stdout, prompt.Stderr = os.Stdin, os.Stdout, os.Stderr
		if perr := prompt.Run(); perr != nil {
			return "", "", false, fmt.Errorf("SSH host key confirmation failed: %w", perr)
		}
		out, err = sshOutput(target, script, false)
	}
	if err != nil {
		return "", "", false, err
	}
	fields := strings.Fields(out)
	if len(fields) != 3 {
		return "", "", false, fmt.Errorf("unexpected host check output: %q", out)
	}
	return fields[0], fields[1], fields[2] != "0", nil
}

// nodeInstallSpec is what differs between control nodes and workers.
type nodeInstallSpec struct {
	execStart    string // of cela.service
	sandbox      bool   // also install cela-sandbox.service
	worker       bool   // omit ca.key and admin.key (least-privilege worker)
	reset        bool   // stop the services and wipe all data first
	stageOnly    bool   // keep the new binary staged until restartNode swaps it in
	clusterState string // optional "existing" for member replacement
}

func controlExecStart(n initNode, initialCluster string, controlOnly bool) string {
	return controlExecStartWithState(n, initialCluster, controlOnly, "")
}

func controlExecStartWithState(n initNode, initialCluster string, controlOnly bool, clusterState string) string {
	host := formatURLHost(n.host)
	args := []string{celaServerCommand(n), "--etcd-client-url https://" + host + ":2379"}
	if initialCluster != "" {
		args = append(args, "--peer-url https://"+host+":2380", "--initial-cluster "+initialCluster, "--peer-tls")
		if clusterState != "" {
			args = append(args, "--cluster-state "+clusterState)
		}
	}
	if controlOnly {
		args = append(args, "--control-only")
	} else if initialCluster == "" {
		args = append(args, "--allow-local-state")
	}
	return strings.Join(args, " ")
}

func workerExecStart(n initNode, etcdEndpoints []string) string {
	return celaServerCommand(n) + " --etcd-endpoints " + strings.Join(etcdEndpoints, ",")
}

func celaServerCommand(n initNode) string {
	return fmt.Sprintf("/usr/local/bin/cela server --name %s --listen :8443 --advertise-url %s --secrets-key /etc/cela/secrets.key --data-dir /var/lib/cela --run-dir /run/cela", n.name, n.apiURL())
}

// prepareCommand creates the directories and installs the staged binary (unless stagedBin is empty).
func prepareCommand(stagedBin string, reset, useSudo bool) string {
	sudo := sudoPrefix(useSudo)
	prep := ""
	if reset {
		prep = sudo + "systemctl stop cela-sandbox.service cela.service 2>/dev/null || true; " +
			sudo + "rm -rf /var/lib/cela /run/cela /etc/cela/secrets.key && "
	}
	cmd := prep + sudo + "mkdir -p /var/lib/cela/pki /var/lib/cela/boxlite /var/lib/cela/state /var/lib/cela/logs /etc/cela /run/cela/etcd && " +
		sudo + "chmod 0700 /var/lib/cela /var/lib/cela/pki /etc/cela /run/cela/etcd && " +
		sudo + "chmod 0755 /var/lib/cela/boxlite /var/lib/cela/state /var/lib/cela/logs /run/cela"
	if stagedBin != "" {
		cmd += " && " + sudo + "mv -f " + stagedBin + " /usr/local/bin/cela"
	}
	return cmd
}

func installNode(n initNode, keys *clusterKeys, spec nodeInstallSpec) error {
	return installNodeStaged(&n, keys, spec)
}

// installNodeStaged writes everything a node needs and enables its units, but starts nothing,
// so that the caller controls the restart order and downtime stays short. When spec.stageOnly
// is true, the new binary stays at n.stagedBin until restartNodeWithDrain swaps it in.
func installNodeStaged(n *initNode, keys *clusterKeys, spec nodeInstallSpec) error {
	// Upload to /tmp because a non-root SSH user cannot write to /usr/local/bin.
	tmpBin := fmt.Sprintf("/tmp/cela.new.%d", os.Getpid())
	stagedBin := fmt.Sprintf("/usr/local/bin/.cela.new.%d", os.Getpid())
	fmt.Printf("uploading binary to %s...\n", n.target)
	if err := scpUpload(n.binPath, scpTarget(n.target)+":"+tmpBin, n.acceptHostKeys); err != nil {
		return fmt.Errorf("scp binary: %w", err)
	}
	// Before changing anything: a binary that cannot run here must not replace a working node.
	if err := sshRun(n.target, stageBinaryCommand(tmpBin, stagedBin, n.useSudo), nil, n.acceptHostKeys); err != nil {
		return fmt.Errorf("check binary: %w", err)
	}

	moveBin := stagedBin
	if spec.stageOnly {
		moveBin = ""
		n.stagedBin = stagedBin
	}
	if err := sshRun(n.target, prepareCommand(moveBin, spec.reset, n.useSudo), nil, n.acceptHostKeys); err != nil {
		return fmt.Errorf("prepare dirs and install binary: %w", err)
	}

	if err := sshWriteFile(n.target, "/var/lib/cela/pki/ca.crt", keys.caCertPEM, "0644", n.useSudo, n.acceptHostKeys); err != nil {
		return err
	}
	if err := sshWriteFile(n.target, "/var/lib/cela/pki/server.crt", n.cert, "0644", n.useSudo, n.acceptHostKeys); err != nil {
		return err
	}
	if err := sshWriteFile(n.target, "/var/lib/cela/pki/server.key", n.key, "0600", n.useSudo, n.acceptHostKeys); err != nil {
		return err
	}
	if spec.worker {
		// Remove any cluster root keys left by pre-Phase-4 worker installs.
		rmCmd := sudoPrefix(n.useSudo) + "rm -f /var/lib/cela/pki/ca.key /var/lib/cela/pki/admin.key"
		if err := sshRun(n.target, rmCmd, nil, n.acceptHostKeys); err != nil {
			return err
		}
	} else {
		if err := sshWriteFile(n.target, "/var/lib/cela/pki/ca.key", keys.caKeyPEM, "0600", n.useSudo, n.acceptHostKeys); err != nil {
			return err
		}
		if err := sshWriteFile(n.target, "/var/lib/cela/pki/admin.key", []byte(keys.adminKey+"\n"), "0600", n.useSudo, n.acceptHostKeys); err != nil {
			return err
		}
	}
	if err := sshWriteFile(n.target, "/etc/cela/secrets.key", []byte(keys.secretsKey+"\n"), "0600", n.useSudo, n.acceptHostKeys); err != nil {
		return err
	}

	celaUnit := fmt.Sprintf(`[Unit]
Description=Cela 2.0 control plane and egress proxy
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=-/etc/cela/cela.env
ExecStart=%s
RuntimeDirectory=cela
RuntimeDirectoryPreserve=yes
OOMScoreAdjust=-500
CPUWeight=500
IOWeight=500
WatchdogSec=30
TimeoutStopSec=45
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`, spec.execStart)

	sandboxUnit := `[Unit]
Description=Cela 2.0 sandbox runtime (isolated network)
After=cela.service
Wants=cela.service

[Service]
ExecStart=/usr/local/bin/cela sandbox --control-sock /run/cela/sandboxd.sock --proxy-sock /run/cela/proxy.sock --bridge-addr 127.0.0.1:3128 --home-dir /var/lib/cela/boxlite --log-dir /var/lib/cela/logs --kernel-path /var/lib/cela/krunfw-Image-arm64
PrivateNetwork=yes
Delegate=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/cela/boxlite /var/lib/cela/state /var/lib/cela/logs /run/cela /tmp
InaccessiblePaths=-/var/lib/cela/pki -/var/lib/cela/etcd -/var/lib/cela/local-state -/etc/cela -/run/cela/etcd
NoNewPrivileges=yes
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`
	if err := sshWriteFile(n.target, celaUnitPath, []byte(celaUnit), "0644", n.useSudo, n.acceptHostKeys); err != nil {
		return err
	}
	units := "cela.service"
	if spec.sandbox {
		if err := sshWriteFile(n.target, "/etc/systemd/system/cela-sandbox.service", []byte(sandboxUnit), "0644", n.useSudo, n.acceptHostKeys); err != nil {
			return err
		}
		units += " cela-sandbox.service"
	}

	sudo := sudoPrefix(n.useSudo)
	enableCmd := "(" + sudo + "restorecon -q /usr/local/bin/cela /etc/cela/secrets.key /etc/systemd/system/cela.service /etc/systemd/system/cela-sandbox.service 2>/dev/null || true) && " + sudo + "systemctl daemon-reload && " + sudo + "systemctl enable " + units
	return sshRun(n.target, enableCmd, nil, n.acceptHostKeys)
}

func systemctl(n initNode, args string) error {
	return sshRun(n.target, sudoPrefix(n.useSudo)+"systemctl "+args, nil, n.acceptHostKeys)
}

func restartCela(n initNode, sandbox bool) error {
	return sshRun(n.target, restartCelaCommand(sandbox, n.useSudo), nil, n.acceptHostKeys)
}

func restartCelaCommand(sandbox, useSudo bool) string {
	sudo := sudoPrefix(useSudo)
	restart := sudo + "systemctl restart cela.service"
	if sandbox {
		return restart
	}
	// The node may have run sandboxes before. Its old cela.service would hold their claims
	// without being able to run them, so both units change together.
	return sudo + "systemctl disable --now cela-sandbox.service 2>/dev/null || true; " + restart
}

// startSandboxCommand also checks that the service keeps running, because systemctl start
// succeeds even if the process exits right away. A crashed service stays down for RestartSec=2,
// so checking every second cannot miss a crash.
func startSandboxCommand(useSudo bool) string {
	const script = `systemctl start cela-sandbox.service || exit 1
for i in 1 2 3; do
  sleep 1
  systemctl is-active --quiet cela-sandbox.service || { echo "the service did not stay active (see journalctl -u cela-sandbox.service there)" >&2; exit 1; }
done`
	return sudoPrefix(useSudo) + "sh -c " + shellQuote(script)
}

func startSandbox(n initNode) error {
	if err := sshRun(n.target, startSandboxCommand(n.useSudo), nil, n.acceptHostKeys); err != nil {
		return fmt.Errorf("start cela-sandbox.service on %s: %w", n.target, err)
	}
	return nil
}

// startAll starts new nodes together, because etcd needs a quorum before any of them is healthy.
func startAll(nodes []initNode, caCertPEM []byte, sandbox bool) error {
	// restart rather than start: an interrupted init may have left cela.service running with old flags.
	if err := runParallelNodes(nodes, func(n initNode) error { return restartCela(n, sandbox) }); err != nil {
		return fmt.Errorf("start cela.service: %w", err)
	}
	// /healthz answers only once the node is connected to a working etcd.
	if err := waitClusterHealth(nodes, caCertPEM, 60*time.Second); err != nil {
		return err
	}
	for _, n := range nodes {
		fmt.Printf("healthy %s\n", n.apiURL())
	}
	if !sandbox {
		return nil
	}
	return runParallelNodes(nodes, startSandbox)
}

// rollingRestart restarts one node at a time and stops at the first one that does not become
// healthy, so that a bad upgrade never takes down more than one node.
func rollingRestart(nodes []initNode, caCertPEM []byte, sandbox bool) error {
	for _, n := range nodes {
		if err := restartNode(n, caCertPEM, sandbox); err != nil {
			return err
		}
	}
	return nil
}

// restartControlNodes is rollingRestart for nodes that form an etcd quorum. Nodes that are down
// go first, and a healthy node is restarted only while all others are healthy.
func restartControlNodes(nodes []initNode, waitHealthy func(nodes []initNode, timeout time.Duration) error, restart func(initNode) error) error {
	remaining := slices.Clone(nodes)
	for len(remaining) > 0 {
		// Checked again for each restart, because one restart can bring back the quorum for other nodes.
		next := slices.IndexFunc(remaining, func(n initNode) bool {
			return waitHealthy([]initNode{n}, 10*time.Second) != nil
		})
		if next < 0 {
			next = 0
			others := slices.DeleteFunc(slices.Clone(nodes), func(n initNode) bool { return n.target == remaining[0].target })
			if err := waitHealthy(others, 15*time.Second); err != nil {
				return fmt.Errorf("not restarting %s, because another control node is down and etcd could lose its quorum: %w", remaining[0].target, err)
			}
		}
		if err := restart(remaining[next]); err != nil {
			return err
		}
		remaining = slices.Delete(remaining, next, next+1)
	}
	return nil
}

func restartNode(n initNode, caCertPEM []byte, sandbox bool) error {
	return restartNodeWithDrain(n, caCertPEM, sandbox, nil)
}

func restartNodeWithDrain(n initNode, caCertPEM []byte, sandbox bool, drainClient *apiClient) error {
	if drainClient != nil {
		if err := drainClient.doJSON(context.Background(), http.MethodPost, "/v1/nodes/"+url.PathEscape(n.name)+"/drain?timeout=30s", nil, nil); err != nil {
			fmt.Fprintf(os.Stderr, "warning: drain %s skipped: %v\n", n.name, err)
		}
		defer func() {
			if err := drainClient.doJSON(context.Background(), http.MethodPost, "/v1/nodes/"+url.PathEscape(n.name)+"/uncordon", nil, nil); err != nil {
				fmt.Fprintf(os.Stderr, "warning: uncordon %s failed: %v\n", n.name, err)
			}
		}()
	}
	if n.stagedBin != "" {
		sudo := sudoPrefix(n.useSudo)
		swapCmd := sudo + "sh -c " + shellQuote(`(cp -f /usr/local/bin/cela /usr/local/bin/cela.prev 2>/dev/null || true) && mv -f "$1" /usr/local/bin/cela`) + " _ " + shellQuote(n.stagedBin)
		if err := sshRun(n.target, swapCmd, nil, n.acceptHostKeys); err != nil {
			return fmt.Errorf("swap binary on %s: %w", n.target, err)
		}
	}
	if err := restartCela(n, sandbox); err != nil {
		return fmt.Errorf("restart cela.service on %s: %w", n.target, err)
	}
	if err := waitClusterHealth([]initNode{n}, caCertPEM, 60*time.Second); err != nil {
		return fmt.Errorf("%s after restart: %w", n.target, err)
	}
	fmt.Printf("healthy %s\n", n.apiURL())
	if sandbox {
		if n.stagedBin != "" {
			if err := systemctl(n, "restart cela-sandbox.service"); err != nil {
				return fmt.Errorf("restart cela-sandbox.service on %s: %w", n.target, err)
			}
		}
		return startSandbox(n)
	}
	return nil
}

func waitClusterHealth(nodes []initNode, caCertPEM []byte, timeout time.Duration) error {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caCertPEM)
	hc := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext:     (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
	deadline := time.Now().Add(timeout)
	pending := make(map[string]error, len(nodes)) // last error by endpoint
	for _, n := range nodes {
		pending[n.apiURL()] = errors.New("not checked")
	}
	for len(pending) > 0 && time.Now().Before(deadline) {
		for ep := range pending {
			resp, err := hc.Get(ep + "/healthz")
			if err != nil {
				pending[ep] = err
				continue
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				delete(pending, ep)
			} else {
				pending[ep] = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
		}
		if len(pending) > 0 {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if len(pending) > 0 {
		var b strings.Builder
		for _, ep := range slices.Sorted(maps.Keys(pending)) {
			fmt.Fprintf(&b, "  %s: %v\n", ep, pending[ep])
		}
		return fmt.Errorf("timed out waiting for cluster health:\n%scheck 'journalctl -u cela.service' on the node(s) and ensure firewall allows TCP :8443 (and :2380/:2379 between nodes)", b.String())
	}
	return nil
}

func runParallelNodes(nodes []initNode, fn func(initNode) error) error {
	var wg sync.WaitGroup
	errs := make(chan error, len(nodes))
	for _, n := range nodes {
		wg.Add(1)
		go func(node initNode) {
			defer wg.Done()
			if err := fn(node); err != nil {
				errs <- fmt.Errorf("%s (%s): %w", node.name, node.target, err)
			}
		}(n)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		return err
	}
	return nil
}

func sshRun(target, script string, stdin []byte, acceptHostKeys bool) error {
	args := append(sshArgsFor(acceptHostKeys), target, script)
	cmd := exec.Command("ssh", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func scpUpload(src, dest string, acceptHostKeys bool) error {
	args := append(sshArgsFor(acceptHostKeys), "-C", src, dest)
	cmd := exec.Command("scp", args...)
	if term.IsTerminal(int(os.Stderr.Fd())) {
		// scp draws its progress bar only on a terminal, and prints its own errors there.
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sshOutput(target, script string, acceptHostKeys bool) (string, error) {
	args := append(sshArgsFor(acceptHostKeys), target, script)
	cmd := exec.Command("ssh", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func sshWriteFile(target, remotePath string, data []byte, mode string, useSudo, acceptHostKeys bool) error {
	// Stream file content over stdin so secrets never appear in process arguments.
	return sshRun(target, writeFileCommand(remotePath, mode, len(data), useSudo), data, acceptHostKeys)
}

// writeFileCommand replaces remotePath with size bytes from stdin, or leaves it untouched.
// A dropped SSH connection looks like a normal end of input, hence the size check.
func writeFileCommand(remotePath, mode string, size int, useSudo bool) string {
	// The redirect must run inside the sudo'd shell; outside it would use the SSH user's permissions.
	const script = `umask 077
tmp="$1.tmp.$$"
cat > "$tmp" && [ $(wc -c < "$tmp") -eq "$3" ] && chmod "$2" "$tmp" && mv -f "$tmp" "$1" && exit 0
rm -f "$tmp"
echo "writing $1 failed or was cut short" >&2
exit 1`
	return fmt.Sprintf("%ssh -c %s _ %s %s %d",
		sudoPrefix(useSudo), shellQuote(script), shellQuote(remotePath), shellQuote(mode), size)
}

// stageBinaryCommand moves an uploaded binary to staged and checks that it runs there,
// removing it if it does not, for example because the node's glibc is too old. A release too old
// to know the flags in our units is refused as well.
func stageBinaryCommand(uploaded, staged string, useSudo bool) string {
	// mv keeps the uploader's ownership; systemd runs this file as root, so only root may own it.
	// "server -h" always exits with 1, so only its flag list proves that the binary started.
	const script = `if mv -f "$1" "$2" && chown root:root "$2" && chmod 0755 "$2"; then
  restorecon -q "$2" 2>/dev/null
  out=$("$2" server -h 2>&1)
  case "$out" in
  *-advertise-url*)
    case "$out" in *-etcd-client-url*) exit 0 ;; esac
    echo "the new binary is older than this cela CLI (cela server has no -etcd-client-url flag): use a matching release or --binary" >&2 ;;
  *) echo "the new binary does not run on this node: $out" >&2 ;;
  esac
fi
rm -f "$1" "$2"
exit 1`
	return fmt.Sprintf("%ssh -c %s _ %s %s", sudoPrefix(useSudo), shellQuote(script), shellQuote(uploaded), shellQuote(staged))
}

func sudoPrefix(useSudo bool) string {
	if useSudo {
		return "sudo -n "
	}
	return ""
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// archFromUname maps `uname -m` output to the arch used in release binary names.
func archFromUname(m string) (string, error) {
	switch m {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	}
	return "", fmt.Errorf("unsupported architecture %q", m)
}

// releaseCacheDir returns the directory that keeps the binaries of one release URL between runs.
// It may not exist yet. If temp is true, the caller must remove it.
func releaseCacheDir(baseURL string) (dir string, temp bool, err error) {
	root, err := os.UserCacheDir()
	if err != nil {
		dir, err = os.MkdirTemp("", "cela-release-*")
		return dir, true, err
	}
	key := sha256.Sum256([]byte(strings.TrimRight(baseURL, "/")))
	return filepath.Join(root, "cela", "releases", hex.EncodeToString(key[:8])), false, nil
}

// downloadVerifiedBinary fetches cela-linux-<arch> into cacheDir and checks it against SHA256SUMS.
// A cached binary is checked again, because the release or the file may have changed since.
func downloadVerifiedBinary(baseURL, arch, cacheDir string) (string, error) {
	name := "cela-linux-" + arch
	dest := filepath.Join(cacheDir, name)
	baseURL = strings.TrimRight(baseURL, "/")

	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", err
	}
	// Separate from other cela processes that use the same cache, so they cannot damage each other's files.
	tmpDir, err := os.MkdirTemp(cacheDir, ".download-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	sumsPath := filepath.Join(tmpDir, "SHA256SUMS")
	if _, err := downloadFile(baseURL+"/SHA256SUMS", sumsPath); err != nil {
		return "", err
	}
	sums, err := os.ReadFile(sumsPath)
	if err != nil {
		return "", err
	}
	want := ""
	for line := range strings.Lines(string(sums)) {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			want = strings.ToLower(fields[0])
			break
		}
	}
	if want == "" {
		return "", fmt.Errorf("checksum entry not found for %s in SHA256SUMS", name)
	}

	if got, err := fileSHA256(dest); err == nil && got == want {
		fmt.Printf("using cached %s\n", dest)
		return dest, nil
	}

	fmt.Printf("downloading %s/%s\n", baseURL, name)
	partial := filepath.Join(tmpDir, name)
	got, err := downloadFile(baseURL+"/"+name, partial)
	if err != nil {
		return "", err
	}
	if got != want {
		return "", fmt.Errorf("checksum mismatch for %s: expected %s, got %s", name, want, got)
	}
	if err := os.Rename(partial, dest); err != nil {
		return "", err
	}
	return dest, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// downloadProgress is a writer that shows on stderr how much was written to it.
type downloadProgress struct {
	done, total int64 // total is -1 if unknown
	lastShown   time.Time
	shown       bool
}

func (p *downloadProgress) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	// Small files finish before the first update and show nothing.
	if time.Since(p.lastShown) >= 200*time.Millisecond {
		p.show()
	}
	return len(b), nil
}

func (p *downloadProgress) show() {
	p.lastShown, p.shown = time.Now(), true
	fmt.Fprintf(os.Stderr, "\r  %.1f MB", float64(p.done)/1e6)
	if p.total > 0 {
		fmt.Fprintf(os.Stderr, " of %.1f MB", float64(p.total)/1e6)
	}
}

func (p *downloadProgress) finish() {
	if p.shown {
		p.show()
		fmt.Fprintln(os.Stderr)
	}
}

// downloadFile saves url to path and returns the SHA-256 of the content as hex.
func downloadFile(url, path string) (string, error) {
	hc := &http.Client{Timeout: 15 * time.Minute}
	resp, err := hc.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	w := io.MultiWriter(f, h)
	if term.IsTerminal(int(os.Stderr.Fd())) {
		p := &downloadProgress{total: resp.ContentLength, lastShown: time.Now()}
		defer p.finish()
		w = io.MultiWriter(w, p)
	}
	_, copyErr := io.Copy(w, resp.Body)
	if err := errors.Join(copyErr, f.Close()); err != nil {
		return "", fmt.Errorf("download %s: %w", url, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func formatURLHost(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return "[" + host + "]"
	}
	return host
}

// scpTarget brackets an IPv6 host, whose colons scp would otherwise take for the path separator.
func scpTarget(target string) string {
	if user, host, ok := strings.Cut(target, "@"); ok {
		return user + "@" + formatURLHost(host)
	}
	return formatURLHost(target)
}
