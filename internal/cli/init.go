package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gscode1/cela2/internal/pki"
	"go.yaml.in/yaml/v3"
)

type initNode struct {
	target  string // e.g. root@192.168.7.69
	host    string // e.g. 192.168.7.69
	name    string // e.g. cela-1
	arch    string // e.g. aarch64
	useSudo bool   // SSH user is not root
	binPath string // local path of the Linux binary to install
	cert    []byte
	key     []byte
}

const (
	defaultVersion = "v0.1.0-alpha"
	releasesURL    = "https://github.com/gscode1/cela2/releases/download/"
)

var sshBaseArgs = []string{
	"-o", "BatchMode=yes",
	"-o", "StrictHostKeyChecking=accept-new",
	"-o", "ConnectTimeout=5",
}

func cmdInit(defaultCfgPath string, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	binPath := fs.String("binary", "", "path to Linux cela binary to install (default: download the release binary matching each host)")
	version := fs.String("version", envOr("CELA_VERSION", defaultVersion), "release version to download (env CELA_VERSION)")
	baseURL := fs.String("base-url", os.Getenv("CELA_BASE_URL"), "release download URL (env CELA_BASE_URL, default "+releasesURL+"<version>)")
	cfgPath := fs.String("config", defaultCfgPath, "output path for laptop config YAML")
	reset := fs.Bool("reset", false, "wipe /var/lib/cela and /run/cela before initializing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	hosts := fs.Args()
	if len(hosts) != 1 && len(hosts) != 3 {
		return errors.New("usage: cela init [--binary path] [--version v] [--base-url url] [--config path] [--reset] <user@m1> [<user@m2> <user@m3>]")
	}
	singleNode := len(hosts) == 1
	if *binPath != "" {
		if st, err := os.Stat(*binPath); err != nil || st.IsDir() {
			return fmt.Errorf("invalid --binary %q", *binPath)
		}
	}
	if *baseURL == "" {
		*baseURL = releasesURL + *version
	}
	if *cfgPath == "" {
		return errors.New("--config path is required")
	}

	nodes := make([]initNode, len(hosts))
	seenNames := make(map[string]bool)
	for i, target := range hosts {
		host := target
		if _, after, ok := strings.Cut(target, "@"); ok {
			host = after
		}
		if host == "" {
			return fmt.Errorf("invalid host target %q", target)
		}
		name, arch, useSudo, err := checkRemoteHost(target)
		if err != nil {
			return fmt.Errorf("host check %s failed: %w", target, err)
		}
		if seenNames[name] {
			return fmt.Errorf("duplicate node hostname %q", name)
		}
		seenNames[name] = true
		nodes[i] = initNode{target: target, host: host, name: name, arch: arch, useSudo: useSudo, binPath: *binPath}
		fmt.Printf("checked %s (name=%s arch=%s)\n", target, name, arch)
	}

	// Download everything before touching any node, so a bad release never leaves a half-installed cluster.
	if *binPath == "" {
		cacheDir, err := os.MkdirTemp("", "cela-init-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(cacheDir)
		for i := range nodes {
			arch, err := archFromUname(nodes[i].arch)
			if err != nil {
				return fmt.Errorf("%s: %w", nodes[i].target, err)
			}
			nodes[i].binPath, err = downloadVerifiedBinary(*baseURL, arch, cacheDir)
			if err != nil {
				return fmt.Errorf("download binary for %s: %w", nodes[i].target, err)
			}
		}
	}

	// Reuse existing CA, admin key, and secrets key on re-init so secrets stay decryptable.
	var (
		caCert     *x509.Certificate
		caKey      *ecdsa.PrivateKey
		caCertPEM  []byte
		caKeyPEM   []byte
		adminKey   string
		secretsKey string
		reused     bool
	)
	if !*reset {
		caCert, caKey, caCertPEM, caKeyPEM, adminKey, secretsKey, reused = loadExistingClusterKeys(nodes[0])
	}
	if !reused {
		var err error
		caCert, caKey, caCertPEM, caKeyPEM, err = pki.GenerateCA()
		if err != nil {
			return fmt.Errorf("generate CA: %w", err)
		}
		adminKey, err = pki.GenerateAdminKey()
		if err != nil {
			return fmt.Errorf("generate admin key: %w", err)
		}
		secretsKey, err = pki.GenerateSecretsKey()
		if err != nil {
			return fmt.Errorf("generate secrets key: %w", err)
		}
	} else {
		fmt.Printf("reusing existing CA, admin key, and secrets key from %s\n", nodes[0].target)
	}

	clusterParts := make([]string, 0, len(nodes))
	endpoints := make([]string, 0, len(nodes))
	for i := range nodes {
		certPEM, keyPEM, err := pki.IssueNodeCert(caCert, caKey, nodes[i].name, []string{nodes[i].host})
		if err != nil {
			return fmt.Errorf("issue cert for %s: %w", nodes[i].name, err)
		}
		nodes[i].cert = certPEM
		nodes[i].key = keyPEM
		peerHost := formatURLHost(nodes[i].host)
		if !singleNode {
			clusterParts = append(clusterParts, fmt.Sprintf("%s=https://%s:2380", nodes[i].name, peerHost))
		}
		endpoints = append(endpoints, fmt.Sprintf("https://%s:8443", peerHost))
	}
	initialCluster := strings.Join(clusterParts, ",")

	// Install binary, PKI, and systemd units on each node.
	for i := range nodes {
		if err := installNode(nodes[i], caCertPEM, caKeyPEM, adminKey, secretsKey, initialCluster, singleNode, *reset); err != nil {
			return fmt.Errorf("install %s (%s): %w", nodes[i].name, nodes[i].target, err)
		}
		fmt.Printf("installed %s (%s)\n", nodes[i].name, nodes[i].target)
	}

	// Start cela.service on all 3 nodes concurrently so etcd forms quorum immediately.
	if err := runParallelNodes(nodes, func(n initNode) error {
		return sshRun(n.target, sudoPrefix(n.useSudo)+"systemctl start cela.service", nil)
	}); err != nil {
		return fmt.Errorf("start cela.service: %w", err)
	}

	// Wait for /healthz (implies embedded etcd ReadyNotify completed) on all 3 nodes.
	if err := waitClusterHealth(endpoints, caCertPEM, 60*time.Second); err != nil {
		return err
	}

	// Start cela-sandbox.service on all 3 nodes.
	if err := runParallelNodes(nodes, func(n initNode) error {
		return sshRun(n.target, sudoPrefix(n.useSudo)+"systemctl start cela-sandbox.service", nil)
	}); err != nil {
		return fmt.Errorf("start cela-sandbox.service: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(*cfgPath), 0o700); err != nil {
		return err
	}
	cfgRaw, err := yaml.Marshal(Config{
		Endpoints: endpoints,
		CACert:    string(caCertPEM),
		AdminKey:  adminKey,
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(*cfgPath, cfgRaw, 0o600); err != nil {
		return err
	}

	if singleNode {
		fmt.Printf("single-node cluster ready (%s, local state enabled, no failover)\nconfig written to %s\n", strings.Join(endpoints, ", "), *cfgPath)
	} else {
		fmt.Printf("cluster ready (%s)\nconfig written to %s\n", strings.Join(endpoints, ", "), *cfgPath)
	}
	return nil
}

func loadExistingClusterKeys(n initNode) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, string, string, bool) {
	sudo := sudoPrefix(n.useSudo)
	caCertRaw, err := sshOutput(n.target, sudo+"cat /var/lib/cela/pki/ca.crt")
	if err != nil {
		return nil, nil, nil, nil, "", "", false
	}
	caKeyRaw, err := sshOutput(n.target, sudo+"cat /var/lib/cela/pki/ca.key")
	if err != nil {
		return nil, nil, nil, nil, "", "", false
	}
	adminRaw, err := sshOutput(n.target, sudo+"cat /var/lib/cela/pki/admin.key")
	if err != nil {
		return nil, nil, nil, nil, "", "", false
	}
	secRaw, err := sshOutput(n.target, sudo+"cat /etc/cela/secrets.key")
	if err != nil {
		return nil, nil, nil, nil, "", "", false
	}
	cb, _ := pem.Decode([]byte(caCertRaw))
	kb, _ := pem.Decode([]byte(caKeyRaw))
	if cb == nil || kb == nil {
		return nil, nil, nil, nil, "", "", false
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, nil, nil, "", "", false
	}
	caKey, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, nil, nil, "", "", false
	}
	adminKey := strings.TrimSpace(adminRaw)
	secretsKey := strings.TrimSpace(secRaw)
	if adminKey == "" {
		return nil, nil, nil, nil, "", "", false
	}
	if _, err := pki.ParseSecretsKey(secretsKey); err != nil {
		return nil, nil, nil, nil, "", "", false
	}
	return caCert, caKey, []byte(caCertRaw), []byte(caKeyRaw), adminKey, secretsKey, true
}

// checkRemoteHost verifies host prerequisites, installing bubblewrap if it is missing.
func checkRemoteHost(target string) (name, arch string, useSudo bool, err error) {
	script := `set -e
test -e /dev/kvm || { echo "missing /dev/kvm" >&2; exit 1; }
test -f /sys/fs/cgroup/cgroup.controllers || { echo "cgroup v2 required" >&2; exit 1; }
uid=$(id -u)
sudo=""
if [ "$uid" != 0 ]; then
  sudo -n true >&2 || { echo "non-root SSH user needs passwordless sudo (sudo -n true failed)" >&2; exit 1; }
  sudo="sudo -n "
fi
if ! command -v bwrap >/dev/null 2>&1; then
  if command -v dnf >/dev/null 2>&1; then
    ${sudo}dnf install -y bubblewrap >&2 || { echo "installing bubblewrap with dnf failed" >&2; exit 1; }
  elif command -v apt-get >/dev/null 2>&1; then
    { ${sudo}apt-get update -qq && ${sudo}apt-get install -y -qq bubblewrap; } >&2 || { echo "installing bubblewrap with apt-get failed" >&2; exit 1; }
  else
    echo "bubblewrap (bwrap) not installed and neither dnf nor apt-get found" >&2; exit 1
  fi
  command -v bwrap >/dev/null 2>&1 || { echo "bwrap still missing after installing bubblewrap" >&2; exit 1; }
fi
printf '%s %s %s\n' "$(hostname -s)" "$(uname -m)" "$uid"`
	// Run under sh: the login shell may be one that does not word-split ${sudo}.
	out, err := sshOutput(target, "sh -c "+shellQuote(script))
	if err != nil {
		return "", "", false, err
	}
	fields := strings.Fields(out)
	if len(fields) != 3 {
		return "", "", false, fmt.Errorf("unexpected host check output: %q", out)
	}
	return fields[0], fields[1], fields[2] != "0", nil
}

func installNode(n initNode, caCertPEM, caKeyPEM []byte, adminKey, secretsKey, initialCluster string, singleNode, reset bool) error {
	sudo := sudoPrefix(n.useSudo)
	prep := sudo + "systemctl stop cela-sandbox.service cela.service 2>/dev/null || true"
	if reset {
		prep += "; " + sudo + "rm -rf /var/lib/cela /run/cela /etc/cela/secrets.key"
	}
	prep += "; " + sudo + "mkdir -p /var/lib/cela/pki /etc/cela && " + sudo + "chmod 0700 /var/lib/cela /var/lib/cela/pki /etc/cela"
	if err := sshRun(n.target, prep, nil); err != nil {
		return fmt.Errorf("prepare dirs: %w", err)
	}

	// Upload to /tmp because a non-root SSH user cannot write to /usr/local/bin.
	tmpBin := fmt.Sprintf("/tmp/cela.new.%d", os.Getpid())
	scpArgs := append(append([]string(nil), sshBaseArgs...), n.binPath, n.target+":"+tmpBin)
	if out, err := exec.Command("scp", scpArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("scp binary: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// mv keeps the uploader's ownership; systemd runs this file as root, so only root may own it.
	install := fmt.Sprintf("%[1]smv %[2]s /usr/local/bin/cela && %[1]schown root:root /usr/local/bin/cela && %[1]schmod 0755 /usr/local/bin/cela", sudo, tmpBin)
	if err := sshRun(n.target, install, nil); err != nil {
		return fmt.Errorf("install binary: %w", err)
	}

	if err := sshWriteFile(n.target, "/var/lib/cela/pki/ca.crt", caCertPEM, "0644", n.useSudo); err != nil {
		return err
	}
	if err := sshWriteFile(n.target, "/var/lib/cela/pki/ca.key", caKeyPEM, "0600", n.useSudo); err != nil {
		return err
	}
	if err := sshWriteFile(n.target, "/var/lib/cela/pki/server.crt", n.cert, "0644", n.useSudo); err != nil {
		return err
	}
	if err := sshWriteFile(n.target, "/var/lib/cela/pki/server.key", n.key, "0600", n.useSudo); err != nil {
		return err
	}
	if err := sshWriteFile(n.target, "/var/lib/cela/pki/admin.key", []byte(adminKey+"\n"), "0600", n.useSudo); err != nil {
		return err
	}
	if err := sshWriteFile(n.target, "/etc/cela/secrets.key", []byte(secretsKey+"\n"), "0600", n.useSudo); err != nil {
		return err
	}

	peerHost := formatURLHost(n.host)
	var execLine string
	if singleNode {
		execLine = fmt.Sprintf("/usr/local/bin/cela server --name %s --listen 0.0.0.0:8443 --advertise-url https://%s:8443 --secrets-key /etc/cela/secrets.key --allow-local-state --data-dir /var/lib/cela --run-dir /run/cela", n.name, peerHost)
	} else {
		execLine = fmt.Sprintf("/usr/local/bin/cela server --name %s --listen 0.0.0.0:8443 --advertise-url https://%s:8443 --peer-url https://%s:2380 --initial-cluster %s --peer-tls --secrets-key /etc/cela/secrets.key --data-dir /var/lib/cela --run-dir /run/cela", n.name, peerHost, peerHost, initialCluster)
	}
	celaUnit := fmt.Sprintf(`[Unit]
Description=Cela 2.0 control plane and egress proxy
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s
OOMScoreAdjust=-500
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`, execLine)

	sandboxUnit := `[Unit]
Description=Cela 2.0 sandbox runtime (isolated network)
After=cela.service
Requires=cela.service

[Service]
ExecStart=/usr/local/bin/cela sandbox --control-sock /run/cela/sandboxd.sock --proxy-sock /run/cela/proxy.sock --bridge-addr 127.0.0.1:3128 --home-dir /var/lib/cela/boxlite --kernel-path /var/lib/cela/krunfw-Image-arm64
PrivateNetwork=yes
Delegate=yes
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`
	if err := sshWriteFile(n.target, "/etc/systemd/system/cela.service", []byte(celaUnit), "0644", n.useSudo); err != nil {
		return err
	}
	if err := sshWriteFile(n.target, "/etc/systemd/system/cela-sandbox.service", []byte(sandboxUnit), "0644", n.useSudo); err != nil {
		return err
	}

	enableCmd := "(" + sudo + "restorecon -q /usr/local/bin/cela /etc/cela/secrets.key /etc/systemd/system/cela.service /etc/systemd/system/cela-sandbox.service 2>/dev/null || true) && " + sudo + "systemctl daemon-reload && " + sudo + "systemctl enable cela.service cela-sandbox.service"
	return sshRun(n.target, enableCmd, nil)
}

func waitClusterHealth(endpoints []string, caCertPEM []byte, timeout time.Duration) error {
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
	pending := make(map[string]bool, len(endpoints))
	for _, ep := range endpoints {
		pending[ep] = true
	}
	var lastErr error
	for len(pending) > 0 && time.Now().Before(deadline) {
		for ep := range pending {
			resp, err := hc.Get(ep + "/healthz")
			if err != nil {
				lastErr = fmt.Errorf("%s: %w", ep, err)
				continue
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				delete(pending, ep)
				fmt.Printf("healthy %s\n", ep)
			} else {
				lastErr = fmt.Errorf("%s: HTTP %d", ep, resp.StatusCode)
			}
		}
		if len(pending) > 0 {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if len(pending) > 0 {
		return fmt.Errorf("timed out waiting for cluster health (last error: %v)", lastErr)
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

func sshRun(target, script string, stdin []byte) error {
	args := append(append([]string(nil), sshBaseArgs...), target, script)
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

func sshOutput(target, script string) (string, error) {
	args := append(append([]string(nil), sshBaseArgs...), target, script)
	cmd := exec.Command("ssh", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func sshWriteFile(target, remotePath string, data []byte, mode string, useSudo bool) error {
	// Stream file content over stdin so secrets never appear in process arguments or temp files.
	return sshRun(target, writeFileCommand(remotePath, mode, useSudo), data)
}

func writeFileCommand(remotePath, mode string, useSudo bool) string {
	// The redirect must run inside the sudo'd shell; outside it would use the SSH user's permissions.
	return fmt.Sprintf(`%ssh -c 'umask 077 && cat > "$1" && chmod "$2" "$1"' _ %s %s`,
		sudoPrefix(useSudo), shellQuote(remotePath), shellQuote(mode))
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

// downloadVerifiedBinary fetches cela-linux-<arch> into cacheDir and checks it against SHA256SUMS.
// The final name only ever holds a verified binary, so its presence is a cache hit.
func downloadVerifiedBinary(baseURL, arch, cacheDir string) (string, error) {
	name := "cela-linux-" + arch
	dest := filepath.Join(cacheDir, name)
	if _, err := os.Stat(dest); err == nil {
		return dest, nil
	}
	baseURL = strings.TrimRight(baseURL, "/")

	sumsPath := filepath.Join(cacheDir, "SHA256SUMS")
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

	fmt.Printf("downloading %s/%s\n", baseURL, name)
	partial := dest + ".partial"
	defer os.Remove(partial)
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
	_, copyErr := io.Copy(io.MultiWriter(f, h), resp.Body)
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
