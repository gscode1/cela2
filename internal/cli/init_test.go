package cli

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestArchFromUname(t *testing.T) {
	for in, want := range map[string]string{
		"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64",
	} {
		if got, err := archFromUname(in); err != nil || got != want {
			t.Errorf("archFromUname(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "riscv64", "armv7l"} {
		if got, err := archFromUname(in); err == nil {
			t.Errorf("archFromUname(%q) = %q, want error", in, got)
		}
	}
}

func TestSudoPrefix(t *testing.T) {
	if got := sudoPrefix(false); got != "" {
		t.Errorf("sudoPrefix(false) = %q", got)
	}
	if got := sudoPrefix(true); got != "sudo -n " {
		t.Errorf("sudoPrefix(true) = %q", got)
	}
}

func TestWriteFileCommand(t *testing.T) {
	if got := writeFileCommand("/etc/x", "0600", 1, true); !strings.HasPrefix(got, "sudo -n sh -c ") {
		t.Errorf("sudo command = %q", got)
	}

	// Run it through a real shell, as sshd would, with a path that breaks naive quoting.
	dir := t.TempDir()
	path := filepath.Join(dir, `a'b "$(touch pwned)" c`)
	cmd := exec.Command("sh", "-c", writeFileCommand(path, "0640", len("secret\n"), false))
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader("secret\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run: %v: %s", err, out)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "secret\n" {
		t.Fatalf("content = %q, %v", data, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Errorf("mode = %o, want 640", st.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Error("path was evaluated by the shell")
	}

	// A dropped connection ends stdin early, which must not damage the existing file.
	cmd = exec.Command("sh", "-c", writeFileCommand(path, "0600", len("new secret\n"), false))
	cmd.Stdin = strings.NewReader("new se")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "cut short") {
		t.Errorf("short write = %q, %v; want an error", out, err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "secret\n" {
		t.Errorf("content after short write = %q, %v", data, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("files left behind: %v, %v", entries, err)
	}
}

func TestStageBinaryCommand(t *testing.T) {
	if got := stageBinaryCommand("/tmp/a", "/usr/local/bin/b", true); !strings.HasPrefix(got, "sudo -n sh -c ") {
		t.Errorf("sudo command = %q", got)
	}
	// Tests do not run as root, so chown is replaced by a stub.
	stubs := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubs, "chown"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, binary string
		err          string
	}{
		// Like the real command, it prints its flags to stderr and exits with 1.
		{"runs", "#!/bin/sh\n[ \"$*\" = 'server -h' ] && printf '  -advertise-url string\\n  -etcd-client-url string\\n' >&2\nexit 1\n", ""},
		{"older release", "#!/bin/sh\necho '  -advertise-url string' >&2\nexit 1\n", "older than this cela CLI"},
		{"glibc mismatch", "#!/bin/sh\necho \"version 'GLIBC_2.38' not found\" >&2\nexit 1\n", "GLIBC_2.38"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			uploaded, staged := filepath.Join(dir, "uploaded"), filepath.Join(dir, "staged")
			if err := os.WriteFile(uploaded, []byte(tt.binary), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-c", stageBinaryCommand(uploaded, staged, false))
			cmd.Env = append(os.Environ(), "PATH="+stubs+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if _, statErr := os.Stat(uploaded); statErr == nil {
				t.Error("uploaded file left behind")
			}
			st, statErr := os.Stat(staged)
			if tt.err == "" {
				if err != nil || statErr != nil || st.Mode().Perm() != 0o755 {
					t.Errorf("run = %q, %v; staged = %v, %v", out, err, st, statErr)
				}
				return
			}
			if err == nil || !strings.Contains(string(out), tt.err) {
				t.Errorf("run = %q, %v; want %q", out, err, tt.err)
			}
			if statErr == nil {
				t.Error("refused binary left behind")
			}
		})
	}
}

func TestWritePrivateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(path, []byte("admin_key: x\n")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "admin_key: x\n" {
		t.Errorf("content = %q, %v", data, err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v; want 600", st.Mode(), err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("files left behind: %v, %v", entries, err)
	}
}

// releaseServer serves SHA256SUMS and the same binary for every arch, counting binary downloads.
func releaseServer(t *testing.T, sums string, binary []byte) (url string, binaryHits *atomic.Int32) {
	t.Helper()
	binaryHits = new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/SHA256SUMS" {
			_, _ = w.Write([]byte(sums))
			return
		}
		binaryHits.Add(1)
		_, _ = w.Write(binary)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, binaryHits
}

func assertNoBinary(t *testing.T, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, "cela-linux-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("unverified files left behind: %v", left)
	}
}

func TestDownloadVerifiedBinary(t *testing.T) {
	binary := []byte("fake binary")
	sum := sha256.Sum256(binary)
	// One plain entry and one with the "*" binary-mode prefix.
	sums := fmt.Sprintf("%x  cela-linux-amd64\n%x *cela-linux-arm64\n", sum, sum)
	url, hits := releaseServer(t, sums, binary)
	dir := t.TempDir()

	for i, arch := range []string{"arm64", "amd64"} {
		var first string
		for range 2 {
			path, err := downloadVerifiedBinary(url, arch, dir)
			if err != nil {
				t.Fatalf("%s: %v", arch, err)
			}
			if first != "" && path != first {
				t.Errorf("%s: cached path %q differs from %q", arch, path, first)
			}
			first = path
			if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, binary) {
				t.Errorf("%s: content = %q, %v", arch, data, err)
			}
			if got, want := hits.Load(), int32(i+1); got != want {
				t.Errorf("%s: binary downloads = %d, want %d", arch, got, want)
			}
		}
	}
}

func TestDownloadVerifiedBinaryMismatch(t *testing.T) {
	sums := strings.Repeat("0", 64) + "  cela-linux-arm64\n"
	url, _ := releaseServer(t, sums, []byte("tampered"))
	dir := t.TempDir()
	_, err := downloadVerifiedBinary(url, "arm64", dir)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v, want checksum mismatch", err)
	}
	assertNoBinary(t, dir)
}

func TestDownloadVerifiedBinaryMissingEntry(t *testing.T) {
	sums := strings.Repeat("0", 64) + "  cela-linux-amd64\n"
	url, hits := releaseServer(t, sums, []byte("binary"))
	dir := t.TempDir()
	_, err := downloadVerifiedBinary(url, "arm64", dir)
	if err == nil || !strings.Contains(err.Error(), "checksum entry not found") {
		t.Fatalf("err = %v, want missing entry", err)
	}
	if hits.Load() != 0 {
		t.Error("binary downloaded without a checksum to verify it against")
	}
	assertNoBinary(t, dir)
}

func TestDownloadVerifiedBinaryRechecksCache(t *testing.T) {
	binary := []byte("fake binary")
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		if r.URL.Path == "/SHA256SUMS" {
			fmt.Fprintf(w, "%x  cela-linux-arm64\n", sha256.Sum256(binary))
			return
		}
		_, _ = w.Write(binary)
	}))
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "not", "created", "yet")
	dest := filepath.Join(dir, "cela-linux-arm64")

	for _, tt := range []struct {
		name     string
		tamper   bool
		requests string
		out      string
	}{
		{"empty cache", false, "/SHA256SUMS /cela-linux-arm64", "downloading " + srv.URL + "/cela-linux-arm64\n"},
		{"valid", false, "/SHA256SUMS", "using cached " + dest + "\n"},
		{"tampered", true, "/SHA256SUMS /cela-linux-arm64", "downloading " + srv.URL + "/cela-linux-arm64\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requests = nil
			if tt.tamper {
				if err := os.WriteFile(dest, []byte("tampered"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var path string
			out, err := captureStdout(t, func() (err error) {
				path, err = downloadVerifiedBinary(srv.URL, "arm64", dir)
				return err
			})
			if err != nil || path != dest || out != tt.out {
				t.Errorf("got %q, %v, output %q; want %q, output %q", path, err, out, dest, tt.out)
			}
			if got := strings.Join(requests, " "); got != tt.requests {
				t.Errorf("requests = %q, want %q", got, tt.requests)
			}
			if data, err := os.ReadFile(dest); err != nil || !bytes.Equal(data, binary) {
				t.Errorf("content = %q, %v", data, err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Errorf("files left behind: %v, %v", entries, err)
			}
		})
	}
}

func TestReleaseCacheDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", "")
	seen := make(map[string]bool)
	for _, url := range []string{"https://a/v1", "https://b/v1", "https://a/v2"} {
		dir, temp, err := releaseCacheDir(url)
		if err != nil || temp || !strings.HasPrefix(dir, home) || seen[dir] {
			t.Errorf("releaseCacheDir(%q) = %q, %v, %v; want a new path in %s", url, dir, temp, err, home)
		}
		seen[dir] = true
		if again, _, _ := releaseCacheDir(url + "/"); again != dir {
			t.Errorf("%s/: got %q, want %q", url, again, dir)
		}
	}

	t.Setenv("HOME", "") // makes os.UserCacheDir fail
	dir, temp, err := releaseCacheDir("https://a/v1")
	if err != nil || !temp {
		t.Fatalf("without a cache dir: %q, %v, %v; want a temporary one", dir, temp, err)
	}
	defer os.RemoveAll(dir)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		t.Errorf("temporary dir: %v, %v", st, err)
	}
}

func TestBinarySourceValidate(t *testing.T) {
	if defaultVersion != "" {
		t.Errorf("source builds must have no default version, got %q", defaultVersion)
	}
	err := (&binarySource{}).validate()
	for _, want := range []string{"built from source", "--binary <path>", "--version <tag>", "--base-url <url>"} {
		wantErr(t, err, want)
	}
	for _, b := range []binarySource{{path: os.Args[0]}, {version: "v1"}, {baseURL: "https://a"}} {
		if err := b.validate(); err != nil {
			t.Errorf("%+v: %v", b, err)
		}
	}
}

func TestVersionFlagWinsOverBaseURLEnv(t *testing.T) {
	const envURL, flagURL = "https://env.example/r", "https://flag.example/r"
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"env only", nil, envURL},
		{"version flag", []string{"--version", "v9"}, releasesURL + "v9"},
		{"base URL flag", []string{"--base-url", flagURL}, flagURL},
		{"both flags", []string{"--version", "v9", "--base-url", flagURL}, flagURL},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CELA_BASE_URL", envURL)
			t.Setenv("CELA_VERSION", "v1")
			fs := flag.NewFlagSet("init", flag.ContinueOnError)
			var bin binarySource
			bin.addFlags(fs)
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			bin.applyPrecedence(fs)
			if got := bin.releaseURL(); got != tt.want {
				t.Errorf("release URL = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInitRefusesMixedArchitectures(t *testing.T) {
	logPath := fakeSSH(t)
	// Answers only the host check; the log shows whether anything came after it.
	const script = `#!/bin/sh
echo call >> "$CELA_TEST_LOG"
case "$*" in
*root@10.0.0.1*) echo m1 aarch64 0 ;;
*root@10.0.0.2*) echo m2 x86_64 0 ;;
*) echo m3 aarch64 0 ;;
esac
`
	if err := os.WriteFile(filepath.Join(filepath.Dir(logPath), "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	err := cmdInit(filepath.Join(t.TempDir(), "config.yaml"), []string{"--version", "v1", "root@10.0.0.1", "root@10.0.0.2", "root@10.0.0.3"})
	wantErr(t, err, "root@10.0.0.2 has CPU architecture x86_64 but root@10.0.0.1 has aarch64: all nodes must match")
	if log, err := os.ReadFile(logPath); err != nil || string(log) != "call\ncall\n" {
		t.Errorf("log = %q, %v; want only two host checks", log, err)
	}
}

func TestSSHDetectsDeadConnections(t *testing.T) {
	args := strings.Join(sshBaseArgs, " ")
	for _, want := range []string{"-o ServerAliveInterval=5", "-o ServerAliveCountMax=3"} {
		if !strings.Contains(args, want) {
			t.Errorf("ssh args %q lack %q", args, want)
		}
	}
	if strings.Contains(args, "accept-new") {
		t.Errorf("default ssh args %q must not bypass host key verification", args)
	}
	if got := strings.Join(sshArgsFor(true), " "); !strings.Contains(got, "-o StrictHostKeyChecking=accept-new") {
		t.Errorf("acceptHostKeys ssh args %q lack accept-new", got)
	}
}

func TestIsUnknownHostKeyError(t *testing.T) {
	if !isUnknownHostKeyError(errors.New("No ED25519 host key is known. Host key verification failed.")) {
		t.Error("expected unknown host key error to match")
	}
	if isUnknownHostKeyError(errors.New("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! Host key verification failed.")) {
		t.Error("changed host key must never be treated as unknown")
	}
	if isUnknownHostKeyError(errors.New("Permission denied (publickey)")) {
		t.Error("unrelated error matched")
	}
}

func TestInitRefusesUnresolvableHost(t *testing.T) {
	logPath := fakeSSH(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	err := cmdInit(cfgPath, []string{"--version", "v1", "root@10.0.0.1", "root@10.0.0.2", "root@no-such-host.invalid"})
	wantErr(t, err, `host "no-such-host.invalid" does not resolve`)
	if log, err := os.ReadFile(logPath); err == nil {
		t.Errorf("contacted a host: %s", log)
	}
}

func TestCheckResolvableHost(t *testing.T) {
	noLookup := func(host string) ([]string, error) {
		t.Errorf("looked up %s", host)
		return nil, nil
	}
	for _, ip := range []string{"192.168.7.69", "fd00::1"} {
		if err := checkResolvableHost(ip, noLookup); err != nil {
			t.Errorf("%s: %v", ip, err)
		}
	}
	if err := checkResolvableHost("cela-1.lan", func(string) ([]string, error) { return []string{"10.0.0.1"}, nil }); err != nil {
		t.Errorf("resolvable: %v", err)
	}
	for _, lookupErr := range []error{errors.New("no such host"), nil} {
		err := checkResolvableHost("m1", func(string) ([]string, error) { return nil, lookupErr })
		wantErr(t, err, `host "m1" does not resolve (SSH config aliases cannot be advertised to peers; pass an IP address or DNS name)`)
	}
}

func TestBackupConfigIfDifferentCA(t *testing.T) {
	keys, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	other, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	writeCA := func(pem []byte) string {
		path := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(path, pem, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	config := func(caCert string) string {
		path := writeConfig(t, Config{Endpoints: []string{"https://a:8443"}, CACert: caCert, AdminKey: "old"})
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for _, tt := range []struct {
		name, content string // no file if content is empty
		backup        bool
	}{
		{"missing", "", false},
		{"same CA", config(string(keys.caCertPEM)), false},
		{"same CA by path", config(writeCA(keys.caCertPEM)), false},
		{"different CA", config(string(other.caCertPEM)), true},
		{"different CA by path", config(writeCA(other.caCertPEM)), true},
		{"no CA", config(""), true},
		{"not YAML", "\tadmin_key: [", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if tt.content != "" {
				if err := os.WriteFile(path, []byte(tt.content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var got string
			out, err := captureStdout(t, func() (err error) {
				got, err = backupConfigIfDifferentCA(path, keys.caCert)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			if !tt.backup {
				if backups, _ := filepath.Glob(path + ".bak*"); got != "" || out != "" || len(backups) != 0 {
					t.Errorf("got %q, output %q, files %q; want no backup", got, out, backups)
				}
				return
			}
			if !regexp.MustCompile(`^\.bak\.\d{8}T\d{6}Z$`).MatchString(strings.TrimPrefix(got, path)) || out != "backed up previous config to "+got+"\n" {
				t.Errorf("got %q, output %q", got, out)
			}
			if data, err := os.ReadFile(got); err != nil || string(data) != tt.content {
				t.Errorf("backup = %q, %v; want %q", data, err, tt.content)
			}
			if st, err := os.Stat(got); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("backup stat = %v, %v; want mode 600", st, err)
			}
		})
	}
}

func TestBackupConfigKeepsEarlierBackups(t *testing.T) {
	keys, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	backups := make(map[string]string) // content by path
	// Fast enough that several backups share a timestamp.
	for i := range 4 {
		content := fmt.Sprintf("admin_key: key-%d\n", i)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		backup, err := backupConfigIfDifferentCA(path, keys.caCert)
		if err != nil {
			t.Fatal(err)
		}
		backups[backup] = content
	}
	if len(backups) != 4 {
		t.Errorf("backups = %q, want 4 different files", backups)
	}
	for backup, want := range backups {
		if got, err := os.ReadFile(backup); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", backup, got, err, want)
		}
	}
}

// Loopback fails at once: even if something listens on :8443 here, its certificate is not from this CA.
func TestWaitClusterHealthListsPendingEndpoints(t *testing.T) {
	keys, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	err = waitClusterHealth([]initNode{{host: "localhost"}, {host: "::1"}, {host: "127.0.0.1"}}, keys.caCertPEM, time.Millisecond)
	if err == nil {
		t.Fatal("err = nil, want a timeout")
	}
	lines := strings.Split(err.Error(), "\n")
	want := []string{
		"timed out waiting for cluster health:",
		"  https://127.0.0.1:8443: ",
		"  https://[::1]:8443: ",
		"  https://localhost:8443: ",
		"check 'journalctl -u cela.service' on the node(s) and ensure firewall allows TCP :8443 (and :2380/:2379 between nodes)",
	}
	if len(lines) != len(want) {
		t.Fatalf("err = %v, want %d lines", err, len(want))
	}
	for i, line := range lines {
		if !strings.HasPrefix(line, want[i]) || strings.Contains(line, "not checked") {
			t.Errorf("line %d = %q, want prefix %q and a cause", i, line, want[i])
		}
	}
}

// keyFiles returns freshly generated key files as they are stored on a node.
func keyFiles(t *testing.T) map[string]string {
	t.Helper()
	k, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"/var/lib/cela/pki/ca.crt":    string(k.caCertPEM),
		"/var/lib/cela/pki/ca.key":    string(k.caKeyPEM),
		"/var/lib/cela/pki/admin.key": k.adminKey + "\n",
		"/etc/cela/secrets.key":       k.secretsKey + "\n",
	}
}

func withFile(files map[string]string, path, content string) map[string]string {
	files = maps.Clone(files)
	files[path] = content
	return files
}

func TestLoadExistingClusterKeys(t *testing.T) {
	const (
		caKey      = "/var/lib/cela/pki/ca.key"
		adminKey   = "/var/lib/cela/pki/admin.key"
		secretsKey = "/etc/cela/secrets.key"
	)
	a, b := keyFiles(t), keyFiles(t)
	partial := maps.Clone(a)
	delete(partial, secretsKey)

	tests := []struct {
		name       string
		files      []map[string]string // per node
		unreadable int                 // 1-based node whose reads fail
		source     string              // node to reuse keys from, empty for new keys
		err        string
	}{
		{name: "all missing", files: []map[string]string{nil, nil, nil}},
		{name: "all identical", files: []map[string]string{a, a, a}, source: "n1"},
		{name: "first node missing", files: []map[string]string{nil, a, nil}, source: "n2"},
		{name: "different clusters", files: []map[string]string{a, b, nil}, err: "n1 and n2 differ"},
		{name: "different secrets key", files: []map[string]string{a, nil, withFile(a, secretsKey, b[secretsKey])}, err: "n1 and n3 differ"},
		{name: "partial", files: []map[string]string{a, partial, a}, err: "n2: incomplete, missing " + secretsKey},
		{name: "partial only", files: []map[string]string{partial, nil, nil}, err: "n1: incomplete"},
		{name: "unreadable", files: []map[string]string{a, nil, a}, unreadable: 2, err: "n2: read /var/lib/cela/pki/ca.crt: ssh failed"},
		{name: "corrupt CA key", files: []map[string]string{withFile(a, caKey, "junk")}, err: "not valid PEM"},
		{name: "CA key of another CA", files: []map[string]string{withFile(a, caKey, b[caKey])}, err: "does not belong"},
		{name: "empty admin key", files: []map[string]string{withFile(a, adminKey, "\n")}, err: "admin.key must hold 64 hex characters"},
		{name: "malformed admin key", files: []map[string]string{withFile(a, adminKey, "not-hex\n")}, err: "admin.key must hold 64 hex characters"},
		{name: "truncated secrets key", files: []map[string]string{withFile(a, secretsKey, "abcd")}, err: "secrets key must be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nodes := make([]initNode, len(tt.files))
			files := make(map[string]map[string]string)
			for i := range nodes {
				nodes[i].target = fmt.Sprintf("n%d", i+1)
				files[nodes[i].target] = tt.files[i]
			}
			keys, err := loadExistingClusterKeys(nodes, func(n initNode, path string) (string, bool, error) {
				if tt.unreadable > 0 && n.target == nodes[tt.unreadable-1].target {
					return "", false, errors.New("ssh failed")
				}
				data, ok := files[n.target][path]
				return data, ok, nil
			})
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) || !strings.Contains(err.Error(), "--reset") {
					t.Fatalf("err = %v, want it to contain %q and --reset", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.source == "" {
				if keys != nil {
					t.Fatalf("reused keys from %q, want none", keys.source)
				}
				return
			}
			if keys == nil || keys.source != tt.source {
				t.Fatalf("keys = %+v, want them from %s", keys, tt.source)
			}
			if string(keys.caCertPEM) != a["/var/lib/cela/pki/ca.crt"] || keys.secretsKey+"\n" != a[secretsKey] {
				t.Error("reused keys differ from the installed ones")
			}
		})
	}
}

func TestReadFileCommand(t *testing.T) {
	if got := readFileCommand("/etc/x", true); !strings.HasPrefix(got, "sudo -n sh -c ") {
		t.Errorf("sudo command = %q", got)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "it's a key")
	run := func(path string) (string, error) {
		out, err := exec.Command("sh", "-c", readFileCommand(path, false)).Output()
		return string(out), err
	}
	if out, err := run(path); err != nil || out != missingFileMarker {
		t.Errorf("missing file = %q, %v", out, err)
	}
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(path); err != nil || out != "secret\n" {
		t.Errorf("existing file = %q, %v", out, err)
	}
	if out, err := run(dir); err == nil {
		t.Errorf("unreadable path = %q, want error", out)
	}
}

func TestScpTarget(t *testing.T) {
	for in, want := range map[string]string{
		"root@192.168.7.69": "root@192.168.7.69",
		"root@node1":        "root@node1",
		"node1":             "node1",
		"root@fd00::1":      "root@[fd00::1]",
		"fd00::1":           "[fd00::1]",
	} {
		if got := scpTarget(in); got != want {
			t.Errorf("scpTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPathExistsCommand(t *testing.T) {
	if got := pathExistsCommand("/etc/x", true); !strings.HasPrefix(got, "sudo -n sh -c ") {
		t.Errorf("sudo command = %q", got)
	}
	path := filepath.Join(t.TempDir(), "it's a dir")
	for _, want := range []string{"no", "yes"} {
		if out, err := exec.Command("sh", "-c", pathExistsCommand(path, false)).Output(); err != nil || string(out) != want {
			t.Errorf("output = %q, %v; want %q", out, err, want)
		}
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHostCheckScript(t *testing.T) {
	for _, requireSandbox := range []bool{true, false} {
		script := hostCheckScript(requireSandbox)
		if out, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
			t.Errorf("requireSandbox=%v: syntax error: %v: %s", requireSandbox, err, out)
		}
		for _, sandboxOnly := range []string{"/dev/kvm", "bwrap", "bubblewrap"} {
			if got := strings.Contains(script, sandboxOnly); got != requireSandbox {
				t.Errorf("requireSandbox=%v: contains %s = %v", requireSandbox, sandboxOnly, got)
			}
		}
		for _, always := range []string{"cgroup.controllers", "sudo -n true", "hostname -s", "uname -m"} {
			if !strings.Contains(script, always) {
				t.Errorf("requireSandbox=%v: missing %s", requireSandbox, always)
			}
		}
	}
}

func TestCheckExistingEtcd(t *testing.T) {
	for _, tt := range []struct {
		name     string
		nodes    int
		etcd     string // targets with etcd data
		existing bool
		err      string
	}{
		{"fresh 1 node", 1, "", false, ""},
		{"upgrade 1 node", 1, "n1", true, ""},
		{"fresh 3 nodes", 3, "", false, ""},
		{"upgrade 3 nodes", 3, "n1 n2 n3", true, ""},
		{"1 to 3", 3, "n1", false, "n1 already runs etcd but n2, n3 does not"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nodes := []initNode{{target: "n1"}, {target: "n2"}, {target: "n3"}}[:tt.nodes]
			existing, err := checkExistingEtcd(nodes, func(n initNode, path string) (bool, error) {
				if path != "/var/lib/cela/etcd" {
					t.Errorf("checked %s", path)
				}
				return strings.Contains(tt.etcd, n.target), nil
			}, func(initNode, string) (string, bool, error) { return "", false, nil })
			if tt.err == "" {
				if err != nil || existing != tt.existing {
					t.Errorf("got %v, %v; want %v", existing, err, tt.existing)
				}
				return
			}
			for _, want := range []string{tt.err, "unsupported", "--reset", "cela join"} {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want it to contain %q", err, want)
				}
			}
		})
	}
	// One lost control node: --reset would wipe a cluster that still works.
	_, err := checkExistingEtcd([]initNode{{target: "n1"}, {target: "n2"}, {target: "n3"}}, func(n initNode, _ string) (bool, error) {
		return n.target != "n2", nil
	}, nil)
	wantErr(t, err, "2 control nodes still hold cluster data (n1, n3) but n2 does not: replacing a lost control node in place is unsupported")
	if err != nil && strings.Contains(err.Error(), "--reset") {
		t.Errorf("err = %v, must not suggest --reset", err)
	}
	// Two lost control nodes of a 3-node cluster: the single survivor's unit lists --initial-cluster.
	_, err = checkExistingEtcd([]initNode{{target: "n1"}, {target: "n2"}, {target: "n3"}}, func(n initNode, _ string) (bool, error) {
		return n.target == "n1", nil
	}, func(n initNode, _ string) (string, bool, error) {
		return "ExecStart=/usr/local/bin/cela server --initial-cluster n1=https://10.0.0.1:2380,n2=https://10.0.0.2:2380,n3=https://10.0.0.3:2380\n", true, nil
	})
	wantErr(t, err, "1 control nodes still hold cluster data (n1) but n2, n3 does not: replacing a lost control node in place is unsupported")
	if err != nil && strings.Contains(err.Error(), "--reset") {
		t.Errorf("err = %v, must not suggest --reset when survivor belongs to a 3-node cluster", err)
	}
	if _, err := checkExistingEtcd([]initNode{{target: "n1"}}, func(initNode, string) (bool, error) {
		return false, errors.New("ssh failed")
	}, nil); err == nil || !strings.Contains(err.Error(), "ssh failed") {
		t.Errorf("failed check: err = %v", err)
	}
}

func TestCheckExistingUnits(t *testing.T) {
	const (
		m1 = "cela-1=https://10.0.0.1:2380"
		m2 = "cela-2=https://10.0.0.2:2380"
		m3 = "cela-3=https://10.0.0.3:2380"
	)
	n := initNode{name: "cela-1", host: "10.0.0.1"}
	control := func(initialCluster string) string {
		return "[Service]\nExecStart=" + controlExecStart(n, initialCluster, false) + "\nOOMScoreAdjust=-500\n"
	}
	worker := "[Service]\nExecStart=" + workerExecStart(n, []string{"https://10.0.0.9:2379"}) + "\nOOMScoreAdjust=-500\n"
	single, three := control(""), control(m1+","+m2+","+m3)

	for _, tt := range []struct {
		name   string
		units  []string // per node, empty for a missing file
		target string
		noEtcd bool
		err    []string
	}{
		{name: "missing unit", units: []string{""}},
		{name: "missing unit without etcd", units: []string{""}, noEtcd: true},
		{name: "worker", units: []string{worker}, noEtcd: true, err: []string{"n1 is already configured as a worker node", "cela join", "--reset"}},
		{name: "worker as third node", units: []string{"", "", worker}, target: m1 + "," + m2 + "," + m3, noEtcd: true, err: []string{"n3 is already configured as a worker node"}},
		{name: "1 node", units: []string{single}},
		{name: "1 node with another address", units: []string{strings.ReplaceAll(single, "10.0.0.1", "10.0.0.7")},
			err: []string{"n1 was set up as https://10.0.0.7:8443, not https://10.0.0.1:8443", "--reset"}},
		{name: "1 node with another address without etcd", units: []string{strings.ReplaceAll(single, "10.0.0.1", "10.0.0.7")}, noEtcd: true},
		{name: "3 nodes", units: []string{three, three, three}, target: m1 + "," + m2 + "," + m3},
		{name: "3 nodes in another order", units: []string{three, three, three}, target: m3 + "," + m1 + "," + m2},
		{name: "one unit missing", units: []string{three, "", three}, target: m1 + "," + m2 + "," + m3},
		{name: "3 to 1", units: []string{three}, err: []string{"n1 belongs to a different cluster (" + m1 + "," + m2 + "," + m3 + ") than requested (single node)", "--reset"}},
		{name: "separate single nodes to 3", units: []string{single, single, single}, target: m1 + "," + m2 + "," + m3, err: []string{"n1 belongs to a different cluster (single node)"}},
		{name: "other address", units: []string{three, three, three}, target: m1 + "," + m2 + ",cela-3=https://10.0.0.4:2380", err: []string{"n1 belongs to a different cluster"}},
		{name: "other name", units: []string{three, three, three}, target: m1 + "," + m2 + ",cela-4=https://10.0.0.3:2380", err: []string{"n1 belongs to a different cluster"}},
		{name: "one node of another cluster", units: []string{three, three, control(m3)}, target: m1 + "," + m2 + "," + m3, err: []string{"n3 belongs to a different cluster"}},
		{name: "interrupted init with other hosts", units: []string{three}, noEtcd: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nodes := []initNode{{target: "n1", host: "10.0.0.1"}, {target: "n2", host: "10.0.0.2"}, {target: "n3", host: "10.0.0.3"}}[:len(tt.units)]
			units := make(map[string]string)
			for i, unit := range tt.units {
				units[nodes[i].target] = unit
			}
			err := checkExistingUnits(nodes, tt.target, !tt.noEtcd, func(n initNode, path string) (string, bool, error) {
				if path != "/etc/systemd/system/cela.service" {
					t.Errorf("read %s", path)
				}
				return units[n.target], units[n.target] != "", nil
			})
			if len(tt.err) == 0 && err != nil {
				t.Errorf("err = %v", err)
			}
			for _, want := range tt.err {
				wantErr(t, err, want)
			}
		})
	}
	wantErr(t, checkExistingUnits([]initNode{{target: "n1"}}, "", true, func(initNode, string) (string, bool, error) {
		return "", false, errors.New("ssh failed")
	}), "ssh failed")
}

func TestRestartControlNodes(t *testing.T) {
	for _, tt := range []struct {
		name   string
		down   string // nodes that are down until restarted
		broken string // nodes that fail to restart
		dies   string // node that goes down once n1 was restarted
		quorum bool   // n1's restart brings all others up
		want   string // restart order
		err    string
	}{
		{name: "all healthy", want: "n1 n2 n3"},
		{name: "down node first", down: "n3", want: "n3 n1 n2"},
		{name: "two down", down: "n2 n3", want: "n2 n3 n1"},
		{name: "all down", down: "n1 n2 n3", want: "n1 n2 n3"},
		{name: "first restart brings back the quorum", down: "n1 n2 n3", quorum: true, want: "n1 n2 n3"},
		{name: "down node stays down", down: "n2", broken: "n2", want: "n2", err: "restart n2 failed"},
		{name: "bad upgrade", broken: "n1", want: "n1", err: "restart n1 failed"},
		{name: "restarted node dies later", dies: "n1", want: "n1", err: "not restarting n2"},
		{name: "waiting node dies later", dies: "n3", want: "n1 n3 n2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nodes := []initNode{{target: "n1"}, {target: "n2"}, {target: "n3"}}
			down := make(map[string]bool)
			for _, n := range strings.Fields(tt.down) {
				down[n] = true
			}
			var order []string
			err := restartControlNodes(nodes, func(nodes []initNode, _ time.Duration) error {
				for _, n := range nodes {
					if down[n.target] {
						return fmt.Errorf("%s is down", n.target)
					}
				}
				return nil
			}, func(n initNode) error {
				if !down[n.target] && len(down) > 0 {
					t.Errorf("restarted healthy %s while %v down", n.target, down)
				}
				order = append(order, n.target)
				if strings.Contains(tt.broken, n.target) {
					return fmt.Errorf("restart %s failed", n.target)
				}
				delete(down, n.target)
				if n.target == "n1" {
					if tt.quorum {
						clear(down)
					}
					if tt.dies != "" {
						down[tt.dies] = true
					}
				}
				return nil
			})
			if got := strings.Join(order, " "); got != tt.want {
				t.Errorf("order = %q, want %q", got, tt.want)
			}
			if tt.err != "" {
				wantErr(t, err, tt.err)
			} else if err != nil {
				t.Error(err)
			}
			if nodes[0].target != "n1" || nodes[1].target != "n2" || nodes[2].target != "n3" {
				t.Errorf("caller's nodes changed: %v", nodes)
			}
		})
	}
}

func TestStartSandboxCommand(t *testing.T) {
	if got := startSandboxCommand(true); !strings.HasPrefix(got, "sudo -n sh -c ") {
		t.Errorf("sudo command = %q", got)
	}
	for _, tt := range []struct {
		name, systemctl string
		calls           int
		err             string
	}{
		{"stays active", "exit 0", 4, ""},
		{"start fails", "echo no such unit >&2; exit 5", 1, "no such unit"},
		// Active at the first check, then waiting for its next restart.
		{"crash loop", `[ $(wc -l < "$CELA_TEST_LOG") -lt 3 ]`, 3, "did not stay active"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "log")
			for name, script := range map[string]string{
				"systemctl": "#!/bin/sh\necho \"$*\" >> \"$CELA_TEST_LOG\"\n" + tt.systemctl + "\n",
				"sleep":     "#!/bin/sh\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-c", startSandboxCommand(false))
			cmd.Env = append(os.Environ(), "CELA_TEST_LOG="+logPath, "PATH="+dir+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if (err != nil) != (tt.err != "") || !strings.Contains(string(out), tt.err) {
				t.Errorf("run = %q, %v; want error %q", out, err, tt.err)
			}
			log, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			want := "start cela-sandbox.service\n" + strings.Repeat("is-active --quiet cela-sandbox.service\n", tt.calls-1)
			if string(log) != want {
				t.Errorf("systemctl calls = %q, want %q", log, want)
			}
		})
	}
}

func TestExecStart(t *testing.T) {
	const base = "/usr/local/bin/cela server --name cela-1 --listen :8443 --advertise-url https://10.0.0.1:8443" +
		" --secrets-key /etc/cela/secrets.key --data-dir /var/lib/cela --run-dir /run/cela"
	const cluster = "cela-1=https://10.0.0.1:2380,cela-2=https://10.0.0.2:2380,cela-3=https://10.0.0.3:2380"
	n := initNode{name: "cela-1", host: "10.0.0.1"}
	for _, tt := range []struct{ name, got, want string }{
		{"1 node", controlExecStart(n, "", false),
			base + " --etcd-client-url https://10.0.0.1:2379 --allow-local-state"},
		{"1 node control-only", controlExecStart(n, "", true),
			base + " --etcd-client-url https://10.0.0.1:2379 --control-only"},
		{"3 nodes", controlExecStart(n, cluster, false),
			base + " --etcd-client-url https://10.0.0.1:2379 --peer-url https://10.0.0.1:2380 --initial-cluster " + cluster + " --peer-tls"},
		{"3 nodes control-only", controlExecStart(n, cluster, true),
			base + " --etcd-client-url https://10.0.0.1:2379 --peer-url https://10.0.0.1:2380 --initial-cluster " + cluster + " --peer-tls --control-only"},
		{"worker", workerExecStart(n, []string{"https://10.0.0.2:2379", "https://10.0.0.3:2379"}),
			base + " --etcd-endpoints https://10.0.0.2:2379,https://10.0.0.3:2379"},
	} {
		if tt.got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", tt.name, tt.got, tt.want)
		}
	}
	v6 := controlExecStart(initNode{name: "cela-1", host: "fd00::1"}, "", false)
	if !strings.Contains(v6, "--advertise-url https://[fd00::1]:8443") || !strings.Contains(v6, "--etcd-client-url https://[fd00::1]:2379") {
		t.Errorf("IPv6 = %s", v6)
	}
}

func TestRestartCelaCommand(t *testing.T) {
	if got := restartCelaCommand(true, true); got != "sudo -n systemctl restart cela.service" {
		t.Errorf("with sandboxes = %q", got)
	}
	want := "systemctl disable --now cela-sandbox.service 2>/dev/null || true; systemctl restart cela.service"
	if got := restartCelaCommand(false, false); got != want {
		t.Errorf("control-only = %q", got)
	}
}

// fakeSSH puts ssh and scp stubs on PATH that only log their arguments and stdin.
func fakeSSH(t *testing.T) (logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "log")
	for name, script := range map[string]string{
		"ssh": "#!/bin/sh\necho \"$*\" >> \"$CELA_TEST_LOG\"\ncat >> \"$CELA_TEST_LOG\"\n",
		"scp": "#!/bin/sh\necho \"scp $*\" >> \"$CELA_TEST_LOG\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CELA_TEST_LOG", logPath)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return logPath
}

func TestInstallNode(t *testing.T) {
	keys, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	n := initNode{target: "root@10.0.0.1", host: "10.0.0.1", name: "cela-1", binPath: "/tmp/cela"}
	for _, tt := range []struct {
		name string
		spec nodeInstallSpec
	}{
		{"upgrade", nodeInstallSpec{execStart: "/usr/local/bin/cela server --test-flag", sandbox: true}},
		{"control-only", nodeInstallSpec{execStart: "/usr/local/bin/cela server --test-flag"}},
		{"worker", nodeInstallSpec{execStart: "/usr/local/bin/cela server --test-flag", sandbox: true, worker: true}},
		{"reset", nodeInstallSpec{execStart: "/usr/local/bin/cela server --test-flag", sandbox: true, reset: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logPath := fakeSSH(t)
			if err := installNode(n, keys, tt.spec); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			log := string(raw)

			// Each step must come after the one before it.
			steps := []string{"scp ", " -C /tmp/cela root@10.0.0.1:", "server -h", "mkdir -p /var/lib/cela/pki", "mv -f /usr/local/bin/.cela.new", "ExecStart=/usr/local/bin/cela server --test-flag\n", "daemon-reload", "systemctl enable cela.service"}
			if tt.spec.reset {
				steps = append(steps[:3:3], append([]string{"systemctl stop cela-sandbox.service cela.service", "rm -rf /var/lib/cela "}, steps[3:]...)...)
			}
			pos := 0
			for _, step := range steps {
				i := strings.Index(log[pos:], step)
				if i < 0 {
					t.Fatalf("%q missing or out of order", step)
				}
				pos += i
			}
			if strings.Contains(log, "systemctl restart") || strings.Contains(log, "systemctl start") {
				t.Error("installNode must leave starting services to the caller")
			}
			if !tt.spec.reset && (strings.Contains(log, "systemctl stop") || strings.Contains(log, "rm -rf")) {
				t.Error("services stopped or data wiped without --reset")
			}
			if got := strings.Contains(log, "ExecStart=/usr/local/bin/cela sandbox"); got != tt.spec.sandbox {
				t.Errorf("sandbox unit written = %v, want %v", got, tt.spec.sandbox)
			}
			if got := strings.Contains(log, "enable cela.service cela-sandbox.service"); got != tt.spec.sandbox {
				t.Errorf("sandbox unit enabled = %v, want %v", got, tt.spec.sandbox)
			}
			for _, want := range []string{"/run/cela/etcd", "/var/lib/cela/logs", "EnvironmentFile=-/etc/cela/cela.env", "TimeoutStopSec=45", "RuntimeDirectory=cela", "CPUWeight=500", "IOWeight=500", "WatchdogSec=30"} {
				if !strings.Contains(log, want) {
					t.Errorf("install log missing %q", want)
				}
			}
			if tt.spec.sandbox {
				for _, want := range []string{"Wants=cela.service", "--log-dir /var/lib/cela/logs", "ProtectSystem=strict", "ProtectHome=yes", "InaccessiblePaths=-/var/lib/cela/pki", "-/run/cela/etcd", "NoNewPrivileges=yes"} {
					if !strings.Contains(log, want) {
						t.Errorf("sandbox unit missing %q", want)
					}
				}
			}
			if tt.spec.worker {
				if strings.Contains(log, "/var/lib/cela/pki/ca.key.tmp") || strings.Contains(log, "/var/lib/cela/pki/admin.key.tmp") {
					t.Error("worker install unexpectedly wrote ca.key or admin.key")
				}
				if !strings.Contains(log, "rm -f /var/lib/cela/pki/ca.key /var/lib/cela/pki/admin.key") {
					t.Error("worker install did not remove leftover ca.key/admin.key")
				}
			}
		})
	}
}

func TestCheckRoleChangeAndStageOnly(t *testing.T) {
	n := initNode{target: "root@10.0.0.1", host: "10.0.0.1", name: "cela-1", binPath: "/tmp/cela"}
	readCtlOnly := func(initNode, string) (string, bool, error) {
		return "ExecStart=/usr/local/bin/cela server --control-only\n", true, nil
	}
	wantErr(t, checkRoleChange([]initNode{n}, false, false, readCtlOnly), "--allow-role-change")
	if err := checkRoleChange([]initNode{n}, true, false, readCtlOnly); err != nil {
		t.Errorf("same role refused: %v", err)
	}
	if err := checkRoleChange([]initNode{n}, false, true, readCtlOnly); err != nil {
		t.Errorf("allowed role change refused: %v", err)
	}

	keys, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	logPath := fakeSSH(t)
	if err := installNodeStaged(&n, keys, nodeInstallSpec{execStart: "/usr/local/bin/cela server", sandbox: true, stageOnly: true}); err != nil {
		t.Fatal(err)
	}
	if n.stagedBin == "" {
		t.Fatal("expected stagedBin populated when stageOnly=true")
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "mv -f "+n.stagedBin+" /usr/local/bin/cela") {
		t.Error("stageOnly moved binary over /usr/local/bin/cela prematurely")
	}
	if got := controlExecStartWithState(n, "cela-1=https://10.0.0.1:2380", false, "existing"); !strings.Contains(got, "--cluster-state existing") {
		t.Errorf("missing --cluster-state existing: %s", got)
	}
}
