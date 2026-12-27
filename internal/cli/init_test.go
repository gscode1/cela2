package cli

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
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
		ok           bool
	}{
		// Like the real command, it prints its flags to stderr and exits with 1.
		{"runs", "#!/bin/sh\n[ \"$*\" = 'server -h' ] && echo '  -advertise-url string' >&2\nexit 1\n", true},
		{"glibc mismatch", "#!/bin/sh\necho \"version 'GLIBC_2.38' not found\" >&2\nexit 1\n", false},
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
			if tt.ok {
				if err != nil || statErr != nil || st.Mode().Perm() != 0o755 {
					t.Errorf("run = %q, %v; staged = %v, %v", out, err, st, statErr)
				}
				return
			}
			if err == nil || !strings.Contains(string(out), "GLIBC_2.38") {
				t.Errorf("run = %q, %v; want the loader error", out, err)
			}
			if statErr == nil {
				t.Error("broken binary left behind")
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
