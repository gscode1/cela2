package cli

import (
	"bytes"
	"crypto/sha256"
	"fmt"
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
	if got := writeFileCommand("/etc/x", "0600", true); !strings.HasPrefix(got, "sudo -n sh -c ") {
		t.Errorf("sudo command = %q", got)
	}

	// Run it through a real shell, as sshd would, with a path that breaks naive quoting.
	dir := t.TempDir()
	path := filepath.Join(dir, `a'b "$(touch pwned)" c`)
	cmd := exec.Command("sh", "-c", writeFileCommand(path, "0640", false))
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
