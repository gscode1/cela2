package runtime

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRotatingLogFiles(t *testing.T) {
	dir := t.TempDir()
	if HasPersistedLogs(dir, "job") {
		t.Fatal("unexpected logs before open")
	}
	lf, err := OpenRotatingLog(dir, "job", 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lf.Write([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err := lf.Write([]byte("abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := lf.Close(); err != nil {
		t.Fatal(err)
	}
	if !HasPersistedLogs(dir, "job") {
		t.Fatal("expected persisted logs")
	}
	var out bytes.Buffer
	found, err := ReadPersistedLogs(dir, "job", &out)
	if err != nil || !found || out.String() != "123456abcdef" {
		t.Fatalf("read = %q found=%v err=%v", out.String(), found, err)
	}

	// Reopening rotates the previous run's log into .log.1.
	lf2, err := OpenRotatingLog(dir, "job", 10)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = lf2.Write([]byte("new"))
	_ = lf2.Close()
	out.Reset()
	found, err = ReadPersistedLogs(dir, "job", &out)
	if err != nil || !found || out.String() != "abcdefnew" {
		t.Fatalf("after restart read = %q found=%v err=%v; want abcdefnew", out.String(), found, err)
	}

	// Invalid names never escape logDir.
	if HasPersistedLogs(dir, "../job") {
		t.Fatal("traversal name accepted")
	}
	RemovePersistedLogs(dir, "job")
	if HasPersistedLogs(dir, "job") {
		t.Fatal("logs left after remove")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("leftover files: %v in %s", entries, filepath.Clean(dir))
	}
}
