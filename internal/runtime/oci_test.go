package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/random"
)

func randomImage(t *testing.T) v1.Image {
	t.Helper()
	img, err := random.Image(512, 2)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// writeLayout writes an OCI layout with one image, inside a nested index if asked.
func writeLayout(t *testing.T, dir string, img v1.Image, nested bool) {
	t.Helper()
	p, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if !nested {
		err = p.AppendImage(img)
	} else {
		var idx v1.ImageIndex
		if idx, err = random.Index(512, 2, 2); err == nil {
			err = p.AppendIndex(idx)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

func blobPath(dir string, h v1.Hash) string {
	return filepath.Join(dir, "blobs", h.Algorithm, h.Hex)
}

func TestValidateOCILayout(t *testing.T) {
	img := randomImage(t)
	manifestDigest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	remove := func(path func(dir string) string) func(string) error {
		return func(dir string) error { return os.Remove(path(dir)) }
	}
	truncate := func(path func(dir string) string) func(string) error {
		return func(dir string) error { return os.Truncate(path(dir), 0) }
	}
	file := func(name string) func(string) string {
		return func(dir string) string { return filepath.Join(dir, name) }
	}
	blob := func(h v1.Hash) func(string) string {
		return func(dir string) string { return blobPath(dir, h) }
	}
	for name, damage := range map[string]func(dir string) error{
		"missing oci-layout":   remove(file("oci-layout")),
		"truncated oci-layout": truncate(file("oci-layout")),
		"missing index":        remove(file("index.json")),
		"truncated index":      truncate(file("index.json")),
		"index without manifests": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "index.json"), []byte(`{"schemaVersion":2,"manifests":[]}`), 0o644)
		},
		"missing manifest":   remove(blob(manifestDigest)),
		"truncated manifest": truncate(blob(manifestDigest)),
		"missing config":     remove(blob(manifest.Config.Digest)),
		"missing layer":      remove(blob(manifest.Layers[1].Digest)),
		"truncated layer":    truncate(blob(manifest.Layers[0].Digest)),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeLayout(t, dir, img, false)
			if err := validateOCILayout(dir); err != nil {
				t.Fatalf("valid layout rejected: %v", err)
			}
			if err := damage(dir); err != nil {
				t.Fatal(err)
			}
			if err := validateOCILayout(dir); !errors.Is(err, errCorruptBundle) {
				t.Errorf("damaged layout: err = %v, want errCorruptBundle", err)
			}
			if hit, err := checkCachedBundle(dir); hit || err != nil {
				t.Errorf("checkCachedBundle = %v, %v; want a miss", hit, err)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("damaged layout not removed: %v", err)
			}
		})
	}
}

func TestUnreadableCachedBundleIsKept(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	img := randomImage(t)
	manifest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	writeLayout(t, dir, img, false)
	for _, path := range []string{filepath.Join(dir, "index.json"), blobPath(dir, manifest)} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		if hit, err := checkCachedBundle(dir); hit || !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s unreadable: checkCachedBundle = %v, %v; want a permission error", path, hit, err)
		}
		if err := os.Chmod(path, st.Mode()); err != nil {
			t.Fatalf("bundle removed: %v", err)
		}
		if hit, err := checkCachedBundle(dir); !hit || err != nil {
			t.Errorf("readable again: checkCachedBundle = %v, %v; want a hit", hit, err)
		}
	}
}

func TestValidateOCILayoutNestedIndex(t *testing.T) {
	dir := t.TempDir()
	writeLayout(t, dir, nil, true)
	if err := validateOCILayout(dir); err != nil {
		t.Fatalf("valid layout rejected: %v", err)
	}
	// Every blob is reachable from index.json, so losing any one must be noticed.
	blobs, err := filepath.Glob(filepath.Join(dir, "blobs", "sha256", "*"))
	if err != nil || len(blobs) == 0 {
		t.Fatalf("blobs = %v, %v", blobs, err)
	}
	for _, b := range blobs {
		if err := os.Rename(b, b+".away"); err != nil {
			t.Fatal(err)
		}
		if validateOCILayout(dir) == nil {
			t.Errorf("layout without %s accepted", filepath.Base(b))
		}
		if err := os.Rename(b+".away", b); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEnsureOCIBundle(t *testing.T) {
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer srv.Close()
	img := randomImage(t)
	ref := strings.TrimPrefix(srv.URL, "http://") + "/test/image:v1"
	if err := crane.Push(img, ref); err != nil {
		t.Fatal(err)
	}
	manifest, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	cacheRoot := filepath.Join(t.TempDir(), "images")

	// Each caller must end up with a complete bundle, whichever of them publishes it.
	ensureConcurrently := func() string {
		t.Helper()
		dirs := make([]string, 8)
		errs := make([]error, len(dirs))
		var wg sync.WaitGroup
		for i := range dirs {
			wg.Go(func() {
				dirs[i], errs[i] = EnsureOCIBundle(context.Background(), ref, cacheRoot)
				if errs[i] == nil {
					errs[i] = validateOCILayout(dirs[i])
				}
			})
		}
		wg.Wait()
		for i := range dirs {
			if errs[i] != nil || dirs[i] != dirs[0] {
				t.Fatalf("caller %d: %q, %v", i, dirs[i], errs[i])
			}
		}
		entries, err := os.ReadDir(cacheRoot)
		if err != nil || len(entries) != 1 {
			t.Fatalf("cache holds %v, %v; want only the bundle", entries, err)
		}
		return dirs[0]
	}

	dir := ensureConcurrently()
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("bundle mode = %v, %v", st.Mode(), err)
	}

	if err := os.Truncate(blobPath(dir, manifest.Layers[0].Digest), 1); err != nil {
		t.Fatal(err)
	}
	if got := ensureConcurrently(); got != dir {
		t.Errorf("bundle moved from %s to %s", dir, got)
	}

	// A valid bundle is used without the registry.
	srv.Close()
	if got, err := EnsureOCIBundle(context.Background(), ref, cacheRoot); err != nil || got != dir {
		t.Errorf("cached bundle = %q, %v", got, err)
	}
}

func TestCleanTempOCIBundles(t *testing.T) {
	cacheRoot := t.TempDir()
	CleanTempOCIBundles(filepath.Join(cacheRoot, "missing"))

	bundle := filepath.Join(cacheRoot, "0123456789abcdef-arm64")
	writeLayout(t, bundle, randomImage(t), false)
	for i := range 2 {
		writeLayout(t, fmt.Sprintf("%s.tmp.%d", bundle, i), randomImage(t), false)
	}
	CleanTempOCIBundles(cacheRoot)

	entries, err := os.ReadDir(cacheRoot)
	if err != nil || len(entries) != 1 {
		t.Fatalf("cache holds %v, %v; want only the bundle", entries, err)
	}
	if err := validateOCILayout(bundle); err != nil {
		t.Errorf("valid bundle damaged: %v", err)
	}
}

func TestSyncDirTree(t *testing.T) {
	dir := t.TempDir()
	writeLayout(t, dir, randomImage(t), false)
	// Links are skipped, so a dangling one is no error.
	if err := os.Symlink("missing", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := syncDirTree(dir); err != nil {
		t.Error(err)
	}
	if syncDirTree(filepath.Join(dir, "missing")) == nil {
		t.Error("missing directory accepted")
	}
}

func TestPruneUnusedOCIBundles(t *testing.T) {
	cacheRoot := t.TempDir()
	now := time.Now()
	img := randomImage(t)
	mk := func(name string, age time.Duration) string {
		dir := filepath.Join(cacheRoot, name)
		writeLayout(t, dir, img, false)
		mt := now.Add(-age)
		if err := os.Chtimes(dir, mt, mt); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	active := mk(OCIBundleName("app:active"), 48*time.Hour)
	recent := mk(OCIBundleName("app:recent"), 1*time.Hour)
	stale := mk(OCIBundleName("app:stale"), 48*time.Hour)
	tmp := mk(OCIBundleName("app:tmp")+".tmp.1", 48*time.Hour)

	removed, err := PruneUnusedOCIBundles(cacheRoot, map[string]bool{"app:active": true}, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != filepath.Base(stale) {
		t.Fatalf("removed = %v, want [%s]", removed, filepath.Base(stale))
	}
	for _, keep := range []string{active, recent, tmp} {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("kept dir missing: %s: %v", keep, err)
		}
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale dir still present: %v", err)
	}

	// maxUnusedAge <= 0 prunes every unreferenced bundle immediately (disk pressure).
	removed, err = PruneUnusedOCIBundles(cacheRoot, map[string]bool{"app:active": true}, 0, now)
	if err != nil || len(removed) != 1 || removed[0] != filepath.Base(recent) {
		t.Fatalf("pressure prune removed = %v, err = %v; want [%s]", removed, err, filepath.Base(recent))
	}
}

func TestVerifyCachedKernel(t *testing.T) {
	dir := t.TempDir()
	kp := filepath.Join(dir, "krunfw-Image-arm64")
	data := []byte("kernel-bytes")
	if err := os.WriteFile(kp, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if verifyCachedKernel(kp, libkrunfwArm64SHA256) {
		t.Fatal("accepted kernel without sidecar")
	}
	sum, err := fileSHA256Hex(kp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp+".sha256", []byte(libkrunfwArm64SHA256+" "+sum+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !verifyCachedKernel(kp, libkrunfwArm64SHA256) {
		t.Fatal("rejected valid kernel")
	}
	if verifyCachedKernel(kp, "0000") {
		t.Fatal("accepted kernel with wrong source hash")
	}
	if err := os.WriteFile(kp, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if verifyCachedKernel(kp, libkrunfwArm64SHA256) {
		t.Fatal("accepted tampered kernel")
	}
}
