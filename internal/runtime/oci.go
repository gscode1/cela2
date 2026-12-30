package runtime

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/crane"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	libkrunfwArm64URL    = "https://github.com/boxlite-ai/libkrunfw/releases/download/v5.4.0/libkrunfw-aarch64.tgz"
	libkrunfwArm64SHA256 = "e52a05f83baf1e0f6d3e58b96837bcd8729820ecea74a55a1903bd47e0505c57"
)

// ociCacheMu makes "validate, then remove or publish" one step. Otherwise a caller that
// found a corrupt bundle could remove the good one another caller has published since.
var ociCacheMu sync.Mutex

// errCorruptBundle marks a bundle that only a new pull can repair, unlike one that could
// not be read just now.
var errCorruptBundle = errors.New("corrupt OCI bundle")

// OCIBundleName returns the cache directory name for ref on the current architecture.
func OCIBundleName(ref string) string {
	sum := sha256.Sum256([]byte(ref + "\x00" + runtime.GOARCH))
	return hex.EncodeToString(sum[:8]) + "-" + runtime.GOARCH
}

// TouchOCIBundle updates dir's mtime so GC keeps recently used images.
func TouchOCIBundle(dir string, now time.Time) {
	_ = os.Chtimes(dir, now, now)
}

// PruneUnusedOCIBundles removes cached bundles that are not referenced by activeRefs and
// have not been touched within maxUnusedAge (<=0 prunes every unreferenced bundle). It
// returns the removed bundle directory names.
func PruneUnusedOCIBundles(cacheRoot string, activeRefs map[string]bool, maxUnusedAge time.Duration, now time.Time) ([]string, error) {
	ociCacheMu.Lock()
	defer ociCacheMu.Unlock()

	keep := make(map[string]bool, len(activeRefs))
	for ref := range activeRefs {
		keep[OCIBundleName(ref)] = true
	}
	entries, err := os.ReadDir(cacheRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cutoff := now.Add(-maxUnusedAge)
	var removed []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.Contains(name, ".tmp.") || keep[name] {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if maxUnusedAge > 0 && info.ModTime().After(cutoff) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(cacheRoot, name)); err != nil {
			return removed, err
		}
		removed = append(removed, name)
	}
	return removed, nil
}

// EnsureOCIBundle resolves ref to a local OCI image layout directory.
// If ref starts with "/" or "oci:", it validates and uses that existing local OCI layout directly.
func EnsureOCIBundle(ctx context.Context, ref, cacheRoot string) (string, error) {
	if strings.HasPrefix(ref, "oci:") || strings.HasPrefix(ref, "/") {
		dir := strings.TrimPrefix(ref, "oci:")
		if fileExists(filepath.Join(dir, "oci-layout")) && fileExists(filepath.Join(dir, "index.json")) {
			return dir, nil
		}
		return "", fmt.Errorf("local OCI layout missing oci-layout or index.json: %s", dir)
	}

	base := OCIBundleName(ref)
	dir := filepath.Join(cacheRoot, base)
	if hit, err := checkCachedBundle(dir); err != nil || hit {
		if hit {
			TouchOCIBundle(dir, time.Now())
		}
		return dir, err
	}
	if err := os.MkdirAll(cacheRoot, 0o755); err != nil {
		return "", err
	}
	img, err := crane.Pull(ref,
		crane.WithContext(ctx),
		crane.WithPlatform(&v1.Platform{OS: "linux", Architecture: runtime.GOARCH}),
	)
	if err != nil {
		return "", fmt.Errorf("pull %s: %w", ref, err)
	}
	tmpDir, err := os.MkdirTemp(cacheRoot, base+".tmp.*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir) // a no-op once published
	// MkdirTemp creates private directories, but bundles are world-readable.
	if err := os.Chmod(tmpDir, 0o755); err != nil {
		return "", err
	}
	p, err := layout.Write(tmpDir, empty.Index)
	if err != nil {
		return "", fmt.Errorf("create OCI layout: %w", err)
	}
	if err := p.AppendImage(img); err != nil {
		return "", fmt.Errorf("append image: %w", err)
	}
	// A bundle that fails here would be pulled again on every use.
	if err := validateOCILayout(tmpDir); err != nil {
		return "", fmt.Errorf("pulled OCI bundle: %w", err)
	}
	if err := syncDirTree(tmpDir); err != nil {
		return "", fmt.Errorf("sync OCI bundle: %w", err)
	}
	ociCacheMu.Lock()
	defer ociCacheMu.Unlock()
	if err := os.Rename(tmpDir, dir); err != nil {
		// Another caller may have published the same image first.
		if validateOCILayout(dir) == nil {
			return dir, nil
		}
		return "", fmt.Errorf("publish OCI bundle: %w", err)
	}
	if err := syncPath(cacheRoot); err != nil {
		return "", fmt.Errorf("sync OCI cache: %w", err)
	}
	return dir, nil
}

// checkCachedBundle reports whether dir holds a valid bundle. It removes a corrupt one.
func checkCachedBundle(dir string) (bool, error) {
	ociCacheMu.Lock()
	defer ociCacheMu.Unlock()
	err := validateOCILayout(dir)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, errCorruptBundle) {
		return false, fmt.Errorf("check cached OCI bundle: %w", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		return false, fmt.Errorf("remove invalid OCI bundle: %w", err)
	}
	return false, nil
}

// CleanTempOCIBundles removes what interrupted pulls left in cacheRoot. Call it only
// while no pull is running, since it cannot tell a stale directory from one in use.
func CleanTempOCIBundles(cacheRoot string) {
	entries, _ := os.ReadDir(cacheRoot)
	for _, e := range entries {
		if e.IsDir() && strings.Contains(e.Name(), ".tmp.") {
			_ = os.RemoveAll(filepath.Join(cacheRoot, e.Name()))
		}
	}
}

// validateOCILayout checks that dir is an OCI layout whose blobs are all present with
// their exact size. It does not hash them, which would be slow for each sandbox start.
// The error wraps errCorruptBundle unless a file could not be read.
func validateOCILayout(dir string) error {
	marker, err := os.ReadFile(filepath.Join(dir, "oci-layout"))
	if err != nil {
		return corruptIfMissing(err)
	}
	if !json.Valid(marker) {
		return fmt.Errorf("%w: oci-layout is not valid JSON", errCorruptBundle)
	}
	return validateOCIIndex(dir, filepath.Join(dir, "index.json"))
}

func corruptIfMissing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %w", errCorruptBundle, err)
	}
	return err
}

func validateOCIIndex(dir, path string) error {
	// Reading comes before parsing, so that a read error cannot pass for invalid JSON.
	raw, err := os.ReadFile(path)
	if err != nil {
		return corruptIfMissing(err)
	}
	index, err := v1.ParseIndexManifest(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("%w: parse %s: %w", errCorruptBundle, path, err)
	}
	if len(index.Manifests) == 0 {
		return fmt.Errorf("%w: %s lists no manifests", errCorruptBundle, path)
	}
	for _, desc := range index.Manifests {
		blob, err := validateOCIBlob(dir, desc)
		if err != nil {
			return err
		}
		switch desc.MediaType {
		case types.OCIImageIndex, types.DockerManifestList:
			err = validateOCIIndex(dir, blob)
		case types.OCIManifestSchema1, types.DockerManifestSchema2:
			err = validateOCIManifest(dir, blob)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func validateOCIManifest(dir, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return corruptIfMissing(err)
	}
	manifest, err := v1.ParseManifest(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("%w: parse %s: %w", errCorruptBundle, path, err)
	}
	for _, desc := range append(manifest.Layers, manifest.Config) {
		if _, err := validateOCIBlob(dir, desc); err != nil {
			return err
		}
	}
	return nil
}

// validateOCIBlob returns the path of the blob desc refers to.
func validateOCIBlob(dir string, desc v1.Descriptor) (string, error) {
	if desc.Digest.Hex == "" {
		return "", fmt.Errorf("%w: OCI descriptor has no digest", errCorruptBundle)
	}
	path := filepath.Join(dir, "blobs", desc.Digest.Algorithm, desc.Digest.Hex)
	st, err := os.Stat(path)
	if err != nil {
		return "", corruptIfMissing(err)
	}
	if !st.Mode().IsRegular() || st.Size() != desc.Size {
		return "", fmt.Errorf("%w: blob %s: %d bytes, want a file of %d", errCorruptBundle, desc.Digest, st.Size(), desc.Size)
	}
	return path, nil
}

// syncDirTree flushes every regular file and directory in dir to disk, so that a bundle
// published by rename cannot turn out truncated after a power loss.
func syncDirTree(dir string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		return syncPath(path)
	})
}

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// verifyCachedKernel reports whether kernelPath matches both the pinned source archive
// digest and the extracted image digest recorded in kernelPath+".sha256".
func verifyCachedKernel(kernelPath, wantSourceHash string) bool {
	st, err := os.Stat(kernelPath)
	if err != nil || st.Size() == 0 {
		return false
	}
	sidecar, err := os.ReadFile(kernelPath + ".sha256")
	if err != nil {
		return false
	}
	fields := strings.Fields(string(sidecar))
	if len(fields) != 2 || fields[0] != wantSourceHash {
		return false
	}
	got, err := fileSHA256Hex(kernelPath)
	return err == nil && got == fields[1]
}

func fileSHA256Hex(path string) (string, error) {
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

// EnsureKernelImage extracts the raw ARM64 Linux Image from libkrunfw.so.5 so
// BoxLite can boot via custom-kernel instead of dlopen()ing libkrunfw.so.5 from
// its static glibc-2.28 shim on CentOS Stream 10 (glibc 2.39).
func EnsureKernelImage(ctx context.Context, kernelPath string) error {
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" {
		return nil
	}
	if verifyCachedKernel(kernelPath, libkrunfwArm64SHA256) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(kernelPath), 0o755); err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "cela-krunfw-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	soPath := filepath.Join(tmpDir, "libkrunfw.so.5.4.0")
	if err := downloadLibkrunfwArm64(ctx, soPath); err != nil {
		return err
	}
	return extractKernelBundle(soPath, kernelPath)
}

func downloadLibkrunfwArm64(ctx context.Context, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, libkrunfwArm64URL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download libkrunfw: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download libkrunfw: HTTP %d", resp.StatusCode)
	}
	tgzPath := destPath + ".tgz"
	out, err := os.Create(tgzPath)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), resp.Body); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != libkrunfwArm64SHA256 {
		return fmt.Errorf("libkrunfw sha256 mismatch: got %s, want %s", got, libkrunfwArm64SHA256)
	}
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && strings.HasPrefix(filepath.Base(hdr.Name), "libkrunfw.so.") {
			so, err := os.Create(destPath)
			if err != nil {
				return err
			}
			if _, err := io.Copy(so, tr); err != nil {
				so.Close()
				return err
			}
			return so.Close()
		}
	}
	return errors.New("libkrunfw.so.* not found in archive")
}

func extractKernelBundle(soPath, kernelPath string) error {
	ef, err := elf.Open(soPath)
	if err != nil {
		return fmt.Errorf("open ELF %s: %w", soPath, err)
	}
	defer ef.Close()
	var sym *elf.Symbol
	for _, getSyms := range []func() ([]elf.Symbol, error){ef.DynamicSymbols, ef.Symbols} {
		syms, err := getSyms()
		if err != nil {
			continue
		}
		for i := range syms {
			if syms[i].Name == "KERNEL_BUNDLE" {
				sym = &syms[i]
				break
			}
		}
		if sym != nil {
			break
		}
	}
	if sym == nil {
		return fmt.Errorf("KERNEL_BUNDLE symbol not found in %s", soPath)
	}
	if int(sym.Section) >= len(ef.Sections) {
		return fmt.Errorf("KERNEL_BUNDLE invalid section index %d", sym.Section)
	}
	sec := ef.Sections[sym.Section]
	fileOff := sec.Offset + (sym.Value - sec.Addr)
	raw, err := os.Open(soPath)
	if err != nil {
		return err
	}
	defer raw.Close()
	buf := make([]byte, sym.Size)
	if _, err := raw.ReadAt(buf, int64(fileOff)); err != nil {
		return fmt.Errorf("read KERNEL_BUNDLE: %w", err)
	}
	if len(buf) > 0 && buf[len(buf)-1] == 0 {
		buf = buf[:len(buf)-1]
	}
	if len(buf) < 60 || string(buf[56:60]) != "ARMd" {
		return fmt.Errorf("extracted KERNEL_BUNDLE lacks ARMd header (len=%d)", len(buf))
	}
	tmpPath := kernelPath + ".tmp." + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmpPath, buf, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, kernelPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	sum := sha256.Sum256(buf)
	sidecarTmp := kernelPath + ".sha256.tmp." + strconv.Itoa(os.Getpid())
	sidecarData := fmt.Sprintf("%s %s\n", libkrunfwArm64SHA256, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(sidecarTmp, []byte(sidecarData), 0o644); err != nil {
		return err
	}
	if err := os.Rename(sidecarTmp, kernelPath+".sha256"); err != nil {
		_ = os.Remove(sidecarTmp)
		return err
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
