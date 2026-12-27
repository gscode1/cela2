package runtime

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/crane"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
)

const (
	libkrunfwArm64URL    = "https://github.com/boxlite-ai/libkrunfw/releases/download/v5.4.0/libkrunfw-aarch64.tgz"
	libkrunfwArm64SHA256 = "e52a05f83baf1e0f6d3e58b96837bcd8729820ecea74a55a1903bd47e0505c57"
)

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

	sum := sha256.Sum256([]byte(ref + "\x00" + runtime.GOARCH))
	dir := filepath.Join(cacheRoot, hex.EncodeToString(sum[:8])+"-"+runtime.GOARCH)
	if fileExists(filepath.Join(dir, "oci-layout")) && fileExists(filepath.Join(dir, "index.json")) {
		return dir, nil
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
	tmpDir := dir + ".tmp." + strconv.Itoa(os.Getpid())
	_ = os.RemoveAll(tmpDir)
	p, err := layout.Write(tmpDir, empty.Index)
	if err != nil {
		return "", fmt.Errorf("create OCI layout: %w", err)
	}
	if err := p.AppendImage(img); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", fmt.Errorf("append image: %w", err)
	}
	if err := os.Rename(tmpDir, dir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", fmt.Errorf("publish OCI bundle: %w", err)
	}
	return dir, nil
}

// EnsureKernelImage extracts the raw ARM64 Linux Image from libkrunfw.so.5 so
// BoxLite can boot via custom-kernel instead of dlopen()ing libkrunfw.so.5 from
// its static glibc-2.28 shim on CentOS Stream 10 (glibc 2.39).
func EnsureKernelImage(ctx context.Context, kernelPath string) error {
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" {
		return nil
	}
	if st, err := os.Stat(kernelPath); err == nil && st.Size() > 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(kernelPath), 0o755); err != nil {
		return err
	}

	var soPath string
	if home, err := os.UserHomeDir(); err == nil {
		matches, _ := filepath.Glob(filepath.Join(home, ".local", "share", "boxlite", "runtimes", "*", "libkrunfw.so.5"))
		if len(matches) > 0 {
			soPath = matches[0]
		}
	}
	if soPath == "" {
		tmpDir, err := os.MkdirTemp("", "cela-krunfw-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmpDir)
		soPath = filepath.Join(tmpDir, "libkrunfw.so.5.4.0")
		if err := downloadLibkrunfwArm64(ctx, soPath); err != nil {
			return err
		}
	}
	return extractKernelBundle(soPath, kernelPath)
}

func downloadLibkrunfwArm64(ctx context.Context, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, libkrunfwArm64URL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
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
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
