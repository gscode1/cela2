package state

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	defaultMaxStateBytes int64 = 256 * 1024 * 1024
	maxCommitBytes       int64 = 4096
)

var (
	ErrStateLimitExceeded = errors.New("state exceeds size limit")
	ErrInvalidCommitFile  = errors.New("invalid commit control file")
)

// ReadCommitFile reads dir/.commit safely using os.OpenRoot, rejecting symlinks,
// non-regular files, and oversized payloads so a guest cannot exfiltrate host files.
func ReadCommitFile(dir string) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	info, err := root.Lstat(".commit")
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: .commit is not a regular file", ErrInvalidCommitFile)
	}
	f, err := root.Open(".commit")
	if err != nil {
		return "", err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%w: .commit is not a regular file", ErrInvalidCommitFile)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCommitBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > maxCommitBytes {
		return "", fmt.Errorf("%w: .commit exceeds %d bytes", ErrInvalidCommitFile, maxCommitBytes)
	}
	return strings.TrimSpace(string(raw)), nil
}

// WriteCommittedFile writes dir/.committed atomically inside os.OpenRoot,
// replacing any guest-placed symlink instead of following it.
func WriteCommittedFile(dir, val string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	tmpName := ".committed.tmp." + randomHex4()
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, werr := io.WriteString(f, val+"\n")
	cerr := f.Close()
	if werr != nil {
		_ = root.Remove(tmpName)
		return werr
	}
	if cerr != nil {
		_ = root.Remove(tmpName)
		return cerr
	}
	if err := root.Rename(tmpName, ".committed"); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	return nil
}

func isControlFile(name string) bool {
	return name == ".commit" || name == ".committed" ||
		strings.HasPrefix(name, ".commit.tmp") || strings.HasPrefix(name, ".committed.tmp")
}

// HasUserFiles reports whether dir contains any non-control entry.
func HasUserFiles(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	for _, e := range entries {
		if !isControlFile(e.Name()) {
			return true, nil
		}
	}
	return false, nil
}

// PackDir writes dir into a deterministic .tar.gz archive, excluding top-level
// .commit/.committed control files and enforcing limitBytes on both total
// uncompressed file content and final compressed size.
func PackDir(dir string, limitBytes int64) ([]byte, error) {
	limit := limitBytes
	if limit <= 0 {
		limit = defaultMaxStateBytes
	}
	absRoot, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	var totalBytes int64
	err = fs.WalkDir(root.FS(), ".", func(relSlash string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if relSlash == "." {
			return nil
		}
		if path.Dir(relSlash) == "." && isControlFile(d.Name()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		info, err := root.Lstat(relSlash)
		if err != nil {
			return err
		}
		mode := info.Mode()
		switch {
		case mode.IsDir():
			hdr := &tar.Header{
				Name:     relSlash + "/",
				Mode:     int64(mode.Perm()),
				Typeflag: tar.TypeDir,
				ModTime:  info.ModTime(),
			}
			return tw.WriteHeader(hdr)

		case mode&os.ModeSymlink != 0:
			target, err := root.Readlink(relSlash)
			if err != nil {
				return err
			}
			if filepath.IsAbs(target) {
				return fmt.Errorf("symlink %q uses absolute target %q", relSlash, target)
			}
			resolved := filepath.Clean(filepath.Join(absRoot, filepath.Dir(filepath.FromSlash(relSlash)), target))
			if !isWithin(absRoot, resolved) {
				return fmt.Errorf("symlink %q escapes state dir", relSlash)
			}
			hdr := &tar.Header{
				Name:     relSlash,
				Linkname: target,
				Mode:     int64(mode.Perm()),
				Typeflag: tar.TypeSymlink,
				ModTime:  info.ModTime(),
			}
			return tw.WriteHeader(hdr)

		case mode.IsRegular():
			f, err := root.Open(relSlash)
			if err != nil {
				return err
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil {
				return err
			}
			if !st.Mode().IsRegular() {
				return fmt.Errorf("entry %q changed to non-regular file", relSlash)
			}
			if totalBytes+st.Size() > limit {
				return ErrStateLimitExceeded
			}
			hdr := &tar.Header{
				Name:     relSlash,
				Size:     st.Size(),
				Mode:     int64(st.Mode().Perm()),
				Typeflag: tar.TypeReg,
				ModTime:  st.ModTime(),
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			remaining := limit - totalBytes
			n, err := io.Copy(tw, io.LimitReader(f, remaining+1))
			if err != nil {
				return err
			}
			if n > remaining {
				return ErrStateLimitExceeded
			}
			totalBytes += n
			return nil

		default:
			return fmt.Errorf("unsupported file type at %q", relSlash)
		}
	})
	if err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return nil, err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > limit {
		return nil, ErrStateLimitExceeded
	}
	return buf.Bytes(), nil
}

// UnpackDir extracts a .tar.gz archive into a sibling temp directory and swaps
// it into destDir so corrupt archives never leave partial state behind.
func UnpackDir(archive []byte, destDir string, limitBytes int64) error {
	limit := limitBytes
	if limit <= 0 {
		limit = defaultMaxStateBytes
	}
	if int64(len(archive)) > limit {
		return ErrStateLimitExceeded
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	parent := filepath.Dir(absDest)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}

	suffix := randomHex4()
	tmpDir := filepath.Join(parent, "."+filepath.Base(absDest)+".unpack."+suffix)
	oldDir := filepath.Join(parent, "."+filepath.Base(absDest)+".old."+suffix)
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		relSlash, err := sanitizeTarPath(hdr.Name)
		if err != nil {
			return err
		}
		if relSlash == "" || (path.Dir(relSlash) == "." && isControlFile(path.Base(relSlash))) {
			continue
		}
		targetPath := filepath.Join(tmpDir, filepath.FromSlash(relSlash))
		if !isWithin(tmpDir, targetPath) {
			return fmt.Errorf("tar entry %q escapes destination", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			mode := os.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o755
			}
			if err := os.MkdirAll(targetPath, mode); err != nil {
				return err
			}

		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return err
			}
			if hdr.Size < 0 || totalBytes+hdr.Size > limit {
				return ErrStateLimitExceeded
			}
			mode := os.FileMode(hdr.Mode & 0o777)
			if mode == 0 {
				mode = 0o644
			}
			f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			remaining := limit - totalBytes
			n, copyErr := io.Copy(f, io.LimitReader(tr, remaining+1))
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n > remaining {
				return ErrStateLimitExceeded
			}
			totalBytes += n

		case tar.TypeSymlink:
			if filepath.IsAbs(hdr.Linkname) {
				return fmt.Errorf("symlink %q uses absolute target %q", hdr.Name, hdr.Linkname)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(targetPath), hdr.Linkname))
			if !isWithin(tmpDir, resolved) {
				return fmt.Errorf("symlink %q escapes destination", hdr.Name)
			}
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, targetPath); err != nil {
				return err
			}

		default:
			return fmt.Errorf("disallowed tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
	}

	_ = os.RemoveAll(oldDir)
	hadDest := false
	if _, err := os.Stat(absDest); err == nil {
		if err := os.Rename(absDest, oldDir); err != nil {
			return err
		}
		hadDest = true
	}
	if err := os.Rename(tmpDir, absDest); err != nil {
		if hadDest {
			_ = os.Rename(oldDir, absDest)
		}
		return err
	}
	if hadDest {
		_ = os.RemoveAll(oldDir)
	}
	return nil
}

func sanitizeTarPath(name string) (string, error) {
	if name == "" {
		return "", errors.New("empty tar entry name")
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("absolute tar entry path %q rejected", name)
	}
	parts := strings.Split(name, "/")
	for _, p := range parts {
		if p == ".." {
			return "", fmt.Errorf("path traversal tar entry %q rejected", name)
		}
	}
	cleaned := path.Clean(name)
	if cleaned == "." {
		return "", nil
	}
	if strings.HasPrefix(cleaned, "/") || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("invalid tar entry path %q", name)
	}
	return cleaned, nil
}

func isWithin(root, candidate string) bool {
	return candidate == root || strings.HasPrefix(candidate, root+string(os.PathSeparator))
}

func randomHex4() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
