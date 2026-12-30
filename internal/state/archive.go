package state

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

const (
	defaultMaxStateBytes int64 = 256 * 1024 * 1024
	maxCommitBytes       int64 = 4096
	// maxStateEntries limits every directory entry PackDir lists, even skipped ones,
	// because listing them already costs host memory.
	maxStateEntries = 100000
	// maxStateDepth is the number of path components below the state dir.
	maxStateDepth = 64
	// tarHeaderBytes is the size of a basic tar header block.
	tarHeaderBytes = 512
)

var (
	ErrStateLimitExceeded = errors.New("state exceeds size limit")
	ErrInvalidCommitFile  = errors.New("invalid commit control file")
	// ErrInvalidState marks state that cannot be packed until the guest changes
	// it, so callers know that retrying is pointless.
	ErrInvalidState = errors.New("invalid state file")
)

// openNonblock opens name read-only. O_NONBLOCK keeps openat from hanging forever
// if the guest swaps the entry for a FIFO after it was checked.
func openNonblock(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// walkFS lists directories with openNonblock, because root.FS() uses a blocking open.
// It lists in batches so that a huge directory cannot exhaust memory or outlive ctx.
type walkFS struct {
	fs.FS
	ctx        context.Context
	root       *os.Root
	entries    int
	maxEntries int
}

func (w *walkFS) ReadDir(name string) ([]fs.DirEntry, error) {
	f, err := openNonblock(w.root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var entries []fs.DirEntry
	for {
		if err := w.ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := f.ReadDir(1024)
		w.entries += len(batch)
		if w.entries > w.maxEntries {
			return nil, fmt.Errorf("%w: more than %d entries", ErrStateLimitExceeded, w.maxEntries)
		}
		entries = append(entries, batch...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

// ctxReader stops a long file copy once ctx is done.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// limitCountWriter counts bytes written to w and fails before exceeding limit.
type limitCountWriter struct {
	w       io.Writer
	written int64
	limit   int64
}

func (w *limitCountWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.limit-w.written {
		return 0, ErrStateLimitExceeded
	}
	n, err := w.w.Write(p)
	w.written += int64(n)
	return n, err
}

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
	f, err := openNonblock(root, ".commit")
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
// replacing any guest-placed symlink or directory instead of following it.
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
	err = root.Rename(tmpName, ".committed")
	if err != nil {
		// Rename cannot replace a directory, which the guest may have created here.
		if info, statErr := root.Lstat(".committed"); statErr == nil && info.IsDir() {
			if err = root.RemoveAll(".committed"); err == nil {
				err = root.Rename(tmpName, ".committed")
			}
		}
	}
	if err != nil {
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
// .commit/.committed control files, sockets and FIFOs. It enforces limitBytes on both
// the uncompressed size (file content plus metadata) and the compressed size.
func PackDir(ctx context.Context, dir string, limitBytes int64) ([]byte, error) {
	return packDir(ctx, dir, limitBytes, maxStateEntries, maxStateDepth)
}

// PackDirToFile streams dir into a .tar.gz file at dstPath (mode 0600) so large
// archives do not live on the Go heap. It returns the compressed byte count.
func PackDirToFile(ctx context.Context, dir, dstPath string, limitBytes int64) (int64, error) {
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	bw := bufio.NewWriterSize(f, 64<<10)
	n, err := packDirToWriter(ctx, dir, bw, limitBytes, maxStateEntries, maxStateDepth)
	if err == nil {
		err = bw.Flush()
	}
	cerr := f.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dstPath)
		return 0, err
	}
	return n, nil
}

// packDir takes the entry and depth limits as arguments, so that tests need few files.
func packDir(ctx context.Context, dir string, limitBytes int64, maxEntries, maxDepth int) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := packDirToWriter(ctx, dir, &buf, limitBytes, maxEntries, maxDepth); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func packDirToWriter(ctx context.Context, dir string, w io.Writer, limitBytes int64, maxEntries, maxDepth int) (int64, error) {
	limit := limitBytes
	if limit <= 0 {
		limit = defaultMaxStateBytes
	}
	absRoot, err := filepath.Abs(dir)
	if err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return 0, err
	}
	defer root.Close()

	lw := &limitCountWriter{w: w, limit: limit}
	gz := gzip.NewWriter(lw)
	tw := tar.NewWriter(gz)

	var totalBytes int64
	// charge must run before each header, so that many empty files also hit the limit.
	charge := func(relSlash, linkTarget string, size int64) error {
		meta := tarHeaderBytes + int64(len(relSlash)) + int64(len(linkTarget))
		// Subtracting avoids an overflow with the huge size of a sparse file.
		if size > limit-totalBytes-meta {
			return ErrStateLimitExceeded
		}
		totalBytes += meta + size
		return nil
	}
	err = fs.WalkDir(&walkFS{FS: root.FS(), ctx: ctx, root: root, maxEntries: maxEntries}, ".", func(relSlash string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if relSlash == "." {
			return nil
		}
		if strings.Count(relSlash, "/")+1 > maxDepth {
			return fmt.Errorf("%w: more than %d levels deep", ErrStateLimitExceeded, maxDepth)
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
		// WalkDir descends based on d, so a directory swapped for a symlink here
		// would otherwise be archived as a link and then walked through.
		if d.IsDir() != info.IsDir() {
			return fmt.Errorf("%w: entry %q changed type while packing", ErrInvalidState, relSlash)
		}
		mode := info.Mode()
		switch {
		case mode&(os.ModeSocket|os.ModeNamedPipe) != 0:
			// They hold no data and are useless without the process that made them.
			return nil

		case mode.IsDir():
			if err := charge(relSlash, "", 0); err != nil {
				return err
			}
			hdr := &tar.Header{
				Name:     relSlash + "/",
				Mode:     int64(mode.Perm()),
				Typeflag: tar.TypeDir,
				ModTime:  info.ModTime(),
			}
			setOwner(hdr, info)
			return tw.WriteHeader(hdr)

		case mode&os.ModeSymlink != 0:
			target, err := root.Readlink(relSlash)
			if err != nil {
				return err
			}
			if !symlinkStaysWithinRoot(relSlash, target) {
				return fmt.Errorf("%w: symlink %q has absolute or escaping target %q", ErrInvalidState, relSlash, target)
			}
			if err := charge(relSlash, target, 0); err != nil {
				return err
			}
			hdr := &tar.Header{
				Name:     relSlash,
				Linkname: target,
				Mode:     int64(mode.Perm()),
				Typeflag: tar.TypeSymlink,
				ModTime:  info.ModTime(),
			}
			setOwner(hdr, info)
			return tw.WriteHeader(hdr)

		case mode.IsRegular():
			f, err := openNonblock(root, relSlash)
			if err != nil {
				return err
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil {
				return err
			}
			if !st.Mode().IsRegular() {
				return fmt.Errorf("%w: entry %q changed to non-regular file", ErrInvalidState, relSlash)
			}
			if err := charge(relSlash, "", st.Size()); err != nil {
				return err
			}
			hdr := &tar.Header{
				Name:     relSlash,
				Size:     st.Size(),
				Mode:     int64(st.Mode().Perm()),
				Typeflag: tar.TypeReg,
				ModTime:  st.ModTime(),
			}
			setOwner(hdr, st)
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			// The guest may still append to the file, but the header has fixed its size.
			_, err = io.CopyN(tw, ctxReader{ctx, f}, st.Size())
			if errors.Is(err, io.EOF) {
				// Not ErrInvalidState: a retry packs the file at its new size.
				return fmt.Errorf("file %q shrank while packing: %w", relSlash, io.ErrUnexpectedEOF)
			}
			return err

		default:
			return fmt.Errorf("%w: unsupported file type at %q", ErrInvalidState, relSlash)
		}
	})
	if err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return 0, err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, err
	}
	return lw.written, nil
}

func setOwner(hdr *tar.Header, info fs.FileInfo) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		hdr.Uid, hdr.Gid = int(st.Uid), int(st.Gid)
	}
}

// restoreOwner applies the saved owner, which only root may do.
func restoreOwner(root *os.Root, rel string, hdr *tar.Header) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return root.Lchown(rel, hdr.Uid, hdr.Gid)
}

// restoreMeta also applies the mtime and the exact mode, which the umask masks out on creation.
// The owner comes first so that a file is never open to the wrong user.
func restoreMeta(root *os.Root, rel string, hdr *tar.Header) error {
	if err := restoreOwner(root, rel, hdr); err != nil {
		return err
	}
	if !hdr.ModTime.IsZero() {
		if err := root.Chtimes(rel, hdr.ModTime, hdr.ModTime); err != nil {
			return err
		}
	}
	return root.Chmod(rel, os.FileMode(hdr.Mode&0o777))
}

// CleanUnpackTempDirs removes what an interrupted unpack or streaming spool left in stateParentDir.
func CleanUnpackTempDirs(stateParentDir string) {
	entries, err := os.ReadDir(stateParentDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") && (strings.Contains(name, ".unpack.") || strings.Contains(name, ".old.") || strings.Contains(name, ".spool.")) {
			_ = os.RemoveAll(filepath.Join(stateParentDir, name))
		}
	}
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
	return UnpackReader(bytes.NewReader(archive), destDir, limitBytes)
}

// UnpackFile extracts a .tar.gz file from srcPath into destDir without buffering the
// entire archive in memory.
func UnpackFile(srcPath, destDir string, limitBytes int64) error {
	limit := limitBytes
	if limit <= 0 {
		limit = defaultMaxStateBytes
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > limit {
		return ErrStateLimitExceeded
	}
	return UnpackReader(io.LimitReader(f, limit+1), destDir, limitBytes)
}

// UnpackReader extracts a .tar.gz stream into a sibling temp directory and swaps it
// into destDir so corrupt archives never leave partial state behind.
func UnpackReader(r io.Reader, destDir string, limitBytes int64) error {
	limit := limitBytes
	if limit <= 0 {
		limit = defaultMaxStateBytes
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
	// Extract through os.Root so an already extracted symlink can never redirect
	// a later entry outside tmpDir.
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		return err
	}
	defer root.Close()

	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var totalBytes int64
	dirs := make(map[string]*tar.Header)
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
			// Stay writable until the children are extracted.
			if err := mkdirAllNoSymlink(root, relSlash, os.FileMode(hdr.Mode&0o777)|0o700); err != nil {
				return err
			}
			dirs[relSlash] = hdr

		case tar.TypeReg, tar.TypeRegA:
			if err := mkdirAllNoSymlink(root, path.Dir(relSlash), 0o755); err != nil {
				return err
			}
			if hdr.Size < 0 || totalBytes+hdr.Size > limit {
				return ErrStateLimitExceeded
			}
			// O_EXCL refuses to write through a symlink extracted under the same name.
			f, err := root.OpenFile(relSlash, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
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
			if err := restoreMeta(root, relSlash, hdr); err != nil {
				return err
			}

		case tar.TypeSymlink:
			if !symlinkStaysWithinRoot(relSlash, hdr.Linkname) {
				return fmt.Errorf("symlink %q has absolute or escaping target %q", hdr.Name, hdr.Linkname)
			}
			if err := mkdirAllNoSymlink(root, path.Dir(relSlash), 0o755); err != nil {
				return err
			}
			if err := root.Symlink(hdr.Linkname, relSlash); err != nil {
				return err
			}
			if err := restoreOwner(root, relSlash, hdr); err != nil {
				return err
			}

		default:
			return fmt.Errorf("disallowed tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
	}

	// In reverse order children come before their parent, which may become inaccessible.
	for _, rel := range slices.Backward(slices.Sorted(maps.Keys(dirs))) {
		if err := restoreMeta(root, rel, dirs[rel]); err != nil {
			return err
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

// mkdirAllNoSymlink is MkdirAll that refuses to pass through symlinks: the lexical
// check on link targets only holds if no parent directory is itself a link.
func mkdirAllNoSymlink(root *os.Root, rel string, mode os.FileMode) error {
	for i := range len(rel) {
		if rel[i] != '/' {
			continue
		}
		if err := mkdirNoSymlink(root, rel[:i], 0o755); err != nil {
			return err
		}
	}
	return mkdirNoSymlink(root, rel, mode)
}

func mkdirNoSymlink(root *os.Root, rel string, mode os.FileMode) error {
	info, err := root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return root.Mkdir(rel, mode)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("tar path %q is not a directory", rel)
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

// symlinkStaysWithinRoot checks the link target lexically relative to the archive root.
// It must not depend on the root's own name, which differs between pack and unpack:
// "../<sandbox>/file" points back inside only while the directory is called <sandbox>.
func symlinkStaysWithinRoot(relSlash, target string) bool {
	if filepath.IsAbs(target) || strings.HasPrefix(target, "/") {
		return false
	}
	clean := path.Clean(path.Join(path.Dir(relSlash), filepath.ToSlash(target)))
	return clean != ".." && !strings.HasPrefix(clean, "../")
}

func isWithin(root, candidate string) bool {
	return candidate == root || strings.HasPrefix(candidate, root+string(os.PathSeparator))
}

func randomHex4() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
