package state

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

func TestPackUnpackRoundTripAndControlExcluded(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "restored")

	if err := os.MkdirAll(filepath.Join(src, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "progress.json"), []byte(`{"item":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "nested", "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../progress.json", filepath.Join(src, "nested", "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, ".commit"), []byte("item-3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, ".committed"), []byte("item-2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, ".committed.tmp.123"), []byte("tmp"), 0o644); err != nil {
		t.Fatal(err)
	}

	if has, err := HasUserFiles(src); err != nil || !has {
		t.Fatalf("HasUserFiles: has=%v err=%v", has, err)
	}
	onlyCtl := t.TempDir()
	_ = os.WriteFile(filepath.Join(onlyCtl, ".commit"), []byte("1"), 0o644)
	if has, err := HasUserFiles(onlyCtl); err != nil || has {
		t.Fatalf("expected HasUserFiles=false for control-only dir, got has=%v err=%v", has, err)
	}

	archive, err := PackDir(context.Background(), src, 1024*1024)
	if err != nil {
		t.Fatalf("PackDir: %v", err)
	}
	if err := UnpackDir(archive, dst, 1024*1024); err != nil {
		t.Fatalf("UnpackDir: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(dst, "progress.json"))
	if err != nil || string(got) != `{"item":3}` {
		t.Fatalf("progress.json mismatch: %q err=%v", got, err)
	}
	info, err := os.Stat(filepath.Join(dst, "nested", "run.sh"))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("run.sh mode mismatch: info=%v err=%v", info, err)
	}
	linkTarget, err := os.Readlink(filepath.Join(dst, "nested", "link.json"))
	if err != nil || linkTarget != "../progress.json" {
		t.Fatalf("link.json mismatch: %q err=%v", linkTarget, err)
	}
	for _, ctl := range []string{".commit", ".committed", ".committed.tmp.123"} {
		if _, err := os.Stat(filepath.Join(dst, ctl)); !os.IsNotExist(err) {
			t.Fatalf("expected control file %s excluded, stat err=%v", ctl, err)
		}
	}
}

func TestPackDirSizeLimits(t *testing.T) {
	// Random data > limit.
	d1 := t.TempDir()
	rnd := make([]byte, 200*1024)
	if _, err := rand.Read(rnd); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d1, "rand.bin"), rnd, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(context.Background(), d1, 100*1024); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded on random data, got %v", err)
	}

	// Highly compressible zero-filled data > limit must also fail.
	d2 := t.TempDir()
	zeros := make([]byte, 2*1024*1024)
	if err := os.WriteFile(filepath.Join(d2, "zeros.bin"), zeros, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(context.Background(), d2, 1024*1024); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded on zero-filled data, got %v", err)
	}
}

func TestUnpackDirRejectsUnsafeAndCorruptArchives(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "keep.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Corrupt gzip must not overwrite dst.
	if err := UnpackDir([]byte("not-a-gzip"), dst, 1024*1024); err == nil {
		t.Fatal("expected error for corrupt archive")
	}
	if data, err := os.ReadFile(filepath.Join(dst, "keep.txt")); err != nil || string(data) != "ok" {
		t.Fatalf("existing state damaged after corrupt archive: %q err=%v", data, err)
	}

	cases := []struct {
		name string
		hdr  *tar.Header
		body []byte
	}{
		{"dotdot", &tar.Header{Name: "../evil", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}, []byte("x")},
		{"abs", &tar.Header{Name: "/etc/evil", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}, []byte("x")},
		{"escape_symlink", &tar.Header{Name: "a/link", Typeflag: tar.TypeSymlink, Linkname: "../../etc/passwd", Mode: 0o777}, nil},
		{"hardlink", &tar.Header{Name: "hl", Typeflag: tar.TypeLink, Linkname: "other", Mode: 0o644}, nil},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		if err := tw.WriteHeader(tc.hdr); err != nil {
			t.Fatal(err)
		}
		if len(tc.body) > 0 {
			if _, err := tw.Write(tc.body); err != nil {
				t.Fatal(err)
			}
		}
		_ = tw.Close()
		_ = gz.Close()

		if err := UnpackDir(buf.Bytes(), dst, 1024*1024); err == nil {
			t.Fatalf("case %s: expected error, got nil", tc.name)
		}
	}
}

func TestS3ClientSigV4AndOperations(t *testing.T) {
	var mu sync.Mutex
	objs := make(map[string][]byte)
	var seenAuth []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=ak/") ||
			!strings.Contains(auth, "SignedHeaders=") ||
			!strings.Contains(auth, "Signature=") ||
			r.Header.Get("x-amz-date") == "" ||
			r.Header.Get("x-amz-content-sha256") == "" {
			http.Error(w, "missing sigv4 headers", http.StatusForbidden)
			return
		}
		mu.Lock()
		seenAuth = append(seenAuth, auth)
		mu.Unlock()

		switch r.Method {
		case http.MethodHead:
			if r.URL.Path == "/cela-state" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(r.Body)
			mu.Lock()
			objs[r.URL.Path] = buf.Bytes()
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			data, ok := objs[r.URL.Path]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	cli, err := NewS3Client(model.S3Config{
		Endpoint:  srv.URL,
		Bucket:    "cela-state",
		Region:    "us-east-1",
		AccessKey: "ak",
		SecretKey: "sk",
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}
	ctx := context.Background()
	if err := cli.HeadBucket(ctx); err != nil {
		t.Fatalf("HeadBucket: %v", err)
	}
	payload := []byte("gzip-bytes-placeholder")
	if err := cli.PutObject(ctx, "state/sb/rev-1.tar.gz", payload); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	got, err := cli.GetObject(ctx, "state/sb/rev-1.tar.gz", 1024)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("GetObject: got=%q err=%v", got, err)
	}
	if _, err := cli.GetObject(ctx, "state/sb/rev-1.tar.gz", 4); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded, got %v", err)
	}
	if _, err := cli.GetObject(ctx, "state/sb/missing.tar.gz", 1024); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound, got %v", err)
	}
	if len(seenAuth) < 4 {
		t.Fatalf("expected >=4 signed requests, got %d", len(seenAuth))
	}
}

// expectedS3Signature recomputes the SigV4 signature from the request as the
// server received it, without using the client's own query encoder.
func expectedS3Signature(r *http.Request, secret string) string {
	amzDate := r.Header.Get("x-amz-date")
	payloadHash := r.Header.Get("x-amz-content-sha256")
	canonReq := strings.Join([]string{
		r.Method,
		r.URL.EscapedPath(),
		strings.ReplaceAll(r.URL.Query().Encode(), "+", "%20"),
		"host:" + r.Host,
		"x-amz-content-sha256:" + payloadHash,
		"x-amz-date:" + amzDate,
		"",
		"host;x-amz-content-sha256;x-amz-date",
		payloadHash,
	}, "\n")
	date, _, _ := strings.Cut(amzDate, "T")
	toSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		date + "/us-east-1/s3/aws4_request",
		sha256Hex([]byte(canonReq)),
	}, "\n")
	return hex.EncodeToString(hmacSHA256(deriveSigningKey(secret, date, "us-east-1", "s3"), toSign))
}

func TestS3ListAndDeleteObjects(t *testing.T) {
	const token = "tok/2+a= b"
	var mu sync.Mutex
	var listQueries, deletePaths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sig, _ := strings.Cut(r.Header.Get("Authorization"), "Signature=")
		if want := expectedS3Signature(r, "sk"); sig != want {
			t.Errorf("%s %s: signature %q, want %q", r.Method, r.URL, sig, want)
			http.Error(w, "SignatureDoesNotMatch", http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		if r.Method == http.MethodDelete {
			deletePaths = append(deletePaths, r.URL.Path)
			switch r.URL.Path {
			case "/cela-state/state/sb/ok":
				w.WriteHeader(http.StatusOK)
			case "/cela-state/state/sb/no-content":
				w.WriteHeader(http.StatusNoContent)
			case "/cela-state/state/sb/missing":
				w.WriteHeader(http.StatusNotFound)
			default:
				http.Error(w, "InternalError", http.StatusInternalServerError)
			}
			return
		}

		if r.Method != http.MethodGet || r.URL.Path != "/cela-state" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		listQueries = append(listQueries, r.URL.RawQuery)
		q := r.URL.Query()
		switch {
		case q.Get("prefix") == "no-token/":
			_, _ = w.Write([]byte(`<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>`))
		case q.Get("prefix") == "denied/":
			http.Error(w, "AccessDenied", http.StatusForbidden)
		case q.Get("continuation-token") == "":
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<IsTruncated>true</IsTruncated><NextContinuationToken>` + token + `</NextContinuationToken>
<Contents><Key>state/sb/rev-1.tar.gz</Key></Contents>
<Contents><Key>state/sb/rev-2.tar.gz</Key></Contents>
</ListBucketResult>`))
		default:
			_, _ = w.Write([]byte(`<ListBucketResult><IsTruncated>false</IsTruncated>
<Contents><Key>state/sb/rev-3.tar.gz</Key></Contents></ListBucketResult>`))
		}
	}))
	defer srv.Close()

	cli, err := NewS3Client(model.S3Config{
		Endpoint:  srv.URL,
		Bucket:    "cela-state",
		AccessKey: "ak",
		SecretKey: "sk",
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}
	ctx := context.Background()

	keys, err := cli.ListObjects(ctx, "/state/sb/")
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	if want := []string{"state/sb/rev-1.tar.gz", "state/sb/rev-2.tar.gz", "state/sb/rev-3.tar.gz"}; !slices.Equal(keys, want) {
		t.Fatalf("ListObjects keys = %v, want %v", keys, want)
	}
	wantQueries := []string{
		"list-type=2&prefix=state%2Fsb%2F",
		"continuation-token=tok%2F2%2Ba%3D%20b&list-type=2&prefix=state%2Fsb%2F",
	}
	mu.Lock()
	gotQueries := slices.Clone(listQueries)
	mu.Unlock()
	if !slices.Equal(gotQueries, wantQueries) {
		t.Fatalf("list queries = %q, want %q", gotQueries, wantQueries)
	}

	if _, err := cli.ListObjects(ctx, "no-token/"); err == nil {
		t.Fatal("expected error for truncated page without continuation token")
	}
	if _, err := cli.ListObjects(ctx, "denied/"); err == nil || !strings.Contains(err.Error(), "HTTP 403: AccessDenied") {
		t.Fatalf("expected HTTP 403 with body, got %v", err)
	}

	for _, key := range []string{"/state/sb/ok", "state/sb/no-content", "state/sb/missing"} {
		if err := cli.DeleteObject(ctx, key); err != nil {
			t.Fatalf("DeleteObject(%s): %v", key, err)
		}
	}
	if err := cli.DeleteObject(ctx, "state/sb/broken"); err == nil || !strings.Contains(err.Error(), "HTTP 500: InternalError") {
		t.Fatalf("expected HTTP 500 with body, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(deletePaths) != 4 {
		t.Fatalf("expected 4 DELETE requests, got %v", deletePaths)
	}
}

func TestCanonicalQueryStringSortsByKeyThenValue(t *testing.T) {
	// "a-b" sorts after "a" by key, although "a-b=" < "a=" as joined strings.
	got := canonicalQueryString(url.Values{"a-b": {"1"}, "a": {"z", "b c"}})
	if want := "a=b%20c&a=z&a-b=1"; got != want {
		t.Fatalf("canonicalQueryString = %q, want %q", got, want)
	}
}

func TestReadCommitFileRejectsSymlinkAndOversize(t *testing.T) {
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "admin.key")
	if err := os.WriteFile(secretPath, []byte("top-secret-admin-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	// Symlink .commit pointing outside state dir must be rejected.
	if err := os.Symlink(secretPath, filepath.Join(dir, ".commit")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCommitFile(dir); !errors.Is(err, ErrInvalidCommitFile) {
		t.Fatalf("expected ErrInvalidCommitFile for symlink .commit, got %v", err)
	}

	// Oversized regular .commit must be rejected.
	_ = os.Remove(filepath.Join(dir, ".commit"))
	if err := os.WriteFile(filepath.Join(dir, ".commit"), bytes.Repeat([]byte("a"), int(maxCommitBytes)+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCommitFile(dir); !errors.Is(err, ErrInvalidCommitFile) {
		t.Fatalf("expected ErrInvalidCommitFile for oversize .commit, got %v", err)
	}

	// Valid regular .commit succeeds.
	if err := os.WriteFile(filepath.Join(dir, ".commit"), []byte("item-7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCommitFile(dir)
	if err != nil || got != "item-7" {
		t.Fatalf("ReadCommitFile: got=%q err=%v", got, err)
	}

	// WriteCommittedFile replaces a symlink at .committed without modifying its target.
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, ".committed")); err != nil {
		t.Fatal(err)
	}
	if err := WriteCommittedFile(dir, "item-7"); err != nil {
		t.Fatalf("WriteCommittedFile: %v", err)
	}
	vdata, _ := os.ReadFile(victim)
	if string(vdata) != "untouched\n" {
		t.Fatalf("WriteCommittedFile followed symlink and modified victim: %q", vdata)
	}
	cdata, _ := os.ReadFile(filepath.Join(dir, ".committed"))
	if string(cdata) != "item-7\n" {
		t.Fatalf(".committed mismatch: %q", cdata)
	}
}

func TestPackDirRejectsExternalSymlink(t *testing.T) {
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	_ = os.WriteFile(secretPath, []byte("host-secret"), 0o600)

	dir := t.TempDir()
	if err := os.Symlink(secretPath, filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(context.Background(), dir, 1024*1024); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState for external symlink, got %v", err)
	}

	_ = os.Remove(filepath.Join(dir, "escape"))
	if err := os.Symlink("../outside/secret.txt", filepath.Join(dir, "escape-rel")); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(context.Background(), dir, 1024*1024); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState for escaping relative symlink, got %v", err)
	}
}

func TestUnpackDirRejectsSymlinkChainEscape(t *testing.T) {
	outer := t.TempDir()
	parent := filepath.Join(outer, "a", "b")
	dst := filepath.Join(parent, "state")

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	// Each link target is lexically inside the root, but following l first makes
	// z resolve two levels above it.
	for _, hdr := range []*tar.Header{
		{Name: "s/1/2/3/l", Typeflag: tar.TypeSymlink, Linkname: "../../../..", Mode: 0o777},
		{Name: "z", Typeflag: tar.TypeSymlink, Linkname: "s/1/2/3/l/../..", Mode: 0o777},
		{Name: "z/victim/pwned", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644},
	} {
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tw.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}

	if err := UnpackDir(buf.Bytes(), dst, 1024*1024); err == nil {
		t.Fatal("expected symlink chain escape to be rejected")
	}
	var got []string
	err := filepath.WalkDir(outer, func(p string, _ os.DirEntry, err error) error {
		got = append(got, p)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{outer, filepath.Join(outer, "a"), parent}; !slices.Equal(got, want) {
		t.Fatalf("paths after failed unpack = %v, want %v", got, want)
	}
}

// returnsPromptly fails the test instead of hanging it when fn blocks on a FIFO.
func returnsPromptly(t *testing.T, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on FIFO")
		return nil
	}
}

func TestFIFODoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, ".commit"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := returnsPromptly(t, func() error { _, err := ReadCommitFile(dir); return err }); !errors.Is(err, ErrInvalidCommitFile) {
		t.Fatalf("expected ErrInvalidCommitFile, got %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := returnsPromptly(t, func() error { _, err := PackDir(context.Background(), dir, 1024*1024); return err }); err != nil {
		t.Fatalf("PackDir must skip a FIFO, got %v", err)
	}

	// Open the FIFO directly, as happens when it is swapped in after the type check.
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := returnsPromptly(t, func() error {
		f, err := openNonblock(root, "fifo")
		if err != nil {
			return err
		}
		return f.Close()
	}); err != nil {
		t.Fatalf("openNonblock: %v", err)
	}
	if err := returnsPromptly(t, func() error {
		_, err := (&walkFS{FS: root.FS(), ctx: context.Background(), root: root, maxEntries: maxStateEntries}).ReadDir("fifo")
		return err
	}); err == nil {
		t.Fatal("expected ReadDir on a FIFO to fail")
	}
}

func TestS3HeadObject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sig, _ := strings.Cut(r.Header.Get("Authorization"), "Signature=")
		if r.Method != http.MethodHead || sig != expectedS3Signature(r, "sk") {
			t.Errorf("%s %s: want a correctly signed HEAD", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/cela-state/state/sb/rev 1.tar.gz":
		case "/cela-state/state/sb/missing":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer srv.Close()
	cli, err := NewS3Client(model.S3Config{Endpoint: srv.URL, Bucket: "cela-state", AccessKey: "ak", SecretKey: "sk"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key             string
		exists, wantErr bool
	}{
		{key: "state/sb/rev 1.tar.gz", exists: true},
		{key: "/state/sb/rev 1.tar.gz", exists: true},
		{key: "state/sb/missing"},
		{key: "state/sb/denied", wantErr: true},
	} {
		if exists, err := cli.HeadObject(context.Background(), tc.key); exists != tc.exists || (err != nil) != tc.wantErr {
			t.Errorf("HeadObject(%q) = %v, %v; want %v, error %v", tc.key, exists, err, tc.exists, tc.wantErr)
		}
	}
	srv.Close()
	if exists, err := cli.HeadObject(context.Background(), "state/sb/missing"); exists || err == nil {
		t.Errorf("unreachable S3: %v, %v; want an error", exists, err)
	}
}

func TestS3EndpointPathPrefixIsSigned(t *testing.T) {
	const wantPath = "/storage/v1/s3/cela-state/state/sb/rev-1.tar.gz"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sig, _ := strings.Cut(r.Header.Get("Authorization"), "Signature=")
		if r.URL.Path != wantPath || sig != expectedS3Signature(r, "sk") {
			t.Errorf("path %q (want %q) or signature mismatch", r.URL.Path, wantPath)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cli, err := NewS3Client(model.S3Config{
		Endpoint:  srv.URL + "/storage/v1/s3/",
		Bucket:    "cela-state",
		AccessKey: "ak",
		SecretKey: "sk",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cli.GetObject(context.Background(), "state/sb/rev-1.tar.gz", 1024); err != nil || string(got) != "ok" {
		t.Fatalf("GetObject: got=%q err=%v", got, err)
	}
}

func TestPackDirGrowingFile(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	if err := os.WriteFile(logPath, make([]byte, 4<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			done <- err
			return
		}
		defer f.Close()
		for {
			select {
			case <-stop:
				done <- nil
				return
			case <-time.After(100 * time.Microsecond):
				if _, err := f.Write([]byte("line\n")); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	for range 5 {
		archive, err := PackDir(context.Background(), dir, 64<<20)
		if err != nil {
			t.Fatalf("PackDir of a growing file: %v", err)
		}
		if err := UnpackDir(archive, filepath.Join(t.TempDir(), "out"), 64<<20); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUnpackRestoresExactModesAndOwner(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o022))

	// PackDir records the modes and the owner.
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "shared"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(src, "shared"), 0o666); err != nil {
		t.Fatal(err)
	}
	archive, err := PackDir(context.Background(), src, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := tar.NewReader(gz).Next()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(src, "shared"))
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if hdr.Mode != 0o666 || hdr.Uid != int(st.Uid) || hdr.Gid != int(st.Gid) {
		t.Fatalf("header mode=%o uid=%d gid=%d, want 666 %d %d", hdr.Mode, hdr.Uid, hdr.Gid, st.Uid, st.Gid)
	}

	// Built by hand because only root can pack a 000 file.
	uid, gid := os.Getuid(), os.Getgid()
	if os.Geteuid() == 0 {
		uid, gid = 1234, 5678
	}
	entries := []struct {
		name string
		mode int64
	}{
		{"open/", 0o777}, {"open/f", 0o666}, {"readonly/", 0o555}, {"readonly/sub/", 0o500},
		{"readonly/sub/f", 0o400}, {"none", 0}, {"closed/", 0}, {"closed/f", 0o644},
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		typ := byte(tar.TypeReg)
		if strings.HasSuffix(e.name, "/") {
			typ = tar.TypeDir
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: typ, Mode: e.mode, Uid: uid, Gid: gid}); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "state")
	if err := UnpackDir(buf.Bytes(), dst, 1<<20); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Let t.TempDir remove them.
		for _, d := range []string{"readonly", "readonly/sub", "closed"} {
			_ = os.Chmod(filepath.Join(dst, d), 0o755)
		}
	})
	for _, e := range entries {
		if e.name == "closed/f" && os.Geteuid() != 0 {
			continue // its parent is not searchable
		}
		info, err := os.Lstat(filepath.Join(dst, e.name))
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if int64(info.Mode().Perm()) != e.mode || int(st.Uid) != uid || int(st.Gid) != gid {
			t.Errorf("%s: mode=%o uid=%d gid=%d, want %o %d %d", e.name, info.Mode().Perm(), st.Uid, st.Gid, e.mode, uid, gid)
		}
	}
}

func TestCleanUnpackTempDirs(t *testing.T) {
	parent := t.TempDir()
	for _, d := range []string{".web.unpack.0a1b2c3d", ".web.old.0a1b2c3d", "web", "unpack", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(parent, d, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	CleanUnpackTempDirs(parent)
	CleanUnpackTempDirs(filepath.Join(parent, "missing"))
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if want := []string{".hidden", "unpack", "web"}; !slices.Equal(got, want) {
		t.Fatalf("left %v, want %v", got, want)
	}
}

// writeFiles creates n empty files in dir.
func writeFiles(t *testing.T, dir string, n int) {
	t.Helper()
	for i := range n {
		if err := os.WriteFile(filepath.Join(dir, "f"+strconv.Itoa(i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// tarNames lists the entry names of an archive.
func tarNames(t *testing.T, archive []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hdr.Name)
	}
}

func TestPackDirEntryLimit(t *testing.T) {
	const limit = 100
	pack := func(dir string) ([]byte, error) {
		return packDir(context.Background(), dir, 0, limit, maxStateDepth)
	}
	// Two directories, so that only their sum reaches the limit.
	dir := t.TempDir()
	for _, sub := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFiles(t, filepath.Join(dir, sub), limit/2-1)
	}
	archive, err := pack(dir)
	if err != nil {
		t.Fatalf("PackDir at the entry limit: %v", err)
	}
	if got := len(tarNames(t, archive)); got != limit {
		t.Fatalf("packed %d entries, want %d", got, limit)
	}
	if err := os.WriteFile(filepath.Join(dir, "b", "extra"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := pack(dir); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded above the entry limit, got %v", err)
	}
}

func TestPackDirDepthLimit(t *testing.T) {
	dir := t.TempDir()
	deepest := filepath.Join(dir, strings.Repeat("d/", maxStateDepth))
	if err := os.MkdirAll(deepest, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(context.Background(), dir, 0); err != nil {
		t.Fatalf("PackDir at the depth limit: %v", err)
	}
	if err := os.WriteFile(filepath.Join(deepest, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(context.Background(), dir, 0); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded below the depth limit, got %v", err)
	}
}

func TestPackDirChargesMetadata(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("12345"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	const want = 3*512 + int64(len("dir")+len("file")+len("12345")+len("link")+len("file"))
	if _, err := PackDir(context.Background(), dir, want); err != nil {
		t.Fatalf("PackDir at the exact limit: %v", err)
	}
	if _, err := PackDir(context.Background(), dir, want-1); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded one byte below, got %v", err)
	}
}

func TestPackDirCompressedLimit(t *testing.T) {
	random := make([]byte, 16<<20)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}

	const limit = 64 * 1024
	var buf bytes.Buffer
	if _, err := gzip.NewWriter(&limitCountWriter{w: &buf, limit: limit}).Write(random); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected gzip to stop with ErrStateLimitExceeded, got %v", err)
	}
	if buf.Len() > limit {
		t.Fatalf("buffered %d bytes, limit %d", buf.Len(), limit)
	}

	// Gzip makes random data slightly larger, so only the compressed size is over the limit.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r"), random, 0o644); err != nil {
		t.Fatal(err)
	}
	exact := int64(512 + len("r") + len(random))
	archive, err := PackDir(context.Background(), dir, 2*exact)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(archive)) <= exact {
		t.Fatalf("archive has %d bytes, the test needs more than %d", len(archive), exact)
	}
	if _, err := PackDir(context.Background(), dir, exact); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded for the compressed size, got %v", err)
	}
}

// countdownCtx is canceled after a fixed number of Err calls, which makes
// cancellation in the middle of an operation deterministic.
type countdownCtx struct {
	context.Context
	left int
}

func (c *countdownCtx) Err() error {
	if c.left == 0 {
		return context.Canceled
	}
	c.left--
	return nil
}

func TestPackDirStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := PackDir(ctx, t.TempDir(), 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Between two batches of one directory.
	many := t.TempDir()
	writeFiles(t, many, 1025)
	root, err := os.OpenRoot(many)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	w := &walkFS{FS: root.FS(), ctx: &countdownCtx{context.Background(), 1}, root: root, maxEntries: maxStateEntries}
	if _, err := w.ReadDir("."); !errors.Is(err, context.Canceled) || w.entries != 1024 {
		t.Fatalf("expected context.Canceled after 1024 entries, got %v after %d", err, w.entries)
	}

	// In the middle of a file: walking a single entry takes far fewer than 20 checks.
	big := t.TempDir()
	if err := os.WriteFile(filepath.Join(big, "big"), make([]byte, 4<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(&countdownCtx{context.Background(), 20}, big, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during the copy, got %v", err)
	}
}

func TestSymlinkStaysWithinRoot(t *testing.T) {
	for _, tc := range []struct {
		rel, target string
		want        bool
	}{
		{"link", "file", true},
		{"link", ".", true},
		{"link", "..foo", true},
		{"a/link", "..", true},
		{"a/link", "../file", true},
		{"a/b/link", "../../c/./d", true},
		{"link", "..", false},
		{"link", "../web/file", false},
		{"a/link", "../../web/file", false},
		{"a/link", "b/../../../x", false},
		{"link", "/etc/passwd", false},
		{"link", "/", false},
	} {
		if got := symlinkStaysWithinRoot(tc.rel, tc.target); got != tc.want {
			t.Errorf("symlinkStaysWithinRoot(%q, %q) = %v, want %v", tc.rel, tc.target, got, tc.want)
		}
	}

	// A link through the sandbox's own directory name resolves on this host, but
	// UnpackDir extracts under another name, so it must already fail when packing.
	dir := filepath.Join(t.TempDir(), "web")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../web/file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(context.Background(), dir, 0); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState for ../web/file, got %v", err)
	}
}

func TestPackDirSkipsSocketsAndFIFOs(t *testing.T) {
	dir := t.TempDir()
	// A relative path, because socket paths are limited to about 100 bytes.
	t.Chdir(dir)
	l, err := net.Listen("unix", "sock")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := syscall.Mkfifo("fifo", 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("keep", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	archive, err := PackDir(context.Background(), dir, 0)
	if err != nil {
		t.Fatalf("PackDir: %v", err)
	}
	if got := tarNames(t, archive); !slices.Equal(got, []string{"keep"}) {
		t.Fatalf("packed %v, want only keep", got)
	}
}

func TestPackDirRejectsDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can create a device node")
	}
	dir := t.TempDir()
	if err := syscall.Mknod(filepath.Join(dir, "null"), syscall.S_IFCHR|0o600, 0x103); err != nil {
		t.Fatal(err)
	}
	if _, err := PackDir(context.Background(), dir, 0); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState for a device node, got %v", err)
	}
}

func TestWriteCommittedFileReplacesDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".committed", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, filepath.Join(dir, ".committed", "sub"), 1)
	if err := WriteCommittedFile(dir, "item-1"); err != nil {
		t.Fatalf("WriteCommittedFile: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, ".committed")); err != nil || string(got) != "item-1\n" {
		t.Fatalf(".committed = %q err=%v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected only .committed to remain, got %v err=%v", entries, err)
	}
}

func TestUnpackRestoresMtimes(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "dir", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "dir", "sub", "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Children first, because creating or changing an entry updates its parent.
	mtimes := []struct {
		rel  string
		time time.Time
	}{
		{"dir/sub/file", time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)},
		{"dir/sub", time.Date(2002, 2, 3, 4, 5, 6, 0, time.UTC)},
		{"dir", time.Date(2003, 2, 3, 4, 5, 6, 0, time.UTC)},
	}
	for _, m := range mtimes {
		if err := os.Chtimes(filepath.Join(src, m.rel), m.time, m.time); err != nil {
			t.Fatal(err)
		}
	}
	archive, err := PackDir(context.Background(), src, 0)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "state")
	if err := UnpackDir(archive, dst, 0); err != nil {
		t.Fatal(err)
	}
	for _, m := range mtimes {
		info, err := os.Stat(filepath.Join(dst, m.rel))
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(m.time) {
			t.Errorf("%s: mtime %v, want %v", m.rel, info.ModTime(), m.time)
		}
	}
}

func TestPackUnpackFileAndSpoolCleanup(t *testing.T) {
	src := t.TempDir()
	payload := bytes.Repeat([]byte("stream-state-"), 20000)
	if err := os.WriteFile(filepath.Join(src, "big.txt"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "state.tar.gz")
	n, err := PackDirToFile(context.Background(), src, archivePath, 1<<20)
	if err != nil {
		t.Fatalf("PackDirToFile: %v", err)
	}
	info, err := os.Stat(archivePath)
	if err != nil || info.Size() != n || info.Mode().Perm() != 0o600 {
		t.Fatalf("archive stat: info=%v n=%d err=%v", info, n, err)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	if err := UnpackFile(archivePath, dst, 1<<20); err != nil {
		t.Fatalf("UnpackFile: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "big.txt"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("restored mismatch: len=%d err=%v", len(got), err)
	}
	// Limit rejection removes the output file.
	badPath := filepath.Join(t.TempDir(), "too-big.tar.gz")
	if _, err := PackDirToFile(context.Background(), src, badPath, 1024); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded, got %v", err)
	}
	if _, err := os.Stat(badPath); !os.IsNotExist(err) {
		t.Fatalf("expected failed archive removed, stat err=%v", err)
	}
	if err := UnpackFile(archivePath, filepath.Join(t.TempDir(), "bad"), n-1); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("UnpackFile limit: got %v, want ErrStateLimitExceeded", err)
	}

	parent := t.TempDir()
	spool := filepath.Join(parent, ".web.spool.pack.abcd")
	if err := os.WriteFile(spool, []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanUnpackTempDirs(parent)
	if _, err := os.Stat(spool); !os.IsNotExist(err) {
		t.Fatalf("expected spool file cleaned, stat err=%v", err)
	}
}

func TestS3ClientPutFileAndGetToFile(t *testing.T) {
	var mu sync.Mutex
	objs := make(map[string][]byte)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sig, _ := strings.Cut(r.Header.Get("Authorization"), "Signature=")
		want := ""
		if ct := r.Header.Get("Content-Type"); ct != "" {
			// expectedS3Signature omits content-type, so verify PUT signatures with it included.
			amzDate := r.Header.Get("x-amz-date")
			payloadHash := r.Header.Get("x-amz-content-sha256")
			canonReq := strings.Join([]string{
				r.Method,
				r.URL.EscapedPath(),
				"",
				"content-type:" + ct,
				"host:" + r.Host,
				"x-amz-content-sha256:" + payloadHash,
				"x-amz-date:" + amzDate,
				"",
				"content-type;host;x-amz-content-sha256;x-amz-date",
				payloadHash,
			}, "\n")
			date, _, _ := strings.Cut(amzDate, "T")
			toSign := strings.Join([]string{
				"AWS4-HMAC-SHA256",
				amzDate,
				date + "/us-east-1/s3/aws4_request",
				sha256Hex([]byte(canonReq)),
			}, "\n")
			want = hex.EncodeToString(hmacSHA256(deriveSigningKey("sk", date, "us-east-1", "s3"), toSign))
		} else {
			want = expectedS3Signature(r, "sk")
		}
		if sig != want {
			t.Errorf("%s %s: signature %q, want %q", r.Method, r.URL, sig, want)
			http.Error(w, "SignatureDoesNotMatch", http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			if r.Header.Get("x-amz-content-sha256") != sha256Hex(body) {
				http.Error(w, "bad payload hash", http.StatusForbidden)
				return
			}
			mu.Lock()
			objs[r.URL.Path] = body
			mu.Unlock()
		case http.MethodGet:
			mu.Lock()
			body, ok := objs[r.URL.Path]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(body)
		}
	}))
	defer srv.Close()

	cli, err := NewS3Client(model.S3Config{Endpoint: srv.URL, Bucket: "b", AccessKey: "ak", SecretKey: "sk"})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.CloseIdleConnections()

	src := filepath.Join(t.TempDir(), "upload.bin")
	payload := bytes.Repeat([]byte("s3-stream-"), 10000)
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := cli.PutFile(ctx, "state/sb/obj.tar.gz", src); err != nil {
		t.Fatalf("PutFile: %v", err)
	}
	dst := filepath.Join(t.TempDir(), "download.bin")
	n, err := cli.GetToFile(ctx, "state/sb/obj.tar.gz", dst, int64(len(payload)))
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("GetToFile: n=%d err=%v", n, err)
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded mismatch: len=%d err=%v", len(got), err)
	}
	overDst := filepath.Join(t.TempDir(), "over.bin")
	if _, err := cli.GetToFile(ctx, "state/sb/obj.tar.gz", overDst, 100); !errors.Is(err, ErrStateLimitExceeded) {
		t.Fatalf("expected ErrStateLimitExceeded, got %v", err)
	}
	if _, err := os.Stat(overDst); !os.IsNotExist(err) {
		t.Fatalf("expected oversized download removed, stat err=%v", err)
	}
	if _, err := cli.GetToFile(ctx, "state/sb/missing.tar.gz", overDst, 100); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("expected ErrObjectNotFound, got %v", err)
	}
}
