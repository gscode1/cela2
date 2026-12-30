package runtime

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/gscode1/cela2/internal/model"
)

const defaultPersistedLogBytes = 256 * 1024

// RotatingLogFile persists sandbox output across two files (<name>.log and <name>.log.1)
// so logs survive crashes without growing unboundedly.
type RotatingLogFile struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
}

// OpenRotatingLog rotates any previous <name>.log to <name>.log.1 and opens a fresh file
// so the prior run's tail stays available after a restart.
func OpenRotatingLog(logDir, name string, maxBytes int64) (*RotatingLogFile, error) {
	if err := model.ValidateName(name); err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		maxBytes = defaultPersistedLogBytes
	}
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return nil, err
	}
	p := filepath.Join(logDir, name+".log")
	if st, err := os.Stat(p); err == nil && st.Size() > 0 {
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return &RotatingLogFile{path: p, maxBytes: maxBytes, f: f}, nil
}

func (l *RotatingLogFile) Write(p []byte) (int, error) {
	if l == nil || len(p) == 0 {
		return len(p), nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return len(p), nil
	}
	// Truncate an oversized single chunk to keep the tail bounded.
	data := p
	if int64(len(data)) > l.maxBytes {
		data = data[len(data)-int(l.maxBytes):]
	}
	if l.size > 0 && l.size+int64(len(data)) > l.maxBytes {
		_ = l.f.Close()
		_ = os.Rename(l.path, l.path+".1")
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			l.f = nil
			return len(p), err
		}
		l.f = f
		l.size = 0
	}
	n, err := l.f.Write(data)
	l.size += int64(n)
	if err != nil {
		return n, err
	}
	return len(p), nil
}

func (l *RotatingLogFile) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// HasPersistedLogs reports whether logDir holds saved output for name.
func HasPersistedLogs(logDir, name string) bool {
	if model.ValidateName(name) != nil {
		return false
	}
	for _, suffix := range []string{".log.1", ".log"} {
		if _, err := os.Stat(filepath.Join(logDir, name+suffix)); err == nil {
			return true
		}
	}
	return false
}

// ReadPersistedLogs streams <name>.log.1 followed by <name>.log into w.
// It returns found=false when neither file exists.
func ReadPersistedLogs(logDir, name string, w io.Writer) (bool, error) {
	if err := model.ValidateName(name); err != nil {
		return false, err
	}
	found := false
	for _, suffix := range []string{".log.1", ".log"} {
		f, err := os.Open(filepath.Join(logDir, name+suffix))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return found, err
		}
		found = true
		_, copyErr := io.Copy(w, f)
		_ = f.Close()
		if copyErr != nil {
			return true, copyErr
		}
	}
	return found, nil
}

// RemovePersistedLogs deletes saved log files for name.
func RemovePersistedLogs(logDir, name string) {
	if model.ValidateName(name) != nil {
		return
	}
	for _, suffix := range []string{".log.1", ".log"} {
		_ = os.Remove(filepath.Join(logDir, name+suffix))
	}
}
