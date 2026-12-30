//go:build linux && cgo

package sandboxd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gscode1/cela2/internal/runtime"
)

const (
	halfCloseTimeout = 30 * time.Second
	maxBridgeConns   = 4096 // shared by all sandboxes of the node
)

type Config struct {
	ControlSocket string // e.g. /run/cela/sandboxd.sock
	ProxySocket   string // e.g. /run/cela/proxy.sock
	BridgeAddr    string // e.g. 127.0.0.1:3128 (inside PrivateNetwork=yes)
	HomeDir       string // e.g. /var/lib/cela/boxlite
	LogDir        string // e.g. /var/lib/cela/logs
	KernelPath    string // e.g. /var/lib/cela/krunfw-Image-arm64 (arm64 only)
	SkipNetCheck  bool
}

func Run(ctx context.Context, cfg Config) error {
	if !cfg.SkipNetCheck {
		if err := verifyLoopbackOnly(); err != nil {
			return fmt.Errorf("sandboxd requires PrivateNetwork=yes (loopback only): %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(cfg.ControlSocket), 0o755); err != nil {
		return err
	}
	logDir := cfg.LogDir
	if logDir == "" {
		logDir = filepath.Join(filepath.Dir(cfg.HomeDir), "logs")
	}
	rt, err := runtime.NewBoxLite(runtime.BoxLiteConfig{
		HomeDir:    cfg.HomeDir,
		LogDir:     logDir,
		KernelPath: cfg.KernelPath,
	})
	if err != nil {
		return err
	}
	defer rt.Close()

	// TCP-to-Unix-socket bridge inside private loopback -> host proxy socket.
	bridgeLn, err := net.Listen("tcp", cfg.BridgeAddr)
	if err != nil {
		return fmt.Errorf("listen bridge %s: %w", cfg.BridgeAddr, err)
	}
	defer bridgeLn.Close()
	go serveBridge(bridgeLn, cfg.ProxySocket)

	_ = os.Remove(cfg.ControlSocket)
	ctlLn, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control socket %s: %w", cfg.ControlSocket, err)
	}
	if err := os.Chmod(cfg.ControlSocket, 0o600); err != nil {
		ctlLn.Close()
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/start", func(w http.ResponseWriter, r *http.Request) {
		var req runtime.StartRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		boxID, err := rt.Start(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, StartResponse{BoxID: boxID})
	})
	mux.HandleFunc("POST /v1/stop/{name}", func(w http.ResponseWriter, r *http.Request) {
		if err := rt.Stop(r.Context(), r.PathValue("name")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/signal/{name}", func(w http.ResponseWriter, r *http.Request) {
		var req SignalRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := rt.Signal(r.Context(), r.PathValue("name"), req.Signal); err != nil {
			if errors.Is(err, runtime.ErrBoxNotFound) {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/exec/{name}", func(w http.ResponseWriter, r *http.Request) {
		var req ExecRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := rt.Exec(r.Context(), r.PathValue("name"), req.Cmd, req.Args)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("GET /v1/logs/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if _, ok := rt.Status(name); !ok && !runtime.HasPersistedLogs(logDir, name) {
			http.Error(w, fmt.Sprintf("sandbox %q not found", name), http.StatusNotFound)
			return
		}
		follow := r.URL.Query().Get("follow") == "1"
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fw := &flushWriter{w: w}
		_ = rt.Logs(r.Context(), name, follow, fw)
	})
	mux.HandleFunc("CONNECT /v1/dial/{name}", DialHandler(rt.Dial))
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, rt.List())
	})
	mux.HandleFunc("POST /v1/purge", func(w http.ResponseWriter, r *http.Request) {
		var req PurgeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		keep := make(map[string]bool, len(req.Keep))
		for _, k := range req.Keep {
			keep[k] = true
		}
		if err := rt.Purge(r.Context(), keep); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ctlLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	fmt.Fprintf(os.Stderr, "sandboxd listening on %s (bridge %s -> %s)\n", cfg.ControlSocket, cfg.BridgeAddr, cfg.ProxySocket)

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	return nil
}

func verifyLoopbackOnly() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	if len(ifaces) == 0 {
		return errors.New("no network interfaces present")
	}
	if up := nonLoopbackUp(ifaces); len(up) > 0 {
		return fmt.Errorf("non-loopback interfaces up: %s", strings.Join(up, ", "))
	}
	return nil
}

// nonLoopbackUp returns the names of the non-loopback interfaces that are up. Loaded
// tunnel modules add a down tunl0, gre0 or sit0 to every new network namespace.
func nonLoopbackUp(ifaces []net.Interface) []string {
	var names []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 && iface.Flags&net.FlagUp != 0 {
			names = append(names, iface.Name)
		}
	}
	return names
}

func serveBridge(ln net.Listener, proxySocket string) {
	serveBridgeLimit(ln, proxySocket, maxBridgeConns)
}

// serveBridgeLimit relays up to limit connections at a time to the proxy socket until ln
// is closed. Every sandbox's egress depends on it, so it must survive errors such as
// EMFILE. Connections over the limit are closed at once.
func serveBridgeLimit(ln net.Listener, proxySocket string, limit int) {
	slots := make(chan struct{}, limit)
	var lastFullWarn time.Time
	failing := false
	for {
		client, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			if !failing {
				failing = true
				fmt.Fprintf(os.Stderr, "sandboxd: warn: bridge accept (will retry): %v\n", err)
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		failing = false
		select {
		case slots <- struct{}{}:
		default:
			_ = client.Close()
			if time.Since(lastFullWarn) >= 5*time.Second {
				lastFullWarn = time.Now()
				fmt.Fprintf(os.Stderr, "sandboxd: warn: bridge at its limit of %d connections, closing new ones\n", limit)
			}
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer client.Close()
			up, err := net.DialTimeout("unix", proxySocket, 5*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			relay(client, up, halfCloseTimeout)
		}()
	}
}

// relay copies both ways until each side is done. After one side ends, the other may go
// on while bytes flow but is cut off once idle for idleTimeout, so abandoned connections
// do not linger forever.
func relay(a, b net.Conn, idleTimeout time.Duration) {
	var halfClosed atomic.Bool
	var wg sync.WaitGroup
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, &halfCloseReader{Conn: src, halfClosed: &halfClosed, idleTimeout: idleTimeout})
		closeWrite(dst)
		halfClosed.Store(true)
		// The other direction may already be blocked in a read without a deadline.
		_ = dst.SetReadDeadline(time.Now().Add(idleTimeout))
	}
	wg.Go(func() { copyHalf(b, a) })
	wg.Go(func() { copyHalf(a, b) })
	wg.Wait()
}

// halfCloseReader renews the read deadline before each read once the other direction ended.
type halfCloseReader struct {
	net.Conn
	halfClosed  *atomic.Bool
	idleTimeout time.Duration
}

func (r *halfCloseReader) Read(p []byte) (int, error) {
	if r.halfClosed.Load() {
		_ = r.SetReadDeadline(time.Now().Add(r.idleTimeout))
	}
	return r.Conn.Read(p)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type flushWriter struct {
	w http.ResponseWriter
}

func (f *flushWriter) Write(p []byte) (int, error) {
	return f.w.Write(p)
}

func (f *flushWriter) Flush() {
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
}
