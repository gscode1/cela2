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
	"time"

	"github.com/gscode1/cela2/internal/runtime"
)

type Config struct {
	ControlSocket string // e.g. /run/cela/sandboxd.sock
	ProxySocket   string // e.g. /run/cela/proxy.sock
	BridgeAddr    string // e.g. 127.0.0.1:3128 (inside PrivateNetwork=yes)
	HomeDir       string // e.g. /var/lib/cela/boxlite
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
	rt, err := runtime.NewBoxLite(runtime.BoxLiteConfig{
		HomeDir:    cfg.HomeDir,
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
	go func() {
		for {
			c, err := bridgeLn.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				up, err := net.DialTimeout("unix", cfg.ProxySocket, 5*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				relay(client, up)
			}(c)
		}
	}()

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
		follow := r.URL.Query().Get("follow") == "1"
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fw := &flushWriter{w: w}
		_ = rt.Logs(r.Context(), r.PathValue("name"), follow, fw)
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
	var nonLoop []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			nonLoop = append(nonLoop, iface.Name)
		}
	}
	if len(nonLoop) > 0 {
		return fmt.Errorf("non-loopback interfaces visible: %s", strings.Join(nonLoop, ", "))
	}
	return nil
}

func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		closeWrite(b)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a)
	}()
	wg.Wait()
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
