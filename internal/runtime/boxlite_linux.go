//go:build linux && cgo

package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	boxlite "github.com/boxlite-ai/boxlite/sdks/go"
)

const (
	hostAlias             = "192.168.127.254"
	hostCgroupOverheadMiB = 256
	maxLogBytes           = 256 * 1024
)

type BoxLiteConfig struct {
	HomeDir    string
	KernelPath string
}

type managedBox struct {
	name     string
	box      *boxlite.Box
	id       string
	port     int
	logs     *logBuffer
	mu       sync.Mutex
	running  bool
	exited   bool
	exitCode *int
	done     chan struct{}
}

type BoxLiteRuntime struct {
	rt         *boxlite.Runtime
	kernelPath string
	mu         sync.Mutex
	boxes      map[string]*managedBox
}

func NewBoxLite(cfg BoxLiteConfig) (*BoxLiteRuntime, error) {
	_ = os.Setenv("BOXLITE_TELEMETRY", "off")
	if cfg.HomeDir == "" {
		return nil, errors.New("boxlite: HomeDir is required")
	}
	if err := os.MkdirAll(cfg.HomeDir, 0o755); err != nil {
		return nil, err
	}
	opts := []boxlite.RuntimeOption{boxlite.WithHomeDir(cfg.HomeDir)}
	if cfg.KernelPath != "" {
		opts = append(opts, boxlite.WithExperimentalFeatures("custom-kernel"))
	}
	rt, err := boxlite.NewRuntime(opts...)
	if err != nil {
		return nil, fmt.Errorf("boxlite NewRuntime: %w", err)
	}
	return &BoxLiteRuntime{
		rt:         rt,
		kernelPath: cfg.KernelPath,
		boxes:      make(map[string]*managedBox),
	}, nil
}

func (r *BoxLiteRuntime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, mb := range r.boxes {
		_ = mb.box.Close()
	}
	r.boxes = make(map[string]*managedBox)
	return r.rt.Close()
}

func (r *BoxLiteRuntime) Start(ctx context.Context, req StartRequest) (string, error) {
	if req.Name == "" {
		return "", errors.New("sandbox name is required")
	}
	if req.OCIDir == "" {
		return "", errors.New("OCI dir is required")
	}
	cpu := req.CPU
	if cpu <= 0 {
		cpu = 1
	}
	memMiB := req.MemoryMiB
	if memMiB < 64 {
		memMiB = 512
	}

	// Remove any previous instance with the same name so starts are clean.
	_ = r.Stop(ctx, req.Name)
	_ = r.rt.ForceRemove(ctx, req.Name)

	network := boxlite.NetworkSpec{
		Outbound: boxlite.OutboundNetworkSpec{
			Mode:     boxlite.NetworkModeEnabled,
			AllowNet: []string{hostAlias},
		},
	}
	if req.Port != 0 {
		network.Inbound = boxlite.InboundNetworkSpec{Mode: boxlite.NetworkModeEnabled}
	}

	opts := []boxlite.BoxOption{
		boxlite.WithName(req.Name),
		boxlite.WithRootfsPath(req.OCIDir),
		boxlite.WithCPUs(cpu),
		boxlite.WithMemory(memMiB),
		boxlite.WithNetwork(network),
		boxlite.WithAutoDeleteInterval(0),
	}
	for k, v := range req.Env {
		opts = append(opts, boxlite.WithEnv(k, v))
	}
	for _, m := range req.Mounts {
		if m.ReadOnly {
			opts = append(opts, boxlite.WithBindMountReadOnly(m.HostPath, m.GuestPath))
		} else {
			opts = append(opts, boxlite.WithBindMount(m.HostPath, m.GuestPath))
		}
	}
	if len(req.Cmd) > 0 {
		opts = append(opts, boxlite.WithEntrypoint(req.Cmd...))
	}
	if r.kernelPath != "" && goruntime.GOOS == "linux" && goruntime.GOARCH == "arm64" {
		adv, err := boxlite.NewAdvancedBoxOptions()
		if err != nil {
			return "", err
		}
		defer adv.Close()
		if err := adv.SetKernelPath(r.kernelPath); err != nil {
			return "", err
		}
		opts = append(opts, boxlite.WithAdvancedOptions(adv))
	}

	box, err := r.rt.Create(ctx, req.ImageRef, opts...)
	if err != nil {
		return "", fmt.Errorf("boxlite Create: %w", err)
	}
	if err := box.Start(ctx); err != nil {
		clean, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = r.rt.ForceRemove(clean, box.ID())
		cancel()
		_ = box.Close()
		return "", fmt.Errorf("boxlite Start: %w", err)
	}

	if err := applyAggregateCgroupMemoryMax(); err != nil {
		fmt.Fprintf(os.Stderr, "sandboxd: warn: set aggregate cgroup memory.max: %v\n", err)
	}
	perBoxLimit := int64(memMiB+hostCgroupOverheadMiB) * 1024 * 1024
	if err := applyBoxCgroupMemoryMax(box.ID(), perBoxLimit); err != nil {
		clean, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = r.rt.ForceRemove(clean, box.ID())
		cancel()
		_ = box.Close()
		return "", fmt.Errorf("apply cgroup memory.max: %w", err)
	}

	mb := &managedBox{
		name:    req.Name,
		box:     box,
		id:      box.ID(),
		port:    req.Port,
		logs:    newLogBuffer(maxLogBytes),
		running: true,
		done:    make(chan struct{}),
	}
	r.mu.Lock()
	r.boxes[req.Name] = mb
	r.mu.Unlock()

	go r.attachMain(mb)
	return box.ID(), nil
}

// attachMain streams the main execution's output into mb.logs and records its exit.
// It returns only once the box has exited or is no longer tracked: a box left marked
// as running would never be restarted, and its followers would never be released.
func (r *BoxLiteRuntime) attachMain(mb *managedBox) {
	defer close(mb.done)
	start := time.Now()
	attached, warned := false, false
	for {
		ex, err := attachMainExecution(mb)
		if err == nil {
			attached = true
			var code int
			code, err = ex.Wait(context.Background())
			_ = ex.Close()
			if err == nil {
				mb.markExited(&code)
				return
			}
		}
		if ended, code := r.boxEnded(mb); ended {
			if !attached {
				fmt.Fprintf(mb.logs, "[cela] sandbox ended before its output could be read: %v\n", err)
			}
			mb.markExited(code)
			return
		}
		// The main execution normally shows up within milliseconds of the start.
		if time.Since(start) < 3*time.Second {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !warned {
			warned = true
			fmt.Fprintf(mb.logs, "[cela] log attach failed, retrying: %v\n", err)
		}
		time.Sleep(time.Second)
	}
}

func attachMainExecution(mb *managedBox) (*boxlite.Execution, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	list, err := mb.box.Executions().List(ctx)
	if err != nil {
		return nil, err
	}
	for _, ex := range list {
		if ex.IsMainSession {
			return mb.box.Executions().Attach(context.Background(), ex.ExecutionID, &boxlite.ExecutionOptions{
				Stdout: mb.logs,
				Stderr: mb.logs,
			})
		}
	}
	return nil, errors.New("main execution not found")
}

// boxEnded reports whether mb stopped or was removed, with its exit code if BoxLite recorded one.
func (r *BoxLiteRuntime) boxEnded(mb *managedBox) (bool, *int) {
	r.mu.Lock()
	tracked := r.boxes[mb.name] == mb
	r.mu.Unlock()
	if !tracked {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	info, err := mb.box.Info(ctx)
	if err != nil {
		// Any other error says nothing about the box, so the caller checks again.
		return boxlite.IsNotFound(err), nil
	}
	return info.State == boxlite.StateStopped || info.State == boxlite.StateFailed, info.ExitCode
}

func (mb *managedBox) markExited(code *int) {
	mb.mu.Lock()
	mb.running = false
	mb.exited = true
	mb.exitCode = code
	mb.mu.Unlock()
	mb.logs.closeSubscribers()
}

func (r *BoxLiteRuntime) Stop(ctx context.Context, name string) error {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		return nil
	}
	// Keep the handle tracked until ForceRemove succeeds so failed stops can be retried.
	err := r.rt.ForceRemove(ctx, mb.id)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "not found") {
		return err
	}
	r.mu.Lock()
	if cur, exists := r.boxes[name]; exists && cur.id == mb.id {
		delete(r.boxes, name)
	}
	r.mu.Unlock()
	// Only now: after a failed stop the box may still run, and `logs -f` must keep working.
	mb.logs.closeSubscribers()
	_ = mb.box.Close()
	return nil
}

func (r *BoxLiteRuntime) Exec(ctx context.Context, name string, cmd string, args []string) (ExecResult, error) {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		return ExecResult{}, fmt.Errorf("sandbox %q not running", name)
	}
	// Unlike Box.Exec, Cmd.Exec closes stdin, so commands like `cat` see EOF instead of hanging.
	res, err := mb.box.Command(cmd, args...).Exec(ctx)
	if err != nil {
		return ExecResult{}, err
	}
	return ExecResult{
		ExitCode: res.ExitCode,
		Stdout:   res.Stdout,
		Stderr:   res.Stderr,
	}, nil
}

func (r *BoxLiteRuntime) Logs(ctx context.Context, name string, follow bool, w io.Writer) error {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		return fmt.Errorf("sandbox %q not found", name)
	}
	if !follow {
		_, err := w.Write(mb.logs.snapshot())
		return err
	}
	snap, ch, unsub := mb.logs.subscribe()
	defer unsub()
	if len(snap) > 0 {
		if _, err := w.Write(snap); err != nil {
			return err
		}
		if fl, ok := w.(interface{ Flush() }); ok {
			fl.Flush()
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case chunk, ok := <-ch:
			if !ok {
				return nil
			}
			if _, err := w.Write(chunk); err != nil {
				return err
			}
			if fl, ok := w.(interface{ Flush() }); ok {
				fl.Flush()
			}
		}
	}
}

// Dial opens a raw stream to the sandbox's declared port.
func (r *BoxLiteRuntime) Dial(ctx context.Context, name string) (net.Conn, error) {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		return nil, ErrBoxNotFound
	}
	if mb.port == 0 {
		return nil, ErrNoPort
	}
	// Network.Tunnel holds the handle's mutex across cgo, so a shared handle
	// would serialize dials.
	netHandle, err := mb.box.Network()
	if err != nil {
		return nil, fmt.Errorf("boxlite Network: %w", err)
	}
	defer netHandle.Close()

	// Despite the loopback target, BoxLite's gvproxy dials the guest NIC
	// (192.168.127.2:<port>), so sandbox servers must bind 0.0.0.0:<port>.
	target := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mb.port}
	tun, err := netHandle.Tunnel(ctx, target, boxlite.DefaultTunnelOptions())
	if err != nil {
		return nil, fmt.Errorf("boxlite Tunnel: %w", err)
	}
	conn, err := tun.Connect(ctx)
	if err != nil {
		_ = tun.Close()
		return nil, fmt.Errorf("boxlite Connect: %w", err)
	}
	return conn, nil
}

func (r *BoxLiteRuntime) Status(name string) (BoxStatus, bool) {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		return BoxStatus{}, false
	}
	mb.mu.Lock()
	defer mb.mu.Unlock()
	return BoxStatus{
		Name:     mb.name,
		BoxID:    mb.id,
		Running:  mb.running,
		Exited:   mb.exited,
		ExitCode: mb.exitCode,
	}, true
}

func (r *BoxLiteRuntime) List() []BoxStatus {
	r.mu.Lock()
	list := make([]*managedBox, 0, len(r.boxes))
	for _, mb := range r.boxes {
		list = append(list, mb)
	}
	r.mu.Unlock()
	out := make([]BoxStatus, 0, len(list))
	for _, mb := range list {
		mb.mu.Lock()
		out = append(out, BoxStatus{
			Name:     mb.name,
			BoxID:    mb.id,
			Running:  mb.running,
			Exited:   mb.exited,
			ExitCode: mb.exitCode,
		})
		mb.mu.Unlock()
	}
	return out
}

func (r *BoxLiteRuntime) Purge(ctx context.Context, keep map[string]bool) error {
	r.mu.Lock()
	var drop []string
	for name := range r.boxes {
		if !keep[name] {
			drop = append(drop, name)
		}
	}
	r.mu.Unlock()
	var firstErr error
	for _, name := range drop {
		if err := r.Stop(ctx, name); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// Also remove boxes persisted in BoxLite storage from prior runs.
	infos, err := r.rt.ListInfo(ctx)
	if err != nil {
		if firstErr != nil {
			return firstErr
		}
		return fmt.Errorf("boxlite ListInfo: %w", err)
	}
	for _, info := range infos {
		if keep[info.Name] || keep[info.ID] {
			continue
		}
		if err := r.rt.ForceRemove(ctx, info.ID); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func applyBoxCgroupMemoryMax(boxID string, limitBytes int64) error {
	memPath := filepath.Join("/sys/fs/cgroup/boxlite", boxID, "memory.max")
	return os.WriteFile(memPath, []byte(strconv.FormatInt(limitBytes, 10)), 0o644)
}

func applyAggregateCgroupMemoryMax() error {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return err
	}
	var totalKB int64
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				totalKB, _ = strconv.ParseInt(fields[1], 10, 64)
			}
			break
		}
	}
	if totalKB <= 0 {
		return nil
	}
	// Reserve 768 MiB for OS + cela + embedded etcd.
	limitBytes := (totalKB * 1024) - (768 * 1024 * 1024)
	if limitBytes < 512*1024*1024 {
		limitBytes = 512 * 1024 * 1024
	}
	return os.WriteFile("/sys/fs/cgroup/boxlite/memory.max", []byte(strconv.FormatInt(limitBytes, 10)), 0o644)
}

type logBuffer struct {
	mu     sync.Mutex
	max    int
	buf    []byte
	subs   map[chan []byte]struct{}
	closed bool
}

func newLogBuffer(max int) *logBuffer {
	return &logBuffer{max: max, subs: make(map[chan []byte]struct{})}
}

func (l *logBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cp := append([]byte(nil), p...)
	l.mu.Lock()
	l.buf = append(l.buf, cp...)
	if len(l.buf) > l.max {
		l.buf = append([]byte(nil), l.buf[len(l.buf)-l.max:]...)
	}
	for ch := range l.subs {
		select {
		case ch <- cp:
		default:
		}
	}
	l.mu.Unlock()
	return len(p), nil
}

func (l *logBuffer) snapshot() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.buf...)
}

func (l *logBuffer) subscribe() ([]byte, <-chan []byte, func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	snap := append([]byte(nil), l.buf...)
	ch := make(chan []byte, 64)
	if l.closed {
		close(ch)
		return snap, ch, func() {}
	}
	l.subs[ch] = struct{}{}
	return snap, ch, func() {
		l.mu.Lock()
		if _, ok := l.subs[ch]; ok {
			delete(l.subs, ch)
			close(ch)
		}
		l.mu.Unlock()
	}
}

func (l *logBuffer) closeSubscribers() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	for ch := range l.subs {
		close(ch)
	}
	l.subs = make(map[chan []byte]struct{})
}
