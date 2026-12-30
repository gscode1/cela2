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
	followerBacklog       = 64 // log chunks queued for a slow follower before dropping
	maxExecOutputBytes    = 1 << 20
	execTruncatedMarker   = "\n[cela: output truncated at 1 MiB]\n"
)

type BoxLiteConfig struct {
	HomeDir    string
	LogDir     string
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
	logDir     string
	kernelPath string
	mu         sync.Mutex
	boxes      map[string]*managedBox
	starting   map[string]chan struct{} // closed once Start has registered or discarded its box
}

func NewBoxLite(cfg BoxLiteConfig) (*BoxLiteRuntime, error) {
	_ = os.Setenv("BOXLITE_TELEMETRY", "off")
	if cfg.HomeDir == "" {
		return nil, errors.New("boxlite: HomeDir is required")
	}
	if err := os.MkdirAll(cfg.HomeDir, 0o755); err != nil {
		return nil, err
	}
	logDir := cfg.LogDir
	if logDir == "" {
		logDir = filepath.Join(filepath.Dir(cfg.HomeDir), "logs")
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
		logDir:     logDir,
		kernelPath: cfg.KernelPath,
		boxes:      make(map[string]*managedBox),
		starting:   make(map[string]chan struct{}),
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
		memMiB = DefaultSandboxMemoryMiB
	}

	startDone := make(chan struct{})
	for registered := false; !registered; {
		if err := r.waitStarting(ctx, req.Name); err != nil {
			return "", err
		}
		r.mu.Lock()
		// Another Start may have registered since the wait.
		if _, busy := r.starting[req.Name]; !busy {
			r.starting[req.Name] = startDone
			registered = true
		}
		r.mu.Unlock()
	}
	defer func() {
		r.mu.Lock()
		delete(r.starting, req.Name)
		r.mu.Unlock()
		close(startDone)
	}()

	// Remove any previous instance with the same name so starts are clean.
	// Not Stop, which would wait for this very start.
	_ = r.stopTracked(ctx, req.Name)
	if err := r.removeBoxByExactName(ctx, req.Name); err != nil {
		return "", fmt.Errorf("remove previous box: %w", err)
	}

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
	if req.DiskGB > 0 {
		opts = append(opts, boxlite.WithDiskSize(req.DiskGB))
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
		r.discard(req.Name, box)
		return "", fmt.Errorf("boxlite Start: %w", err)
	}

	if err := applyAggregateCgroupMemoryMax(); err != nil {
		fmt.Fprintf(os.Stderr, "sandboxd: warn: set aggregate cgroup memory.max: %v\n", err)
	}
	perBoxLimit := int64(memMiB+hostCgroupOverheadMiB) * 1024 * 1024
	if err := applyBoxCgroupMemoryMax(box.ID(), perBoxLimit); err != nil {
		r.discard(req.Name, box)
		return "", fmt.Errorf("apply cgroup memory.max: %w", err)
	}

	logs := newLogBuffer(maxLogBytes)
	if lf, lerr := OpenRotatingLog(r.logDir, req.Name, maxLogBytes); lerr == nil {
		logs.file = lf
	}
	mb := &managedBox{
		name:    req.Name,
		box:     box,
		id:      box.ID(),
		port:    req.Port,
		logs:    logs,
		running: true,
		done:    make(chan struct{}),
	}
	r.mu.Lock()
	if err := ctx.Err(); err != nil {
		r.mu.Unlock()
		mb.logs.closeSubscribers()
		r.discard(req.Name, box)
		return "", err
	}
	r.boxes[req.Name] = mb
	r.mu.Unlock()

	go r.attachMain(mb)
	return mb.id, nil
}

// waitStarting waits until no Start of name is in flight.
func (r *BoxLiteRuntime) waitStarting(ctx context.Context, name string) error {
	for {
		r.mu.Lock()
		ch, ok := r.starting[name]
		r.mu.Unlock()
		if !ok {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// discard removes a box that was never registered. It ignores the caller's context,
// which may be the reason for the cleanup. If the removal fails the VM may still run,
// so the box is registered after all, for Stop to retry.
func (r *BoxLiteRuntime) discard(name string, box *boxlite.Box) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if isRemoved(r.rt.ForceRemove(ctx, box.ID())) {
		_ = box.Close()
		return
	}
	mb := &managedBox{
		name:    name,
		box:     box,
		id:      box.ID(),
		logs:    newLogBuffer(maxLogBytes),
		running: true,
		done:    make(chan struct{}),
	}
	close(mb.done) // attachMain does not run for this box
	r.mu.Lock()
	r.boxes[name] = mb
	r.mu.Unlock()
}

// removeBoxByExactName removes the boxes BoxLite has stored under name. ForceRemove(name)
// would not do: BoxLite also matches ID prefixes, so it could remove another sandbox.
func (r *BoxLiteRuntime) removeBoxByExactName(ctx context.Context, name string) error {
	infos, err := r.rt.ListInfo(ctx)
	if err != nil {
		return fmt.Errorf("boxlite ListInfo: %w", err)
	}
	for _, info := range infos {
		if info.Name != name {
			continue
		}
		if err := r.rt.ForceRemove(ctx, info.ID); !isRemoved(err) {
			return err
		}
	}
	return nil
}

// isRemoved reports whether a ForceRemove that returned err left no box behind.
func isRemoved(err error) bool {
	return err == nil || boxlite.IsNotFound(err) || strings.Contains(strings.ToLower(err.Error()), "not found")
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

// Stop removes the box of name. It first waits for a Start in flight, whose box is not
// tracked yet: returning early would report a box as gone that may still run.
func (r *BoxLiteRuntime) Stop(ctx context.Context, name string) error {
	if err := r.waitStarting(ctx, name); err != nil {
		return err
	}
	return r.stopTracked(ctx, name)
}

func (r *BoxLiteRuntime) stopTracked(ctx context.Context, name string) error {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		return nil
	}
	// Keep the handle tracked until ForceRemove succeeds so failed stops can be retried.
	if err := r.rt.ForceRemove(ctx, mb.id); !isRemoved(err) {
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

// Signal delivers a Unix signal to the sandbox's main execution without claiming its logs.
func (r *BoxLiteRuntime) Signal(ctx context.Context, name string, sig int) error {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		return ErrBoxNotFound
	}
	list, err := mb.box.Executions().List(ctx)
	if err != nil {
		return err
	}
	for _, ex := range list {
		if ex.IsMainSession {
			handle, err := mb.box.Executions().Get(ctx, ex.ExecutionID)
			if err != nil {
				return err
			}
			defer handle.Close()
			return handle.Signal(ctx, sig)
		}
	}
	return errors.New("main execution not found")
}

func (r *BoxLiteRuntime) Exec(ctx context.Context, name string, cmd string, args []string) (ExecResult, error) {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		return ExecResult{}, fmt.Errorf("sandbox %q not running", name)
	}
	// Not Command().Exec: it buffers unlimited output, and its bounded Sync mode has a
	// 30 s default timeout and leaves the process running when ctx is cancelled.
	var stdout, stderr cappedBuffer
	ex, err := mb.box.StartExecution(ctx, cmd, args, &boxlite.ExecutionOptions{Stdout: &stdout, Stderr: &stderr})
	if err != nil {
		return ExecResult{}, err
	}
	// Commands like `cat` must see EOF instead of hanging.
	if err := ex.Stdin.Close(); err != nil {
		killExecution(ex)
		go ex.Close() // blocks until the guest process has ended
		return ExecResult{}, err
	}
	// Wait ignores ctx once the command has exited but a background child still holds
	// its output open, so it must not block the caller.
	type waitResult struct {
		code int
		err  error
	}
	done := make(chan waitResult, 1)
	go func() {
		code, err := ex.Wait(ctx)
		done <- waitResult{code, err}
		close(done)
	}()
	var res waitResult
	select {
	case res = <-done:
	case <-ctx.Done():
		res.err = ctx.Err()
	}
	if res.err != nil {
		killExecution(ex)
		// Close races with Wait and blocks until the guest process has ended. A Wait held
		// up by a background child returns when that child or the box ends.
		go func() {
			<-done
			_ = ex.Close()
		}()
		return ExecResult{}, res.err
	}
	_ = ex.Close()
	return ExecResult{ExitCode: res.code, Stdout: stdout.String(), Stderr: stderr.String()}, nil
}

// killExecution ends the guest process, which closing the handle does not promise to do.
// It ignores the caller's context, which may be the reason for the kill.
func killExecution(ex *boxlite.Execution) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = ex.Kill(ctx)
}

// cappedBuffer keeps the first maxExecOutputBytes and discards the rest, so that a
// command with endless output can finish without exhausting host memory.
type cappedBuffer struct {
	mu        sync.Mutex // BoxLite writes from its own goroutine
	buf       []byte
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	keep := min(len(p), maxExecOutputBytes-len(b.buf))
	b.buf = append(b.buf, p[:keep]...)
	b.truncated = b.truncated || keep < len(p)
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		return string(b.buf) + execTruncatedMarker
	}
	return string(b.buf)
}

func (r *BoxLiteRuntime) Logs(ctx context.Context, name string, follow bool, w io.Writer) error {
	r.mu.Lock()
	mb, ok := r.boxes[name]
	r.mu.Unlock()
	if !ok {
		found, err := ReadPersistedLogs(r.logDir, name, w)
		if err != nil {
			return err
		}
		if !found {
			return ErrBoxNotFound
		}
		return nil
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
	budgetMiB, err := ReadHostMemoryBudgetMiB()
	if err != nil {
		return err
	}
	limitBytes := int64(budgetMiB) * 1024 * 1024
	return os.WriteFile("/sys/fs/cgroup/boxlite/memory.max", []byte(strconv.FormatInt(limitBytes, 10)), 0o644)
}

type logBuffer struct {
	mu     sync.Mutex
	max    int
	buf    []byte              // up to 2*max bytes, so that trimming is amortized O(1)
	subs   map[chan []byte]int // chunks dropped since the follower last had room
	file   *RotatingLogFile
	closed bool
}

func newLogBuffer(max int) *logBuffer {
	return &logBuffer{max: max, subs: make(map[chan []byte]int)}
}

func (l *logBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cp := append([]byte(nil), p...)
	l.mu.Lock()
	f := l.file
	l.buf = append(l.buf, cp...)
	if len(l.buf) > 2*l.max {
		l.buf = l.buf[:copy(l.buf, l.tail())]
	}
	for ch, dropped := range l.subs {
		// Senders hold the lock, so free slots cannot disappear.
		// The last slot is reserved for a notice from closeSubscribers.
		free := cap(ch) - 1 - len(ch)
		if dropped > 0 && free >= 2 {
			ch <- droppedNotice(dropped)
			dropped = 0
			free--
		}
		if dropped > 0 || free == 0 {
			dropped++
		} else {
			ch <- cp
		}
		l.subs[ch] = dropped
	}
	l.mu.Unlock()
	if f != nil {
		_, _ = f.Write(cp)
	}
	return len(p), nil
}

func droppedNotice(n int) []byte {
	return fmt.Appendf(nil, "[cela] dropped %d log chunks\n", n)
}

// tail returns the last max bytes. It aliases buf, so callers must hold mu and copy it.
func (l *logBuffer) tail() []byte {
	return l.buf[max(0, len(l.buf)-l.max):]
}

func (l *logBuffer) snapshot() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.tail()...)
}

func (l *logBuffer) subscribe() ([]byte, <-chan []byte, func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	snap := append([]byte(nil), l.tail()...)
	ch := make(chan []byte, followerBacklog+1)
	if l.closed {
		close(ch)
		return snap, ch, func() {}
	}
	l.subs[ch] = 0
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
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	f := l.file
	l.file = nil
	for ch, dropped := range l.subs {
		if dropped > 0 {
			ch <- droppedNotice(dropped)
		}
		close(ch)
	}
	l.subs = make(map[chan []byte]int)
	l.mu.Unlock()
	if f != nil {
		_ = f.Close()
	}
}
