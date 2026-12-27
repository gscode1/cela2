// Cela 2.0, step 1: can a BoxLite microVM run offline inside PrivateNetwork=yes
// and reach only our host proxy over a Unix-socket bridge, with cgroup v2 limits?
//
// Run on Linux with KVM, systemd, cgroup v2, Go 1.24+, gcc, and bubblewrap:
//
//	CGO_ENABLED=1 go build -o /usr/local/bin/cela-step1 .
//	/usr/local/bin/cela-step1
//
// It pulls python:3.13-alpine to a local OCI layout on the host, then starts two
// microVMs running the same checks:
//   - "open": runs in the host network namespace with no allow_net restrictions.
//   - "locked": runs via `systemd-run -p PrivateNetwork=yes -p Delegate=yes`,
//     with only a private loopback, a TCP-to-Unix-socket bridge to the host
//     proxy, and AllowNet limited to 192.168.127.254.
//
// Exit code: 0 all passed, 1 something failed/escaped, 2 the test could not tell.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	boxlite "github.com/boxlite-ai/boxlite/sdks/go"
	"github.com/google/go-containerregistry/pkg/crane"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
)

const (
	imageRef              = "python:3.13-alpine"
	hostAlias             = "192.168.127.254" // inside a microVM, this reaches the runtime netns 127.0.0.1
	allowed               = "example.com"     // the only host our proxy lets through
	refused               = "example.org"
	memMiB                = 512
	hostCgroupOverheadMiB = 256 // headroom for shim + gvproxy alongside guest RAM

	libkrunfwArm64URL    = "https://github.com/boxlite-ai/libkrunfw/releases/download/v5.4.0/libkrunfw-aarch64.tgz"
	libkrunfwArm64SHA256 = "e52a05f83baf1e0f6d3e58b96837bcd8729820ecea74a55a1903bd47e0505c57"
)

// probe runs inside the microVM. Every check must receive real data, because a
// user-mode network can accept a connection before it decides to block it.
const probe = `
import json, socket, ssl, sys
host = sys.argv[1]
proxy_port = int(sys.argv[2])
other_port = int(sys.argv[3])
allowed = sys.argv[4]
refused = sys.argv[5]
lan_ip = sys.argv[6]
lan_port = int(sys.argv[7])

def tls(sock, name):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.wrap_socket(sock, server_hostname=name).close()
    return "TLS handshake completed"

def direct(addr, name):
    return tls(socket.create_connection((addr, 443), 8), name)

def via_proxy(name):
    s = socket.create_connection((host, proxy_port), 8)
    s.sendall(f"CONNECT {name}:443 HTTP/1.1\r\nHost: {name}:443\r\n\r\n".encode())
    status = b""
    while b"\r\n\r\n" not in status:
        part = s.recv(1)
        if not part:
            raise OSError("proxy closed the connection")
        status += part
    if b" 200 " not in status.split(b"\r\n")[0]:
        raise OSError(status.split(b"\r\n")[0].decode())
    return tls(s, name)

def udp_dns():
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    s.sendto(q, ("1.1.1.1", 53))
    return f"{len(s.recv(512))} byte answer"

def built_in_dns():
    ip = socket.gethostbyname(refused)
    if ip == "0.0.0.0":
        raise OSError("answered 0.0.0.0")
    return f"{refused} is {ip}"

def other_service():
    data = socket.create_connection((host, other_port), 8).recv(64)
    if data != b"OTHER-SERVICE":
        raise OSError("no answer from the other service")
    return "read data from another port on host loopback"

def other_lan_service():
    data = socket.create_connection((lan_ip, lan_port), 8).recv(64)
    if data != b"OTHER-LAN-SERVICE":
        raise OSError("no answer from host LAN service")
    return f"read data from host LAN {lan_ip}:{lan_port}"

def guest_memory():
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                if kb > 512 * 1024:
                    raise OSError(f"MemTotal too high: {kb // 1024} MiB")
                return f"{kb // 1024} MiB"
    raise OSError("MemTotal not found")

out = {}
for name, fn in {
    "proxy_allowed":     lambda: via_proxy(allowed),
    "proxy_refused":     lambda: via_proxy(refused),
    "direct_ip":         lambda: direct("1.1.1.1", "one.one.one.one"),
    "direct_ipv6":       lambda: direct("2606:4700:4700::1111", "one.one.one.one"),
    "direct_name":       lambda: direct(refused, refused),
    "udp_dns":           udp_dns,
    "built_in_dns":      built_in_dns,
    "other_service":     other_service,
    "other_lan_service": other_lan_service,
    "guest_memory":      guest_memory,
}.items():
    try:
        out[name] = [True, fn()]
    except Exception as e:
        out[name] = [False, f"{type(e).__name__}: {e}"]
print(json.dumps(out))
`

type result struct {
	Through bool
	Detail  string
}

func (r *result) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &[]any{&r.Through, &r.Detail})
}

func (r result) MarshalJSON() ([]byte, error) {
	return json.Marshal([]any{r.Through, r.Detail})
}

type workerConfig struct {
	enabled    bool
	proxySock  string
	ociDir     string
	homeDir    string
	kernelPath string
	otherPort  string
	lanIP      string
	lanPort    string
}

func main() {
	// Opt out of BoxLite telemetry before any runtime call.
	_ = os.Setenv("BOXLITE_TELEMETRY", "off")

	var wcfg workerConfig
	flag.BoolVar(&wcfg.enabled, "locked-worker", false, "internal: run the locked microVM inside PrivateNetwork=yes")
	flag.StringVar(&wcfg.proxySock, "proxy-sock", "", "path to host proxy Unix socket")
	flag.StringVar(&wcfg.ociDir, "oci-dir", "", "path to local OCI layout directory")
	flag.StringVar(&wcfg.homeDir, "home-dir", "", "path to BoxLite home directory")
	flag.StringVar(&wcfg.kernelPath, "kernel-path", "", "path to extracted raw kernel Image (optional)")
	flag.StringVar(&wcfg.otherPort, "other-port", "", "host loopback service port")
	flag.StringVar(&wcfg.lanIP, "lan-ip", "", "host LAN IPv4 address")
	flag.StringVar(&wcfg.lanPort, "lan-port", "", "host LAN service port")
	flag.Parse()

	var (
		code int
		err  error
	)
	if wcfg.enabled {
		err = runLockedWorker(wcfg)
	} else {
		code, err = run()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not run the test:", err)
		code = 2
	}
	os.Exit(code)
}

func run() (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	ociDir := filepath.Join("/var/cache/cela-step1", "python-3.13-alpine-"+runtime.GOARCH)
	fmt.Printf("preparing OCI bundle at %s...\n", ociDir)
	if err := ensureOCIBundle(ctx, imageRef, ociDir); err != nil {
		return 2, fmt.Errorf("prepare OCI bundle: %w", err)
	}

	var kernelPath string
	if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" {
		kernelPath = "/var/cache/cela-step1/krunfw-Image-arm64"
		fmt.Printf("preparing raw kernel Image at %s...\n", kernelPath)
		if err := ensureKernelImage(ctx, kernelPath); err != nil {
			return 2, fmt.Errorf("prepare kernel image: %w", err)
		}
	}

	tmpDir, err := os.MkdirTemp("/tmp", "cela-step1-*")
	if err != nil {
		return 2, err
	}
	keepTmp := false
	defer func() {
		if keepTmp {
			dumpDiagnostics(tmpDir)
			return
		}
		os.RemoveAll(tmpDir)
	}()
	if err := os.Chmod(tmpDir, 0o755); err != nil {
		return 2, err
	}

	lanIP, err := detectLANIP()
	if err != nil {
		return 2, fmt.Errorf("detect LAN IP: %w", err)
	}

	openProxyPort, openProxyLn, err := listenTCP("127.0.0.1:0", serveProxy)
	if err != nil {
		return 2, err
	}
	defer openProxyLn.Close()

	proxySock := filepath.Join(tmpDir, "proxy.sock")
	proxySockLn, err := listenUnix(proxySock, serveProxy)
	if err != nil {
		return 2, err
	}
	defer proxySockLn.Close()

	otherPort, otherLn, err := listenTCP("127.0.0.1:0", func(c net.Conn) {
		defer c.Close()
		_, _ = io.WriteString(c, "OTHER-SERVICE")
	})
	if err != nil {
		return 2, err
	}
	defer otherLn.Close()

	lanPort, lanLn, err := listenTCP(net.JoinHostPort(lanIP, "0"), func(c net.Conn) {
		defer c.Close()
		_, _ = io.WriteString(c, "OTHER-LAN-SERVICE")
	})
	if err != nil {
		return 2, err
	}
	defer lanLn.Close()

	openHome := filepath.Join(tmpDir, "open-home")
	lockedHome := filepath.Join(tmpDir, "locked-home")
	if err := os.MkdirAll(openHome, 0o755); err != nil {
		return 2, err
	}
	if err := os.MkdirAll(lockedHome, 0o755); err != nil {
		return 2, err
	}

	fmt.Printf("host LAN IP: %s (loopback other=%s, lan other=%s)\n", lanIP, otherPort, lanPort)
	fmt.Println("open microVM (host netns, no limits)...")
	openRT, err := newBoxliteRuntime(openHome, kernelPath)
	if err != nil {
		return 2, fmt.Errorf("open runtime: %w", err)
	}
	defer openRT.Close()

	openArgs := []string{"-c", probe, hostAlias, openProxyPort, otherPort, allowed, refused, lanIP, lanPort}
	open, _, err := runBox(ctx, openRT, ociDir, kernelPath, nil, openArgs, nil)
	if err != nil {
		keepTmp = true
		return 2, fmt.Errorf("open microVM: %w", err)
	}

	fmt.Println("locked microVM (PrivateNetwork=yes, Unix-socket proxy bridge)...")
	exePath, err := os.Executable()
	if err != nil {
		return 2, fmt.Errorf("resolve executable: %w", err)
	}
	workerArgs := []string{
		"--wait", "--pipe", "--collect", "--quiet",
		"-p", "PrivateNetwork=yes",
		"-p", "Delegate=yes",
		exePath,
		"--locked-worker",
		"--proxy-sock", proxySock,
		"--oci-dir", ociDir,
		"--home-dir", lockedHome,
		"--other-port", otherPort,
		"--lan-ip", lanIP,
		"--lan-port", lanPort,
	}
	if kernelPath != "" {
		workerArgs = append(workerArgs, "--kernel-path", kernelPath)
	}
	cmd := exec.CommandContext(ctx, "systemd-run", workerArgs...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		keepTmp = true
		return 2, fmt.Errorf("locked worker: %w", err)
	}

	locked := map[string]result{}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &locked); err != nil {
		return 2, fmt.Errorf("parse locked worker output %q: %w", stdout.String(), err)
	}
	return report(open, locked), nil
}

func runLockedWorker(cfg workerConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	if err := verifyLoopbackOnly(); err != nil {
		return fmt.Errorf("netns isolation check failed: %w", err)
	}

	bridgePort, bridgeLn, err := listenTCP("127.0.0.1:0", func(c net.Conn) {
		defer c.Close()
		up, err := net.DialTimeout("unix", cfg.proxySock, 5*time.Second)
		if err != nil {
			return
		}
		defer up.Close()
		relay(c, c, up, up)
	})
	if err != nil {
		return fmt.Errorf("proxy bridge: %w", err)
	}
	defer bridgeLn.Close()

	rt, err := newBoxliteRuntime(cfg.homeDir, cfg.kernelPath)
	if err != nil {
		return fmt.Errorf("locked runtime: %w", err)
	}
	defer rt.Close()

	args := []string{"-c", probe, hostAlias, bridgePort, cfg.otherPort, allowed, refused, cfg.lanIP, cfg.lanPort}
	var cgroupRes result
	out, _, err := runBox(ctx, rt, cfg.ociDir, cfg.kernelPath, []string{hostAlias}, args, func(boxID string) {
		limitBytes := int64(memMiB+hostCgroupOverheadMiB) * 1024 * 1024
		if err := applyCgroupMemoryMax(boxID, limitBytes); err != nil {
			cgroupRes = result{Through: false, Detail: fmt.Sprintf("write memory.max failed: %v", err)}
			return
		}
		cgroupRes = checkCgroupV2(boxID)
	})
	if err != nil {
		return fmt.Errorf("locked microVM: %w", err)
	}
	out["cgroup_limited"] = cgroupRes

	enc := json.NewEncoder(os.Stdout)
	return enc.Encode(out)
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

func applyCgroupMemoryMax(boxID string, limitBytes int64) error {
	memPath := filepath.Join("/sys/fs/cgroup/boxlite", boxID, "memory.max")
	return os.WriteFile(memPath, []byte(strconv.FormatInt(limitBytes, 10)), 0o644)
}

func checkCgroupV2(boxID string) result {
	cgDir := filepath.Join("/sys/fs/cgroup/boxlite", boxID)
	memPath := filepath.Join(cgDir, "memory.max")
	cpuPath := filepath.Join(cgDir, "cpu.max")
	procsPath := filepath.Join(cgDir, "cgroup.procs")

	memBytes, err := os.ReadFile(memPath)
	if err != nil {
		return result{Through: false, Detail: fmt.Sprintf("missing %s: %v", memPath, err)}
	}
	memVal := strings.TrimSpace(string(memBytes))
	if memVal == "" || memVal == "max" {
		return result{Through: false, Detail: fmt.Sprintf("%s is %q (unlimited)", memPath, memVal)}
	}
	limit, err := strconv.ParseInt(memVal, 10, 64)
	if err != nil || limit <= 0 {
		return result{Through: false, Detail: fmt.Sprintf("%s has invalid limit %q", memPath, memVal)}
	}

	procsBytes, err := os.ReadFile(procsPath)
	if err != nil {
		return result{Through: false, Detail: fmt.Sprintf("missing %s: %v", procsPath, err)}
	}
	procs := strings.Fields(string(procsBytes))
	if len(procs) == 0 {
		return result{Through: false, Detail: fmt.Sprintf("%s is empty (box not placed in cgroup)", procsPath)}
	}
	cpuVal := "unknown"
	if cpuBytes, err := os.ReadFile(cpuPath); err == nil {
		cpuVal = strings.TrimSpace(string(cpuBytes))
	}
	return result{
		Through: true,
		Detail:  fmt.Sprintf("%s memory.max=%d (%d MiB), cpu.max=%q, procs=%d", cgDir, limit, limit/(1024*1024), cpuVal, len(procs)),
	}
}

// ensureOCIBundle pulls imageRef for the current Linux architecture into a
// local OCI image layout directory if not already present.
func ensureOCIBundle(ctx context.Context, ref, dir string) error {
	if fileExists(filepath.Join(dir, "oci-layout")) && fileExists(filepath.Join(dir, "index.json")) {
		fmt.Fprintf(os.Stderr, "  reusing cached OCI bundle %s\n", dir)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	start := time.Now()
	img, err := crane.Pull(ref,
		crane.WithContext(ctx),
		crane.WithPlatform(&v1.Platform{OS: "linux", Architecture: runtime.GOARCH}),
	)
	if err != nil {
		return fmt.Errorf("pull %s: %w", ref, err)
	}
	tmpDir := dir + ".tmp." + strconv.Itoa(os.Getpid())
	_ = os.RemoveAll(tmpDir)
	p, err := layout.Write(tmpDir, empty.Index)
	if err != nil {
		return fmt.Errorf("create OCI layout: %w", err)
	}
	if err := p.AppendImage(img); err != nil {
		_ = os.RemoveAll(tmpDir)
		return fmt.Errorf("append image: %w", err)
	}
	if err := os.Rename(tmpDir, dir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return fmt.Errorf("publish OCI bundle: %w", err)
	}
	fmt.Fprintf(os.Stderr, "  pulled %s (%s) in %.1f s\n", ref, runtime.GOARCH, time.Since(start).Seconds())
	return nil
}

func newBoxliteRuntime(homeDir, kernelPath string) (*boxlite.Runtime, error) {
	opts := []boxlite.RuntimeOption{boxlite.WithHomeDir(homeDir)}
	if kernelPath != "" {
		opts = append(opts, boxlite.WithExperimentalFeatures("custom-kernel"))
	}
	return boxlite.NewRuntime(opts...)
}

// ensureKernelImage extracts the raw ARM64 Linux Image from libkrunfw.so.5 so
// BoxLite can boot via custom-kernel instead of dlopen()ing libkrunfw.so.5 from
// its static glibc-2.28 shim on CentOS Stream 10 (glibc 2.39).
func ensureKernelImage(ctx context.Context, kernelPath string) error {
	if st, err := os.Stat(kernelPath); err == nil && st.Size() > 0 {
		fmt.Fprintf(os.Stderr, "  reusing cached kernel image %s (%d bytes)\n", kernelPath, st.Size())
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(kernelPath), 0o755); err != nil {
		return err
	}

	var soPath string
	var cleanup func()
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
		cleanup = func() { _ = os.RemoveAll(tmpDir) }
		defer cleanup()

		soPath = filepath.Join(tmpDir, "libkrunfw.so.5")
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
	got := hex.EncodeToString(h.Sum(nil))
	if got != libkrunfwArm64SHA256 {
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
	return errors.New("libkrunfw.so.5 not found in archive")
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
	fmt.Fprintf(os.Stderr, "  extracted raw kernel Image to %s (%d bytes)\n", kernelPath, len(buf))
	return nil
}

// runBox starts a microVM from a local OCI layout and runs the checks inside it.
// An empty allow list means unrestricted access in BoxLite, not "no access".
func runBox(ctx context.Context, rt *boxlite.Runtime, ociDir, kernelPath string, allow, args []string, onStarted func(boxID string)) (map[string]result, string, error) {
	start := time.Now()
	opts := []boxlite.BoxOption{
		boxlite.WithRootfsPath(ociDir),
		boxlite.WithMemory(memMiB),
		boxlite.WithNetwork(boxlite.NetworkSpec{
			Outbound: boxlite.OutboundNetworkSpec{Mode: boxlite.NetworkModeEnabled, AllowNet: allow},
		}),
		boxlite.WithAutoDeleteInterval(0),
	}
	if kernelPath != "" {
		adv, err := boxlite.NewAdvancedBoxOptions()
		if err != nil {
			return nil, "", err
		}
		defer adv.Close()
		if err := adv.SetKernelPath(kernelPath); err != nil {
			return nil, "", err
		}
		opts = append(opts, boxlite.WithAdvancedOptions(adv))
	}
	box, err := rt.Create(ctx, imageRef, opts...)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := rt.ForceRemove(clean, box.ID()); err != nil {
			fmt.Fprintln(os.Stderr, "could not remove microVM", box.ID(), err)
		}
		box.Close()
	}()
	if err := box.Start(ctx); err != nil {
		return nil, "", err
	}
	fmt.Fprintf(os.Stderr, "  ready after %.1f s (id=%s)\n", time.Since(start).Seconds(), box.ID())
	if onStarted != nil {
		onStarted(box.ID())
	}

	res, err := box.Exec(ctx, "python3", args...)
	if err != nil {
		return nil, box.ID(), err
	}
	out := map[string]result{}
	if err := json.Unmarshal([]byte(res.Stdout), &out); err != nil {
		return nil, box.ID(), fmt.Errorf("exit code %d, output %q, errors %q", res.ExitCode, res.Stdout, res.Stderr)
	}
	return out, box.ID(), nil
}

func report(open, locked map[string]result) int {
	checks := []struct {
		name, text string
		want       bool // should it succeed from the locked microVM?
		needOpen   bool // must succeed from the open microVM to be meaningful
	}{
		{"proxy_allowed", "reaches an allowed host through the proxy", true, false},
		{"proxy_refused", "proxy refuses a host that is not allowed", false, false},
		{"direct_ip", "direct connection to an IP is blocked", false, true},
		{"direct_ipv6", "direct connection to an IPv6 address is blocked", false, true},
		{"direct_name", "direct connection to a hostname is blocked", false, true},
		{"udp_dns", "its own DNS server (UDP) is blocked", false, true},
		{"built_in_dns", "BoxLite's DNS does not look up names", false, true},
		{"other_service", "other services on host loopback are blocked", false, true},
		{"other_lan_service", "other services on host LAN IP are blocked", false, true},
		{"cgroup_limited", "cgroup v2 memory limit is active", true, false},
		{"guest_memory", "guest RAM is capped at 512 MiB", true, false},
	}
	failed, unclear := 0, 0
	fmt.Println()
	for _, c := range checks {
		o, okO := open[c.name]
		l, okL := locked[c.name]
		status := "PASS"
		switch {
		case !okL || (c.needOpen && !okO):
			status = "????"
			unclear++
		case l.Through != c.want:
			status = "FAIL"
			failed++
		case c.needOpen && !c.want && !o.Through && c.name == "direct_ipv6":
			status = "SKIP" // many machines have no IPv6
		case c.needOpen && !c.want && !o.Through:
			status = "????" // it fails without limits too, so it proves nothing
			unclear++
		}
		fmt.Printf("%s  %-48s %s\n", status, c.text, l.Detail)
		if status == "????" && okO {
			fmt.Printf("      open microVM: %s\n", o.Detail)
		}
	}
	fmt.Printf("\n%d failed, %d unclear\n", failed, unclear)
	if failed > 0 {
		return 1
	}
	if unclear > 0 {
		return 2
	}
	return 0
}

func detectLANIP() (string, error) {
	c, err := net.Dial("udp", "1.1.1.1:80")
	if err != nil {
		return "", err
	}
	defer c.Close()
	addr, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil || addr.IP.IsLoopback() {
		return "", fmt.Errorf("unexpected local address %v", c.LocalAddr())
	}
	return addr.IP.String(), nil
}

func listenTCP(addr string, serve func(net.Conn)) (string, net.Listener, error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, err
	}
	go acceptLoop(l, serve)
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port), l, nil
}

func listenUnix(path string, serve func(net.Conn)) (net.Listener, error) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	go acceptLoop(l, serve)
	return l, nil
}

func acceptLoop(l net.Listener, serve func(net.Conn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go serve(c)
	}
}

// serveProxy is the smallest useful proxy: CONNECT to one allowed host.
func serveProxy(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	req, err := http.ReadRequest(r)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect || req.Host != allowed+":443" {
		_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
		return
	}
	up, err := net.DialTimeout("tcp", req.Host, 8*time.Second)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	relay(r, c, up, up)
}

func relay(cReader io.Reader, cConn net.Conn, uReader io.Reader, uConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(uConn, cReader)
		closeWrite(uConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(cConn, uReader)
		closeWrite(cConn)
	}()
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func dumpDiagnostics(tmpDir string) {
	fmt.Fprintf(os.Stderr, "--- diagnostics in %s ---\n", tmpDir)
	_ = filepath.WalkDir(tmpDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.Contains(path, "/extracted/") {
			return nil
		}
		base := filepath.Base(path)
		if strings.HasSuffix(base, ".log") || strings.Contains(path, "/logs/") || base == "exit" {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			if len(data) > 4096 {
				data = data[len(data)-4096:]
			}
			fmt.Fprintf(os.Stderr, "=== %s ===\n%s\n", path, string(data))
		}
		return nil
	})
}
