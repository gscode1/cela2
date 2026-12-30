package model

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

var (
	ErrSecretNotFound     = errors.New("secret not found")
	ErrSecretHostMismatch = errors.New("secret is not bound to this host")
	ErrSecretInUse        = errors.New("secret is referenced by an active grant")
	ErrNotFound           = errors.New("not found")
)

const (
	EventSandboxStarted     = "sandbox.started"
	EventSandboxExited      = "sandbox.exited"
	EventSandboxStopped     = "sandbox.stopped"
	EventSandboxDeleted     = "sandbox.deleted"
	EventSandboxSelfFenced  = "sandbox.self_fenced"
	EventSandboxStartFailed = "sandbox.start_failed"
	EventSandboxExec        = "sandbox.exec"
	EventStateSaved         = "state.saved"
	EventStateRestored      = "state.restored"
	EventStateSaveFailed    = "state.save_failed"
	EventGrantAdded         = "grant.added"
	EventGrantRemoved       = "grant.removed"
	EventSecretUpdated      = "secret.updated"
	EventSecretDeleted      = "secret.deleted"
	EventS3Updated          = "s3.updated"
	EventTokenCreated       = "token.created"
	EventTokenRevoked       = "token.revoked"
	EventNodeDrained        = "node.drained"
	EventNodeRevoked        = "node.revoked"
	EventAdminKeyRotated    = "admin.key_rotated"
	EventEgressAllowed      = "egress.allowed"
	EventEgressBlocked      = "egress.blocked"
	EventEgressRevoked      = "egress.revoked"
)

const (
	DesiredRunning  = "running"
	DesiredFinished = "finished"

	StatusPending  = "pending"
	StatusRunning  = "running"
	StatusFinished = "finished"
	StatusError    = "error"
)

const (
	minCPU             = 0.125
	maxCPU             = 16
	MaxStateLimitBytes = int64(1 << 30) // 1 GiB
)

type Sandbox struct {
	Name            string            `json:"name"`
	Image           string            `json:"image"`
	CPU             float64           `json:"cpu"`
	MemoryMiB       int               `json:"memory_mib"`
	StateLimitBytes int64             `json:"state_limit_bytes"`
	DesiredState    string            `json:"desired_state"`
	Status          string            `json:"status"`
	Node            string            `json:"node,omitempty"`
	BoxID           string            `json:"box_id,omitempty"`
	ExitCode        *int              `json:"exit_code,omitempty"`
	LatestStateKey  string            `json:"latest_state_key,omitempty"`
	Generation      int64             `json:"generation,omitempty"`
	CrashCount      int               `json:"crash_count,omitempty"`
	MaxRestarts     int               `json:"max_restarts,omitempty"`
	RestartAfter    time.Time         `json:"restart_after,omitempty"`
	Env             map[string]string `json:"env,omitempty"`
	Cmd             []string          `json:"cmd,omitempty"`
	Port            int               `json:"port,omitempty"`
	GraceSeconds    int               `json:"grace_seconds,omitempty"`
	DiskGB          int               `json:"disk_gb,omitempty"`
	Error           string            `json:"error,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}

// SandboxStatusRecord stores mutable runtime status separately from the sandbox spec
// so status changes never rewrite /sandboxes/<name>.
type SandboxStatusRecord struct {
	Sandbox            string    `json:"sandbox"`
	Node               string    `json:"node,omitempty"`
	BoxID              string    `json:"box_id,omitempty"`
	Status             string    `json:"status,omitempty"`
	ExitCode           *int      `json:"exit_code,omitempty"`
	CrashCount         int       `json:"crash_count,omitempty"`
	RestartAfter       time.Time `json:"restart_after,omitempty"`
	Error              string    `json:"error,omitempty"`
	Finished           bool      `json:"finished,omitempty"`
	FinishedGeneration int64     `json:"finished_generation,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// SandboxStateRecord stores the latest committed state archive key separately from the
// sandbox spec so .commit saves never trigger /sandboxes/ watches.
type SandboxStateRecord struct {
	Sandbox        string    `json:"sandbox"`
	LatestStateKey string    `json:"latest_state_key,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// MergeSandbox overlays split status and state records onto a sandbox spec.
// When st or sr is nil, the corresponding legacy fields on spec remain intact.
func MergeSandbox(spec Sandbox, st *SandboxStatusRecord, sr *SandboxStateRecord) Sandbox {
	if st != nil {
		spec.Node = st.Node
		spec.BoxID = st.BoxID
		if st.Status != "" {
			spec.Status = st.Status
		}
		spec.ExitCode = st.ExitCode
		spec.CrashCount = st.CrashCount
		spec.RestartAfter = st.RestartAfter
		spec.Error = st.Error
		if st.Finished && st.FinishedGeneration == spec.Generation {
			spec.DesiredState = DesiredFinished
		}
		if st.UpdatedAt.After(spec.UpdatedAt) {
			spec.UpdatedAt = st.UpdatedAt
		}
	}
	if sr != nil {
		if sr.LatestStateKey != "" {
			spec.LatestStateKey = sr.LatestStateKey
		}
		if sr.UpdatedAt.After(spec.UpdatedAt) {
			spec.UpdatedAt = sr.UpdatedAt
		}
	}
	return spec
}

type Grant struct {
	ID            string    `json:"id"`
	Sandbox       string    `json:"sandbox"`
	Host          string    `json:"host"`
	Port          int       `json:"port"`
	Secret        string    `json:"secret,omitempty"`
	AllowPrivate  bool      `json:"allow_private,omitempty"`
	TCP           bool      `json:"tcp,omitempty"`
	ManagedByYAML bool      `json:"managed_by_yaml,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

type Secret struct {
	Name       string    `json:"name"`
	Host       string    `json:"host"`
	Header     string    `json:"header"`
	Value      string    `json:"value"`
	Methods    []string  `json:"methods,omitempty"`
	PathPrefix string    `json:"path_prefix,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// SecretMeta describes a stored secret without its value.
type SecretMeta struct {
	Name       string    `json:"name"`
	Host       string    `json:"host"`
	Header     string    `json:"header"`
	Methods    []string  `json:"methods,omitempty"`
	PathPrefix string    `json:"path_prefix,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (s Secret) Meta() SecretMeta {
	return SecretMeta{
		Name:       s.Name,
		Host:       s.Host,
		Header:     s.Header,
		Methods:    s.Methods,
		PathPrefix: s.PathPrefix,
		UpdatedAt:  s.UpdatedAt,
	}
}

type Claim struct {
	Sandbox   string    `json:"sandbox"`
	Node      string    `json:"node"`
	Revision  int64     `json:"revision"`
	LeaseID   int64     `json:"lease_id"`
	UpdatedAt time.Time `json:"updated_at"`
}

type NodeRecord struct {
	Name      string    `json:"name"`
	APIURL    string    `json:"api_url"`
	Role      string    `json:"role,omitempty"` // "control", "control-only", or "worker"
	Version   string    `json:"version,omitempty"`
	Status    string    `json:"status,omitempty"` // "ready", "draining", or "down"
	Draining  bool      `json:"draining,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`

	MemBudgetMiB   int `json:"mem_budget_mib,omitempty"`   // 0: control-only or older version
	MemReservedMiB int `json:"mem_reserved_mib,omitempty"` // filled in by GET /v1/nodes from claims, not stored
	Sandboxes      int `json:"sandboxes,omitempty"`        // filled in by GET /v1/nodes from claims, not stored
}

// BackupEntry holds one raw etcd key/value pair (secrets remain sealed ciphertext).
type BackupEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// BackupSnapshot is a logical backup of cluster records without node keys or ephemeral claims.
type BackupSnapshot struct {
	Version     string        `json:"version"`
	CreatedAt   time.Time     `json:"created_at"`
	ClusterID   string        `json:"cluster_id,omitempty"`
	MaxRevision int64         `json:"max_revision,omitempty"`
	Entries     []BackupEntry `json:"entries"`
}

// MemberInfo describes one etcd cluster member.
type MemberInfo struct {
	ID         uint64   `json:"id"`
	Name       string   `json:"name"`
	PeerURLs   []string `json:"peer_urls,omitempty"`
	ClientURLs []string `json:"client_urls,omitempty"`
}

type S3Config struct {
	Endpoint  string    `json:"endpoint"`
	Bucket    string    `json:"bucket"`
	Region    string    `json:"region"`
	AccessKey string    `json:"access_key"`
	SecretKey string    `json:"secret_key"`
	UpdatedAt time.Time `json:"updated_at"`
}

// S3ConfigMeta describes the configured S3 bucket without exposing SecretKey.
type S3ConfigMeta struct {
	Endpoint  string    `json:"endpoint"`
	Bucket    string    `json:"bucket"`
	Region    string    `json:"region"`
	AccessKey string    `json:"access_key"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (c S3Config) Meta() S3ConfigMeta {
	return S3ConfigMeta{
		Endpoint:  c.Endpoint,
		Bucket:    c.Bucket,
		Region:    c.Region,
		AccessKey: c.AccessKey,
		UpdatedAt: c.UpdatedAt,
	}
}

type Event struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Type    string    `json:"type"`
	Sandbox string    `json:"sandbox,omitempty"`
	Node    string    `json:"node,omitempty"`
	Host    string    `json:"host,omitempty"`
	Port    int       `json:"port,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

type SandboxManifest struct {
	Sandbox     string            `yaml:"sandbox" json:"sandbox"`
	Image       string            `yaml:"image" json:"image"`
	CPU         float64           `yaml:"cpu" json:"cpu"`
	Memory      string            `yaml:"memory" json:"memory"`
	State       string            `yaml:"state" json:"state"`
	Env         map[string]string `yaml:"env" json:"env,omitempty"`
	Cmd         []string          `yaml:"cmd" json:"cmd,omitempty"`
	Port        int               `yaml:"port" json:"port,omitempty"`
	Grace       string            `yaml:"grace" json:"grace,omitempty"`
	Disk        string            `yaml:"disk" json:"disk,omitempty"`
	MaxRestarts int               `yaml:"max_restarts" json:"max_restarts,omitempty"`
	Grants      []GrantSpec       `yaml:"grants" json:"grants,omitempty"`
}

type GrantSpec struct {
	Host         string `yaml:"host" json:"host"`
	Port         int    `yaml:"port" json:"port,omitempty"`
	Secret       string `yaml:"secret" json:"secret,omitempty"`
	AllowPrivate bool   `yaml:"allow_private" json:"allow_private,omitempty"`
	TCP          bool   `yaml:"tcp" json:"tcp,omitempty"`
}

var (
	nameRE     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	labelRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	hexLabelRE = regexp.MustCompile(`^0x[0-9a-f]*$`)
	sizeRE     = regexp.MustCompile(`^([0-9]+)\s*(Ki|Mi|Gi|K|M|G|B)?$`)
)

func ValidateName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("invalid name %q: must be lowercase alphanumeric and hyphens (1-63 chars)", name)
	}
	return nil
}

// NormalizeHost also gives each IP address a single spelling, so grants match however the
// guest writes it.
func NormalizeHost(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if addr, err := netip.ParseAddr(h); err == nil && addr.Zone() == "" {
		return addr.Unmap().String()
	}
	return h
}

// ValidateHost enforces a plain DNS name (no IP literals, wildcards, or ports).
func ValidateHost(host string) error {
	return ValidateHostForGrant(host, false)
}

var privateLiteralRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

var imdsIPv6 = netip.MustParseAddr("fd00:ec2::254")

// ValidateHostForGrant enforces a plain DNS name, or an RFC1918/CGNAT/ULA IP literal
// when allowPrivate is explicitly enabled for a grant.
func ValidateHostForGrant(host string, allowPrivate bool) error {
	h := NormalizeHost(host)
	if len(h) == 0 || len(h) > 253 {
		return fmt.Errorf("invalid host %q: must be 1-253 characters", host)
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		if allowPrivate && addr.Zone() == "" {
			a := addr.Unmap()
			if a == imdsIPv6 {
				return fmt.Errorf("invalid host %q: IP addresses are not allowed", host)
			}
			for _, p := range privateLiteralRanges {
				if p.Contains(a) {
					return nil
				}
			}
		}
		return fmt.Errorf("invalid host %q: IP addresses are not allowed", host)
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return fmt.Errorf("invalid host %q: must be a DNS name of lowercase letters, digits and hyphens", host)
		}
	}
	last := labels[len(labels)-1]
	if allDigits(last) || hexLabelRE.MatchString(last) {
		return fmt.Errorf("invalid host %q: IP addresses are not allowed", host)
	}
	return nil
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func ParseSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	m := sizeRE.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("invalid size %q (examples: 512Mi, 1Gi, 10Mi)", s)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	var unit int64
	switch m[2] {
	case "", "B":
		unit = 1
	case "Ki", "K":
		unit = 1024
	case "Mi", "M":
		unit = 1024 * 1024
	case "Gi", "G":
		unit = 1024 * 1024 * 1024
	default:
		return 0, fmt.Errorf("invalid size unit in %q", s)
	}
	if n > math.MaxInt64/unit {
		return 0, fmt.Errorf("size %q is too large", s)
	}
	return n * unit, nil
}

func ParseSandboxYAML(data []byte) (SandboxManifest, error) {
	var m SandboxManifest
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	// io.EOF means an empty document; validation below names the missing field.
	if err := dec.Decode(&m); err != nil && !errors.Is(err, io.EOF) {
		return m, fmt.Errorf("parse YAML: %w", err)
	}
	// Empty documents, e.g. after a trailing "---", are harmless.
	for {
		var extra any
		err := dec.Decode(&extra)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, fmt.Errorf("parse YAML: %w", err)
		}
		if extra != nil {
			return m, errors.New("parse YAML: only one document is allowed")
		}
	}
	if _, _, err := ManifestToModel(m, time.Now().UTC()); err != nil {
		return m, err
	}
	return m, nil
}

func ManifestToModel(m SandboxManifest, now time.Time) (Sandbox, []Grant, error) {
	if err := ValidateName(m.Sandbox); err != nil {
		return Sandbox{}, nil, fmt.Errorf("sandbox: %w", err)
	}
	if strings.TrimSpace(m.Image) == "" {
		return Sandbox{}, nil, errors.New("image is required")
	}
	if math.IsNaN(m.CPU) || math.IsInf(m.CPU, 0) {
		return Sandbox{}, nil, fmt.Errorf("cpu %v must be a finite number", m.CPU)
	}
	cpu := m.CPU
	if cpu == 0 {
		cpu = 1
	}
	if cpu < minCPU || cpu > maxCPU {
		return Sandbox{}, nil, fmt.Errorf("cpu %v must be between %v and %v", cpu, minCPU, maxCPU)
	}
	// The tolerance absorbs float rounding, e.g. 1.001*1000.
	if milli := cpu * 1000; math.Abs(milli-math.Round(milli)) > 1e-6 {
		return Sandbox{}, nil, fmt.Errorf("cpu %v must be a multiple of 0.001", cpu)
	}
	memMiB := 1024
	if strings.TrimSpace(m.Memory) != "" {
		size, err := ParseSize(m.Memory)
		if err != nil {
			return Sandbox{}, nil, fmt.Errorf("memory: %w", err)
		}
		memMiB = int(size / (1024 * 1024))
		if memMiB < 64 {
			return Sandbox{}, nil, fmt.Errorf("memory %q must be at least 64Mi", m.Memory)
		}
	}
	var stateBytes int64
	if strings.TrimSpace(m.State) != "" {
		var err error
		stateBytes, err = ParseSize(m.State)
		if err != nil {
			return Sandbox{}, nil, fmt.Errorf("state: %w", err)
		}
		if stateBytes > MaxStateLimitBytes {
			return Sandbox{}, nil, fmt.Errorf("state %q exceeds maximum 1Gi", m.State)
		}
	}
	// 0 means the sandbox declares no inbound port.
	if m.Port < 0 || m.Port > 65535 {
		return Sandbox{}, nil, fmt.Errorf("port %d out of range", m.Port)
	}
	if m.MaxRestarts < 0 {
		return Sandbox{}, nil, fmt.Errorf("max_restarts %d must be non-negative", m.MaxRestarts)
	}
	var graceSeconds int
	if gs := strings.TrimSpace(m.Grace); gs != "" {
		d, err := time.ParseDuration(gs)
		if err != nil {
			return Sandbox{}, nil, fmt.Errorf("grace: %w", err)
		}
		if d < time.Second || d > 5*time.Minute || d%time.Second != 0 {
			return Sandbox{}, nil, fmt.Errorf("grace %q must be a whole number of seconds between 1s and 5m", m.Grace)
		}
		graceSeconds = int(d / time.Second)
	}
	var diskGB int
	if ds := strings.TrimSpace(m.Disk); ds != "" {
		size, err := ParseSize(ds)
		if err != nil {
			return Sandbox{}, nil, fmt.Errorf("disk: %w", err)
		}
		const gi = int64(1 << 30)
		if size < gi || size > 512*gi || size%gi != 0 {
			return Sandbox{}, nil, fmt.Errorf("disk %q must be a whole number of GiB between 1Gi and 512Gi", m.Disk)
		}
		diskGB = int(size / gi)
	}
	sb := Sandbox{
		Name:            m.Sandbox,
		Image:           strings.TrimSpace(m.Image),
		CPU:             cpu,
		MemoryMiB:       memMiB,
		StateLimitBytes: stateBytes,
		DesiredState:    DesiredRunning,
		Status:          StatusPending,
		MaxRestarts:     m.MaxRestarts,
		GraceSeconds:    graceSeconds,
		DiskGB:          diskGB,
		Env:             m.Env,
		Cmd:             m.Cmd,
		Port:            m.Port,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	grants := make([]Grant, 0, len(m.Grants))
	seen := make(map[string]bool, len(m.Grants))
	for _, gs := range m.Grants {
		if err := ValidateHostForGrant(gs.Host, gs.AllowPrivate); err != nil {
			return Sandbox{}, nil, fmt.Errorf("grant: %w", err)
		}
		port := gs.Port
		if port == 0 {
			port = 443
		}
		if port < 1 || port > 65535 {
			return Sandbox{}, nil, fmt.Errorf("grant port %d out of range", port)
		}
		host := NormalizeHost(gs.Host)
		id := GrantID(host, port)
		if seen[id] {
			return Sandbox{}, nil, fmt.Errorf("duplicate grant %s", id)
		}
		secretName := strings.TrimSpace(gs.Secret)
		if gs.TCP && secretName != "" {
			return Sandbox{}, nil, fmt.Errorf("grant %s: tcp cannot be combined with secret", id)
		}
		seen[id] = true
		grants = append(grants, Grant{
			ID:            id,
			Sandbox:       m.Sandbox,
			Host:          host,
			Port:          port,
			Secret:        secretName,
			AllowPrivate:  gs.AllowPrivate,
			TCP:           gs.TCP,
			ManagedByYAML: true,
			CreatedAt:     now,
		})
	}
	return sb, grants, nil
}

func GrantID(host string, port int) string {
	return fmt.Sprintf("%s:%d", NormalizeHost(host), port)
}
