package model

import (
	"strings"
	"testing"
	"time"
)

func TestManifestToModelPort(t *testing.T) {
	for _, tc := range []struct {
		port    int
		wantErr bool
	}{
		{port: 0},
		{port: 8080},
		{port: 65535},
		{port: -1, wantErr: true},
		{port: 65536, wantErr: true},
	} {
		sb, _, err := ManifestToModel(SandboxManifest{Sandbox: "web", Image: "alpine:3.21", Port: tc.port}, time.Now().UTC())
		if (err != nil) != tc.wantErr {
			t.Errorf("port %d: err = %v, wantErr %v", tc.port, err, tc.wantErr)
			continue
		}
		if err == nil && sb.Port != tc.port {
			t.Errorf("port %d: Sandbox.Port = %d", tc.port, sb.Port)
		}
	}
}

func TestParseSandboxYAMLPort(t *testing.T) {
	m, err := ParseSandboxYAML([]byte("sandbox: web\nimage: alpine:3.21\nport: 8080\n"))
	if err != nil {
		t.Fatalf("ParseSandboxYAML: %v", err)
	}
	if m.Port != 8080 {
		t.Fatalf("Port = %d, want 8080", m.Port)
	}
	if _, err := ParseSandboxYAML([]byte("sandbox: web\nimage: alpine:3.21\nport: 65536\n")); err == nil {
		t.Fatal("expected an error for port 65536")
	}
}

func TestParseSizeOverflow(t *testing.T) {
	for _, s := range []string{"17179869184Gi", "8589934592Gi", "9223372036854775807Ki"} {
		if n, err := ParseSize(s); err == nil {
			t.Errorf("ParseSize(%q) = %d, want error", s, n)
		}
	}
	if n, err := ParseSize("8589934591Gi"); err != nil || n != 8589934591<<30 {
		t.Errorf("largest Gi size: n = %d, err = %v", n, err)
	}
}

func TestManifestToModelDuplicateGrants(t *testing.T) {
	for _, tc := range []struct {
		name    string
		grants  []GrantSpec
		wantErr bool
	}{
		{"case-insensitive host", []GrantSpec{{Host: "a.com"}, {Host: "A.com"}}, true},
		{"default port", []GrantSpec{{Host: "a.com"}, {Host: "a.com", Port: 443}}, true},
		{"different port", []GrantSpec{{Host: "a.com"}, {Host: "a.com", Port: 8443}}, false},
	} {
		_, _, err := ManifestToModel(SandboxManifest{Sandbox: "web", Image: "alpine:3.21", Grants: tc.grants}, time.Now().UTC())
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestParseSandboxYAMLRejectsBadInput(t *testing.T) {
	const base = "sandbox: web\nimage: alpine:3.21\n"
	for yaml, wantErr := range map[string]string{
		base + "cpu: .nan\n":  "finite",
		base + "cpu: .inf\n":  "finite",
		base + "cpu: -.inf\n": "finite",
		base + "mem: 4Gi\n":   "mem",
		base + "grants:\n  - host: a.com\n    allow-private: true\n": "allow-private",
		base + "---\n" + base:            "only one document",
		base + "---\n---\n" + base:       "only one document",
		base + "---\nsandbox: [broken\n": "parse YAML",
		"":                               "sandbox:",
		"# only this\n":                  "sandbox:",
	} {
		if _, err := ParseSandboxYAML([]byte(yaml)); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%q: err = %v, want it to mention %q", yaml, err, wantErr)
		}
	}
}

func TestParseSandboxYAMLAllowsEmptyTrailingDocuments(t *testing.T) {
	const base = "sandbox: web\nimage: alpine:3.21\n"
	for _, yaml := range []string{base + "---\n", base + "---\n# only a comment\n", base + "---\n---\n", base + "...\n"} {
		if m, err := ParseSandboxYAML([]byte(yaml)); err != nil || m.Sandbox != "web" {
			t.Errorf("%q: sandbox = %q, err = %v", yaml, m.Sandbox, err)
		}
	}
}

func TestManifestToModelCPU(t *testing.T) {
	for _, tc := range []struct {
		cpu, want float64 // want 0: rejected
	}{
		{0, 1}, {0.125, 0.125}, {0.5, 0.5}, {1.001, 1.001}, {2.345, 2.345}, {15.999, 15.999}, {16, 16},
		{-1, 0}, {-0.001, 0}, {0.001, 0}, {0.124, 0}, {16.001, 0}, {1e300, 0}, {0.5001, 0}, {1.0005, 0},
	} {
		sb, _, err := ManifestToModel(SandboxManifest{Sandbox: "web", Image: "alpine:3.21", CPU: tc.cpu}, time.Now().UTC())
		if (err != nil) != (tc.want == 0) || sb.CPU != tc.want {
			t.Errorf("cpu %v: got %v, err = %v, want %v", tc.cpu, sb.CPU, err, tc.want)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	for host, want := range map[string]string{
		" Example.COM. ":     "example.com",
		"FD00:0:0:0:0:0:0:1": "fd00::1",
		"fd00::0001":         "fd00::1",
		"::ffff:10.0.0.5":    "10.0.0.5",
		"::ffff:a00:5":       "10.0.0.5",
		"10.0.0.5":           "10.0.0.5",
		"fe80::1%eth0":       "fe80::1%eth0",
		"010.0.0.5":          "010.0.0.5",
	} {
		if got := NormalizeHost(host); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", host, got, want)
		}
	}
	if a, b := GrantID("fd00:0::1", 443), GrantID("FD00::1", 443); a != b {
		t.Errorf("one address has two grant IDs: %s and %s", a, b)
	}
}

func TestManifestMaxRestarts(t *testing.T) {
	for _, tc := range []struct {
		maxRestarts int
		wantErr     bool
	}{
		{maxRestarts: 0},
		{maxRestarts: 3},
		{maxRestarts: -1, wantErr: true},
	} {
		sb, _, err := ManifestToModel(SandboxManifest{Sandbox: "web", Image: "alpine:3.21", MaxRestarts: tc.maxRestarts}, time.Now().UTC())
		if (err != nil) != tc.wantErr {
			t.Errorf("max_restarts %d: err = %v, wantErr %v", tc.maxRestarts, err, tc.wantErr)
			continue
		}
		if err == nil && sb.MaxRestarts != tc.maxRestarts {
			t.Errorf("max_restarts %d: Sandbox.MaxRestarts = %d", tc.maxRestarts, sb.MaxRestarts)
		}
	}
	m, err := ParseSandboxYAML([]byte("sandbox: web\nimage: alpine:3.21\nmax_restarts: 5\n"))
	if err != nil || m.MaxRestarts != 5 {
		t.Fatalf("ParseSandboxYAML max_restarts = %d, err = %v", m.MaxRestarts, err)
	}
	if _, err := ParseSandboxYAML([]byte("sandbox: web\nimage: alpine:3.21\nmax_restarts: -2\n")); err == nil {
		t.Fatal("expected error for negative max_restarts")
	}
}

func TestManifestGraceAndDisk(t *testing.T) {
	sb, _, err := ManifestToModel(SandboxManifest{
		Sandbox: "web", Image: "alpine:3.21", Grace: "30s", Disk: "5Gi",
	}, time.Now().UTC())
	if err != nil || sb.GraceSeconds != 30 || sb.DiskGB != 5 {
		t.Fatalf("got grace=%d disk=%d err=%v", sb.GraceSeconds, sb.DiskGB, err)
	}
	for _, grace := range []string{"0s", "500ms", "1500ms", "6m", "bad"} {
		if _, _, err := ManifestToModel(SandboxManifest{Sandbox: "web", Image: "alpine", Grace: grace}, time.Now().UTC()); err == nil {
			t.Errorf("grace %q accepted", grace)
		}
	}
	for _, disk := range []string{"512Mi", "1536Mi", "513Gi", "bad"} {
		if _, _, err := ManifestToModel(SandboxManifest{Sandbox: "web", Image: "alpine", Disk: disk}, time.Now().UTC()); err == nil {
			t.Errorf("disk %q accepted", disk)
		}
	}
}

func TestManifestStateLimitCapAndMergeSandbox(t *testing.T) {
	sb, _, err := ManifestToModel(SandboxManifest{Sandbox: "web", Image: "alpine", State: "1Gi"}, time.Now().UTC())
	if err != nil || sb.StateLimitBytes != MaxStateLimitBytes {
		t.Fatalf("state 1Gi: bytes=%d err=%v", sb.StateLimitBytes, err)
	}
	if _, _, err := ManifestToModel(SandboxManifest{Sandbox: "web", Image: "alpine", State: "2Gi"}, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "1Gi") {
		t.Fatalf("state 2Gi: err=%v, want error mentioning 1Gi", err)
	}

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Minute)
	t2 := t1.Add(time.Minute)
	legacy := Sandbox{
		Name:           "web",
		Generation:     2,
		DesiredState:   DesiredRunning,
		Status:         StatusRunning,
		Node:           "legacy-node",
		BoxID:          "legacy-box",
		LatestStateKey: "state/legacy.tar.gz",
		UpdatedAt:      t0,
	}
	// Nil overlays keep legacy fields intact.
	if got := MergeSandbox(legacy, nil, nil); got.Node != "legacy-node" || got.LatestStateKey != "state/legacy.tar.gz" {
		t.Fatalf("nil merge altered legacy fields: %+v", got)
	}
	// Mismatched FinishedGeneration must not mark a newer generation finished.
	code := 0
	stOld := &SandboxStatusRecord{
		Node: "node-1", BoxID: "b1", Status: StatusRunning, ExitCode: &code,
		Finished: true, FinishedGeneration: 1, UpdatedAt: t1,
	}
	got := MergeSandbox(legacy, stOld, &SandboxStateRecord{LatestStateKey: "state/new.tar.gz", UpdatedAt: t2})
	if got.DesiredState != DesiredRunning || got.Node != "node-1" || got.LatestStateKey != "state/new.tar.gz" || !got.UpdatedAt.Equal(t2) {
		t.Fatalf("mismatched gen merge: %+v", got)
	}
	// Matching FinishedGeneration marks DesiredFinished.
	stMatch := *stOld
	stMatch.FinishedGeneration = 2
	if got := MergeSandbox(legacy, &stMatch, nil); got.DesiredState != DesiredFinished {
		t.Fatalf("matching gen merge: desired=%q, want finished", got.DesiredState)
	}
	// Hand-constructed Generation==0 sandboxes finish when FinishedGeneration==0.
	zeroGen := Sandbox{Name: "z", DesiredState: DesiredRunning, Status: StatusPending}
	stZero := &SandboxStatusRecord{Status: StatusFinished, Finished: true, FinishedGeneration: 0}
	if got := MergeSandbox(zeroGen, stZero, nil); got.DesiredState != DesiredFinished || got.Status != StatusFinished {
		t.Fatalf("zero gen merge: %+v", got)
	}
}

func TestGrantTCPAndSecretMetaScope(t *testing.T) {
	_, grants, err := ManifestToModel(SandboxManifest{
		Sandbox: "web",
		Image:   "alpine",
		Grants:  []GrantSpec{{Host: "db.example.com", Port: 5432, TCP: true}},
	}, time.Now().UTC())
	if err != nil || len(grants) != 1 || !grants[0].TCP {
		t.Fatalf("tcp grant: %+v err=%v", grants, err)
	}
	if _, _, err := ManifestToModel(SandboxManifest{
		Sandbox: "web",
		Image:   "alpine",
		Grants:  []GrantSpec{{Host: "api.example.com", TCP: true, Secret: "tok"}},
	}, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "tcp cannot be combined with secret") {
		t.Fatalf("expected tcp+secret error, got %v", err)
	}
	sec := Secret{Name: "k", Host: "api.example.com", Header: "Authorization", Value: "v", Methods: []string{"POST"}, PathPrefix: "/v1/"}
	meta := sec.Meta()
	if len(meta.Methods) != 1 || meta.Methods[0] != "POST" || meta.PathPrefix != "/v1/" {
		t.Fatalf("Secret.Meta() lost scope: %+v", meta)
	}
}
