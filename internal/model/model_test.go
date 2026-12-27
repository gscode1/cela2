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
		"":              "sandbox:",
		"# only this\n": "sandbox:",
	} {
		if _, err := ParseSandboxYAML([]byte(yaml)); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%q: err = %v, want it to mention %q", yaml, err, wantErr)
		}
	}
}
