package model

import (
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
