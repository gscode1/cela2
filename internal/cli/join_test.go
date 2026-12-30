package cli

import (
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err = %v, want it to contain %q", err, want)
	}
}

func TestDeriveEtcdEndpoints(t *testing.T) {
	got, err := deriveEtcdEndpoints([]string{"https://192.168.7.69:8443", "https://[fd00::1]:8443", "https://cela-3.lan:8443/"})
	want := []string{"https://192.168.7.69:2379", "https://[fd00::1]:2379", "https://cela-3.lan:2379"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, %v; want %q", got, err, want)
	}
	for _, in := range []string{"", "192.168.7.69:8443", "http://192.168.7.69:8443", "https://:8443", "https://[fd00::1:8443"} {
		if got, err := deriveEtcdEndpoints([]string{in}); err == nil {
			t.Errorf("deriveEtcdEndpoints(%q) = %q, want error", in, got)
		}
	}
}

func writeConfig(t *testing.T, cfg Config) string {
	t.Helper()
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestJoinRefusesBadArgs(t *testing.T) {
	t.Setenv("CELA_VERSION", "v1") // tests have no default version
	logPath := fakeSSH(t)
	twoNodes := writeConfig(t, Config{Endpoints: []string{"https://a:8443", "https://b:8443"}, AdminKey: "k"})
	missing := filepath.Join(t.TempDir(), "missing")
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"no from", []string{"root@w1"}, "usage: cela join"},
		{"no workers", []string{"--from", "root@m1"}, "usage: cela join"},
		{"from is a worker", []string{"--from", "root@m1", "root@w1", "root@m1"}, "--from control node"},
		{"from is a worker with another user", []string{"--from", "root@m1", "ubuntu@m1"}, "--from control node"},
		{"duplicate worker", []string{"--from", "root@m1", "root@w1", "root@w1"}, "duplicate worker"},
		{"duplicate worker with another user", []string{"--from", "root@m1", "root@w1", "w1"}, "duplicate worker"},
		{"empty host", []string{"--from", "root@m1", "root@"}, "invalid host target"},
		{"missing binary", []string{"--from", "root@m1", "--binary", missing, "root@w1"}, "invalid --binary"},
		{"empty config path", []string{"--from", "root@m1", "--config", "", "root@w1"}, "--config path is required"},
		{"missing config", []string{"--from", "root@m1", "--config", missing, "root@10.0.0.11"}, "load config"},
		{"SSH alias as worker", []string{"--from", "root@m1", "--config", missing, "root@no-such-host.invalid"}, `host "no-such-host.invalid" does not resolve`},
		{"two endpoints", []string{"--from", "root@m1", "--config", twoNodes, "root@10.0.0.11"}, "1 or 3 control nodes"},
		{"reset is not a flag", []string{"--from", "root@m1", "--reset", "root@w1"}, "flag provided but not defined"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wantErr(t, cmdJoin(missing, tt.args), tt.want)
		})
	}
	if log, err := os.ReadFile(logPath); err == nil {
		t.Errorf("contacted a host: %s", log)
	}
}

// Goes through Run, so it also covers the command wiring and that S3 is checked before SSH.
func TestJoinRequiresS3(t *testing.T) {
	t.Setenv("CELA_VERSION", "v1") // tests have no default version
	logPath := fakeSSH(t)
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	path := writeConfig(t, Config{
		Endpoints: []string{srv.URL},
		CACert:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})),
		AdminKey:  "k",
	})
	wantErr(t, Run([]string{"--config", path, "join", "--from", "root@m1", "root@10.0.0.11"}),
		"S3 must be configured before joining worker nodes (run: cela s3 set ...)")
	if log, err := os.ReadFile(logPath); err == nil {
		t.Errorf("contacted a host: %s", log)
	}
}

func TestCheckS3Configured(t *testing.T) {
	c, _ := startAPI(t, http.StatusOK, `{"endpoint":"http://s3","bucket":"b"}`)
	if err := checkS3Configured(c); err != nil {
		t.Errorf("configured: %v", err)
	}
	c, _ = startAPI(t, http.StatusUnauthorized, "unauthorized")
	wantErr(t, checkS3Configured(c), "HTTP 401: unauthorized")
	c.endpoints = []string{deadEndpoint(t)}
	wantErr(t, checkS3Configured(c), "connection refused")
}

func TestExistingNodes(t *testing.T) {
	c, _ := startAPI(t, http.StatusOK, `[{"name":"cela-1","api_url":"https://10.0.0.1:8443","role":"control"}]`)
	got, err := existingNodes(c)
	if want := map[string]string{"cela-1": "https://10.0.0.1:8443"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v; want %v", got, err, want)
	}
	c, _ = startAPI(t, http.StatusNotFound, "404 page not found")
	_, err = existingNodes(c)
	wantErr(t, err, "without worker support")
}

func TestCheckClusterCA(t *testing.T) {
	keys, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	other, err := generateClusterKeys()
	if err != nil {
		t.Fatal(err)
	}
	keys.source = "root@m1"
	if err := checkClusterCA(Config{CACert: string(keys.caCertPEM)}, keys); err != nil {
		t.Errorf("same CA: %v", err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, keys.caCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkClusterCA(Config{CACert: path}, keys); err != nil {
		t.Errorf("same CA by path: %v", err)
	}
	wantErr(t, checkClusterCA(Config{CACert: string(other.caCertPEM)}, keys), "different clusters")
	wantErr(t, checkClusterCA(Config{}, keys), "invalid ca_cert")
}

func TestCheckWorkers(t *testing.T) {
	type host struct {
		name, arch string
		etcd       bool
		unit       string // cela.service, empty if missing
	}
	workerUnit := func(endpoints ...string) string {
		return "[Service]\nExecStart=" + workerExecStart(initNode{name: "w", host: "10.0.0.1"}, endpoints) + "\nRestart=on-failure\n"
	}
	const m1, m2, m3 = "https://10.0.0.1:2379", "https://10.0.0.2:2379", "https://10.0.0.3:2379"
	hosts := map[string]host{
		"root@10.0.0.11":   {name: "w1", arch: "aarch64"},
		"ubuntu@10.0.0.12": {name: "w2", arch: "aarch64"},
		"root@10.0.0.13":   {name: "w1", arch: "aarch64"},
		"root@10.0.0.14":   {name: "w4", arch: "x86_64"},
		"root@10.0.0.15":   {name: "w5", arch: "aarch64", etcd: true},
		"root@fd00::16":    {name: "w6", arch: "aarch64"},
		"root@10.0.0.17":   {name: "w7", arch: "aarch64", unit: workerUnit(m3, m1, m2)},
		"root@10.0.0.18":   {name: "w8", arch: "aarch64", unit: workerUnit("https://10.9.9.9:2379")},
		"root@10.0.0.19":   {name: "w9", arch: "aarch64", unit: "unreadable"},
	}
	for _, tt := range []struct {
		name     string
		targets  []string
		existing map[string]string
		err      string
	}{
		{name: "new workers", targets: []string{"root@10.0.0.11", "ubuntu@10.0.0.12"}},
		{name: "rejoin", targets: []string{"root@10.0.0.11"}, existing: map[string]string{"w1": "https://10.0.0.11:8443"}},
		{name: "rejoin IPv6", targets: []string{"root@fd00::16"}, existing: map[string]string{"w6": "https://[fd00::16]:8443"}},
		{name: "name of another node", targets: []string{"root@10.0.0.11"}, existing: map[string]string{"w1": "https://10.0.0.99:8443"}, err: "already used by the node at https://10.0.0.99:8443"},
		{name: "duplicate hostname", targets: []string{"root@10.0.0.11", "root@10.0.0.13"}, err: `duplicate worker hostname "w1"`},
		{name: "other architecture", targets: []string{"root@10.0.0.14"}, err: "x86_64 but the control node has aarch64"},
		{name: "control node", targets: []string{"root@10.0.0.15"}, err: "it is a control node"},
		{name: "worker of this cluster", targets: []string{"root@10.0.0.17"}},
		{name: "worker of another cluster", targets: []string{"root@10.0.0.18"}, err: "root@10.0.0.18 is a worker of another cluster (https://10.9.9.9:2379)"},
		{name: "unreadable unit", targets: []string{"root@10.0.0.19"}, err: "read /etc/systemd/system/cela.service on root@10.0.0.19: ssh failed"},
		{name: "failed host check", targets: []string{"root@10.0.0.16"}, err: "missing /dev/kvm"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			workers, err := checkWorkers(tt.targets, "aarch64", tt.existing, []string{m1, m2, m3}, false,
				func(target string, requireSandbox, acceptHostKeys bool) (string, string, bool, error) {
					if !requireSandbox {
						t.Error("workers must be checked for sandbox support")
					}
					if acceptHostKeys {
						t.Error("unexpected acceptHostKeys")
					}
					h, ok := hosts[target]
					if !ok {
						return "", "", false, errors.New("missing /dev/kvm")
					}
					return h.name, h.arch, strings.HasPrefix(target, "ubuntu@"), nil
				},
				func(n initNode, path string) (bool, error) {
					if path != "/var/lib/cela/etcd" {
						t.Errorf("checked %s", path)
					}
					return hosts[n.target].etcd, nil
				},
				func(n initNode, path string) (string, bool, error) {
					if path != "/etc/systemd/system/cela.service" {
						t.Errorf("read %s", path)
					}
					unit := hosts[n.target].unit
					if unit == "unreadable" {
						return "", false, errors.New("ssh failed")
					}
					return unit, unit != "", nil
				})
			if tt.err != "" {
				wantErr(t, err, tt.err)
				return
			}
			if err != nil || len(workers) != len(tt.targets) {
				t.Fatalf("workers = %+v, %v", workers, err)
			}
			for i, w := range workers {
				if w.target != tt.targets[i] || w.name != hosts[w.target].name || w.useSudo != strings.HasPrefix(w.target, "ubuntu@") {
					t.Errorf("worker = %+v", w)
				}
			}
		})
	}
}
