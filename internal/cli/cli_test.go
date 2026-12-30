package cli

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

// deadEndpoint returns a URL whose port refuses connections.
func deadEndpoint(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	return "https://" + ln.Addr().String()
}

func TestExecRetriesOnlyDialErrors(t *testing.T) {
	var dropped atomic.Int32
	dropping := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		dropped.Add(1)
		panic(http.ErrAbortHandler) // closes the connection without a response
	}))
	defer dropping.Close()

	c, requests := startAPI(t, http.StatusOK, `{"exit_code":0}`)
	c.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	healthy := c.endpoints[0]

	c.endpoints = []string{dropping.URL, healthy}
	if err := cmdExec(c, []string{"box", "true"}); err == nil {
		t.Error("exec with a dropped response succeeded, want error")
	}
	if dropped.Load() != 1 || len(*requests) != 0 {
		t.Errorf("exec sent %d+%d times, want once", dropped.Load(), len(*requests))
	}

	if err := c.doJSON(context.Background(), http.MethodGet, "/v1/s3", nil, nil); err != nil {
		t.Errorf("GET did not fail over after a dropped response: %v", err)
	}

	*requests = nil
	c.endpoints = []string{deadEndpoint(t), healthy}
	if err := cmdExec(c, []string{"box", "true"}); err != nil {
		t.Errorf("exec did not fail over after a dial error: %v", err)
	}
	if got := strings.Join(*requests, ", "); got != "POST /v1/sandboxes/box/exec" {
		t.Errorf("requests = %q", got)
	}
}

// hungEndpoint returns a URL that accepts connections but never answers the TLS handshake,
// like a node that is frozen or out of memory.
func hungEndpoint(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return "https://" + ln.Addr().String()
}

func TestExecFailsOverHungTLSHandshake(t *testing.T) {
	c, requests := startAPI(t, http.StatusOK, `{"exit_code":0}`)
	c.http.Transport.(*http.Transport).TLSHandshakeTimeout = 100 * time.Millisecond
	c.endpoints = append([]string{hungEndpoint(t)}, c.endpoints...)
	if err := cmdExec(c, []string{"box", "true"}); err != nil {
		t.Errorf("exec did not fail over: %v", err)
	}
	if len(*requests) != 1 {
		t.Errorf("requests = %q, want one", *requests)
	}
}

func TestGetFailsOverServerErrors(t *testing.T) {
	c, healthy := startAPI(t, http.StatusOK, "{}")
	c.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	good := c.endpoints[0]
	c500, broken := startAPI(t, http.StatusInternalServerError, "etcd is down")
	c404, missing := startAPI(t, http.StatusNotFound, "no such thing")
	bad, notFound := c500.endpoints[0], c404.endpoints[0]

	get := func() error { return c.doJSON(context.Background(), http.MethodGet, "/v1/s3", nil, nil) }
	stream := func() error {
		resp, err := c.doStream(context.Background(), "/v1/events")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	post := func() error { return c.doJSON(context.Background(), http.MethodPost, "/v1/s3", nil, nil) }

	for _, tt := range []struct {
		name                     string
		call                     func() error
		endpoints                []string
		err                      string
		broken, missing, healthy int
	}{
		{"get", get, []string{bad, good}, "", 1, 0, 1},
		{"stream", stream, []string{bad, good}, "", 1, 0, 1},
		{"all fail", get, []string{bad, bad}, "HTTP 500: etcd is down", 2, 0, 0},
		{"answer beats dial error", stream, []string{bad, deadEndpoint(t)}, "HTTP 500: etcd is down", 1, 0, 0},
		{"4xx is final", get, []string{notFound, good}, "HTTP 404", 0, 1, 0},
		{"post is not repeated", post, []string{bad, good}, "HTTP 500", 1, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			*healthy, *broken, *missing = nil, nil, nil
			c.endpoints = tt.endpoints
			err := tt.call()
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Errorf("err = %v, want %q", err, tt.err)
			}
			if len(*broken) != tt.broken || len(*missing) != tt.missing || len(*healthy) != tt.healthy {
				t.Errorf("requests: broken %d, missing %d, healthy %d", len(*broken), len(*missing), len(*healthy))
			}
		})
	}
}

func TestUsageNeedsNoConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.yaml")
	for _, arg := range []string{"-h", "--help", "help"} {
		out, err := captureStdout(t, func() error { return Run([]string{"--config", missing, arg}) })
		if err != nil || !strings.HasPrefix(out, "usage: cela") {
			t.Errorf("%s = %q, %v", arg, out, err)
		}
	}
	if err := Run([]string{"--config", missing, "nope"}); err == nil || !strings.HasPrefix(err.Error(), "usage: cela") {
		t.Errorf("unknown command: err = %v, want usage", err)
	}
	if err := Run([]string{"--config", missing, "list"}); err == nil || !strings.Contains(err.Error(), "load config") {
		t.Errorf("list: err = %v, want a config error", err)
	}
}

func TestBadArgsSendNoRequest(t *testing.T) {
	tests := []struct {
		name string
		cmd  func(*apiClient, []string) error
		args []string
		want string
	}{
		{"grant add trailing", cmdGrant, []string{"add", "box", "example.com", "--port", "80", "extra"}, "usage: cela grant"},
		{"grant remove trailing", cmdGrant, []string{"remove", "box", "example.com", "8443"}, "usage: cela grant"},
		{"grant add invalid name", cmdGrant, []string{"add", "../box", "example.com"}, "invalid name"},
		{"grant remove invalid name", cmdGrant, []string{"remove", "a/b", "example.com"}, "invalid name"},
		{"grant add empty host", cmdGrant, []string{"add", "box", " "}, "host cannot be empty"},
		{"grant remove empty host", cmdGrant, []string{"remove", "box", ""}, "host cannot be empty"},
		{"secret set trailing", cmdSecret, []string{"set", "key", "--host", "example.com", "--header", "x-key", "value"}, "usage: cela secret set"},
		{"s3 show trailing", cmdS3, []string{"show", "extra"}, "usage: cela s3"},
		{"s3 set trailing", cmdS3, []string{"set", "--endpoint", "http://s3", "--bucket", "b", "extra"}, "usage: cela s3 set"},
		{"events trailing", cmdEvents, []string{"-limit", "5", "box"}, "usage: cela events"},
		{"logs trailing", cmdLogs, []string{"box", "-f", "other"}, "usage: cela logs"},
		{"nodes trailing", cmdNodes, []string{"extra"}, "usage: cela nodes"},
		{"delete without name", cmdDelete, nil, "usage: cela delete"},
		{"delete invalid name", cmdDelete, []string{"../secrets/key"}, "invalid name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, requests := startAPI(t, http.StatusOK, "{}")
			err := tt.cmd(c, tt.args)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to contain %q", err, tt.want)
			}
			if len(*requests) != 0 {
				t.Errorf("sent requests %v for bad arguments", *requests)
			}
		})
	}
}

func TestNodes(t *testing.T) {
	seen := time.Now().Add(-150 * time.Second).UTC().Format(time.RFC3339)
	c, requests := startAPI(t, http.StatusOK, `[
		{"name":"cela-1","api_url":"https://10.0.0.1:8443","role":"control","status":"ready","version":"v0.1.0-alpha.4","updated_at":"`+seen+`","mem_budget_mib":7168,"mem_reserved_mib":1664,"sandboxes":2},
		{"name":"cela-2","api_url":"https://10.0.0.2:8443","role":"control-only","status":"draining","updated_at":"`+seen+`"},
		{"name":"idle","api_url":"https://10.0.0.3:8443","role":"worker","updated_at":"`+seen+`","mem_budget_mib":512},
		{"name":"old","api_url":"https://10.0.0.4:8443","role":"worker","updated_at":"`+seen+`"},
		{"name":"busy","api_url":"https://10.0.0.6:8443","role":"worker","updated_at":"`+seen+`","sandboxes":2},
		{"name":"dead","role":"control","status":"down"},
		{"name":"older","api_url":"https://10.0.0.5:8443","updated_at":"0001-01-01T00:00:00Z"}]`)
	out, err := captureStdout(t, func() error { return cmdNodes(c, nil) })
	if err != nil {
		t.Fatal(err)
	}
	want := "NAME    ROLE          STATUS    VERSION         SANDBOXES  MEMORY         API                    LAST_SEEN\n" +
		"cela-1  control       ready     v0.1.0-alpha.4  2          1664/7168 MiB  https://10.0.0.1:8443  2m ago\n" +
		"cela-2  control-only  draining  -               -          -              https://10.0.0.2:8443  2m ago\n" +
		"idle    worker        -         -               0          0/512 MiB      https://10.0.0.3:8443  2m ago\n" +
		"old     worker        -         -               -          -              https://10.0.0.4:8443  2m ago\n" +
		"busy    worker        -         -               2          -              https://10.0.0.6:8443  2m ago\n" +
		"dead    control       down      -               -          -                                     -\n" +
		"older   -             -         -               -          -              https://10.0.0.5:8443  -\n"
	if out != want {
		t.Errorf("output:\n%s\nwant:\n%s", out, want)
	}
	if got := strings.Join(*requests, ", "); got != "GET /v1/nodes" {
		t.Errorf("requests = %q", got)
	}
}

func TestNodesRevokeAdminRotateGrantTCPAndSecretScope(t *testing.T) {
	c, requests := startAPI(t, http.StatusOK, `{"node":"w1","status":"revoked"}`)
	out, err := captureStdout(t, func() error { return cmdNodes(c, []string{"revoke", "w1"}) })
	if err != nil || out != "revoked node: w1\n" || strings.Join(*requests, ",") != "POST /v1/nodes/w1/revoke" {
		t.Fatalf("nodes revoke: out=%q reqs=%v err=%v", out, *requests, err)
	}

	var gotKey string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/admin/rotate-key" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		gotKey = strings.Repeat("c", 64)
		_, _ = w.Write([]byte(`{"admin_key":"` + gotKey + `"}`))
	}))
	defer srv.Close()
	cfgPath := writeConfig(t, Config{
		Endpoints: []string{srv.URL},
		CACert:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})),
		AdminKey:  strings.Repeat("a", 64),
	})
	rotOut, err := captureStdout(t, func() error { return cmdAdmin(cfgPath, []string{"rotate-key"}) })
	if err != nil || strings.Contains(rotOut, gotKey) || !strings.Contains(rotOut, "updated "+cfgPath) {
		t.Fatalf("admin rotate-key: out=%q err=%v", rotOut, err)
	}
	updated, err := loadConfig(cfgPath)
	if err != nil || updated.AdminKey != gotKey {
		t.Fatalf("rotated config mismatch: %+v err=%v", updated, err)
	}

	gc, greqs := startAPI(t, http.StatusOK, `{"id":"db.example.com:5432","sandbox":"box","host":"db.example.com","port":5432,"tcp":true}`)
	gout, err := captureStdout(t, func() error { return cmdGrant(gc, []string{"add", "box", "db.example.com", "--port", "5432", "--tcp"}) })
	if err != nil || !strings.Contains(gout, "(tcp=true)") || len(*greqs) != 1 {
		t.Fatalf("grant add --tcp: out=%q reqs=%v err=%v", gout, *greqs, err)
	}

	sc, _ := startAPI(t, http.StatusOK, `[{"name":"api","host":"api.example.com","header":"Authorization","methods":["GET","POST"],"path_prefix":"/v1/","updated_at":"2026-12-27T10:00:00Z"}]`)
	sout, err := captureStdout(t, func() error { return cmdSecret(sc, []string{"list"}) })
	if err != nil || !strings.Contains(sout, "SCOPE") || !strings.Contains(sout, "methods=GET,POST path=/v1/") {
		t.Fatalf("secret list scoped: out=%q err=%v", sout, err)
	}
}

// captureOutput returns what fn writes to stdout and stderr.
func captureOutput(t *testing.T, fn func() error) (stdout, stderr string, err error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = old }()
	stdout, fnErr := captureStdout(t, fn)
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return stdout, string(b), fnErr
}

func TestListPrintsErrorsToStderr(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStdout string
		wantStderr string
	}{
		{
			name: "with errors",
			body: `[{"name":"big","status":"pending","image":"alpine","error":"needs 9000 MiB"},
				{"name":"web","status":"running","node":"cela-1","box_id":"b1","port":8080,"image":"nginx"},
				{"name":"flaky","status":"pending","crash_count":2,"exit_code":137,"image":"busybox"},
				{"name":"bad","status":"error","node":"cela-1","image":"nope","error":"pull failed"}]`,
			wantStdout: "NAME   STATUS   NODE    BOX  PORT  RESTARTS  IMAGE\n" +
				"big    pending               -     0         alpine\n" +
				"web    running  cela-1  b1   8080  0         nginx\n" +
				"flaky  pending               -     2         busybox\n" +
				"bad    error    cela-1       -     0         nope\n",
			wantStderr: "big: needs 9000 MiB\nflaky: 2 restart(s), last exit code 137\nbad: pull failed\n",
		},
		{
			name: "without errors",
			body: `[{"name":"web","status":"running","node":"cela-1","box_id":"b1","port":8080,"image":"nginx"}]`,
			wantStdout: "NAME  STATUS   NODE    BOX  PORT  RESTARTS  IMAGE\n" +
				"web   running  cela-1  b1   8080  0         nginx\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := startAPI(t, http.StatusOK, tt.body)
			stdout, stderr, err := captureOutput(t, func() error { return cmdList(c, nil) })
			if err != nil {
				t.Fatal(err)
			}
			if stdout != tt.wantStdout {
				t.Errorf("stdout:\n%s\nwant:\n%s", stdout, tt.wantStdout)
			}
			if stderr != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr, tt.wantStderr)
			}
		})
	}
}

func TestApplyAndRunPrintErrorToStderr(t *testing.T) {
	manifest := filepath.Join(t.TempDir(), "box.yaml")
	if err := os.WriteFile(manifest, []byte("sandbox: box\nimage: alpine\nmemory: 512Mi\nstate: 10Mi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commands := []struct {
		name string
		cmd  func(*apiClient, []string) error
		args []string
	}{
		{"apply", cmdApply, []string{manifest}},
		{"run", cmdRun, []string{"box", "--image", "alpine"}},
	}
	responses := []struct {
		name, body, wantStdout, wantStderr string
	}{
		{"pending with error", `{"name":"box","status":"pending","error":"needs 9000 MiB"}`,
			"box  pending  node=  box=\n", "box: needs 9000 MiB\n"},
		{"running", `{"name":"box","status":"running","node":"cela-1","box_id":"b1"}`,
			"box  running  node=cela-1  box=b1\n", ""},
	}
	for _, cmd := range commands {
		for _, resp := range responses {
			t.Run(cmd.name+" "+resp.name, func(t *testing.T) {
				c, _ := startAPI(t, http.StatusOK, resp.body)
				stdout, stderr, err := captureOutput(t, func() error { return cmd.cmd(c, cmd.args) })
				if err != nil {
					t.Fatal(err)
				}
				if stdout != resp.wantStdout || stderr != resp.wantStderr {
					t.Errorf("stdout = %q, stderr = %q; want %q, %q", stdout, stderr, resp.wantStdout, resp.wantStderr)
				}
			})
		}
	}
}

func TestFormatAge(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	for age, want := range map[time.Duration]string{
		4 * time.Second:                       "4s ago",
		59*time.Second + 900*time.Millisecond: "59s ago",
		2*time.Minute + 30*time.Second:        "2m ago",
		3 * time.Hour:                         "3h ago",
		-5 * time.Second:                      "0s ago",
	} {
		if got := formatAge(now.Add(-age), now); got != want {
			t.Errorf("formatAge(%v) = %q, want %q", age, got, want)
		}
	}
	if got := formatAge(time.Time{}, now); got != "-" {
		t.Errorf("zero time = %q", got)
	}
}

// A control node without etcd quorum accepts the request but never answers, or stops halfway.
func TestGetFailsOverStalledEndpoint(t *testing.T) {
	for _, partial := range []string{"", `[{"name":`} {
		stalled := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if partial != "" {
				_, _ = io.WriteString(w, partial)
				w.(http.Flusher).Flush()
			}
			<-r.Context().Done()
		}))
		t.Cleanup(stalled.Close)
		c, healthy := startAPI(t, http.StatusOK, `[{"name":"cela-1"}]`)
		c.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		c.endpoints = append([]string{stalled.URL}, c.endpoints...)
		c.readTimeout = 200 * time.Millisecond

		var nodes []model.NodeRecord
		if err := c.doJSON(context.Background(), http.MethodGet, "/v1/nodes", nil, &nodes); err != nil {
			t.Errorf("GET did not fail over after %q: %v", partial, err)
		}
		if len(nodes) != 1 || nodes[0].Name != "cela-1" || len(*healthy) != 1 {
			t.Errorf("nodes = %+v after %d requests to the healthy node", nodes, len(*healthy))
		}

		c.endpoints = []string{stalled.URL}
		wantErr(t, c.doJSON(context.Background(), http.MethodGet, "/v1/nodes", nil, &nodes), "deadline exceeded")
	}
}

func TestReadTimeoutSparesStreamsAndWrites(t *testing.T) {
	const readTimeout = 50 * time.Millisecond
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(3 * readTimeout)
		_, _ = io.WriteString(w, "{")
		w.(http.Flusher).Flush()
		time.Sleep(3 * readTimeout)
		_, _ = io.WriteString(w, "}")
	}))
	defer srv.Close()
	c := &apiClient{endpoints: []string{srv.URL}, http: srv.Client(), readTimeout: readTimeout}

	resp, err := c.doStream(context.Background(), "/v1/events?follow=1")
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "{}" {
		t.Errorf("stream = %q, %v", body, err)
	}
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		var out struct{}
		if err := c.doJSON(context.Background(), method, "/v1/x", nil, &out); err != nil {
			t.Errorf("%s: %v", method, err)
		}
	}
}

func TestNewClientLimitsReads(t *testing.T) {
	c, err := newClient(Config{})
	if err != nil || c.readTimeout != 10*time.Second {
		t.Errorf("client = %+v, %v; want a read timeout of 10s", c, err)
	}
}

func TestStopAndVersionCommands(t *testing.T) {
	out, err := captureStdout(t, func() error { return Run([]string{"version"}) })
	if err != nil || strings.TrimSpace(out) != "dev" {
		t.Errorf("version = %q, %v; want dev", out, err)
	}
	c, requests := startAPI(t, http.StatusOK, `{"name":"box","status":"finished"}`)
	if err := cmdStop(c, nil); err == nil || !strings.Contains(err.Error(), "usage: cela stop") {
		t.Errorf("stop without args: %v", err)
	}
	if err := cmdStop(c, []string{"../bad"}); err == nil || !strings.Contains(err.Error(), "invalid name") {
		t.Errorf("stop invalid name: %v", err)
	}
	if len(*requests) != 0 {
		t.Errorf("sent requests for bad stop args: %v", *requests)
	}
	out, err = captureStdout(t, func() error { return cmdStop(c, []string{"box"}) })
	if err != nil || out != "box  finished\n" {
		t.Errorf("stop = %q, %v", out, err)
	}
	if got := strings.Join(*requests, ", "); got != "POST /v1/sandboxes/box/stop" {
		t.Errorf("requests = %q", got)
	}
}

func TestDrainUncordonBackupAndEndpointsFromUnit(t *testing.T) {
	c, requests := startAPI(t, http.StatusOK, `{"version":"v1","entries":[{"key":"/sandboxes/a","value":"{}"}]}`)
	if err := cmdDrain(c, []string{"cela-1", "--timeout", "10s"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdUncordon(c, []string{"cela-1"}); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "backup.json")
	if err := cmdBackup(c, []string{"--out", outPath}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(outPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("backup stat = %v, %v; want mode 0600", st, err)
	}
	want := "POST /v1/nodes/cela-1/drain, POST /v1/nodes/cela-1/uncordon, GET /v1/backup"
	if got := strings.Join(*requests, ", "); got != want {
		t.Errorf("requests = %q, want %q", got, want)
	}

	eps := endpointsFromUnit("--initial-cluster a=https://10.0.0.1:2380,b=https://[fd00::2]:2380")
	if strings.Join(eps, ",") != "https://10.0.0.1:8443,https://[fd00::2]:8443" {
		t.Errorf("endpointsFromUnit 3-node = %v", eps)
	}
	if eps := endpointsFromUnit("--advertise-url https://10.0.0.9:8443"); strings.Join(eps, ",") != "https://10.0.0.9:8443" {
		t.Errorf("endpointsFromUnit 1-node = %v", eps)
	}
}
