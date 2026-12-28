package cli

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
		{"name":"cela-1","api_url":"https://10.0.0.1:8443","role":"control","updated_at":"`+seen+`"},
		{"name":"old","api_url":"https://10.0.0.2:8443","updated_at":"0001-01-01T00:00:00Z"}]`)
	out, err := captureStdout(t, func() error { return cmdNodes(c, nil) })
	if err != nil {
		t.Fatal(err)
	}
	want := "NAME    ROLE     API                    LAST_SEEN\n" +
		"cela-1  control  https://10.0.0.1:8443  2m ago\n" +
		"old     -        https://10.0.0.2:8443  -\n"
	if out != want {
		t.Errorf("output:\n%s\nwant:\n%s", out, want)
	}
	if got := strings.Join(*requests, ", "); got != "GET /v1/nodes" {
		t.Errorf("requests = %q", got)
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
