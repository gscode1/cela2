package cli

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
