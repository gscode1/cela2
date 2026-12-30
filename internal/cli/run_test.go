package cli

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

func TestParseGrantFlag(t *testing.T) {
	for in, want := range map[string]model.GrantSpec{
		"example.com":                          {Host: "example.com", Port: 443},
		"  example.com  ":                      {Host: "example.com", Port: 443},
		"example.com:8443":                     {Host: "example.com", Port: 8443},
		"api.anthropic.com=anthropic-key":      {Host: "api.anthropic.com", Port: 443, Secret: "anthropic-key"},
		"api.anthropic.com:8443=anthropic-key": {Host: "api.anthropic.com", Port: 8443, Secret: "anthropic-key"},
		"192.168.1.50:11434,private":           {Host: "192.168.1.50", Port: 11434, AllowPrivate: true},
		"nas.lan:8443=nas-key,private":         {Host: "nas.lan", Port: 8443, Secret: "nas-key", AllowPrivate: true},
		"[fd00::1]:8443,private":               {Host: "fd00::1", Port: 8443, AllowPrivate: true},
		"[fd00::1],private":                    {Host: "fd00::1", Port: 443, AllowPrivate: true},
		"fd00::1,private":                      {Host: "fd00::1", Port: 443, AllowPrivate: true},
	} {
		if got, err := parseGrantFlag(in); err != nil || got != want {
			t.Errorf("parseGrantFlag(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}

	for _, in := range []string{
		"",
		"  ",
		",private",
		"=key",
		"example.com=",
		"example.com=,private",
		"example.com:",
		"example.com:0",
		"example.com:-1",
		"example.com:99999",
		"example.com:abc",
		"example.com,PRIVATE",
		"[fd00::1,private",
		"[fd00::1]8443,private",
		"192.168.1.50",
		"fd00::1",
		"1.1.1.1",
		"1.1.1.1,private",
		"127.0.0.1,private",
		"169.254.169.254,private",
	} {
		if got, err := parseGrantFlag(in); err == nil {
			t.Errorf("parseGrantFlag(%q) = %+v, want error", in, got)
		}
	}
}

func TestParseRunArgs(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		m, follow, err := parseRunArgs([]string{"box", "--image", "alpine"})
		if err != nil {
			t.Fatal(err)
		}
		if follow {
			t.Error("follow = true, want false")
		}
		if m.Sandbox != "box" || m.Image != "alpine" || m.CPU != 1 || m.Memory != "512Mi" || m.State != "10Mi" || m.Port != 0 {
			t.Errorf("manifest = %+v", m)
		}
		if len(m.Env) != 0 || len(m.Grants) != 0 || len(m.Cmd) != 0 {
			t.Errorf("env, grants and cmd should be empty: %+v", m)
		}
	})

	t.Run("all flags", func(t *testing.T) {
		m, follow, err := parseRunArgs([]string{
			"box", "--image", "alpine", "--cpu", "0.5", "--memory", "1Gi", "--disk", "5Gi", "--state", "20Mi", "--grace", "30s", "--port", "8080", "--max-restarts", "3",
			"--env", "A=1", "--env", "B=x=y", "--env", "EMPTY=",
			"--grant", "example.com", "--grant", "192.168.1.50:11434,private",
			"-f", "--", "sh", "-c", "echo hi", "-f",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !follow {
			t.Error("follow = false, want true")
		}
		want := model.SandboxManifest{
			Sandbox:     "box",
			Image:       "alpine",
			CPU:         0.5,
			Memory:      "1Gi",
			Disk:        "5Gi",
			State:       "20Mi",
			Grace:       "30s",
			Port:        8080,
			MaxRestarts: 3,
			Env:         map[string]string{"A": "1", "B": "x=y", "EMPTY": ""},
			Cmd:         []string{"sh", "-c", "echo hi", "-f"},
			Grants: []model.GrantSpec{
				{Host: "example.com", Port: 443},
				{Host: "192.168.1.50", Port: 11434, AllowPrivate: true},
			},
		}
		if !reflect.DeepEqual(m, want) {
			t.Errorf("manifest = %+v, want %+v", m, want)
		}
	})

	t.Run("long follow", func(t *testing.T) {
		if _, follow, err := parseRunArgs([]string{"box", "--image", "alpine", "--follow"}); err != nil || !follow {
			t.Errorf("follow = %v, %v; want true", follow, err)
		}
	})

	t.Run("flags after -- belong to the command", func(t *testing.T) {
		m, follow, err := parseRunArgs([]string{"box", "--image", "alpine", "--", "tail", "-f"})
		if err != nil || follow || !reflect.DeepEqual(m.Cmd, []string{"tail", "-f"}) {
			t.Errorf("cmd = %q, follow = %v, err = %v", m.Cmd, follow, err)
		}
	})

	for name, args := range map[string][]string{
		"no args":              nil,
		"missing name":         {"--image", "alpine"},
		"invalid name":         {"Bad_Name", "--image", "alpine"},
		"missing image":        {"box"},
		"empty image":          {"box", "--image", ""},
		"env without =":        {"box", "--image", "alpine", "--env", "FOO"},
		"env empty key":        {"box", "--image", "alpine", "--env", "=bar"},
		"grant empty secret":   {"box", "--image", "alpine", "--grant", "example.com="},
		"grant bad port":       {"box", "--image", "alpine", "--grant", "example.com:0"},
		"grant public IP":      {"box", "--image", "alpine", "--grant", "1.1.1.1,private"},
		"bad memory":           {"box", "--image", "alpine", "--memory", "lots"},
		"memory too small":     {"box", "--image", "alpine", "--memory", "1Mi"},
		"bad state":            {"box", "--image", "alpine", "--state", "lots"},
		"negative port":        {"box", "--image", "alpine", "--port", "-1"},
		"port too large":       {"box", "--image", "alpine", "--port", "70000"},
		"negative max-restart": {"box", "--image", "alpine", "--max-restarts", "-1"},
		"unknown flag":         {"box", "--image", "alpine", "--nope"},
	} {
		t.Run(name, func(t *testing.T) {
			if m, _, err := parseRunArgs(args); err == nil {
				t.Errorf("parseRunArgs(%q) = %+v, want error", args, m)
			}
		})
	}
}

// shortenResultWait speeds up tests whose sandbox still runs when its logs end.
func shortenResultWait(t *testing.T) {
	old := followResultWait
	followResultWait = 50 * time.Millisecond
	t.Cleanup(func() { followResultWait = old })
}

// TestRunFollowDetectsCrash covers a node that learns about the crash only from the store,
// a moment after the logs have ended.
func TestRunFollowDetectsCrash(t *testing.T) {
	const running = `"status":"running","box_id":"b1","crash_count":1`
	for _, tt := range []struct {
		name  string
		polls []string // states after the logs ended, the last one repeats
		err   string
	}{
		{"exit code recorded late", []string{running, running, `"status":"pending","crash_count":2,"exit_code":3`}, "sandbox box exited with code 3"},
		{"recorded before the claim is released", []string{running, `"status":"running","box_id":"b1","crash_count":2,"exit_code":3`}, "sandbox box exited with code 3"},
		{"unknown exit code", []string{running, `"status":"pending","crash_count":2`}, "sandbox box crashed"},
		{"already restarted", []string{`"status":"running","box_id":"b2","crash_count":2`}, "sandbox box crashed"},
		{"earlier crash only", []string{running, `"status":"finished","box_id":"b1","crash_count":1,"exit_code":0`}, ""},
		{"deleted", []string{running, ""}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			polls := tt.polls
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/logs") {
					fmt.Fprintln(w, "hello")
					return
				}
				if polls[0] == "" {
					fmt.Fprint(w, `[]`)
				} else {
					fmt.Fprintf(w, `[{"name":"box",%s}]`, polls[0])
				}
				if len(polls) > 1 {
					polls = polls[1:]
				}
			}))
			defer srv.Close()
			sb := model.Sandbox{Name: "box", Status: model.StatusRunning, BoxID: "b1", CrashCount: 1}
			err := followNewSandbox(&apiClient{endpoints: []string{srv.URL}, http: srv.Client()}, sb, "", io.Discard)
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Errorf("err = %v, want %q", err, tt.err)
			}
			if len(polls) != 1 {
				t.Errorf("stopped before the final state, %d left", len(polls)-1)
			}
		})
	}
}

func TestRunFollowWaitsForStart(t *testing.T) {
	shortenResultWait(t)
	tests := []struct {
		name       string
		list       string // sandbox state once polled
		logs404    int    // how often /logs returns 404 before streaming
		logsStatus int
		out        string
		err        string
		wantLogs   int
	}{
		{name: "starts late", list: `"status":"running","box_id":"b1"`, logs404: 2, logsStatus: 200, out: "hello\n", wantLogs: 3},
		{name: "already finished", list: `"status":"finished","box_id":"b1"`, logsStatus: 200, out: "hello\n", wantLogs: 1},
		{name: "exited with an error", list: `"status":"finished","box_id":"b1","exit_code":3`, logsStatus: 200, out: "hello\n", err: "sandbox box exited with code 3", wantLogs: 1},
		{name: "exited with 0", list: `"status":"finished","box_id":"b1","exit_code":0`, logsStatus: 200, out: "hello\n", wantLogs: 1},
		{name: "final save failed", list: `"status":"error","box_id":"b1","exit_code":0,"error":"state exceeds size limit"`, logsStatus: 200, out: "hello\n", err: "sandbox box failed: state exceeds size limit", wantLogs: 1},
		{name: "finished without logs", list: `"status":"finished","box_id":"b1"`, logs404: 99, err: "is finished and has no logs", wantLogs: 1},
		{name: "start failed", list: `"status":"error","error":"pull failed"`, logs404: 99, err: "pull failed", wantLogs: 1},
		{name: "server error", list: `"status":"running","box_id":"b1"`, logsStatus: 500, err: "HTTP 500", wantLogs: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			logs := 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.RequestURI() {
				case "GET /v1/sandboxes":
					fmt.Fprintf(w, `[{"name":"other"},{"name":"box",%s}]`, tt.list)
				case "GET /v1/sandboxes/box/logs?follow=1":
					logs++
					if logs <= tt.logs404 {
						http.Error(w, "not found", http.StatusNotFound)
						return
					}
					w.WriteHeader(tt.logsStatus)
					fmt.Fprintln(w, "hello")
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
			}))
			defer srv.Close()
			c := &apiClient{
				endpoints: []string{srv.URL},
				http:      &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}},
			}
			var out strings.Builder
			err := followNewSandbox(c, model.Sandbox{Name: "box", Status: model.StatusPending}, "", &out)
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Errorf("err = %v, want %q", err, tt.err)
			}
			if out.String() != tt.out {
				t.Errorf("output = %q, want %q", out.String(), tt.out)
			}
			if logs != tt.wantLogs {
				t.Errorf("logs requested %d times, want %d", logs, tt.wantLogs)
			}
		})
	}
}

func TestRunFollowTimeout(t *testing.T) {
	old := followStartTimeout
	followStartTimeout = 50 * time.Millisecond
	t.Cleanup(func() { followStartTimeout = old })

	for name, tt := range map[string]struct{ list, want string }{
		"with reason": {`[{"name":"box","status":"pending","error":"needs 9000 MiB"}]`,
			"sandbox box has not started yet (needs 9000 MiB); follow it later with: cela logs box -f"},
		"without reason": {`[{"name":"box","status":"pending"}]`,
			"sandbox box has not started yet; follow it later with: cela logs box -f"},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := startAPI(t, http.StatusOK, tt.list)
			err := followNewSandbox(c, model.Sandbox{Name: "box", Status: model.StatusPending}, "", io.Discard)
			if err == nil || err.Error() != tt.want {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestRunFollowSkipsReplacedBox re-applies a sandbox whose old box "b1" still has logs.
func TestRunFollowSkipsReplacedBox(t *testing.T) {
	shortenResultWait(t)
	const old = `"status":"running","box_id":"b1","generation":1`
	tests := []struct {
		name  string
		prev  string   // state before the apply, empty if the sandbox is new
		apply string   // response to the apply
		polls []string // later states, the last one repeats
		box   string   // box whose logs must be streamed
		err   string
	}{
		{name: "new sandbox", apply: `"status":"running","box_id":"b2","generation":1`, box: "b2"},
		{name: "unchanged spec keeps the box", prev: old, apply: old, box: "b1"},
		{name: "changed spec", prev: old, apply: `"status":"running","box_id":"b1","generation":2`,
			polls: []string{`"status":"running","box_id":"b1","generation":2`, `"status":"running","box_id":"b2","generation":2`}, box: "b2"},
		{name: "pending with old box", prev: old, apply: `"status":"pending","box_id":"b1","generation":2`,
			polls: []string{`"status":"pending","box_id":"b1","generation":2`, `"status":"finished","box_id":"b2","generation":2`}, box: "b2"},
		{name: "re-run of a finished sandbox", prev: `"status":"finished","box_id":"b1","generation":1`, apply: `"status":"pending","box_id":"b1","generation":2`,
			// Until the new box starts, the owner node may report the exited one.
			polls: []string{`"status":"finished","box_id":"b1","generation":2`, `"status":"running","box_id":"b2","generation":2`}, box: "b2"},
		{name: "new box fails to start", prev: old, apply: `"status":"error","box_id":"b1","generation":2`,
			polls: []string{`"status":"error","box_id":"b1","generation":2,"error":"pull failed"`}, err: "pull failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			applied, polls := false, tt.polls
			current := tt.prev
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.RequestURI() {
				case "POST /v1/sandboxes":
					applied, current = true, tt.apply
					fmt.Fprintf(w, `{"name":"box",%s}`, current)
				case "GET /v1/sandboxes":
					if applied && len(polls) > 0 {
						current, polls = polls[0], polls[1:]
					}
					if current == "" {
						fmt.Fprint(w, `[]`)
						return
					}
					fmt.Fprintf(w, `[{"name":"box",%s}]`, current)
				case "GET /v1/sandboxes/box/logs?follow=1":
					var sb model.Sandbox
					if err := json.Unmarshal([]byte("{"+current+"}"), &sb); err != nil {
						t.Error(err)
					}
					fmt.Fprintf(w, "logs of %s\n", sb.BoxID)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
			}))
			defer srv.Close()
			c := &apiClient{endpoints: []string{srv.URL}, http: srv.Client()}
			out, err := captureStdout(t, func() error { return cmdRun(c, []string{"box", "--image", "alpine", "-f"}) })
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) || strings.Contains(out, "logs of") {
					t.Errorf("output = %q, err = %v, want only error %q", out, err, tt.err)
				}
				return
			}
			if err != nil || !strings.HasSuffix(out, "\nlogs of "+tt.box+"\n") {
				t.Errorf("output = %q, err = %v, want logs of %s", out, err, tt.box)
			}
		})
	}
}
