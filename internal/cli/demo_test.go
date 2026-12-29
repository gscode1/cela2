package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// demoAPI answers GET /v1/nodes and GET /v1/s3, and records every request as "METHOD path".
// Anything else gets a 500, which ends the demo.
func demoAPI(t *testing.T, nodesStatus int, nodes string, s3Status int) (*apiClient, *[]string) {
	t.Helper()
	var requests []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/nodes":
			w.WriteHeader(nodesStatus)
			_, _ = io.WriteString(w, nodes)
		case "GET /v1/s3":
			w.WriteHeader(s3Status)
			_, _ = io.WriteString(w, "{}")
		default:
			http.Error(w, "stop here", http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	return &apiClient{endpoints: []string{srv.URL}, adminKey: "k", http: srv.Client()}, &requests
}

func TestDemoChecksS3(t *testing.T) {
	const (
		control     = `[{"name":"m1","role":"control"}]`
		controlOnly = `[{"name":"m1","role":"control-only"}]`
		withWorker  = `[{"name":"m1","role":"control"},{"name":"w1","role":"worker"}]`
		missingS3   = "S3 must be configured before running cela demo on a multi-node or control-only cluster (run: cela s3 set --endpoint <url> --bucket <bucket>)"
		bothChecks  = "GET /v1/nodes, GET /v1/s3"
	)
	for _, tt := range []struct {
		name        string
		nodesStatus int
		nodes       string
		s3Status    int
		err         string
		requests    string
	}{
		{"multi-node without S3", 200, withWorker, 404, missingS3, bothChecks},
		{"control-only without S3", 200, controlOnly, 404, missingS3, bothChecks},
		{"single node without S3", 200, control, 404, "", "GET /v1/nodes"},
		{"multi-node with S3", 200, withWorker, 200, "", bothChecks},
		{"older control node", 404, "404 page not found", 404, "", "GET /v1/nodes"},
		{"nodes fail", 401, "unauthorized", 200, "list nodes: HTTP 401: unauthorized", "GET /v1/nodes"},
		{"S3 check fails", 200, withWorker, 401, "check that S3 is configured: HTTP 401", bothChecks},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, requests := demoAPI(t, tt.nodesStatus, tt.nodes, tt.s3Status)
			err := checkDemoS3(c)
			if tt.err != "" {
				wantErr(t, err, tt.err)
			} else if err != nil {
				t.Errorf("err = %v", err)
			}
			if got := strings.Join(*requests, ", "); got != tt.requests {
				t.Errorf("requests = %q, want %q", got, tt.requests)
			}

			// The whole command must stop at the same point, before it saves a secret or a sandbox.
			*requests = nil
			want, wantRequests := tt.err, tt.requests
			if want == "" {
				want, wantRequests = "stop here", tt.requests+", GET /v1/sandboxes"
			}
			wantErr(t, cmdDemo(c, nil), want)
			if got := strings.Join(*requests, ", "); got != wantRequests {
				t.Errorf("cmdDemo requests = %q, want %q", got, wantRequests)
			}
		})
	}
}

func TestDemoRefusesForeignSecret(t *testing.T) {
	for _, tt := range []struct {
		name, secrets, err string
	}{
		{"none", `[]`, ""},
		{"from an earlier demo", `[{"name":"demo-secret","host":"postman-echo.com","header":"X-Demo-Secret"}]`, ""},
		{"other name", `[{"name":"gh","host":"api.github.com","header":"Authorization"}]`, ""},
		{"other host", `[{"name":"demo-secret","host":"example.com","header":"x-demo-secret"}]`, `secret "demo-secret" already exists with host=example.com`},
		{"other header", `[{"name":"demo-secret","host":"postman-echo.com","header":"x-api-key"}]`, "header=x-api-key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path)
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/nodes", "GET /v1/sandboxes":
					_, _ = io.WriteString(w, "[]")
				case "GET /v1/secrets":
					_, _ = io.WriteString(w, tt.secrets)
				default:
					http.Error(w, "stop here", http.StatusInternalServerError)
				}
			}))
			defer srv.Close()
			want, last := tt.err, "GET /v1/secrets"
			if want == "" {
				want, last = "stop here", "GET /v1/events"
			}
			wantErr(t, cmdDemo(&apiClient{endpoints: []string{srv.URL}, http: srv.Client()}, nil), want)
			if got := requests[len(requests)-1]; got != last {
				t.Errorf("requests = %q, want the last to be %q", requests, last)
			}
		})
	}
}

func TestCleanupDemo(t *testing.T) {
	for _, tt := range []struct {
		status int
		stderr []string // empty if nothing may be printed
	}{
		{http.StatusNoContent, nil},
		{http.StatusNotFound, nil},
		{http.StatusInternalServerError, []string{"(run `cela delete box`)", "(run `cela secret delete demo-secret`)"}},
	} {
		c, requests := startAPI(t, tt.status, "")
		_, stderr, _ := captureOutput(t, func() error { cleanupDemo(c, "box"); return nil })
		if got := strings.Join(*requests, ", "); got != "DELETE /v1/sandboxes/box, DELETE /v1/secrets/demo-secret" {
			t.Errorf("%d: requests = %q", tt.status, got)
		}
		if len(tt.stderr) == 0 && stderr != "" {
			t.Errorf("%d: stderr = %q, want nothing", tt.status, stderr)
		}
		for _, want := range tt.stderr {
			if !strings.Contains(stderr, want) {
				t.Errorf("%d: stderr = %q, want it to contain %q", tt.status, stderr, want)
			}
		}
	}
}
