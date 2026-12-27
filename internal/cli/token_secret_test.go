package cli

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// startAPI serves one canned response and records each request as "METHOD path".
func startAPI(t *testing.T, status int, body string) (*apiClient, *[]string) {
	t.Helper()
	var requests []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.EscapedPath())
		if got := r.Header.Get("Authorization"); got != "Bearer test-admin-key" {
			t.Errorf("Authorization = %q", got)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &apiClient{
		endpoints: []string{srv.URL},
		adminKey:  "test-admin-key",
		http:      &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}},
	}, &requests
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = old }()
	fnErr := fn()
	out, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(out), fnErr
}

func TestSecretAndTokenCommands(t *testing.T) {
	const secrets = `[
		{"name":"anthropic-key","host":"api.anthropic.com","header":"x-api-key","updated_at":"2026-12-27T10:00:00Z"},
		{"name":"gh","host":"api.github.com","header":"Authorization","updated_at":"2026-12-26T09:30:00Z"}]`
	tests := []struct {
		name    string
		cmd     func(*apiClient, []string) error
		args    []string
		status  int
		body    string
		request string
		out     string
		errHas  []string
	}{
		{
			name: "secret list", cmd: cmdSecret, args: []string{"list"},
			status: http.StatusOK, body: secrets,
			request: "GET /v1/secrets",
			out: "NAME           HOST               HEADER         UPDATED\n" +
				"anthropic-key  api.anthropic.com  x-api-key      2026-12-27T10:00:00Z\n" +
				"gh             api.github.com     Authorization  2026-12-26T09:30:00Z\n",
		},
		{
			name: "secret delete", cmd: cmdSecret, args: []string{"delete", "gh"},
			status:  http.StatusNoContent,
			request: "DELETE /v1/secrets/gh",
			out:     "secret deleted: gh\n",
		},
		{
			name: "secret delete in use", cmd: cmdSecret, args: []string{"delete", "gh"},
			status: http.StatusConflict, body: "secret is in use (used by box)",
			request: "DELETE /v1/secrets/gh",
			errHas:  []string{"409", "used by box"},
		},
		{
			name: "token create", cmd: cmdToken, args: []string{"create", "my-agent"},
			status: http.StatusOK, body: `{"sandbox":"my-agent","token":"abc123"}`,
			request: "POST /v1/sandboxes/my-agent/token",
			out:     "abc123\n",
		},
		{
			name: "token create for missing sandbox", cmd: cmdToken, args: []string{"create", "nope"},
			status: http.StatusNotFound, body: "not found",
			request: "POST /v1/sandboxes/nope/token",
			errHas:  []string{"404"},
		},
		{
			name: "token revoke", cmd: cmdToken, args: []string{"revoke", "my-agent"},
			status:  http.StatusNoContent,
			request: "DELETE /v1/sandboxes/my-agent/token",
			out:     "token revoked: my-agent\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, requests := startAPI(t, tt.status, tt.body)
			out, err := captureStdout(t, func() error { return tt.cmd(c, tt.args) })
			if (err != nil) != (len(tt.errHas) > 0) {
				t.Fatalf("err = %v", err)
			}
			for _, want := range tt.errHas {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want it to contain %q", err, want)
				}
			}
			if out != tt.out {
				t.Errorf("stdout = %q, want %q", out, tt.out)
			}
			if got := strings.Join(*requests, ", "); got != tt.request {
				t.Errorf("requests = %q, want %q", got, tt.request)
			}
		})
	}
}

func TestSecretAndTokenBadArgs(t *testing.T) {
	const (
		secretUsage = "usage: cela secret <set|list|delete> ..."
		tokenUsage  = "usage: cela token <create|revoke> <sandbox>"
	)
	tests := []struct {
		name string
		cmd  func(*apiClient, []string) error
		args []string
		want string
	}{
		{"secret without action", cmdSecret, nil, secretUsage},
		{"secret unknown action", cmdSecret, []string{"show", "gh"}, secretUsage},
		{"secret list extra arg", cmdSecret, []string{"list", "gh"}, secretUsage},
		{"secret delete without name", cmdSecret, []string{"delete"}, secretUsage},
		{"secret delete invalid name", cmdSecret, []string{"delete", "../s3"}, "invalid name"},
		{"secret set without name", cmdSecret, []string{"set"}, "usage: cela secret set"},
		{"token without action", cmdToken, nil, tokenUsage},
		{"token unknown action", cmdToken, []string{"list", "box"}, tokenUsage},
		{"token create without sandbox", cmdToken, []string{"create"}, tokenUsage},
		{"token revoke extra arg", cmdToken, []string{"revoke", "box", "x"}, tokenUsage},
		{"token create invalid name", cmdToken, []string{"create", "Bad/Name"}, "invalid name"},
		{"token revoke invalid name", cmdToken, []string{"revoke", "../box"}, "invalid name"},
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
