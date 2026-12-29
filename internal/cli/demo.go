package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

const (
	demoSecretName   = "demo-secret"
	demoSecretHost   = "postman-echo.com"
	demoSecretHeader = "x-demo-secret"
	demoSecretValue  = "cela-injected-demo-key-42"
)

// demoScript is the script from demo/hello.yaml; keep the two in sync.
// Arguments: item count, secret host, secret header.
const demoScript = `import json, os, time, urllib.request

prog_path = "/state/progress.json"
done = []
if os.path.exists(prog_path):
    with open(prog_path) as f:
        done = json.load(f).get("done", [])
start = max(done) + 1 if done else 1
if start == 1:
    try:
        urllib.request.urlopen("https://example.org", timeout=5)
        print("UNEXPECTED: https://example.org succeeded", flush=True)
    except Exception as e:
        print(f"blocked https://example.org: {e}", flush=True)
else:
    print(f"resuming from item {start}", flush=True)

for i in range(start, %[1]d + 1):
    # postman-echo.com rejects urllib's default User-Agent with 403.
    req = urllib.request.Request(
        "https://%[2]s/headers",
        headers={"%[3]s": "dummy-placeholder", "User-Agent": "cela-demo"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        echoed = json.loads(resp.read())["headers"]
    val = {k.lower(): v for k, v in echoed.items()}.get("%[3]s")
    print(f"echoed %[3]s={val}", flush=True)

    done.append(i)
    with open(prog_path, "w") as f:
        json.dump({"done": done}, f)

    # Unlink .committed before writing .commit to avoid stale guest dentry cache.
    try:
        os.unlink("/state/.committed")
    except FileNotFoundError:
        pass
    commit = f"item-{i}"
    with open("/state/.commit.tmp", "w") as f:
        f.write(commit + "\n")
    os.replace("/state/.commit.tmp", "/state/.commit")

    while True:
        try:
            with open("/state/.committed") as f:
                if f.read().strip() == commit:
                    break
        except FileNotFoundError:
            pass
        time.sleep(0.1)

    print(f"item {i}/%[1]d saved", flush=True)
    time.sleep(0.8)

print("completed all %[1]d items", flush=True)
`

// demoProbe reports whether example.com is reachable from inside the sandbox.
const demoProbe = `import urllib.request
try:
    print("status=%d" % urllib.request.urlopen("https://example.com", timeout=10).status)
except Exception as e:
    print(f"error={e}")
`

type demoExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

func cmdDemo(c *apiClient, args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	name := fs.String("name", "cela-demo", "sandbox name")
	items := fs.Int("items", 6, "number of work items")
	keep := fs.Bool("keep", false, "keep the sandbox after the demo")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("usage: cela demo [--name cela-demo] [--items 6] [--keep]")
	}
	if *items < 1 {
		return errors.New("--items must be at least 1")
	}
	if err := model.ValidateName(*name); err != nil {
		return err
	}

	if err := checkDemoS3(c); err != nil {
		return err
	}

	// Ctrl-C cancels the current step so the deferred cleanup still runs.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	sbPath := "/v1/sandboxes/" + url.PathEscape(*name)

	// The demo deletes its sandbox at the end, so it must never adopt an existing one.
	existing, err := findSandbox(ctx, c, *name)
	if err != nil {
		return err
	}
	if existing != nil {
		return fmt.Errorf("sandbox %q already exists: run `cela delete %s` or choose another --name", *name, *name)
	}
	if err := checkDemoSecret(ctx, c); err != nil {
		return err
	}
	// Events outlive sandboxes; remember old ones so a previous run cannot satisfy the checks.
	var oldEvents []model.Event
	if err := c.doJSON(ctx, http.MethodGet, "/v1/events?limit=200", nil, &oldEvents); err != nil {
		return err
	}
	seen := make(map[string]bool, len(oldEvents))
	for _, ev := range oldEvents {
		seen[ev.ID] = true
	}

	// Step 1: start.
	if err := c.doJSON(ctx, http.MethodPost, "/v1/secrets", model.Secret{
		Name:   demoSecretName,
		Host:   demoSecretHost,
		Header: demoSecretHeader,
		Value:  demoSecretValue,
	}, nil); err != nil {
		return fmt.Errorf("save demo secret: %w", err)
	}
	if !*keep {
		defer cleanupDemo(c, *name)
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/sandboxes", model.SandboxManifest{
		Sandbox: *name,
		Image:   "python:3.13-alpine",
		CPU:     1,
		Memory:  "512Mi",
		State:   "10Mi",
		Cmd:     []string{"python3", "-u", "-c", fmt.Sprintf(demoScript, *items, demoSecretHost, demoSecretHeader)},
		Grants:  []model.GrantSpec{{Host: demoSecretHost, Secret: demoSecretName}},
	}, nil); err != nil {
		return fmt.Errorf("start sandbox: %w", err)
	}
	// A cold image pull can outlast the apply request, so wait for the box ID.
	var sb model.Sandbox
	err = pollDemo(ctx, 2*time.Minute, "sandbox to start", func(ctx context.Context) error {
		cur, err := findSandbox(ctx, c, *name)
		if err != nil {
			return err
		}
		if cur == nil {
			return errors.New("sandbox not found")
		}
		if cur.BoxID == "" {
			return fmt.Errorf("status=%s %s", cur.Status, cur.Error)
		}
		sb = *cur
		return nil
	})
	if err != nil {
		return err
	}
	boxBefore := sb.BoxID
	fmt.Printf("[1/5] Started %s on %s (box=%s)\n", *name, sb.Node, boxBefore)

	// Step 2: default-deny egress.
	if err := waitForLog(ctx, c, *name, "blocked https://example.org", 25*time.Second); err != nil {
		return err
	}
	err = pollDemo(ctx, 10*time.Second, "egress.blocked event for example.org", func(ctx context.Context) error {
		n, err := countNewEvents(ctx, c, 100, seen, func(ev model.Event) bool {
			return ev.Type == model.EventEgressBlocked && ev.Sandbox == *name && ev.Host == "example.org"
		})
		if err == nil && n == 0 {
			err = errors.New("no matching event yet")
		}
		return err
	})
	if err != nil {
		return err
	}
	fmt.Println("[2/5] Blocked ungranted host example.org (recorded in events)")

	// Step 3: secret injection.
	res, err := demoExec(ctx, c, *name, "sh", "-c",
		"env; grep -rn "+demoSecretValue+" /etc/cela /state 2>/dev/null || true")
	if err != nil {
		return err
	}
	if res.ExitCode != 0 || res.Stdout == "" {
		return fmt.Errorf("secret check did not run: exit code %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	if strings.Contains(res.Stdout+res.Stderr, demoSecretValue) {
		return errors.New("secret value is visible in the sandbox env, /etc/cela or /state")
	}
	if err := waitForLog(ctx, c, *name, "echoed "+demoSecretHeader+"="+demoSecretValue, 30*time.Second); err != nil {
		return fmt.Errorf("%w (is %s reachable from the node?)", err, demoSecretHost)
	}
	fmt.Println("[3/5] Secret not stored in sandbox, injected by proxy (verified via postman-echo.com)")

	// Step 4: live grants. The owner node learns about grant changes asynchronously, so probe until they apply.
	if err := c.doJSON(ctx, http.MethodPost, sbPath+"/grants", model.GrantSpec{Host: "example.com"}, nil); err != nil {
		return fmt.Errorf("add grant: %w", err)
	}
	if err := waitForProbe(ctx, c, *name, "example.com to be allowed", "status=200"); err != nil {
		return err
	}
	if err := c.doJSON(ctx, http.MethodDelete, sbPath+"/grants/example.com?port=443", nil, nil); err != nil {
		return fmt.Errorf("remove grant: %w", err)
	}
	// Match the proxy's 403 so an unrelated network failure does not count as blocked.
	if err := waitForProbe(ctx, c, *name, "example.com to be blocked again", "403 Forbidden"); err != nil {
		return err
	}
	cur, err := findSandbox(ctx, c, *name)
	if err != nil {
		return err
	}
	if cur == nil {
		return fmt.Errorf("sandbox %q disappeared during the demo", *name)
	}
	if cur.BoxID != boxBefore {
		return fmt.Errorf("sandbox restarted during grant changes: box %s became %s", boxBefore, cur.BoxID)
	}
	fmt.Printf("[4/5] Live grant add/remove verified without restart (box=%s)\n", boxBefore)

	// Step 5: state saves and clean exit. The allowance covers slow saves and a failover.
	finishTimeout := time.Minute + time.Duration(*items)*5*time.Second
	if err := waitForLog(ctx, c, *name, fmt.Sprintf("completed all %d items", *items), finishTimeout); err != nil {
		return fmt.Errorf("%w (3-node clusters need S3 for state saves: `cela s3 show`)", err)
	}
	err = pollDemo(ctx, 45*time.Second, "sandbox to finish with exit code 0", func(ctx context.Context) error {
		cur, err := findSandbox(ctx, c, *name)
		if err != nil {
			return err
		}
		if cur == nil {
			return errors.New("sandbox not found")
		}
		if cur.Status != model.StatusFinished || cur.ExitCode == nil || *cur.ExitCode != 0 {
			return fmt.Errorf("status=%s %s", cur.Status, cur.Error)
		}
		return nil
	})
	if err != nil {
		return err
	}
	saves := 0
	err = pollDemo(ctx, 10*time.Second, "state.saved events", func(ctx context.Context) error {
		n, err := countNewEvents(ctx, c, 200, seen, func(ev model.Event) bool {
			return ev.Type == model.EventStateSaved && ev.Sandbox == *name
		})
		if err == nil && n == 0 {
			err = errors.New("no matching event yet")
		}
		saves = n
		return err
	})
	if err != nil {
		return err
	}
	fmt.Printf("[5/5] State saves + exit-0 verified (%d saves, exit_code=0)\n", saves)

	if *keep {
		fmt.Printf("Kept %s; remove it with: cela delete %s && cela secret delete %s\n", *name, *name, demoSecretName)
	}
	if len(c.endpoints) >= 3 {
		fmt.Println("Tip: to test failover, run `cela demo --keep --items 60` and after [4/5] run `ssh <owner-node> systemctl kill -s SIGKILL cela.service cela-sandbox.service`")
	}
	return nil
}

// checkDemoSecret refuses to overwrite a secret that the demo did not create.
func checkDemoSecret(ctx context.Context, c *apiClient) error {
	var list []model.SecretMeta
	if err := c.doJSON(ctx, http.MethodGet, "/v1/secrets", nil, &list); err != nil {
		return fmt.Errorf("list secrets: %w", err)
	}
	for _, sec := range list {
		if sec.Name == demoSecretName && (sec.Host != demoSecretHost || !strings.EqualFold(sec.Header, demoSecretHeader)) {
			return fmt.Errorf("secret %q already exists with host=%s header=%s, and the demo would overwrite it: delete it first with `cela secret delete %s`",
				sec.Name, sec.Host, sec.Header, sec.Name)
		}
	}
	return nil
}

// cleanupDemo has its own context, because the demo's may already be cancelled. The sandbox goes
// first, because the server refuses to delete a secret that a grant still uses.
func cleanupDemo(c *apiClient, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, step := range []struct{ path, command string }{
		{"/v1/sandboxes/" + url.PathEscape(name), "cela delete " + name},
		{"/v1/secrets/" + demoSecretName, "cela secret delete " + demoSecretName},
	} {
		if err := c.doJSON(ctx, http.MethodDelete, step.path, nil, nil); err != nil && !isNotFound(err) {
			fmt.Fprintf(os.Stderr, "cleanup failed: %v (run `%s`)\n", err, step.command)
		}
	}
}

// checkDemoS3 fails early where the demo could not save its state: only a cluster of one node that
// runs sandboxes itself can do without S3.
func checkDemoS3(c *apiClient) error {
	var nodes []model.NodeRecord
	err := c.doJSON(context.Background(), http.MethodGet, "/v1/nodes", nil, &nodes)
	if isNotFound(err) {
		return nil // control node from before worker support
	}
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	if len(nodes) <= 1 && !slices.ContainsFunc(nodes, func(n model.NodeRecord) bool { return n.Role == "control-only" }) {
		return nil
	}
	err = c.doJSON(context.Background(), http.MethodGet, "/v1/s3", nil, nil)
	if isNotFound(err) {
		return errors.New("S3 must be configured before running cela demo on a multi-node or control-only cluster (run: cela s3 set --endpoint <url> --bucket <bucket>)")
	}
	if err != nil {
		return fmt.Errorf("check that S3 is configured: %w", err)
	}
	return nil
}

// pollDemo retries check until it returns nil, reporting its last error on timeout.
func pollDemo(ctx context.Context, timeout time.Duration, what string, check func(context.Context) error) error {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	for {
		err := check(pctx)
		if err == nil {
			return nil
		}
		// Keep the last useful error rather than the deadline that interrupted a request.
		if last == nil || pctx.Err() == nil {
			last = err
		}
		select {
		case <-pctx.Done():
			if ctx.Err() != nil {
				return errors.New("interrupted")
			}
			return fmt.Errorf("timed out after %s waiting for %s: %w", timeout, what, last)
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func waitForLog(ctx context.Context, c *apiClient, name, want string, timeout time.Duration) error {
	return pollDemo(ctx, timeout, fmt.Sprintf("log line %q", want), func(ctx context.Context) error {
		logs, err := fetchLogs(ctx, c, name)
		if err != nil {
			return err
		}
		if !strings.Contains(logs, want) {
			logs = strings.TrimSpace(logs)
			return fmt.Errorf("last log line: %q", logs[strings.LastIndex(logs, "\n")+1:])
		}
		return nil
	})
}

func waitForProbe(ctx context.Context, c *apiClient, name, what, want string) error {
	err := pollDemo(ctx, 25*time.Second, what, func(ctx context.Context) error {
		res, err := demoExec(ctx, c, name, "python3", "-c", demoProbe)
		if err != nil {
			return err
		}
		if !strings.Contains(res.Stdout, want) {
			return fmt.Errorf("probe returned %q", strings.TrimSpace(res.Stdout+res.Stderr))
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("%w (if the sandbox already finished, use a larger --items)", err)
	}
	return nil
}

func demoExec(ctx context.Context, c *apiClient, name, cmd string, args ...string) (demoExecResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var res demoExecResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(name)+"/exec", map[string]any{
		"cmd":  cmd,
		"args": args,
	}, &res)
	if err != nil {
		return res, fmt.Errorf("exec %s: %w", cmd, err)
	}
	return res, nil
}

func fetchLogs(ctx context.Context, c *apiClient, name string) (string, error) {
	resp, err := c.doStream(ctx, "/v1/sandboxes/"+url.PathEscape(name)+"/logs")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return string(raw), err
}

// findSandbox returns nil when no sandbox has this name.
func findSandbox(ctx context.Context, c *apiClient, name string) (*model.Sandbox, error) {
	var list []model.Sandbox
	if err := c.doJSON(ctx, http.MethodGet, "/v1/sandboxes", nil, &list); err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Name == name {
			return &list[i], nil
		}
	}
	return nil, nil
}

func countNewEvents(ctx context.Context, c *apiClient, limit int, seen map[string]bool, match func(model.Event) bool) (int, error) {
	var events []model.Event
	if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/v1/events?limit=%d", limit), nil, &events); err != nil {
		return 0, err
	}
	n := 0
	for _, ev := range events {
		if !seen[ev.ID] && match(ev) {
			n++
		}
	}
	return n, nil
}
