package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

const runUsage = "usage: cela run <name> --image <ref> [--cpu 1] [--memory 512Mi] [--disk 5Gi] [--state 10Mi] [--grace 10s] [--port 8080] [--max-restarts 0] [--env K=V]... [--grant host[:port][=secret][,private]]... [-f] [-- cmd [args...]]"

// Variables, so that tests need not wait this long.
var (
	followStartTimeout = 30 * time.Second
	followResultWait   = 2 * time.Second
)

func cmdRun(c *apiClient, args []string) error {
	m, follow, err := parseRunArgs(args)
	if err != nil {
		return err
	}
	var prev *model.Sandbox
	if follow {
		if prev, err = findSandbox(context.Background(), c, m.Sandbox); err != nil {
			return err
		}
	}
	var sb model.Sandbox
	if err := c.doJSON(context.Background(), http.MethodPost, "/v1/sandboxes", m, &sb); err != nil {
		return err
	}
	fmt.Printf("%s  %s  node=%s  box=%s\n", sb.Name, sb.Status, sb.Node, sb.BoxID)
	if sb.Error != "" {
		fmt.Fprintf(os.Stderr, "%s: %s\n", sb.Name, sb.Error)
	}
	if follow {
		// The generation changes only when the sandbox restarts. A plain re-apply keeps its box.
		staleBoxID := ""
		if prev != nil && prev.Generation != sb.Generation {
			staleBoxID = prev.BoxID
		}
		return followNewSandbox(c, sb, staleBoxID, os.Stdout)
	}
	return nil
}

// followNewSandbox streams logs of a sandbox that may still be starting, for example
// while its image is pulled. staleBoxID is the box being replaced, if any: until the new
// one runs, the API may still report the old box and serve its logs.
func followNewSandbox(c *apiClient, sb model.Sandbox, staleBoxID string, w io.Writer) error {
	ctx := context.Background()
	deadline := time.Now().Add(followStartTimeout)
	for {
		stale := staleBoxID != "" && sb.BoxID == staleBoxID
		// Applying clears the error, so one that is set belongs to the new box.
		if stale && sb.Status == model.StatusError && sb.Error != "" {
			return fmt.Errorf("sandbox %s failed to start: %s", sb.Name, sb.Error)
		}
		ended := sb.Status == model.StatusFinished || sb.Status == model.StatusError
		if !stale && (ended || sb.Status == model.StatusRunning) {
			resp, err := c.doStream(ctx, "/v1/sandboxes/"+url.PathEscape(sb.Name)+"/logs?follow=1")
			if err == nil {
				defer resp.Body.Close()
				if _, err := io.Copy(w, resp.Body); err != nil {
					return err
				}
				return checkFollowedResult(ctx, c, sb)
			}
			var apiErr *apiError
			if !errors.As(err, &apiErr) || apiErr.status != http.StatusNotFound {
				return err
			}
			if ended {
				return fmt.Errorf("sandbox %s is %s and has no logs: %s", sb.Name, sb.Status, sb.Error)
			}
		}
		if time.Now().After(deadline) {
			if sb.Error != "" {
				return fmt.Errorf("sandbox %s has not started yet (%s); follow it later with: cela logs %s -f", sb.Name, sb.Error, sb.Name)
			}
			return fmt.Errorf("sandbox %s has not started yet; follow it later with: cela logs %s -f", sb.Name, sb.Name)
		}
		time.Sleep(200 * time.Millisecond)

		cur, err := findSandbox(ctx, c, sb.Name)
		if err != nil {
			return err
		}
		if cur == nil {
			return fmt.Errorf("sandbox %s was deleted", sb.Name)
		}
		sb = *cur
	}
}

// checkFollowedResult returns an error if the sandbox failed, which its logs alone do not show.
// sb is its state from before the logs were followed. The owner node records a crash only a
// moment after the logs end, so a box that still seems to run is checked again for a while.
func checkFollowedResult(ctx context.Context, c *apiClient, sb model.Sandbox) error {
	deadline := time.Now().Add(followResultWait)
	for {
		cur, err := findSandbox(ctx, c, sb.Name)
		if err != nil {
			return fmt.Errorf("check how sandbox %s ended: %w", sb.Name, err)
		}
		if cur == nil {
			return nil
		}
		reason := ""
		if cur.Error != "" {
			reason = ": " + cur.Error
		}
		if cur.ExitCode != nil && *cur.ExitCode != 0 {
			return fmt.Errorf("sandbox %s exited with code %d%s", sb.Name, *cur.ExitCode, reason)
		}
		if cur.Status == model.StatusError {
			return fmt.Errorf("sandbox %s failed%s", sb.Name, reason)
		}
		// By now it may have been restarted, which clears the exit code.
		if cur.CrashCount > sb.CrashCount {
			return fmt.Errorf("sandbox %s crashed%s", sb.Name, reason)
		}
		if cur.Status != model.StatusRunning || cur.BoxID != sb.BoxID || time.Now().After(deadline) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func parseRunArgs(args []string) (model.SandboxManifest, bool, error) {
	var m model.SandboxManifest
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return m, false, errors.New(runUsage)
	}
	m.Sandbox = args[0]
	if err := model.ValidateName(m.Sandbox); err != nil {
		return m, false, err
	}

	var follow bool
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.StringVar(&m.Image, "image", "", "container image (required)")
	fs.Float64Var(&m.CPU, "cpu", 1, "CPU cores")
	fs.StringVar(&m.Memory, "memory", "512Mi", "memory limit")
	fs.StringVar(&m.Disk, "disk", "", "optional COW root disk size (e.g. 5Gi)")
	fs.StringVar(&m.State, "state", "10Mi", "state size limit")
	fs.StringVar(&m.Grace, "grace", "", "SIGTERM grace period on planned stop (e.g. 30s)")
	fs.IntVar(&m.Port, "port", 0, "declared inbound HTTP port inside sandbox (app must bind 0.0.0.0)")
	fs.IntVar(&m.MaxRestarts, "max-restarts", 0, "stop restarting after this many crashes (0 = unlimited)")
	fs.Func("env", "environment variable `K=V` (repeatable)", func(raw string) error {
		k, v, ok := strings.Cut(raw, "=")
		if !ok || k == "" {
			return errors.New("must be K=V")
		}
		if m.Env == nil {
			m.Env = map[string]string{}
		}
		m.Env[k] = v
		return nil
	})
	fs.Func("grant", "egress grant `host[:port][=secret][,private]` (repeatable)", func(raw string) error {
		g, err := parseGrantFlag(raw)
		if err != nil {
			return err
		}
		m.Grants = append(m.Grants, g)
		return nil
	})
	fs.BoolVar(&follow, "f", false, "follow logs after start")
	fs.BoolVar(&follow, "follow", false, "follow logs after start")
	if err := fs.Parse(args[1:]); err != nil {
		return m, false, err
	}
	if strings.TrimSpace(m.Image) == "" {
		return m, false, errors.New("--image is required")
	}
	m.Cmd = fs.Args()

	if _, _, err := model.ManifestToModel(m, time.Now().UTC()); err != nil {
		return m, false, err
	}
	return m, follow, nil
}

// parseGrantFlag parses host[:port][=secret][,private].
func parseGrantFlag(raw string) (model.GrantSpec, error) {
	rest := strings.TrimSpace(raw)
	if rest == "" {
		return model.GrantSpec{}, errors.New("grant cannot be empty")
	}
	spec := model.GrantSpec{Port: 443}
	rest, spec.AllowPrivate = strings.CutSuffix(rest, ",private")

	hostPart, secret, hasSecret := strings.Cut(rest, "=")
	spec.Secret = strings.TrimSpace(secret)
	if hasSecret && spec.Secret == "" {
		return model.GrantSpec{}, fmt.Errorf("grant %q: secret name cannot be empty", raw)
	}

	// Two or more colons without brackets is a bare IPv6 literal, not host:port.
	bracketed := strings.HasPrefix(hostPart, "[")
	switch {
	case bracketed && strings.Contains(hostPart, "]:"),
		!bracketed && strings.Count(hostPart, ":") == 1:
		host, portStr, err := net.SplitHostPort(hostPart)
		if err != nil {
			return model.GrantSpec{}, fmt.Errorf("grant %q: %w", raw, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return model.GrantSpec{}, fmt.Errorf("grant %q: port must be 1-65535", raw)
		}
		spec.Host, spec.Port = host, port
	case bracketed:
		host, ok := strings.CutSuffix(hostPart[1:], "]")
		if !ok {
			return model.GrantSpec{}, fmt.Errorf("grant %q: missing closing bracket", raw)
		}
		spec.Host = host
	default:
		spec.Host = hostPart
	}

	if err := model.ValidateHostForGrant(spec.Host, spec.AllowPrivate); err != nil {
		return model.GrantSpec{}, fmt.Errorf("grant %q: %w", raw, err)
	}
	return spec, nil
}
