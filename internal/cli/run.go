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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gscode1/cela2/internal/model"
)

const runUsage = "usage: cela run <name> --image <ref> [--cpu 1] [--memory 512Mi] [--state 10Mi] [--port 8080] [--env K=V]... [--grant host[:port][=secret][,private]]... [-f] [-- cmd [args...]]"

func cmdRun(c *apiClient, args []string) error {
	m, follow, err := parseRunArgs(args)
	if err != nil {
		return err
	}
	var sb model.Sandbox
	if err := c.doJSON(context.Background(), http.MethodPost, "/v1/sandboxes", m, &sb); err != nil {
		return err
	}
	fmt.Printf("%s  %s  node=%s  box=%s\n", sb.Name, sb.Status, sb.Node, sb.BoxID)
	if follow {
		return followNewSandbox(c, sb, os.Stdout)
	}
	return nil
}

// followNewSandbox streams logs of a sandbox that may still be starting, for example
// while its image is pulled.
func followNewSandbox(c *apiClient, sb model.Sandbox, w io.Writer) error {
	ctx := context.Background()
	deadline := time.Now().Add(30 * time.Second)
	for {
		ended := sb.Status == model.StatusFinished || sb.Status == model.StatusError
		if sb.BoxID != "" || ended {
			resp, err := c.doStream(ctx, "/v1/sandboxes/"+url.PathEscape(sb.Name)+"/logs?follow=1")
			if err == nil {
				defer resp.Body.Close()
				_, err = io.Copy(w, resp.Body)
				return err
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
			return fmt.Errorf("sandbox %s has not started yet; follow it later with: cela logs %s -f", sb.Name, sb.Name)
		}
		time.Sleep(200 * time.Millisecond)

		var list []model.Sandbox
		if err := c.doJSON(ctx, http.MethodGet, "/v1/sandboxes", nil, &list); err != nil {
			return err
		}
		i := slices.IndexFunc(list, func(s model.Sandbox) bool { return s.Name == sb.Name })
		if i < 0 {
			return fmt.Errorf("sandbox %s was deleted", sb.Name)
		}
		sb = list[i]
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
	fs.StringVar(&m.State, "state", "10Mi", "state size limit")
	fs.IntVar(&m.Port, "port", 0, "declared inbound HTTP port inside sandbox (app must bind 0.0.0.0)")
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
