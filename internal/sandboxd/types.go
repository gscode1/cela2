package sandboxd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/gscode1/cela2/internal/runtime"
)

type ExecRequest struct {
	Cmd  string   `json:"cmd"`
	Args []string `json:"args"`
}

type SignalRequest struct {
	Signal int `json:"signal"`
}

type StartResponse struct {
	BoxID string `json:"box_id"`
}

type PurgeRequest struct {
	Keep []string `json:"keep"`
}

// Client talks to `cela sandbox` over its Unix domain socket.
type Client struct {
	socketPath string
	http       *http.Client
}

func NewClient(socketPath string) *Client {
	return &Client{
		socketPath: socketPath,
		http: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					d := net.Dialer{Timeout: 5 * time.Second}
					return d.DialContext(ctx, "unix", socketPath)
				},
			},
		},
	}
}

func (c *Client) Start(ctx context.Context, req runtime.StartRequest) (string, error) {
	var resp StartResponse
	if err := c.doJSON(ctx, http.MethodPost, "http://sandboxd/v1/start", req, &resp); err != nil {
		return "", err
	}
	return resp.BoxID, nil
}

func (c *Client) Stop(ctx context.Context, name string) error {
	return c.doJSON(ctx, http.MethodPost, "http://sandboxd/v1/stop/"+name, nil, nil)
}

func (c *Client) Signal(ctx context.Context, name string, sig int) error {
	err := c.doJSON(ctx, http.MethodPost, "http://sandboxd/v1/signal/"+name, SignalRequest{Signal: sig}, nil)
	return err
}

func (c *Client) Exec(ctx context.Context, name string, req ExecRequest) (runtime.ExecResult, error) {
	var res runtime.ExecResult
	err := c.doJSON(ctx, http.MethodPost, "http://sandboxd/v1/exec/"+name, req, &res)
	return res, err
}

func (c *Client) Status(ctx context.Context) ([]runtime.BoxStatus, error) {
	var out []runtime.BoxStatus
	err := c.doJSON(ctx, http.MethodGet, "http://sandboxd/v1/status", nil, &out)
	return out, err
}

func (c *Client) Purge(ctx context.Context, keep []string) error {
	return c.doJSON(ctx, http.MethodPost, "http://sandboxd/v1/purge", PurgeRequest{Keep: keep}, nil)
}

// OpenLogs returns the log stream, which the caller must close. A box unknown to
// sandboxd yields runtime.ErrBoxNotFound.
func (c *Client) OpenLogs(ctx context.Context, name string, follow bool) (io.ReadCloser, error) {
	u := "http://sandboxd/v1/logs/" + name
	if follow {
		u += "?follow=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 300 {
		return resp.Body, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: %s", runtime.ErrBoxNotFound, name)
	}
	body, _ := io.ReadAll(resp.Body)
	return nil, fmt.Errorf("sandboxd logs: HTTP %d: %s", resp.StatusCode, string(bytes.TrimSpace(body)))
}

func (c *Client) Logs(ctx context.Context, name string, follow bool, w io.Writer) error {
	logs, err := c.OpenLogs(ctx, name, follow)
	if err != nil {
		return err
	}
	defer logs.Close()
	buf := make([]byte, 4096)
	for {
		n, err := logs.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if fl, ok := w.(interface{ Flush() }); ok {
				fl.Flush()
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (c *Client) doJSON(ctx context.Context, method, u string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("sandboxd %s %s: HTTP %d: %s", method, u, resp.StatusCode, string(bytes.TrimSpace(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
