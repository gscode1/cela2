package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/gscode1/cela2/internal/model"
	"go.yaml.in/yaml/v3"
	"golang.org/x/term"
)

type Config struct {
	Endpoints []string `yaml:"endpoints"`
	CACert    string   `yaml:"ca_cert"`
	AdminKey  string   `yaml:"admin_key"`
}

func Run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	cmd := args[0]
	rest := args[1:]

	var cfgPath string
	if cmd == "--config" && len(rest) >= 2 {
		cfgPath = rest[0]
		cmd = rest[1]
		rest = rest[2:]
	}
	if cfgPath == "" {
		cfgPath = os.Getenv("CELA_CONFIG")
	}
	if cfgPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cfgPath = filepath.Join(home, ".config", "cela", "config.yaml")
		}
	}

	// Everything that works without a cluster comes before loadConfig, so that new users
	// see the usage text instead of a missing config file.
	switch cmd {
	case "-h", "--help", "help":
		fmt.Println(usage)
		return nil
	case "version":
		fmt.Println(DefaultVersion())
		return nil
	case "init":
		return cmdInit(cfgPath, rest)
	case "join":
		return cmdJoin(cfgPath, rest)
	case "config":
		return cmdConfig(cfgPath, rest)
	case "control":
		return cmdControl(cfgPath, rest)
	case "admin":
		return cmdAdmin(cfgPath, rest)
	}
	run, ok := clusterCommands[cmd]
	if !ok {
		return errors.New(usage)
	}

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return fmt.Errorf("load config %s: %w", cfgPath, err)
	}
	client, err := newClient(cfg)
	if err != nil {
		return err
	}
	return run(client, rest)
}

const usage = "usage: cela [--config path] <init|join|config|control|admin|nodes|drain|uncordon|backup|apply|run|stop|delete|grant|secret|token|s3|list|events|logs|exec|port-forward|demo|version|server|sandbox>"

// DefaultVersion returns the release tag embedded at build time, or "dev" for source builds.
func DefaultVersion() string {
	if defaultVersion == "" {
		return "dev"
	}
	return defaultVersion
}

var clusterCommands = map[string]func(*apiClient, []string) error{
	"nodes":        cmdNodes,
	"drain":        cmdDrain,
	"uncordon":     cmdUncordon,
	"backup":       cmdBackup,
	"apply":        cmdApply,
	"run":          cmdRun,
	"stop":         cmdStop,
	"delete":       cmdDelete,
	"grant":        cmdGrant,
	"secret":       cmdSecret,
	"token":        cmdToken,
	"s3":           cmdS3,
	"list":         cmdList,
	"events":       cmdEvents,
	"logs":         cmdLogs,
	"exec":         cmdExec,
	"port-forward": cmdPortForward,
	"demo":         cmdDemo,
}

func cmdApply(c *apiClient, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: cela apply <file.yaml>")
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	m, err := model.ParseSandboxYAML(raw)
	if err != nil {
		return err
	}
	var sb model.Sandbox
	if err := c.doJSON(context.Background(), http.MethodPost, "/v1/sandboxes", m, &sb); err != nil {
		return err
	}
	fmt.Printf("%s  %s  node=%s  box=%s\n", sb.Name, sb.Status, sb.Node, sb.BoxID)
	if sb.Error != "" {
		fmt.Fprintf(os.Stderr, "%s: %s\n", sb.Name, sb.Error)
	}
	return nil
}

func cmdStop(c *apiClient, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: cela stop <sandbox>")
	}
	if err := model.ValidateName(args[0]); err != nil {
		return err
	}
	var sb model.Sandbox
	if err := c.doJSON(context.Background(), http.MethodPost, "/v1/sandboxes/"+url.PathEscape(args[0])+"/stop", nil, &sb); err != nil {
		return err
	}
	fmt.Printf("%s  %s\n", sb.Name, sb.Status)
	return nil
}

func cmdDelete(c *apiClient, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: cela delete <sandbox>")
	}
	if err := model.ValidateName(args[0]); err != nil {
		return err
	}
	return c.doJSON(context.Background(), http.MethodDelete, "/v1/sandboxes/"+url.PathEscape(args[0]), nil, nil)
}

func cmdGrant(c *apiClient, args []string) error {
	usage := errors.New("usage: cela grant <add|remove> <sandbox> <host> [--port 443] [--secret name] [--allow-private] [--tcp]")
	if len(args) < 3 {
		return usage
	}
	action, sandbox, host := args[0], args[1], args[2]
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	port := fs.Int("port", 443, "destination port")
	secret := fs.String("secret", "", "secret name")
	allowPrivate := fs.Bool("allow-private", false, "allow RFC1918/ULA private LAN destination (loopback/IMDS remain blocked)")
	tcp := fs.Bool("tcp", false, "allow raw non-TLS TCP tunnel (cannot be combined with --secret)")
	if err := fs.Parse(args[3:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usage
	}
	if err := model.ValidateName(sandbox); err != nil {
		return err
	}
	if strings.TrimSpace(host) == "" {
		return errors.New("host cannot be empty")
	}
	switch action {
	case "add":
		var g model.Grant
		err := c.doJSON(context.Background(), http.MethodPost, "/v1/sandboxes/"+url.PathEscape(sandbox)+"/grants", model.GrantSpec{
			Host:         host,
			Port:         *port,
			Secret:       *secret,
			AllowPrivate: *allowPrivate,
			TCP:          *tcp,
		}, &g)
		if err != nil {
			return err
		}
		fmt.Printf("grant added: %s -> %s:%d", g.Sandbox, g.Host, g.Port)
		if g.Secret != "" {
			fmt.Printf(" (secret=%s)", g.Secret)
		}
		if g.AllowPrivate {
			fmt.Print(" (allow_private=true)")
		}
		if g.TCP {
			fmt.Print(" (tcp=true)")
		}
		fmt.Println()
		return nil
	case "remove":
		path := fmt.Sprintf("/v1/sandboxes/%s/grants/%s?port=%d", url.PathEscape(sandbox), url.PathEscape(host), *port)
		if err := c.doJSON(context.Background(), http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Printf("grant removed: %s -> %s:%d\n", sandbox, host, *port)
		return nil
	default:
		return usage
	}
}

func cmdSecret(c *apiClient, args []string) error {
	usage := errors.New("usage: cela secret <set|list|delete> ...")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "set":
		return cmdSecretSet(c, args[1:])
	case "list":
		if len(args) != 1 {
			return usage
		}
		var list []model.SecretMeta
		if err := c.doJSON(context.Background(), http.MethodGet, "/v1/secrets", nil, &list); err != nil {
			return err
		}
		hasScope := slices.ContainsFunc(list, func(s model.SecretMeta) bool {
			return len(s.Methods) > 0 || s.PathPrefix != ""
		})
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		if hasScope {
			fmt.Fprintln(tw, "NAME\tHOST\tHEADER\tUPDATED\tSCOPE")
		} else {
			fmt.Fprintln(tw, "NAME\tHOST\tHEADER\tUPDATED")
		}
		for _, sec := range list {
			if hasScope {
				var parts []string
				if len(sec.Methods) > 0 {
					parts = append(parts, "methods="+strings.Join(sec.Methods, ","))
				}
				if sec.PathPrefix != "" {
					parts = append(parts, "path="+sec.PathPrefix)
				}
				scope := strings.Join(parts, " ")
				if scope == "" {
					scope = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", sec.Name, sec.Host, sec.Header, sec.UpdatedAt.Format(time.RFC3339), scope)
			} else {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", sec.Name, sec.Host, sec.Header, sec.UpdatedAt.Format(time.RFC3339))
			}
		}
		return tw.Flush()
	case "delete":
		if len(args) != 2 {
			return usage
		}
		name := args[1]
		if err := model.ValidateName(name); err != nil {
			return err
		}
		if err := c.doJSON(context.Background(), http.MethodDelete, "/v1/secrets/"+url.PathEscape(name), nil, nil); err != nil {
			return err
		}
		fmt.Printf("secret deleted: %s\n", name)
		return nil
	default:
		return usage
	}
}

func cmdSecretSet(c *apiClient, args []string) error {
	usage := errors.New("usage: cela secret set <name> --host <host> --header <header> [--methods GET,POST] [--path-prefix /v1/]")
	if len(args) == 0 {
		return usage
	}
	name := args[0]
	fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
	host := fs.String("host", "", "locked destination host")
	header := fs.String("header", "", "HTTP header name")
	methodsFlag := fs.String("methods", "", "comma-separated allowed HTTP methods (optional)")
	pathPrefix := fs.String("path-prefix", "", "allowed URL path prefix starting with '/' (optional)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usage
	}
	if *host == "" || *header == "" {
		return errors.New("--host and --header are required")
	}
	var methods []string
	if strings.TrimSpace(*methodsFlag) != "" {
		for m := range strings.SplitSeq(*methodsFlag, ",") {
			if m = strings.TrimSpace(m); m != "" {
				methods = append(methods, m)
			}
		}
	}
	var val string
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintf(os.Stderr, "Secret value for %s (%s): ", name, *header)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		val = string(b)
	} else {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		val = strings.TrimRight(line, "\r\n")
	}
	if val == "" {
		return errors.New("secret value cannot be empty")
	}
	var meta model.SecretMeta
	err := c.doJSON(context.Background(), http.MethodPost, "/v1/secrets", model.Secret{
		Name:       name,
		Host:       *host,
		Header:     *header,
		Value:      val,
		Methods:    methods,
		PathPrefix: *pathPrefix,
	}, &meta)
	if err != nil {
		return err
	}
	fmt.Printf("secret saved: %s (host=%s header=%s)\n", meta.Name, meta.Host, meta.Header)
	return nil
}

func cmdToken(c *apiClient, args []string) error {
	if len(args) != 2 || (args[0] != "create" && args[0] != "revoke") {
		return errors.New("usage: cela token <create|revoke> <sandbox>")
	}
	sandbox := args[1]
	if err := model.ValidateName(sandbox); err != nil {
		return err
	}
	path := "/v1/sandboxes/" + url.PathEscape(sandbox) + "/token"
	if args[0] == "revoke" {
		if err := c.doJSON(context.Background(), http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		fmt.Printf("token revoked: %s\n", sandbox)
		return nil
	}
	var resp struct {
		Sandbox string `json:"sandbox"`
		Token   string `json:"token"`
	}
	if err := c.doJSON(context.Background(), http.MethodPost, path, nil, &resp); err != nil {
		return err
	}
	// Only the token goes to stdout, so TOK=$(cela token create <sandbox>) works.
	fmt.Println(resp.Token)
	return nil
}

func cmdS3(c *apiClient, args []string) error {
	usage := errors.New("usage: cela s3 <set|show>")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "show":
		if len(args) != 1 {
			return usage
		}
		var meta model.S3ConfigMeta
		if err := c.doJSON(context.Background(), http.MethodGet, "/v1/s3", nil, &meta); err != nil {
			return err
		}
		fmt.Printf("endpoint=%s bucket=%s region=%s access_key=%s\n", meta.Endpoint, meta.Bucket, meta.Region, meta.AccessKey)
		return nil
	case "set":
		fs := flag.NewFlagSet("s3 set", flag.ContinueOnError)
		endpoint := fs.String("endpoint", "", "S3 endpoint URL")
		bucket := fs.String("bucket", "", "S3 bucket name")
		region := fs.String("region", "us-east-1", "S3 region")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("usage: cela s3 set --endpoint <url> --bucket <name> [--region us-east-1]")
		}
		if *endpoint == "" || *bucket == "" {
			return errors.New("--endpoint and --bucket are required")
		}
		accessKey, secretKey, err := readS3Credentials()
		if err != nil {
			return err
		}
		var meta model.S3ConfigMeta
		err = c.doJSON(context.Background(), http.MethodPost, "/v1/s3", model.S3Config{
			Endpoint:  *endpoint,
			Bucket:    *bucket,
			Region:    *region,
			AccessKey: accessKey,
			SecretKey: secretKey,
		}, &meta)
		if err != nil {
			return err
		}
		fmt.Printf("s3 configured: endpoint=%s bucket=%s region=%s\n", meta.Endpoint, meta.Bucket, meta.Region)
		return nil
	default:
		return usage
	}
}

func readS3Credentials() (string, string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "S3 access key: ")
		ak, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", "", err
		}
		fmt.Fprint(os.Stderr, "S3 secret key: ")
		sk, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", "", err
		}
		akS, skS := strings.TrimSpace(string(ak)), strings.TrimSpace(string(sk))
		if akS == "" || skS == "" {
			return "", "", errors.New("S3 access key and secret key cannot be empty")
		}
		return akS, skS, nil
	}
	br := bufio.NewReader(os.Stdin)
	ak, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", "", err
	}
	sk, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", "", err
	}
	akS, skS := strings.TrimRight(ak, "\r\n"), strings.TrimRight(sk, "\r\n")
	if akS == "" || skS == "" {
		return "", "", errors.New("S3 access key and secret key cannot be empty (provide 2 lines on stdin)")
	}
	return akS, skS, nil
}

func cmdList(c *apiClient, _ []string) error {
	var list []model.Sandbox
	if err := c.doJSON(context.Background(), http.MethodGet, "/v1/sandboxes", nil, &list); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tNODE\tBOX\tPORT\tRESTARTS\tIMAGE")
	for _, sb := range list {
		port := "-"
		if sb.Port != 0 {
			port = fmt.Sprintf("%d", sb.Port)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", sb.Name, sb.Status, sb.Node, sb.BoxID, port, sb.CrashCount, sb.Image)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, sb := range list {
		if sb.Error != "" {
			fmt.Fprintf(os.Stderr, "%s: %s\n", sb.Name, sb.Error)
		} else if sb.CrashCount > 0 && sb.Status != model.StatusRunning {
			if sb.ExitCode != nil {
				fmt.Fprintf(os.Stderr, "%s: %d restart(s), last exit code %d\n", sb.Name, sb.CrashCount, *sb.ExitCode)
			} else {
				fmt.Fprintf(os.Stderr, "%s: %d restart(s)\n", sb.Name, sb.CrashCount)
			}
		}
	}
	return nil
}

func cmdNodes(c *apiClient, args []string) error {
	if len(args) > 0 {
		if len(args) == 2 && args[0] == "revoke" {
			name := args[1]
			if err := model.ValidateName(name); err != nil {
				return err
			}
			if err := c.doJSON(context.Background(), http.MethodPost, "/v1/nodes/"+url.PathEscape(name)+"/revoke", nil, nil); err != nil {
				return err
			}
			fmt.Printf("revoked node: %s\n", name)
			return nil
		}
		return errors.New("usage: cela nodes [revoke <node>]")
	}
	var list []model.NodeRecord
	if err := c.doJSON(context.Background(), http.MethodGet, "/v1/nodes", nil, &list); err != nil {
		return err
	}
	now := time.Now()
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tROLE\tSTATUS\tVERSION\tSANDBOXES\tMEMORY\tAPI\tLAST_SEEN")
	for _, n := range list {
		role := n.Role
		if role == "" {
			role = "-"
		}
		status := n.Status
		if status == "" {
			status = "-"
		}
		version := n.Version
		if version == "" {
			version = "-"
		}
		// Control-only nodes and nodes running an older version report no budget.
		sandboxes, memory := "-", "-"
		if n.MemBudgetMiB > 0 {
			sandboxes = fmt.Sprintf("%d", n.Sandboxes)
			memory = fmt.Sprintf("%d/%d MiB", n.MemReservedMiB, n.MemBudgetMiB)
		} else if n.Sandboxes > 0 {
			sandboxes = fmt.Sprintf("%d", n.Sandboxes)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", n.Name, role, status, version, sandboxes, memory, n.APIURL, formatAge(n.UpdatedAt, now))
	}
	return tw.Flush()
}

func formatAge(t, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	// The node's clock may be ahead of this machine's.
	age := max(now.Sub(t), 0)
	switch {
	case age < time.Minute:
		return fmt.Sprintf("%ds ago", int(age.Seconds()))
	case age < time.Hour:
		return fmt.Sprintf("%dm ago", int(age.Minutes()))
	default:
		return fmt.Sprintf("%dh ago", int(age.Hours()))
	}
}

func cmdEvents(c *apiClient, args []string) error {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	follow := fs.Bool("f", false, "follow events")
	limit := fs.Int("limit", 100, "max events")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: cela events [-f] [--limit 100]")
	}
	path := fmt.Sprintf("/v1/events?limit=%d", *limit)
	if !*follow {
		var events []model.Event
		if err := c.doJSON(context.Background(), http.MethodGet, path, nil, &events); err != nil {
			return err
		}
		for _, ev := range events {
			printEvent(ev)
		}
		return nil
	}
	resp, err := c.doStream(context.Background(), path+"&follow=1")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		var ev model.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err == nil {
			printEvent(ev)
		}
	}
	return sc.Err()
}

func printEvent(ev model.Event) {
	target := ev.Host
	if ev.Port > 0 && target != "" {
		target = fmt.Sprintf("%s:%d", target, ev.Port)
	}
	fmt.Printf("%s  %-16s  %-12s  %-22s  %s\n",
		ev.Time.Format(time.RFC3339), ev.Type, ev.Sandbox, target, ev.Detail)
}

func cmdLogs(c *apiClient, args []string) error {
	usage := errors.New("usage: cela logs <sandbox> [-f]")
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "follow logs")
	var name string
	var flagArgs []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
		} else if name == "" {
			name = a
		} else {
			return usage
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if name == "" {
		return usage
	}
	path := "/v1/sandboxes/" + url.PathEscape(name) + "/logs"
	if *follow {
		path += "?follow=1"
	}
	resp, err := c.doStream(context.Background(), path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}

func cmdExec(c *apiClient, args []string) error {
	if len(args) < 2 {
		return errors.New("usage: cela exec <sandbox> <cmd> [args...]")
	}
	var res struct {
		ExitCode int    `json:"exit_code"`
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
	}
	err := c.doJSON(context.Background(), http.MethodPost, "/v1/sandboxes/"+url.PathEscape(args[0])+"/exec", map[string]any{
		"cmd":  args[1],
		"args": args[2:],
	}, &res)
	if err != nil {
		return err
	}
	_, _ = os.Stdout.WriteString(res.Stdout)
	_, _ = os.Stderr.WriteString(res.Stderr)
	if res.ExitCode != 0 {
		return fmt.Errorf("exit code %d", res.ExitCode)
	}
	return nil
}

func loadConfig(path string) (Config, error) {
	var cfg Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	if len(cfg.Endpoints) == 0 {
		return cfg, errors.New("no endpoints configured")
	}
	if cfg.AdminKey == "" {
		return cfg, errors.New("admin_key is required")
	}
	return cfg, nil
}

type apiClient struct {
	endpoints []string
	adminKey  string
	tlsCfg    *tls.Config
	http      *http.Client
	// readTimeout limits each attempt of a non-streaming read, 0 for no limit. A control node
	// without etcd quorum accepts requests but does not answer them.
	readTimeout time.Duration
}

func newClient(cfg Config) (*apiClient, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACert != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CACert)) {
			// Also allow ca_cert to be a file path for convenience.
			data, err := os.ReadFile(cfg.CACert)
			if err != nil || !pool.AppendCertsFromPEM(data) {
				return nil, errors.New("invalid ca_cert in config")
			}
		}
		tlsCfg.RootCAs = pool
	}
	return &apiClient{
		endpoints: cfg.Endpoints,
		adminKey:  cfg.AdminKey,
		tlsCfg:    tlsCfg,
		http: &http.Client{
			Transport: &http.Transport{
				DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
				TLSHandshakeTimeout: 5 * time.Second,
				TLSClientConfig:     tlsCfg,
			},
		},
		readTimeout: 10 * time.Second,
	}, nil
}

type apiError struct {
	status  int
	message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.status, e.message)
}

func (c *apiClient) doJSON(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	var err error
	if in != nil {
		body, err = json.Marshal(in)
		if err != nil {
			return err
		}
	}
	var timeout time.Duration
	if isReadOnly(method) {
		timeout = c.readTimeout
	}
	resp, err := c.send(ctx, method, path, body, timeout)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *apiClient) doStream(ctx context.Context, path string) (*http.Response, error) {
	return c.send(ctx, http.MethodGet, path, nil, 0)
}

func isReadOnly(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

// send tries the endpoints in order and returns the first successful response, whose body
// the caller must close. If all fail, an answer from a node is preferred over a connection
// error, because it says more. A timeout above 0 limits each attempt, see attempt.
func (c *apiClient) send(ctx context.Context, method, path string, body []byte, timeout time.Duration) (*http.Response, error) {
	readOnly := isReadOnly(method)
	var lastErr error
	for _, ep := range c.endpoints {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(ep, "/")+path, r)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.adminKey)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, connected, err := c.attempt(req, timeout)
		if err != nil {
			// The server may have acted on a request whose response was lost, so repeating
			// it could, for example, run an exec twice.
			if !readOnly && connected {
				return nil, err
			}
			var apiErr *apiError
			if !errors.As(lastErr, &apiErr) {
				lastErr = err
			}
			continue
		}
		if resp.StatusCode < 300 {
			return resp, nil
		}
		msg, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		lastErr = &apiError{status: resp.StatusCode, message: string(bytes.TrimSpace(msg))}
		if !readOnly || resp.StatusCode < 500 {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

// attempt sends req once and reports whether it got a connection. With a timeout it also reads
// the whole body, so that a node that stalls in the middle of its answer counts as failed.
func (c *apiClient) attempt(req *http.Request, timeout time.Duration) (*http.Response, bool, error) {
	ctx := req.Context()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	ctx, connected := traceConnected(ctx)
	resp, err := c.http.Do(req.WithContext(ctx))
	if err != nil || timeout <= 0 {
		return resp, connected.Load(), err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, true, fmt.Errorf("%s %s: %w", req.Method, req.URL, err)
	}
	if ctx.Err() != nil {
		return nil, true, fmt.Errorf("%s %s: %w", req.Method, req.URL, ctx.Err())
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	return resp, true, nil
}

// traceConnected reports through the returned flag whether a request got a connection,
// TLS handshake included. While it is false the request was never sent, so repeating it
// on another endpoint is safe.
func traceConnected(ctx context.Context) (context.Context, *atomic.Bool) {
	connected := new(atomic.Bool)
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		// The transport asks again only if repeating the request is safe, for example when
		// a reused connection turned out to be closed, so the earlier one no longer counts.
		GetConn: func(string) { connected.Store(false) },
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	}), connected
}
