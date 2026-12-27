package cli

import (
	"reflect"
	"testing"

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
			"box", "--image", "alpine", "--cpu", "0.5", "--memory", "1Gi", "--state", "20Mi", "--port", "8080",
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
			Sandbox: "box",
			Image:   "alpine",
			CPU:     0.5,
			Memory:  "1Gi",
			State:   "20Mi",
			Port:    8080,
			Env:     map[string]string{"A": "1", "B": "x=y", "EMPTY": ""},
			Cmd:     []string{"sh", "-c", "echo hi", "-f"},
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
		"no args":            nil,
		"missing name":       {"--image", "alpine"},
		"invalid name":       {"Bad_Name", "--image", "alpine"},
		"missing image":      {"box"},
		"empty image":        {"box", "--image", ""},
		"env without =":      {"box", "--image", "alpine", "--env", "FOO"},
		"env empty key":      {"box", "--image", "alpine", "--env", "=bar"},
		"grant empty secret": {"box", "--image", "alpine", "--grant", "example.com="},
		"grant bad port":     {"box", "--image", "alpine", "--grant", "example.com:0"},
		"grant public IP":    {"box", "--image", "alpine", "--grant", "1.1.1.1,private"},
		"bad memory":         {"box", "--image", "alpine", "--memory", "lots"},
		"memory too small":   {"box", "--image", "alpine", "--memory", "1Mi"},
		"bad state":          {"box", "--image", "alpine", "--state", "lots"},
		"negative port":      {"box", "--image", "alpine", "--port", "-1"},
		"port too large":     {"box", "--image", "alpine", "--port", "70000"},
		"unknown flag":       {"box", "--image", "alpine", "--nope"},
	} {
		t.Run(name, func(t *testing.T) {
			if m, _, err := parseRunArgs(args); err == nil {
				t.Errorf("parseRunArgs(%q) = %+v, want error", args, m)
			}
		})
	}
}
