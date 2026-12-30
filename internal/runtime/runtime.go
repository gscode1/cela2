package runtime

import (
	"context"
	"errors"
	"io"
	"net"
)

var (
	ErrBoxNotFound = errors.New("sandbox not found")
	ErrNoPort      = errors.New("sandbox has no declared port")
)

type Mount struct {
	HostPath  string `json:"host_path"`
	GuestPath string `json:"guest_path"`
	ReadOnly  bool   `json:"read_only,omitempty"`
}

type StartRequest struct {
	Name      string            `json:"name"`
	ImageRef  string            `json:"image_ref"`
	OCIDir    string            `json:"oci_dir"`
	CPU       float64           `json:"cpu"`
	MemoryMiB int               `json:"memory_mib"`
	DiskGB    int               `json:"disk_gb,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	Cmd       []string          `json:"cmd,omitempty"`
	Mounts    []Mount           `json:"mounts,omitempty"`
	Port      int               `json:"port,omitempty"`
}

type ExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

type BoxStatus struct {
	Name     string `json:"name"`
	BoxID    string `json:"box_id,omitempty"`
	Running  bool   `json:"running"`
	Exited   bool   `json:"exited"`
	ExitCode *int   `json:"exit_code,omitempty"`
}

type Runtime interface {
	Start(ctx context.Context, req StartRequest) (string, error)
	Stop(ctx context.Context, name string) error
	Signal(ctx context.Context, name string, sig int) error
	Exec(ctx context.Context, name string, cmd string, args []string) (ExecResult, error)
	Logs(ctx context.Context, name string, follow bool, w io.Writer) error
	Dial(ctx context.Context, name string) (net.Conn, error)
	Status(name string) (BoxStatus, bool)
	List() []BoxStatus
	Purge(ctx context.Context, keep map[string]bool) error
	Close() error
}
