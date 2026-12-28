package runtime

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	// HostMemoryHeadroomMiB is kept free for the OS, cela and embedded etcd.
	HostMemoryHeadroomMiB = 768
	MinMemoryBudgetMiB    = 512
	// SandboxMemoryOverheadMiB is the expected VMM + gvproxy RSS of one sandbox. It is
	// lower than hostCgroupOverheadMiB, which is a hard ceiling and not a typical value.
	SandboxMemoryOverheadMiB = 64
	// DefaultSandboxMemoryMiB is the guest RAM when a request asks for less than 64 MiB.
	// BoxLiteRuntime.Start and SandboxMemoryChargeMiB must apply the same rule.
	DefaultSandboxMemoryMiB = 512
)

// MemoryBudgetMiB returns how much of a host's memory all its sandboxes may use together.
func MemoryBudgetMiB(memTotalMiB int) int {
	return max(memTotalMiB-HostMemoryHeadroomMiB, MinMemoryBudgetMiB)
}

// ParseMemTotalMiB returns MemTotal from the contents of /proc/meminfo.
func ParseMemTotalMiB(meminfo []byte) (int, error) {
	for line := range strings.Lines(string(meminfo)) {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "MemTotal:" {
			continue
		}
		if len(fields) < 2 {
			return 0, errors.New("meminfo: MemTotal has no value")
		}
		totalKB, err := strconv.Atoi(fields[1])
		if err != nil {
			return 0, fmt.Errorf("meminfo: parse MemTotal: %w", err)
		}
		if totalKB <= 0 {
			return 0, fmt.Errorf("meminfo: MemTotal must be positive, got %d kB", totalKB)
		}
		return totalKB / 1024, nil
	}
	return 0, errors.New("meminfo: MemTotal not found")
}

// ReadHostMemoryBudgetMiB returns the sandbox memory budget of this Linux host.
func ReadHostMemoryBudgetMiB() (int, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	totalMiB, err := ParseMemTotalMiB(data)
	if err != nil {
		return 0, err
	}
	return MemoryBudgetMiB(totalMiB), nil
}

// SandboxMemoryChargeMiB returns how much of the budget a sandbox with the given
// requested memory takes up.
func SandboxMemoryChargeMiB(memoryMiB int) int {
	if memoryMiB < 64 {
		memoryMiB = DefaultSandboxMemoryMiB
	}
	return memoryMiB + SandboxMemoryOverheadMiB
}
