//go:build !linux

package clock

import "time"

var start = time.Now()

// BootNow falls back to monotonic elapsed time on non-Linux hosts.
func BootNow() time.Duration {
	return time.Since(start)
}
