//go:build linux

package clock

import (
	"time"

	"golang.org/x/sys/unix"
)

// BootNow returns elapsed time including host suspend/VM pause intervals.
func BootNow() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return bootFallback()
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
}

var fallbackStart = time.Now()

func bootFallback() time.Duration {
	return time.Since(fallbackStart)
}
