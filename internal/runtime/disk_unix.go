//go:build unix

package runtime

import "golang.org/x/sys/unix"

// AvailableDiskBytes returns the free bytes available to unprivileged callers on path's filesystem.
func AvailableDiskBytes(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
