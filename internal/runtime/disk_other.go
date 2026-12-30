//go:build !unix

package runtime

import "errors"

// AvailableDiskBytes is unsupported on non-Unix platforms.
func AvailableDiskBytes(string) (uint64, error) {
	return 0, errors.New("disk space check unsupported on this platform")
}
