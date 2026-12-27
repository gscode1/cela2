//go:build !linux || !cgo

package main

import "fmt"

func runNodeCommand(cmd string, _ []string) error {
	return fmt.Errorf("%q is supported only on Linux with CGO enabled", cmd)
}
