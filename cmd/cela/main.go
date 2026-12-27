package main

import (
	"fmt"
	"os"

	"github.com/gscode1/cela2/internal/cli"
)

func main() {
	if len(os.Args) >= 2 && (os.Args[1] == "server" || os.Args[1] == "sandbox") {
		if err := runNodeCommand(os.Args[1], os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "cela:", err)
			os.Exit(1)
		}
		return
	}
	if err := cli.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cela:", err)
		os.Exit(1)
	}
}
