// The ur binary (§4.10, §5.8), which also runs as git-remote-ur. All it does is in the package it calls.
package main

import (
	"os"

	"github.com/urnetwork/sidecar/cli"
)

func main() {
	os.Exit(cli.Main())
}
