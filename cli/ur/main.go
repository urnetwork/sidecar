// The ur binary (§4.10, §5.8), which also runs as git-remote-ur. All it does is in the package it calls, but for Go's
// compiler, which the apps that link that package have in another form (gotool).
package main

import (
	"os"

	"github.com/urnetwork/sidecar/cli"
	"github.com/urnetwork/sidecar/cli/ur/gotool"
)

func main() {
	if gotool.Id() != "" {
		cli.LinkGoToolchain(&cli.LinkedGoToolchain{
			Arguments: []string{gotool.Command, gotool.Id()}, ChangedExitCode: gotool.ChangedExitCode, Library: gotool.Library(),
		})
	}
	os.Exit(cli.Main())
}
