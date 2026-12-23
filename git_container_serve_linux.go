//go:build linux && (ur_enclave || sidecar_testhooks) && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
)

// Serves the worktree args name, the directory and whether to make it, on this process's own pipes. Whoever calls it
// has checked where it runs.
func serveGitContainerWorker(args []string) error {
	if len(args) != 2 {
		return errGitPipe
	}
	return serveGitContainerFolder("/", args[0], args[1], os.Stdin, os.Stdout)
}
