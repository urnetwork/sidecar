//go:build linux && (ur_enclave || sidecar_testhooks) && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"strconv"
)

// Serves the worktree args name, the directory and whether to make it, on this process's own pipes. Whoever calls it
// has checked where it runs.
func serveGitContainerWorker(args []string) error {
	if len(args) != 2 {
		return errGitPipe
	}
	dir, err := gitContainerDir(args[0], &GitParsedArgs{})
	if err != nil {
		return errGitPipe
	}
	create, err := strconv.ParseBool(args[1])
	if err != nil {
		return errGitPipe
	}
	if create {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return errGitPipe
		}
	}
	files, closeFiles, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		return errGitPipe
	}
	defer closeFiles()
	return serveGitPipe(files, os.Stdin, os.Stdout)
}
