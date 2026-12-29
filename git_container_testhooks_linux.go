//go:build linux && sidecar_testhooks && !ur_enclave && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// For tests: the git pipe of an enclave's container (§13.6) where no measured image runs. The daemon's half, what it
// asks of a call and what it hands the worker are the image's; only the worker's look at its user namespace is left
// out, which a test's container doesn't have.
package sidecar

import (
	"os"
	"path/filepath"
)

// Lets `ur git` through the socket of this process's containers, as the image's build does.
func OpenGitContainerPipeForTest() {
	registerEnclaveContainerSocketMethod(DaemonModeControl, DaemonMethodGitRun)
}

// Whether argv is the command of the image's git worker, which a test's container starts its own binary for.
func GitContainerWorkerCommandForTest(argv []string) bool {
	return 1 < len(argv) && argv[1] == gitContainerWorkerArg
}

// Is that worker for a process started with argv, until its call ends. The container's programs name a folder by its path
// on this host, and root is the folder that is the container's root: its stores lie there as they do in the image.
func ServeGitContainerWorkerForTest(argv []string, root string) error {
	if !GitContainerWorkerCommandForTest(argv) || len(argv) != 6 || !filepath.IsAbs(root) {
		return errGitPipe
	}
	return serveGitContainerFolderWith("/", filepath.Join(root, gitContainerStoreRoot), argv[2], argv[3], os.Stdin, os.Stdout)
}
