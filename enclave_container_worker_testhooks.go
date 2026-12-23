//go:build linux && sidecar_testhooks && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The workers of the agents' container (git_container_linux.go) for a test whose container is a folder of the runner's:
// the daemon's half, its pipes and the worker's own code are the product's. What the image's ur asks first, the root of the
// agents' user namespace, is not here.
package sidecar

import (
	"context"
	"io"
	"testing"
)

// Answers args, those the daemon starts the container's ur with, over the container's root on this host.
func ServeEnclaveContainerWorkerForTest(ctx context.Context, root string, args []string, in io.Reader, out io.Writer) error {
	if !testing.Testing() {
		panic("ServeEnclaveContainerWorkerForTest runs only in a test binary")
	}
	switch {
	case len(args) == 5 && args[0] == gitContainerWorkerArg:
		return serveGitContainerFolder(root, args[1], args[2], in, out)
	case len(args) == 3 && args[0] == threadContainerWorkerArg:
		return serveThreadContainer(ctx, root, in, out)
	}
	return ErrEnclaveContainerRefused
}

// Whether args starts one of the container's own workers.
func EnclaveContainerWorkerArgForTest(args []string) bool {
	return 0 < len(args) && (args[0] == gitContainerWorkerArg || args[0] == threadContainerWorkerArg)
}

// Runs Git over directory of this enclave's container, as its agents' own `ur git` there does.
func (self *Harness) EnclaveGitForTest(ctx context.Context, directory string, args ...string) (*GitResult, error) {
	container, ok := self.container.(threadContainerWorker)
	if !ok {
		return nil, ErrHarnessContainerUnavailable
	}
	return container.threadContainerGit(ctx, self, directory, args)
}
