//go:build linux && sidecar_testhooks && !ur_enclave && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// For tests: the git pipe of an enclave's container (§13.6) where no measured image runs. The daemon's half, what it
// asks of a call and what it hands the worker are the image's. A test's container serves the worker over its own root
// (ServeEnclaveContainerWorkerForTest), where its store of each repository lies too.
package sidecar

// Lets `ur git` through the socket of this process's containers, as the image's build does.
func OpenGitContainerPipeForTest() {
	registerEnclaveContainerSocketMethod(DaemonModeControl, DaemonMethodGitRun)
}

// Whether argv is the command of the image's git worker, which a test's container starts its own binary for.
func GitContainerWorkerCommandForTest(argv []string) bool {
	return 1 < len(argv) && argv[1] == gitContainerWorkerArg
}
