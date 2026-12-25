//go:build linux && !android && !ios_extension && !sidecar_http

package sidecar

// The lowered priority of a thread on Linux (harness_priority_linux.go).

import (
	"testing"

	"golang.org/x/sys/unix"
)

// Answers whether the calling thread is in the idle I/O class, which any
// process may leave again. Not every one may leave SCHED_IDLE.
func testLowestPriority(t *testing.T) func() bool {
	t.Helper()
	return func() bool {
		// IOPRIO_WHO_PROCESS, where pid zero is the calling thread
		found, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, 1, 0, 0)
		return errno == 0 && found>>13 == 3
	}
}
