//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"os"
	"syscall"
)

const (
	// The flag of an open that never waits for a pipe's other end.
	gitOpenNoWaitFlag = syscall.O_NONBLOCK
	// How a file is opened to read that a pipe may have replaced: never waiting for a writer.
	gitCloneOpenFlags = os.O_RDONLY | gitOpenNoWaitFlag
)
