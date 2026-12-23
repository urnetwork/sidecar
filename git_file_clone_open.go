//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"os"
	"syscall"
)

// How a file is opened that a pipe may have replaced: never waiting for a writer.
const gitCloneOpenFlags = os.O_RDONLY | syscall.O_NONBLOCK
