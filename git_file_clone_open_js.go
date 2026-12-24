//go:build !ios_extension && !sidecar_http

package sidecar

import "os"

const (
	// No flag: the page has no pipes.
	gitOpenNoWaitFlag = 0
	// How a file is opened to read.
	gitCloneOpenFlags = os.O_RDONLY
)
