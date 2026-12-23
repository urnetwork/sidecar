//go:build !ios_extension && !sidecar_http

package sidecar

import "os"

// How a file is opened: the page has no pipes.
const gitCloneOpenFlags = os.O_RDONLY
