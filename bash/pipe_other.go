//go:build !unix

package bash

import "io"

// Nothing tells here whether a pipe's reader has gone, but a write to it.
func isReaderGone(io.Writer) bool { return false }
