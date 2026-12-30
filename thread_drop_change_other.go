//go:build !ios_extension && !sidecar_http && !linux && !darwin && !windows

// The legs whose files say nothing of their last change but the time they were written.

package sidecar

import (
	"io"
	"io/fs"
)

// Never known here, so an ignored file is told by its content.
func threadDropChangeOf(info fs.FileInfo, open func() (io.ReadCloser, error)) (id uint64, changed int64, ok bool) {
	return 0, 0, false
}
