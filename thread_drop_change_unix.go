//go:build !ios_extension && !sidecar_http && (linux || darwin)

// Which file an ignored file of a worktree is and when anything of it last changed, on the systems whose stat says both.

package sidecar

import (
	"io"
	"io/fs"
)

// The id of the file of info, an Lstat's answer, and the time of its last change, which no program sets. False where its
// disk keeps none.
func threadDropChangeOf(info fs.FileInfo, open func() (io.ReadCloser, error)) (id uint64, changed int64, ok bool) {
	stat := gitStatDataOf(info)
	id, changed = uint64(stat.Ino), int64(stat.CtimeSeconds)*1e9+int64(stat.CtimeNanoseconds)
	return id, changed, id != 0 && changed != 0
}
