//go:build !ios_extension && !sidecar_http && !js && unix

package sidecar

import (
	"io/fs"
	"os"
	"syscall"
)

// Whether what info names is this process's user's: a directory for temporary files may be every user's.
func harnessFolderOurs(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == int64(os.Geteuid())
}
