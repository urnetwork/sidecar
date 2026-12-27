//go:build ((darwin && (!ios || macos)) || (linux && !android && !sdk_mobile_bind)) && !ios_extension && !sidecar_http

// Keep native filesystem identities with a watched folder's snapshots.
package sidecar

import (
	"io/fs"
	"syscall"
)

// The identity recorded by the scan's Lstat, with no second path lookup.
func folderDiskId(info fs.FileInfo) (uint64, uint64) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	return uint64(stat.Dev), uint64(stat.Ino)
}
