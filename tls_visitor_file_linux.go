//go:build !sidecar_http && !ios_extension && !android && !sdk_mobile_bind

package sidecar

import "golang.org/x/sys/unix"

// File and lock semantics must be local. Unknown filesystems fail closed.
func tlsVisitorPrivateVolume(fd int) bool {
	var state unix.Statfs_t
	if unix.Fstatfs(fd, &state) != nil {
		return false
	}
	switch uint32(state.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
		return true
	}
	return false
}
