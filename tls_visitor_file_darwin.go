//go:build !sidecar_http && !ios_extension && !ios && !sdk_mobile_bind

package sidecar

import "golang.org/x/sys/unix"

// Refuse snapshots, remote volumes and mounts that present every file as owned by the caller.
func tlsVisitorPrivateVolume(fd int) bool {
	var state unix.Statfs_t
	return unix.Fstatfs(fd, &state) == nil && state.Flags&unix.MNT_LOCAL != 0 &&
		state.Flags&(unix.MNT_IGNORE_OWNERSHIP|unix.MNT_SNAPSHOT) == 0 && unix.ByteSliceToString(state.Fstypename[:]) == "apfs"
}
