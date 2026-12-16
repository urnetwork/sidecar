//go:build darwin && !ios_extension && !sidecar_http && !js

package sidecar

import "golang.org/x/sys/unix"

const rgWalkWorkspaceLinkSearchOpenFlags = unix.O_SEARCH

// Darwin allows lookup through an O_SEARCH descriptor after permissions change.
// Check effective search permission on the held directory before using that authority.
func rgWalkWorkspaceLinkVerifySearchAccess(frame *rgWalkWorkspaceLinkFrame) error {
	const searchAccessMode = 1
	for {
		err := unix.Faccessat(int(frame.file.Fd()), ".", searchAccessMode, unix.AT_EACCESS|unix.AT_SYMLINK_NOFOLLOW)
		if err != unix.EINTR {
			return err
		}
	}
}
