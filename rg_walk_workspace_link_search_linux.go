//go:build linux && !ios_extension && !sidecar_http && !js

package sidecar

import "golang.org/x/sys/unix"

const rgWalkWorkspaceLinkSearchOpenFlags = unix.O_PATH | unix.O_DIRECTORY

// A literal "." lookup through an O_PATH descriptor checks live search permission.
func rgWalkWorkspaceLinkVerifySearchAccess(frame *rgWalkWorkspaceLinkFrame) error {
	dot := frame.entry
	dot.name = "."
	_, err := rgWalkWorkspaceLinkCheck(frame.file, dot)
	return err
}
