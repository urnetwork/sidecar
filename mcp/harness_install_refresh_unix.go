//go:build unix && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"os"
	"syscall"
)

// O_NONBLOCK prevents an open from waiting on a FIFO substituted after the initial type check.
func openHarnessSkillStatusFile(root *os.Root, relative string) (*os.File, error) {
	return root.OpenFile(relative, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
