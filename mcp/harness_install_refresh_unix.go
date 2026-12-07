//go:build unix && !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"os"
	"syscall"
)

// O_NONBLOCK prevents an open from waiting on a FIFO substituted after the initial type check.
func openHarnessSkillStatusFile(root *os.Root, relative string) (*os.File, error) {
	return root.OpenFile(relative, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
