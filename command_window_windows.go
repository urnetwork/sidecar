//go:build windows

package sidecar

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// Keeps command, a console program that talks through pipes, from opening a console window: Windows gives it one of its
// own where the process that starts it has none, as a daemon and a desktop app have.
func CommandWithoutWindow(command *exec.Cmd) *exec.Cmd {
	if command.SysProcAttr == nil {
		command.SysProcAttr = &syscall.SysProcAttr{}
	}
	command.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
	return command
}
