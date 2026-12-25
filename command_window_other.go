//go:build !windows && !ios_extension

package sidecar

import (
	"os/exec"
)

// See command_window_windows.go: no other system opens a window for a console program.
func CommandWithoutWindow(command *exec.Cmd) *exec.Cmd {
	return command
}
