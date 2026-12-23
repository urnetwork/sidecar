//go:build windows

package main

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/urnetwork/sidecar"
)

// Starts command, a daemon, detached from this console, with no stdio: an auto-spawned daemon logs to its own log, never
// to the stdout a relay owns. An agent's ur command may be what starts it, so it gets none of the agent's marks.
func spawnDetached(command *exec.Cmd) error {
	command.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
	command.Env = sidecar.EnvironmentWithoutAgentMarks(urEnviron())
	if err := command.Start(); err != nil {
		return err
	}
	return command.Process.Release()
}
