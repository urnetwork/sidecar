//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// Starts command, a daemon, in its own session, detached from this terminal, with no stdio: an auto-spawned daemon logs
// to its own log, never to the stdout a relay owns.
func spawnDetached(command *exec.Cmd) error {
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return err
	}
	return command.Process.Release()
}
