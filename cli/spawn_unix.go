//go:build !windows

package main

import (
	"os/exec"
	"syscall"

	"github.com/urnetwork/sidecar"
)

// Starts command, a daemon, in its own session, detached from this terminal, with no stdio: an auto-spawned daemon logs
// to its own log, never to the stdout a relay owns. An agent's ur command may be what starts it, so it gets none of the
// agent's marks.
func spawnDetached(command *exec.Cmd) error {
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	command.Env = sidecar.EnvironmentWithoutAgentMarks(urEnviron())
	if err := command.Start(); err != nil {
		return err
	}
	return command.Process.Release()
}
