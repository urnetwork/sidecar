//go:build linux

// polkit's own terminal agent for ur burner password, over ssh or on a machine with no desktop: with nothing in the
// person's session to show the prompt, pkttyagent asks for their password on the command's terminal. polkit takes it
// for the daemon's process alone and prefers a desktop's agent to it (--fallback).

package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// polkit's terminal agent, and how long its start may take.
const (
	linuxTerminalAgentPath = "/usr/bin/pkttyagent"
	linuxTerminalAgentWait = 3 * time.Second
)

// Shows prompts for the daemon of pid on this terminal until stop. A computer without the agent has none: the daemon
// then answers no_agent.
func urUnlockOnTerminal(ctx context.Context, pid int) (stop func()) {
	if pid <= 0 {
		return func() {}
	}
	ready, notify, err := os.Pipe()
	if err != nil {
		return func() {}
	}
	defer ready.Close()
	ctx, cancel := context.WithCancel(ctx)
	command := exec.CommandContext(ctx, linuxTerminalAgentPath, "--process", strconv.Itoa(pid), "--fallback", "--notify-fd", "3")
	command.ExtraFiles = []*os.File{notify}
	err = command.Start()
	notify.Close()
	if err != nil {
		cancel()
		return func() {}
	}
	// it closes its end once polkit knows it
	ready.SetReadDeadline(time.Now().Add(linuxTerminalAgentWait))
	io.Copy(io.Discard, ready)
	return func() {
		cancel()
		command.Wait()
	}
}
