// Who may confirm what only a person does (§5.8, §5.9; D-CORE-13): never an agent. Any process of the user can open the
// daemon's control socket and set a call's confirmation (owner decision 47), so an act that no other check holds back,
// signing a device out or starting a lost network over, also asks what runs its caller. The daemon reads the caller's
// ancestry from the pid the socket gives it, which the caller cannot set, and refuses one with a harness process among
// its ancestors: a run's on any network this daemon hosts, since a harness may run under another one than the call
// names, or one named as a harness program.
//
// A locked, lost or damaged keychain keeps its network's runs from being read. A lost network is what a start over is for,
// and one damaged network must not hold the person to every other one. So there the process names decide, a runtime a
// harness may run on among them, as they do for ur update with no daemon answering (cmd_update_caller.go). Anything else
// that cannot be read refuses, the closed reading.

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The refusal of a caller an agent runs.
var errUrCallerUnderHarness = errors.New("only a person does this: run it in a terminal of your own, outside an agent's session")

// Whether a harness runs the process pid, the caller of a call to this daemon: see the file header.
func (self *urDaemonNetwork) callerUnderHarness(ctx context.Context, pid int) bool {
	table := self.processes
	if table == nil {
		table = sidecar.SystemProcessTable()
	}
	return urCallerUnderHarness(ctx, self.hosted(), table, defaultUrUpdateSettings(), pid)
}

// callerUnderHarness over the hosted networks and a process table. A pid the socket did not give reads as under one.
func urCallerUnderHarness(ctx context.Context, hosted []sidecar.DaemonNetwork, table sidecar.ProcessTable, settings *urUpdateSettings, pid int) bool {
	if pid <= 0 {
		return true
	}
	answered := true
	for _, network := range hosted {
		under, err := network.Sidecar.HarnessAncestorKnown(ctx, pid)
		switch {
		case urRunsUnreadable(network.Sidecar, err):
			answered = false
		case err != nil || under:
			return true
		}
	}
	ancestors, err := sidecar.ProcessAncestors(table, pid, settings.CallerAncestorDepthCount)
	return err != nil || urUpdateHarnessNamed(ancestors, urUpdateHarnessNames(settings, answered))
}

// Whether err, running's HarnessAncestorKnown's, says that the network's runs cannot be told either way: its keychain is
// locked, lost or does not open, or it has none yet. A run file that does not open in an open keychain is none of these.
func urRunsUnreadable(running *sidecar.Sidecar, err error) bool {
	return errors.Is(err, sidecar.ErrSidecarStoreLocked) || errors.Is(err, sidecar.ErrSidecarKeystoreLost) ||
		errors.Is(err, sidecar.ErrSidecarStoreFailed) && running.Status().State == sidecar.SidecarStateLocked
}
