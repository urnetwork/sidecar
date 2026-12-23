//go:build !js && !ios && !android && !sdk_mobile_bind

// Whether a control-mode caller runs under a harness, for the acts RECORD.md gives to a person alone: a disclosure,
// an opening and an export that needs a confirmation (sections 9 and 11's who rows). A caller is under a harness
// when a run file's harness process is among its ancestors, as Sidecar.TaintAncestorRuns reads it. A caller whose
// ancestry cannot be read up to its top (toldProcessAncestors), or whose process has ended, is taken as under one: the
// closed reading, since a refusal costs a person one more try from a terminal and a pass would let a prompt-injected
// agent's shell build a packet.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// Whether pid has a harness process of one of this network's runs among its ancestors, itself included. True too
// when its ancestry or the run files cannot be read.
func (self *Sidecar) HarnessAncestor(ctx context.Context, pid int) bool {
	under, err := self.readHarnessAncestor(ctx, pid)
	return under || err != nil
}

// HarnessAncestor, with why nobody can say: this network's keys are lost, say, and its runs with them.
func (self *Sidecar) readHarnessAncestor(ctx context.Context, pid int) (bool, error) {
	runs, err := self.Runs()
	if err != nil {
		return false, err
	}
	return readHarnessAncestorOn(ctx, runs, SystemProcessTable(), self.settings.Ingest, pid)
}

// Whether readHarnessAncestor's err is of this network's lost keys: its runs were sealed with them. A network that was
// started over and has no new device yet has given its old keys up, and counts.
func (self *Sidecar) lostKeys(err error) bool {
	return errors.Is(err, ErrSidecarKeystoreLost) ||
		err != nil && !processUntold(err) && self.instance != nil && self.isStartingOver(self.knownNetworkId())
}

// Whether err says that the caller's process or those above it do not read, which no network's keys mend.
func processUntold(err error) bool {
	return errors.Is(err, ErrProcessUnknown) || errors.Is(err, ErrProcessAncestryUntold)
}

// HarnessAncestor on a run store and a process table.
func harnessAncestorOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int) bool {
	under, err := readHarnessAncestorOn(ctx, runs, table, ingest, pid)
	return under || err != nil
}

// readHarnessAncestor on a run store and a process table.
func readHarnessAncestorOn(ctx context.Context, runs *RunStore, table ProcessTable, ingest *SidecarIngestSettings, pid int) (bool, error) {
	ancestors, err := toldProcessAncestors(ctx, table, pid, ingest.AncestorDepthCount)
	if err != nil {
		return false, err
	}
	files, err := runs.List(ctx)
	if err != nil {
		return false, err
	}
	for _, file := range files {
		process := ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}
		if process.Known() && slices.ContainsFunc(ancestors, func(ancestor *ProcessInfo) bool { return ancestor.Identity == process }) {
			return true, nil
		}
	}
	return false, nil
}
